package k8svelero

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

const s3Secret = "a-secret-of-the-bucket"

type fixture struct {
	t    *testing.T
	k    *api.Kit
	kube *k8stest.Server
}

func setUp(t *testing.T) *fixture {
	slowest, pause = 50*time.Millisecond, 5*time.Millisecond
	f := &fixture{t, apitest.New(t), k8stest.New(t)}
	f.kube.Live()
	f.kube.Register(t, f.k, "cluster-one")
	Register(f.k)
	sealed, err := f.k.Keys.Encrypt(s3Secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"t1", "t2"} {
		if _, err := f.k.DB.Exec(t.Context(), `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, folder, access_key, secret_key_enc, updated_at) VALUES ($1, 'default', $1, 's3.test:9000', 'bucket-' || $1, 'pxc', 'AKIA', $2, now())`, id, sealed); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) ask(user string, do func(*api.Call) error, body string) (string, error) {
	c := apitest.Call(f.t, f.k, body, "id", "cluster-one")
	c.Caller.UserID = user
	if err := do(c); err != nil {
		return "", err
	}
	k8sruns.Of(f.k).Wait()
	status, story := k8stest.Story(f.t, f.k, "")
	if strings.Contains(story, s3Secret) || strings.Contains(c.W.(*httptest.ResponseRecorder).Body.String(), s3Secret) {
		f.t.Error("the secret of the bucket is in the run or the answer")
	}
	return status + " " + story, nil
}

func (f *fixture) settings() string {
	var status, target string
	_ = f.k.DB.QueryRow(f.t.Context(), `SELECT status, target_id FROM k8s_velero_settings`).Scan(&status, &target)
	return status + " " + target
}

const (
	bsl    = "/apis/velero.io/v1/namespaces/velero/backupstoragelocations/default"
	secret = "/api/v1/namespaces/velero/secrets/" + keys
)

func TestInstall(t *testing.T) {
	f := setUp(t)
	if got, err := f.ask("root", install, `{"targetId":"t1"}`); err != nil || !strings.HasPrefix(got, "done") || f.settings() != "installed t1" {
		t.Fatalf("%s %v, %s", got, err, f.settings())
	}
	if o := f.kube.Object(bsl); !strings.Contains(o, `"prefix":"pxc/cluster-one-ster-one/velero"`) || !strings.Contains(o, `"bucket":"bucket-t1"`) || !strings.Contains(o, `"s3Url":"https://s3.test:9000"`) {
		t.Errorf("the place is %s", o)
	}
	if o := f.kube.Object(secret); !strings.Contains(o, s3Secret) {
		t.Errorf("the keys are %s", o)
	}
	for _, p := range f.kube.Paths("/secrets/sh.helm") {
		if strings.Contains(f.kube.Object(p), s3Secret) {
			t.Error("the keys are in the release")
		}
	}

	// Another target, which Velero cannot use.
	f.kube.Put(t, bsl, strings.Replace(f.kube.Object(bsl), `"spec"`, `"status":{"phase":"Unavailable","message":"no such bucket"},"spec"`, 1))
	got, err := f.ask("root", install, `{"targetId":"t2"}`)
	if err != nil || !strings.HasPrefix(got, "failed") || !strings.Contains(got, "no such bucket") || f.settings() != "failed t2" {
		t.Errorf("%s %v, %s", got, err, f.settings())
	}
	if o := f.kube.Object(bsl); !strings.Contains(o, `"bucket":"bucket-t2"`) {
		t.Errorf("the place is still %s", o)
	}

	if got, err = f.ask("root", uninstall, ``); err != nil || !strings.HasPrefix(got, "done") || f.settings() != " " {
		t.Fatalf("%s %v, %s", got, err, f.settings())
	}
	if f.kube.Object(secret) != "" || f.kube.Object("/apis/apps/v1/namespaces/velero/deployments/velero") != "" {
		t.Error("Velero is still there")
	}
	if _, err := f.ask("root", uninstall, ``); err == nil || err.Error() != "velero_absent" {
		t.Errorf("a second uninstall: %v", err)
	}
}

func TestInstallRefusals(t *testing.T) {
	f := setUp(t)
	k8stest.Person(t, f.k, "manager", "k8s.manage", "k8s.view")
	k8stest.Person(t, f.k, "viewer", "k8s.view", "backup.view")
	k8stest.Person(t, f.k, "both", "k8s.manage", "backup.view")
	for user, want := range map[string]string{"manager": "Permission denied: backup.view", "viewer": "Permission denied: k8s.manage"} {
		for _, do := range []func(*api.Call) error{install, uninstall} {
			if _, err := f.ask(user, do, `{"targetId":"t1"}`); err == nil || err.Error() != want {
				t.Errorf("%s: %v", user, err)
			}
		}
	}
	if _, err := f.ask("root", install, `{"targetId":"none"}`); err == nil || err.Error() != "target_not_found" {
		t.Errorf("an unknown target: %v", err)
	}
	f.kube.Put(t, "/apis/apps/v1/namespaces/x/deployments/v", `{"metadata":{"labels":{"app.kubernetes.io/name":"velero"}}}`)
	if _, err := f.ask("both", install, `{"targetId":"t1"}`); err == nil || err.Error() != "velero_foreign" {
		t.Errorf("next to one of someone else: %v", err)
	}
	f.kube.Put(t, "/apis/apps/v1/namespaces/x/deployments/v", "")
	apitest.Exec(t, f.k, `INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'cluster-one', 'one', now(), now())`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('n1', 'p1', 'cluster-one', 'velero')`)
	if _, err := f.ask("both", install, `{"targetId":"t1"}`); err == nil || err.Error() != "namespace_in_project" {
		t.Errorf("in the namespace of a project: %v", err)
	}
	apitest.Exec(t, f.k, `DELETE FROM k8s_project_namespaces`)
	if len(f.kube.Changes()) > 0 {
		t.Fatalf("the cluster got %v", f.kube.Changes())
	}
	if got, err := f.ask("both", install, `{"targetId":"t1"}`); err != nil || !strings.HasPrefix(got, "done") {
		t.Errorf("with the rights: %s %v", got, err)
	}
}
