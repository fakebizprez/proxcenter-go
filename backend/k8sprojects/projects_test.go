package k8sprojects

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

func object(t *testing.T, text string) k8s.Object {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var o k8s.Object
	if err := d.Decode(&o); err != nil {
		t.Fatal(err)
	}
	return o
}

// stage has a cluster c1 with the isolated project p1, which has a and b, and
// the project p2.
func stage(t *testing.T) (*api.Kit, *k8stest.Server, *k8s.Cluster) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	apitest.Exec(t, k,
		`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, network_isolation, created_at, updated_at) VALUES ('p1', 'default', 'c1', 'one', true, now(), now()), ('p2', 'default', 'c1', 'two', false, now(), now())`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('n1', 'p1', 'c1', 'a'), ('n2', 'p1', 'c1', 'b')`,
	)
	s.Put(t, "/api/v1/namespaces/a", `{}`, "/api/v1/namespaces/b", `{}`, "/api/v1/namespaces/c", `{"metadata":{"name":"c"}}`)
	cl, err := k8s.Find(t.Context(), k, "default", "c1")
	if err != nil {
		t.Fatal(err)
	}
	return k, s, cl
}

func statusOf(err error) int {
	var r *api.Refusal
	if errors.As(err, &r) {
		return r.Status
	}
	return 0
}

func TestReadSettings(t *testing.T) {
	for text, want := range map[string]error{
		`{}`: nil, `{"labels":null,"quota":{},"podSecurity":""}`: nil, `{"labels":{"a.b/c":"","d":"e.f"}}`: nil, `{"quota":{"cpu":"0.5","memory":"1.5Gi","pods":1}}`: nil,
		`{"labels":[]}`: errLabels, `{"labels":{"a":"-"}}`: errLabels, `{"labels":{"a/b/c":"x"}}`: errLabels, `{"labels":{"A.b/c":"x"}}`: errLabels, `{"labels":{"k8s.io/x":"y"}}`: errLabels,
		`{"labels":{"x.argoproj.io/y":"z"}}`: errLabels, `{"labels":{"proxcenter.io/project":"z"}}`: errLabels, `{"labels":{"myk8s.io/y":"z"}}`: nil,
		`{"annotations":{"a":7}}`: errAnnotations, `{"annotations":{"a":"` + strings.Repeat("x", 4097) + `"}}`: errAnnotations,
		`{"podSecurity":"open"}`: errLevel, `{"podSecurity":1}`: errLevel,
		`{"quota":7}`: errQuota, `{"quota":{"cpu":"0m"}}`: errQuota, `{"quota":{"cpu":1}}`: errQuota, `{"quota":{"memory":"0.0Gi"}}`: errQuota, `{"quota":{"memory":"1Zi"}}`: errQuota, `{"quota":{"pods":1.5}}`: errQuota, `{"quota":{"pods":"5"}}`: errQuota, `{"quota":{"pods":100001}}`: errQuota,
	} {
		if _, err := readSettings(object(t, text)); !errors.Is(err, want) {
			t.Errorf("%.80s: %v, want %v", text, err, want)
		}
	}
	if _, err := readProject(object(t, `{"name":"a","networkIsolation":null}`)); !errors.Is(err, errIsolation) {
		t.Errorf("no isolation: %v", err)
	}
}

func TestSystemLeavesProjectsOut(t *testing.T) {
	of := func(ns, app string) Workload {
		return Workload{ns, "w", map[string]string{"app": app}, map[string]string{"app": app}}
	}
	ingress, monitoring := System([]Workload{of("web", "traefik"), of("a", "traefik"), of("m", "prometheus"), of("m", "alloy"), of("a", "prometheus"), {"x", "w", map[string]string{"app": "kong"}, nil}}, map[string]bool{"a": true})
	if len(ingress) != 1 || ingress[0].Namespace != "web" || !slices.Equal(monitoring, []string{"m"}) {
		t.Errorf("%v, %v", ingress, monitoring)
	}
}

func TestNetworkStopsWhenTheClusterDoesNotAnswer(t *testing.T) {
	k, s, cl := stage(t)
	for _, ns := range []string{"d", "e", "f", "g", "h", "i"} {
		apitest.Exec(t, k, `INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('`+ns+`', 'p1', 'c1', '`+ns+`')`)
	}
	s.Close()
	failed, err := resync(t.Context(), k, cl, "p1", change{always: true})
	if err != nil || len(failed) != 8 || failed[7] != (NetworkError{"i", k8s.Unreachable}) {
		t.Errorf("%v, %v", failed, err)
	}
}

func TestPolicyOfSomeoneElseStays(t *testing.T) {
	k, s, cl := stage(t)
	path := policyPath("a", Isolation)
	s.Put(t, path, `{"metadata":{"name":"`+Isolation+`"}}`)
	failed, err := resync(t.Context(), k, cl, "p1", change{always: true})
	if err != nil || len(failed) != 1 || failed[0] != (NetworkError{"a", "foreign_policy"}) || strings.Contains(s.Object(path), managedLabel) {
		t.Errorf("%v, %v, %s", failed, err, s.Object(path))
	}
}

// Two projects never get the same namespace, however close the requests are.
func TestJoinAtTheSameTime(t *testing.T) {
	k, _, _ := stage(t)
	errs := make([]error, 2)
	var wait sync.WaitGroup
	for i, project := range []string{"p1", "p2"} {
		wait.Go(func() {
			errs[i] = join(apitest.Call(t, k, `{"namespace":"c"}`, "id", "c1", "projectId", project))
		})
	}
	wait.Wait()
	if codes := []int{statusOf(errs[0]), statusOf(errs[1])}; !slices.Contains(codes, 0) || !slices.Contains(codes, http.StatusConflict) {
		t.Errorf("%v", errs)
	}
}

// A namespace that joins again and is refused by the cluster stays in the project.
func TestFailedJoinKeepsWhatWasThere(t *testing.T) {
	k, s, cl := stage(t)
	s.Refuse("PATCH /api/v1/namespaces/a", http.StatusForbidden)
	if err := join(apitest.Call(t, k, `{"namespace":"a"}`, "id", "c1", "projectId", "p1")); statusOf(err) != http.StatusForbidden {
		t.Fatal(err)
	}
	if p, err := Of(t.Context(), k.DB, &cl.Row, "a"); err != nil || p == nil {
		t.Errorf("%v, %v", p, err)
	}
}

// Making namespaces in the whole cluster is not managing it.
func TestDeleteNeedsTheProjectOrTheCluster(t *testing.T) {
	k, s, _ := stage(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('makes', 'makes', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('kn', 'k8s.namespaces', 'k8s') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'makes', id FROM rbac_permissions WHERE name = 'k8s.namespaces'`,
		`INSERT INTO users (id, email, created_at, updated_at) VALUES ('ann', 'ann@example.test', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g1', 'ann', 'makes', 'k8s_cluster', 'c1', 'default', now())`)
	remove := func(ns string) error {
		c := apitest.Call(t, k, ``, "id", "c1", "name", ns)
		c.Caller.UserID, c.Caller.Email = "ann", "ann@example.test"
		return deleteNamespace(c)
	}
	if err := remove("a"); statusOf(err) != http.StatusForbidden {
		t.Errorf("on the whole cluster: %v", err)
	}
	apitest.Exec(t, k, `UPDATE rbac_user_roles SET scope_type = 'k8s_project', scope_target = 'p2'`)
	if err := remove("a"); statusOf(err) != http.StatusForbidden {
		t.Errorf("in another project: %v", err)
	}
	if got := s.Changes(); len(got) != 0 {
		t.Fatalf("changes: %q", got)
	}
	apitest.Exec(t, k, `UPDATE rbac_user_roles SET scope_target = 'p1'`)
	if err := remove("a"); err != nil {
		t.Errorf("in its own project: %v", err)
	}
}

// A cluster that serves databases gets no project, also not one that is asked for
// while the platform is being made, and nobody takes the namespaces of databases.
func TestPlatformGuards(t *testing.T) {
	k, _, cl := stage(t)
	platform := `INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('p', 'c1', 'Main', 'x', 'b', '{18}', '{1}', 7, 14, now(), now())`
	apitest.Exec(t, k, `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('b', 'default', 'b', 'x', 'x', 'x', 'x', now())`)
	try := func(name string) error {
		_, err := create(apitest.Call(t, k, ""), &cl.Row, input{name: name})
		return err
	}
	if err := try("before"); err != nil {
		t.Fatal(err)
	}
	if err := apitest.Behind(t, k, []string{`SELECT FROM kubernetes_clusters WHERE id = 'c1' FOR UPDATE`, platform}, func() error { return try("meanwhile") }); err == nil || err.Error() != "database_platform" {
		t.Errorf("a project while the platform is made: %v", err)
	}
	if err := try("after"); err == nil || err.Error() != "database_platform" {
		t.Errorf("a project on a platform: %v", err)
	}
	var names string
	if err := k.DB.QueryRow(t.Context(), `SELECT string_agg(name, ' ' ORDER BY name) FROM k8s_projects`).Scan(&names); err != nil || names != "before one two" {
		t.Errorf("the projects are %q, %v", names, err)
	}
	if !IsProtected("cnpg-system") || !IsProtected("pxc-db-abcdefghij") || IsProtected("pxc") {
		t.Error("the namespaces of databases are not protected")
	}
}
