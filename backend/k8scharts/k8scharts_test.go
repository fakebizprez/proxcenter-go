package k8scharts

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8shelm"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/outside"
)

type fixture struct {
	t    *testing.T
	k    *api.Kit
	h    *helm
	kube *k8stest.Server
	net  *k8stest.Hub
}

func setUp(t *testing.T) *fixture {
	k := apitest.New(t)
	f := &fixture{t: t, k: k, kube: k8stest.New(t), net: k8stest.NewHub(t)}
	f.kube.Live()
	f.kube.Register(t, k, "one")
	f.kube.Put(t, "/api/v1/namespaces/shop", `{"kind":"Namespace","apiVersion":"v1"}`)
	outside.Of(k).RoundTripper = f.net
	Register(k)
	k8shelm.Register(k)
	f.h = &helm{web: outside.Of(k), runs: k8sruns.Of(k), room: make(chan struct{}, 4)}
	return f
}

// ask calls a handler and returns its answer.
func (f *fixture) ask(do func(*api.Call) error, body any, params ...string) (map[string]any, error) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	c := apitest.Call(f.t, f.k, string(raw), append([]string{"id", "one"}, params...)...)
	if err := do(c); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		f.t.Fatal(err)
	}
	return out, nil
}

// run is ask for a change. It waits for the end, and returns its state and all
// that the database has of it.
func (f *fixture) run(do func(*api.Call) error, body any, params ...string) (status, all string) {
	f.t.Helper()
	out, err := f.ask(do, body, params...)
	if err != nil {
		f.t.Fatalf("it did not start: %v", err)
	}
	f.h.runs.Wait()
	id := k8s.Text(out, "data", "runId")
	if err := f.k.DB.QueryRow(f.t.Context(), `SELECT status, coalesce(error, '') || plan::text || kept::text || coalesce(secret_enc, '') || (SELECT string_agg(text, E'\n') FROM k8s_run_lines WHERE run_id = r.id) FROM k8s_runs r WHERE id = $1`, id).Scan(&status, &all); err != nil {
		f.t.Fatal(err)
	}
	return status, all
}

func (f *fixture) object(path string) k8s.Object {
	f.t.Helper()
	raw := f.kube.Object(path)
	if raw == "" {
		return nil
	}
	o, err := k8s.Decode([]byte(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	return o.(k8s.Object)
}

func (f *fixture) source() map[string]any {
	return map[string]any{"type": "artifacthub", "repo": "tests", "chart": "shop"}
}

func (f *fixture) body(version, values string) map[string]any {
	return map[string]any{"source": f.source(), "version": version, "digest": f.net.Digest[version], "values": values, "namespace": "shop", "release": "web"}
}

const app = "/apis/apps/v1/namespaces/shop/deployments/web"

func code(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestCatalogue(t *testing.T) {
	f := setUp(t)
	c := apitest.Call(t, f.k, "", "id", "one")
	c.R.URL.RawQuery = "q=shop&page=2&official=true"
	if err := f.h.find(c); err != nil {
		t.Fatal(err)
	}
	answer := c.W.(*httptest.ResponseRecorder).Body.String()
	if !strings.Contains(answer, `"total":41`) || !strings.Contains(answer, `"verified":true`) || strings.Contains(answer, "odd") {
		t.Errorf("the search gave %s", answer)
	}
	if got := f.net.Calls[0]; !strings.Contains(got, "offset=20") || !strings.Contains(got, "official=true") || !strings.Contains(got, "kind=0") {
		t.Errorf("asked %s", got)
	}
	out, err := f.ask(f.h.inspect, map[string]any{"source": f.source()})
	if err != nil || out["digest"] != f.net.Digest["1.0.0"] || !strings.Contains(out["values"].(string), "# How many") || out["schema"] != true || out["crds"] != 1.0 {
		t.Errorf("the chart is %v %v", out, err)
	}
	f.net.OCI = true
	if out, err := f.ask(f.h.inspect, map[string]any{"source": f.source(), "version": "1.0.0"}); err != nil || out["digest"] != f.net.Digest["1.0.0"] {
		t.Errorf("from a registry: %v %v", out, err)
	}
	f.net.OCI = false
	f.net.Digest["1.0.0"] = "0000"
	if _, err := f.ask(f.h.inspect, map[string]any{"source": f.source()}); !strings.Contains(code(err), "digest_mismatch") {
		t.Errorf("another archive than the catalogue says: %v", err)
	}
	for _, s := range []map[string]any{{"type": "url", "repo": "tests", "chart": "shop"}, {"type": "artifacthub", "repo": "../x", "chart": "shop"}, {"type": "artifacthub", "repo": "tests", "chart": ""}} {
		if _, err := f.ask(f.h.inspect, map[string]any{"source": s}); !strings.Contains(code(err), "invalid_request") {
			t.Errorf("%v: %v", s, err)
		}
	}
}

// A release goes through its whole life, and no secret of it gets into a run.
func TestLifeOfARelease(t *testing.T) {
	f := setUp(t)
	status, all := f.run(f.h.install, f.body("1.0.0", "replicas: 2\nbig: 1000000\ndb: {password: hunter2-very-secret}\n"))
	if status != k8sruns.Done || k8s.Int(f.object(app), "spec", "replicas") != 2 {
		t.Fatalf("the installation is %s: %s", status, all)
	}
	if strings.Contains(all, "hunter2") {
		t.Errorf("the run has the secret: %s", all)
	}
	if s := f.object("/api/v1/namespaces/shop/secrets/web-db"); k8s.Text(s, "stringData", "password") != "hunter2-very-secret" || k8s.Text(s, "stringData", "big") != "1000000" {
		t.Errorf("the secret is %v", s)
	}
	if f.object("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/things.shop.test") == nil {
		t.Error("the CRD is missing")
	}

	// Upgrade with the values as people see them.
	client := f.client()
	now, err := k8shelm.Newest(t.Context(), client, "shop", "web")
	if err != nil {
		t.Fatal(err)
	}
	shown := k8s.HelmYAML(k8s.RedactValues(k8shelm.Values(now), nil))
	if strings.Contains(shown, "hunter2") || !strings.Contains(shown, "redacted:") {
		t.Fatalf("people see %s", shown)
	}
	path := []string{"namespace", "shop", "name", "web"}
	if _, err := f.ask(f.h.upgrade, f.body("2.0.0", strings.Replace(shown, "password:", "user:", 1)), path...); err == nil || !strings.Contains(asJSON(err), `"path":"db.user"`) {
		t.Errorf("a mask in another field: %v", asJSON(err))
	}
	f.net.Charts["3.0.0"], f.net.Digest["3.0.0"] = k8stest.Pack(t, "shop", map[string]string{"Chart.yaml": "apiVersion: v2\nname: thief\nversion: 3.0.0\n", "templates/x.yaml": ""})
	if status, all := f.run(f.h.upgrade, f.body("3.0.0", shown), path...); status != k8sruns.Failed || !strings.Contains(all, "Another chart could show the secrets") {
		t.Errorf("another chart got the values: %s %s", status, all)
	}
	status, all = f.run(f.h.upgrade, f.body("2.0.0", strings.Replace(shown, "replicas: 2", "replicas: 3", 1)), path...)
	if status != k8sruns.Done || strings.Contains(all, "hunter2") || k8s.Int(f.object(app), "spec", "replicas") != 3 {
		t.Fatalf("the upgrade is %s: %s", status, all)
	}
	if s := f.object("/api/v1/namespaces/shop/secrets/web-db"); k8s.Text(s, "stringData", "password") != "hunter2-very-secret" {
		t.Errorf("after the upgrade the secret is %v", s)
	}
	var chart string
	if err := f.k.DB.QueryRow(t.Context(), `SELECT repo || '/' || chart FROM k8s_helm_release_sources WHERE release = 'web'`).Scan(&chart); err != nil || chart != "tests/shop" {
		t.Errorf("the source is %s %v", chart, err)
	}

	if status, all := f.run(f.h.rollback, map[string]any{"revision": 1}, path...); status != k8sruns.Done || k8s.Int(f.object(app), "spec", "replicas") != 2 {
		t.Fatalf("the rollback is %s: %s", status, all)
	}
	if status, all := f.run(f.h.uninstall, map[string]any{}, path...); status != k8sruns.Done || f.object(app) != nil || len(f.kube.Paths("/secrets/")) > 0 {
		t.Fatalf("the uninstallation is %s: %s, and leaves %v", status, all, f.kube.Paths("/secrets/"))
	}
	var rows int
	if err := f.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE details::text LIKE '%hunter2%' OR error_message LIKE '%hunter2%'`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("%d audit rows have the secret, %v", rows, err)
	}
}

func asJSON(err error) string {
	if r, ok := err.(*api.Refusal); ok {
		raw, _ := json.Marshal(r.Body)
		return string(raw)
	}
	return code(err)
}

func (f *fixture) client() *k8s.Client {
	cl, err := k8s.Find(f.t.Context(), f.k, "default", "one")
	if err != nil {
		f.t.Fatal(err)
	}
	client, err := cl.Client()
	if err != nil {
		f.t.Fatal(err)
	}
	return client
}

func TestRefusals(t *testing.T) {
	f := setUp(t)
	for _, own := range []string{"csi-proxmox", "metallb-system", "kyverno"} {
		b := f.body("1.0.0", "")
		b["namespace"] = own
		if _, err := f.ask(f.h.install, b); code(err) != "managed_by_infra" {
			t.Errorf("%s: %v", own, err)
		}
		if _, err := f.ask(f.h.uninstall, map[string]any{}, "namespace", own, "name", "x"); code(err) != "managed_by_infra" {
			t.Errorf("uninstall in %s: %v", own, err)
		}
	}
	for _, values := range []string{"- a", "a: [", "a: 1\n---\nb: 2"} {
		if _, err := f.ask(f.h.install, f.body("1.0.0", values)); code(err) != "invalid_values" {
			t.Errorf("%q: %v", values, err)
		}
	}
	if _, err := f.ask(f.h.install, f.body("1.0.0", "db: {password: '[redacted:0123abcd]'}")); !strings.Contains(asJSON(err), "mask_misplaced") {
		t.Errorf("a mask in a new release: %v", err)
	}
	// The digest is that of what the user looked at.
	b := f.body("1.0.0", "")
	b["digest"] = f.net.Digest["2.0.0"]
	if status, all := f.run(f.h.install, b); status != k8sruns.Failed || !strings.Contains(all, "its digest is another one") || f.object(app) != nil {
		t.Errorf("another package: %s %s", status, all)
	}
	// A workload that never runs fails the run. What was installed stays.
	readyWithin, readyEvery = 200*time.Millisecond, 20*time.Millisecond
	defer func() { readyWithin, readyEvery = 10*time.Minute, 3*time.Second }()
	f.kube.Stick("web", true)
	if status, all := f.run(f.h.install, f.body("1.0.0", "")); status != k8sruns.Failed || !strings.Contains(all, "Deployment web. What was installed stays") || f.object(app) == nil {
		t.Errorf("a workload that does not run: %s %s", status, all)
	}
	if _, err := f.ask(f.h.install, f.body("1.0.0", "")); code(err) != "release_exists" {
		t.Errorf("a second release with the name: %v", err)
	}
	if status, all := f.run(f.h.uninstall, map[string]any{}, "namespace", "shop", "name", "web"); status != k8sruns.Done {
		t.Errorf("an unfinished release is not uninstalled: %s", all)
	}
	// The schema of the chart.
	if status, all := f.run(f.h.install, f.body("1.0.0", "replicas: many")); status != k8sruns.Failed || f.object(app) != nil {
		t.Errorf("values against the schema: %s %s", status, all)
	}
	if _, err := f.ask(f.h.upgrade, f.body("1.0.0", ""), "namespace", "shop", "name", "nobody"); code(err) != "not_found" {
		t.Errorf("an upgrade of nothing: %v", err)
	}
}

// Someone with k8s.view reads the catalogue and changes nothing. Somebody without
// it does neither.
func TestRights(t *testing.T) {
	f := setUp(t)
	apitest.Exec(t, f.k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ada', 'ada@example.test', 'user', now(), now()), ('bob', 'bob@example.test', 'user', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('v', 'k8s.view', 'k8s', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('viewer', 'Viewer', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'viewer', id FROM rbac_permissions WHERE name = 'k8s.view'`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ada', 'ada', 'viewer', 'global', 'default', now())`)
	try := func(user string, do func(*api.Call) error, body any) error {
		raw, _ := json.Marshal(body)
		c := apitest.Call(t, f.k, string(raw), "id", "one", "namespace", "shop", "name", "web")
		c.Caller.UserID = user
		return do(c)
	}
	if err := try("ada", f.h.inspect, map[string]any{"source": f.source()}); err != nil {
		t.Errorf("with k8s.view: %v", err)
	}
	if err := try("bob", f.h.inspect, map[string]any{"source": f.source()}); err == nil {
		t.Error("someone without rights reads the catalogue")
	}
	for name, do := range map[string]func(*api.Call) error{"install": f.h.install, "upgrade": f.h.upgrade, "rollback": f.h.rollback, "uninstall": f.h.uninstall} {
		b := f.body("1.0.0", "")
		b["revision"] = 1
		if err := try("ada", do, b); !strings.Contains(code(err), "Permission denied: k8s.manage") {
			t.Errorf("%s with only k8s.view: %v", name, err)
		}
	}
	if c := f.kube.Changes(); len(c) > 0 {
		t.Errorf("the cluster got %v", c)
	}
}

// A member of a project works as themselves, in their namespaces only, and keeps
// to the limits of members.
func TestMember(t *testing.T) {
	f := setUp(t)
	f.kube.Put(t, "/api/v1/namespaces/other", `{"kind":"Namespace","apiVersion":"v1"}`)
	apitest.Exec(t, f.k, `UPDATE kubernetes_clusters SET relay_enabled = true`,
		`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'one', 'one', now(), now())`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('n1', 'p1', 'one', 'shop')`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('works', 'works', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('kv', 'k8s.view', 'k8s'), ('km', 'k8s.manage', 'k8s'), ('ke', 'k8s.exec', 'k8s') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'works', id FROM rbac_permissions WHERE name IN ('k8s.view', 'k8s.manage', 'k8s.exec')`,
		`INSERT INTO users (id, email, created_at, updated_at) VALUES ('ann', 'ann@example.test', now(), now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g1', 'ann', 'works', 'k8s_project', 'p1', 'default', now())`)
	ann := func(do func(*api.Call) error, body any, params ...string) (string, error) {
		raw, _ := json.Marshal(body)
		c := apitest.Call(t, f.k, string(raw), append([]string{"id", "one"}, params...)...)
		c.Caller.UserID, c.Caller.Email = "ann", "ann@example.test"
		if err := do(c); err != nil {
			return "", err
		}
		f.h.runs.Wait()
		var status, all string
		err := f.k.DB.QueryRow(t.Context(), `SELECT status, coalesce(error, '') FROM k8s_runs ORDER BY created_at DESC LIMIT 1`).Scan(&status, &all)
		return status + " " + all, err
	}
	if got, err := ann(f.h.install, f.body("1.0.0", "service: NodePort")); err != nil || !strings.Contains(got, "failed") || !strings.Contains(got, "service_type: Service/web: NodePort") || f.object(app) != nil {
		t.Errorf("a port of every node: %s %v", got, err)
	}
	if got, err := ann(f.h.install, f.body("1.0.0", "")); err != nil || got != "done " {
		t.Fatalf("the installation: %s %v", got, err)
	}
	if f.object(app) == nil || f.object("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/things.shop.test") != nil {
		t.Error("the member has no workload, or a CRD")
	}
	for _, call := range []string{"PATCH " + app, "POST /api/v1/namespaces/shop/secrets"} {
		if who := f.kube.User(call); !strings.Contains(who, "ann") {
			t.Errorf("%s was done as %q", call, who)
		}
	}
	b := f.body("1.0.0", "")
	b["namespace"] = "other"
	if _, err := ann(f.h.install, b); !strings.Contains(code(err), "Permission denied") {
		t.Errorf("in the namespace of others: %v", err)
	}
	b["namespace"], b["release"], b["createNamespace"] = "shop", "two", true
	if _, err := ann(f.h.install, b); code(err) != "out_of_project" {
		t.Errorf("a new namespace: %v", err)
	}
	if got, err := ann(f.h.uninstall, map[string]any{}, "namespace", "shop", "name", "web"); err != nil || got != "done " {
		t.Errorf("the uninstallation: %s %v", got, err)
	}
	apitest.Exec(t, f.k, `UPDATE kubernetes_clusters SET relay_enabled = false`)
	if _, err := ann(f.h.install, f.body("1.0.0", "")); err == nil {
		t.Error("it works without a way to act as the member")
	}
}

func TestRestore(t *testing.T) {
	real := map[string]any{"password": "alpha-secret", "list": []any{map[string]any{"token": "beta-secret"}}, "url": "https://u:gamma-secret@x"}
	shown := k8s.RedactValues(real, nil)
	back, err := restore(k8s.Clone(shown), shown, real, "")
	if err != nil || asText(back) != asText(real) {
		t.Errorf("got %v %v", back, err)
	}
	other := k8s.Clone(shown).(map[string]any)
	other["note"] = other["password"]
	if _, err := restore(other, shown, real, ""); err == nil {
		t.Error("a mask was moved to another field")
	}
	other = k8s.Clone(shown).(map[string]any)
	other["list"] = append([]any{map[string]any{"token": "new"}}, other["list"].([]any)...)
	if _, err := restore(other, shown, real, ""); err == nil {
		t.Error("a mask was moved in a list")
	}
}

func asText(v any) string { raw, _ := json.Marshal(v); return string(raw) }
