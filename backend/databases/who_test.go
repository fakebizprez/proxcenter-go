package databases

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// route is a request about the database DB. One that changes something is sent so that a
// caller who may send it hears what is wrong with it.
type route struct {
	method, path string
	body         any
	changes      bool // needs database.manage
	theirs       bool // the provider may not, whoever asks
}

var tenantRoutes = []route{
	{"GET", "", nil, false, false},
	{"POST", "", obj{}, true, false},
	{"GET", "/DB", nil, false, false},
	{"PATCH", "/DB", obj{"storageGb": 20}, true, false},
	{"POST", "/DB/continue", nil, true, false},
	{"DELETE", "/DB", nil, true, false},
	{"DELETE", "/DB/backups", nil, true, false},
	{"GET", "/DB/backups", nil, false, false},
	{"POST", "/DB/backups", nil, true, false},
	{"POST", "/DB/password/show", nil, true, true},
	{"POST", "/DB/password/reset", nil, true, true},
}

var platformRoutes = []route{
	{"GET", "/databases", nil, false, false},
	{"GET", "/databases/DB", nil, false, false},
	{"POST", "/databases/DB/settle", obj{"name": "shop", "as": "gone"}, true, false},
	{"DELETE", "/databases/DB", nil, true, false},
	{"DELETE", "/databases/DB/backups", nil, true, false},
}

// role gives a user of a tenant a role, such as on a pool.
func (f *fixture) role(user, tenant, role, scope, target string) {
	f.Helper()
	apitest.Exec(f.T, f.k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('`+user+`', '`+user+`@example.test', 'user', now(), now())`, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+user+`', '`+tenant+`', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g-`+user+`', '`+user+`', '`+role+`', '`+scope+`', nullif('`+target+`', ''), '`+tenant+`', now())`)
}

func TestWho(t *testing.T) {
	s := serving(t)
	id := s.created()
	apitest.Exec(t, s.k, `DELETE FROM rbac_permissions`) // those of Ann, for the real ones
	if err := seed.Run(t.Context(), s.k.DB); err != nil {
		t.Fatal(err)
	}
	const none, looks, manages = 0, 1, 2
	who := map[string]int{"": none, "root": manages}
	for user, u := range map[string]struct {
		tenant, role, scope, target string
		may                         int
	}{
		"admin":        {"acme", "role_tenant_admin", "global", "", manages},
		"operator":     {"acme", "role_tenant_operator", "global", "", looks},
		"viewer":       {"acme", "role_tenant_viewer", "global", "", looks},
		"poolAdmin":    {"acme", "role_tenant_admin", "pool", "pool-shop", manages},
		"poolViewer":   {"acme", "role_tenant_viewer", "pool", "pool-shop", looks},
		"otherPool":    {"acme", "role_tenant_admin", "pool", "pool-else", none},
		"otherCluster": {"acme", "role_tenant_admin", "connection", "far", none},
		"cluster":      {"acme", "role_tenant_admin", "connection", "lab", manages},
		"rival":        {"rival", "role_tenant_admin", "global", "", none},
		"helper":       {"default", "role_tenant_viewer", "global", "", looks},
	} {
		s.role(user, u.tenant, u.role, u.scope, u.target)
		who[user] = u.may
	}
	for _, r := range tenantRoutes {
		for user, may := range who {
			status, out := s.ask(user, r.method, mine+strings.ReplaceAll(r.path, "DB", id), r.body)
			want := may == manages || may == looks && !r.changes
			if r.theirs && (user == "root" || user == "helper") {
				want = false
			}
			refused := status == http.StatusUnauthorized || status == http.StatusForbidden || user == "rival" && status == http.StatusNotFound
			if refused == want || user == "rival" && status != http.StatusNotFound {
				t.Errorf("%s %s as %q: %d %v", r.method, r.path, user, status, out)
			}
			s.runs.Wait()
		}
	}
	// The provider's side is for the provider alone.
	for _, r := range platformRoutes {
		for user := range who {
			status, out := s.ask(user, r.method, base+"/p"+strings.ReplaceAll(r.path, "DB", id), r.body)
			// Settling a database that is not lost is a conflict for who may, and a deletion
			// without its name a bad request.
			if want := user == "root"; (status == http.StatusOK || status == http.StatusConflict || status == http.StatusBadRequest) != want {
				t.Errorf("%s %s as %q: %d %v", r.method, r.path, user, status, out)
			}
		}
	}
}

// A database of another virtual datacenter or platform gets the answer of one that does
// not exist, in every route.
func TestOfAnother(t *testing.T) {
	s := serving(t)
	apitest.Exec(t, s.k, aDatabase("theirs", "p", "other", "rival", "theirs", 1), aDatabase("elsewhere", "q", "shop", "acme", "elsewhere", 1))
	same := func(user, method, path, other string, body any) {
		t.Helper()
		status, out := s.ask(user, method, strings.ReplaceAll(path, "DB", other), body)
		_, none := s.ask(user, method, strings.ReplaceAll(path, "DB", "none"), body)
		if status != http.StatusNotFound || fmt.Sprint(out) != fmt.Sprint(none) {
			t.Errorf("%s %s as %s: %d %v, and %v", method, path, user, status, out, none)
		}
	}
	for _, r := range tenantRoutes {
		if !strings.Contains(r.path, "DB") {
			continue
		}
		for _, user := range []string{"ann", "root"} {
			if user == "ann" || !r.theirs {
				same(user, r.method, mine+r.path, "theirs", r.body)
			}
		}
	}
	for _, r := range platformRoutes {
		if strings.Contains(r.path, "DB") {
			same("root", r.method, base+"/p"+r.path, "elsewhere", r.body)
		}
	}
	if raw := fmt.Sprint(s.ask("ann", "GET", mine, nil)); strings.Contains(raw, "theirs") || !strings.Contains(raw, "elsewhere") {
		t.Errorf("the list is %s", raw)
	}
	if n := s.count(`SELECT count(*) FROM k8s_runs`); n > 0 {
		t.Errorf("%d runs", n)
	}
}

// logged returns what the audit log of a tenant has, a line for each row.
func (f *fixture) logged(tenant string) []string {
	f.Helper()
	rows, err := f.k.DB.Query(f.Context(), `SELECT concat_ws(' ', action, status, resource_type, resource_id, resource_name, user_email, coalesce(error_message, ''), coalesce(ip_address, '-'), details::text) FROM audit_logs WHERE tenant_id = $1 ORDER BY timestamp, action`, tenant)
	if err != nil {
		f.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			f.Fatal(err)
		}
		out = append(out, text)
	}
	return out
}

// Nothing of the cluster reaches a tenant, also not when Kubernetes complains.
func TestNothingLeaks(t *testing.T) {
	s := serving(t)
	k8sruns.Register(s.k)
	const leak = "leaky"
	apitest.Exec(t, s.k, `UPDATE kubernetes_clusters SET name = 'leaky-cluster'`, `UPDATE backup_targets SET name = 'leaky-target'`, `UPDATE database_platforms SET storage_class = 'leaky-class'`)
	for i := range 3 {
		s.kube.Put(t, fmt.Sprintf("/api/v1/nodes/n%d", i+1), "", fmt.Sprintf("/api/v1/nodes/leaky-node-%d", i+1), aNode(fmt.Sprintf("n%d", i+1), fmt.Sprintf("leaky-pve%d", i+1), ""))
	}
	id := s.created(set("instances", 3))
	d := s.row(id)
	hidden := []string{leak, d.Namespace, d.Object, d.UID, s.bucket.Host, s.kube.URL, "10.0.0.11", "MetalLB", "ubernetes", "“"}
	asked := []string{}
	see := func(user, method, path string, body any) {
		t.Helper()
		w := apitest.Ask(t, s.k, user, method, path, body.(string))
		asked = append(asked, fmt.Sprintf("%s %s: %d %s", method, path, w.Code, w.Body))
	}
	all := func(path string) {
		t.Helper()
		see("ann", "GET", path, "")
		see("ann", "GET", path+"/"+id, "")
	}
	all(mine)
	// A write that fails, with words of Kubernetes.
	complain := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, `{"kind":"Status","reason":"Forbidden","message":"the namespace %s on leaky-node-1 of Kubernetes says no"}`, d.Namespace)
	}
	for call := range map[string]bool{"PATCH " + cnpg + "/" + d.Namespace + "/clusters/" + d.Object: true, "GET " + core + "/" + d.Namespace + "/secrets/" + d.Object + "-login": true} {
		s.kube.Answer(call, complain)
	}
	apitest.Exec(t, s.k, `UPDATE k8s_run_steps SET status = 'waiting' WHERE key = 'make'`, `UPDATE k8s_runs SET status = 'failed'`)
	see("ann", "POST", mine+"/"+id+"/continue", "")
	s.runs.Wait()
	all(mine)
	see("ann", "POST", mine+"/"+id+"/password/show", "")
	see("ann", "POST", mine+"/"+id+"/password/reset", "")
	// And a cluster that is gone.
	s.kube.Close()
	apitest.Exec(t, s.k, `UPDATE k8s_runs SET status = 'done', finished_at = now() AT TIME ZONE 'UTC' + interval '1 hour'`)
	all(mine)
	see("ann", "POST", mine+"/"+id+"/password/show", "")
	if text := strings.Join(asked, "\n"); !strings.Contains(text, `"state":"failed"`) || !strings.Contains(text, `"state":"unknown"`) || strings.Count(text, ": 503 ") < 2 {
		t.Errorf("the answers are not what this test is about: %.3000s", text)
	}
	log := s.logged("acme")
	if !slices.ContainsFunc(log, func(l string) bool { return strings.HasPrefix(l, "work_failed failure database "+id) }) {
		t.Errorf("the log is %q", log)
	}
	for _, text := range append(asked, log...) {
		for _, h := range hidden {
			if strings.Contains(text, h) {
				t.Errorf("%q is in %s", h, text)
			}
		}
	}
	// The provider reads it.
	_, out := s.ask("root", "GET", base+"/p/databases/"+id, nil)
	text := fmt.Sprint(out)
	for _, want := range []string{"leaky-cluster", d.Namespace, d.Object, "of Kubernetes says no"} {
		if !strings.Contains(text, want) {
			t.Errorf("the provider does not read %q in %s", want, text)
		}
	}
	// The runs are nowhere else, whoever asks.
	for _, user := range []string{"root", "ann"} {
		if w := apitest.Ask(t, s.k, user, "GET", "/api/v1/k8s/runs", ""); strings.Contains(w.Body.String(), "database") {
			t.Errorf("%s reads the runs: %s", user, w.Body)
		}
		if w := apitest.Ask(t, s.k, user, "GET", "/api/v1/k8s/runs/"+s.row(id).Run, ""); w.Code != http.StatusNotFound {
			t.Errorf("%s reads a run: %d %s", user, w.Code, w.Body)
		}
	}
}

// What was done to a database is in the log of its tenant, also when the provider did it.
func TestRunsInTheLog(t *testing.T) {
	s := serving(t)
	id := s.created()
	log := s.logged("acme")
	if len(log) != 2 || !strings.HasPrefix(log[0], "create success database shop ann@example.test") || !strings.HasPrefix(log[1], "work_done success database "+id+" shop ann@example.test") || !strings.Contains(log[1], `"work": "Make the database"`) {
		t.Errorf("the log is %q", log)
	}
	_, out := s.ask("root", "POST", mine, order(set("name", "second")))
	second := out["data"].(obj)["id"].(string)
	s.done(second)
	log = s.logged("acme")[2:]
	if len(log) != 2 || !strings.HasPrefix(log[0], "create success database "+second+" second root@example.test  - ") || !strings.HasPrefix(log[1], "work_done success database "+second+" second root@example.test") {
		t.Errorf("the log is %q", log)
	}
	if own := s.logged("default"); len(own) != 1 || !strings.HasPrefix(own[0], "create success database second root@example.test") {
		t.Errorf("the log of the provider is %q", own)
	}
	// Only the provider hears of what it was refused.
	if status, _ := s.ask("root", "POST", mine, order()); status != http.StatusConflict || len(s.logged("acme")) != 4 {
		t.Errorf("%d, and the log is %q", status, s.logged("acme"))
	}
}

func TestPassword(t *testing.T) {
	s := serving(t)
	id := s.created()
	d := s.row(id)
	was := s.pg.Password(d.Object)
	before := len(s.logged("acme"))
	read := func(what string) string {
		t.Helper()
		w := apitest.Ask(t, s.k, "ann", "POST", mine+"/"+id+"/password/"+what, "")
		status, out := s.ask("ann", "POST", mine+"/"+id+"/password/show", nil)
		got := out["data"].(obj)
		password, _ := got["password"].(string)
		u, err := url.Parse(got["uri"].(string))
		if err != nil {
			t.Fatal(err)
		}
		inURI, _ := u.User.Password()
		if status != http.StatusOK || w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || got["user"] != "app" || inURI != password || u.Scheme != "postgresql" || u.Host != "10.0.0.64:5432" || u.Path != "/app" || u.Query().Get("sslmode") != "verify-ca" || !strings.Contains(w.Body.String(), password) {
			t.Errorf("%s: %d %s, and then %v", what, w.Code, w.Body, out)
		}
		return password
	}
	if got := read("show"); got != was || len(got) != passwordLength {
		t.Errorf("the password is %q, and not %q", got, was)
	}
	now := read("reset")
	if now == was || len(now) != passwordLength || s.pg.Password(d.Object) != now || s.pg.Restarts(d.Object) != 0 {
		t.Errorf("the new password is %q, and the database takes %q", now, s.pg.Password(d.Object))
	}
	log := s.logged("acme")[before:]
	if len(log) != 4 || !strings.HasPrefix(log[0], "password_show success database "+id) || !strings.HasPrefix(log[2], "password_reset success database "+id) {
		t.Errorf("the log is %q", log)
	}
	var stored string
	if err := s.k.DB.QueryRow(t.Context(), `SELECT (SELECT string_agg(a::text, '') FROM audit_logs a) || (SELECT string_agg(r::text, '') FROM k8s_runs r) || (SELECT string_agg(l::text, '') FROM k8s_run_lines l) || (SELECT string_agg(d::text, '') FROM databases d) || coalesce((SELECT string_agg(o::text, '') FROM once_requests o), '')`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{was, now} {
		if strings.Contains(stored, p) {
			t.Errorf("the password %q is stored", p)
		}
	}
	for _, what := range []string{"show", "reset"} {
		if status, out := s.ask("root", "POST", mine+"/"+id+"/password/"+what, nil); status != http.StatusForbidden || strings.Contains(fmt.Sprint(out), now) {
			t.Errorf("%s by the provider: %d %v", what, status, out)
		}
	}
	// Also not after switching to the tenant, as a super admin can to any.
	apitest.Exec(t, s.k, `UPDATE user_tenants SET is_default = false WHERE user_id = 'root'`, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('root', 'acme', true, now())`)
	own, _ := s.ask("root", "GET", mine+"/"+id, nil)
	if other, _ := s.ask("root", "GET", "/api/v1/vdcs/other/databases", nil); own != http.StatusOK || other != http.StatusNotFound {
		t.Fatalf("the provider did not switch: %d and %d", own, other)
	}
	for _, what := range []string{"show", "reset"} {
		if status, out := s.ask("root", "POST", mine+"/"+id+"/password/"+what, nil); status != http.StatusForbidden || out["code"] != "TENANT_ONLY" {
			t.Errorf("%s by the provider in the tenant: %d %v", what, status, out)
		}
	}
	// A Secret that is not that of the database is neither read nor changed.
	path := core + "/" + d.Namespace + "/secrets/" + d.Object + "-login"
	theirs := `{"kind":"Secret","apiVersion":"v1","metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter","proxcenter.io/database":"other"}},"data":{"password":"Zm9yZWlnbg=="}}`
	s.kube.Put(t, path, theirs)
	kept := s.kube.Object(path)
	for _, what := range []string{"show", "reset"} {
		if status, out := s.ask("ann", "POST", mine+"/"+id+"/password/"+what, nil); status != http.StatusConflict || strings.Contains(fmt.Sprint(out), "foreign") || s.kube.Object(path) != kept {
			t.Errorf("%s with a foreign Secret: %d %v", what, status, out)
		}
	}
	// While the database is being made there is nothing to show.
	s.kube.Break(func(string) k8stest.Trouble { return k8stest.Refused })
	_, out := s.ask("ann", "POST", mine, order(set("name", "second")))
	second := out["data"].(obj)["id"].(string)
	s.done(second)
	for _, what := range []string{"show", "reset"} {
		if status, out := s.ask("ann", "POST", mine+"/"+second+"/password/"+what, nil); status != http.StatusConflict || out["code"] != "NOT_READY" {
			t.Errorf("%s of a database that is not made: %d %v", what, status, out)
		}
	}
	if k8s.Name(s.object(cnpg+"/"+d.Namespace+"/clusters/"+d.Object)) == "" {
		t.Error("the database is gone")
	}
}
