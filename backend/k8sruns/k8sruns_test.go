package k8sruns

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

type fixture struct {
	t    *testing.T
	k    *api.Kit
	e    *Engine
	did  []string
	do   func(r *Run, step string) error
	undo func(r *Run, step string) error
}

func setUp(t *testing.T) *fixture {
	k := apitest.New(t)
	k8stest.New(t).Register(t, k, "one")
	f := &fixture{t: t, k: k, e: Of(k)}
	f.e.Add("test", Kind{Resumes: true, May: func(c *api.Call, _ *View, _ bool) error { return k8s.Can(c, k8s.Manage, "one") },
		Do: func(r *Run, step string) error {
			f.did = append(f.did, step)
			if f.do != nil {
				return f.do(r, step)
			}
			return nil
		},
		Undo: func(r *Run, step string) error {
			f.did = append(f.did, "undo "+step)
			if f.undo != nil {
				return f.undo(r, step)
			}
			return nil
		}})
	apitest.Exec(t, k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ada', 'ada@example.test', 'user', now(), now())`)
	return f
}

type planned struct{ Word string }

func (f *fixture) start() string {
	f.t.Helper()
	id, err := f.e.Start(apitest.Call(f.t, f.k, ""), New{Kind: "test", Title: "A test", Target: "it", Lock: "it", Cluster: "one", Plan: planned{"plain"}, Secret: map[string]string{"token": "s3cret-value"},
		Steps: []Step{{"a", "First"}, {"b", "Second"}, {"c", "Third"}}}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *fixture) see(user, id string) (View, error) {
	f.t.Helper()
	c := apitest.Call(f.t, f.k, "", "run", id)
	c.Caller.UserID = user
	if err := f.e.show(c, id, ""); err != nil {
		return View{}, err
	}
	var out struct{ Data View }
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		f.t.Fatal(err)
	}
	return out.Data, nil
}

func (f *fixture) resume(user, id string, undo bool) error {
	c := apitest.Call(f.t, f.k, "", "run", id)
	c.Caller.UserID = user
	return f.e.Resume(c, undo)
}

func (f *fixture) lines(id string) string {
	v, err := f.see("root", id)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, l := range v.Lines {
		out = append(out, l.Text)
	}
	return strings.Join(out, "\n")
}

func TestRunGoesOnWhereItFailed(t *testing.T) {
	f := setUp(t)
	fail := true
	f.do = func(r *Run, step string) error {
		var s struct{ Token string }
		var p planned
		if err := errors.Join(r.Secret(&s), r.Plan(&p)); err != nil || s.Token != "s3cret-value" || p.Word != "plain" {
			t.Errorf("the run got %+v %+v %v", s, p, err)
		}
		if step == "a" {
			return r.Keep("made", 7)
		}
		if step == "b" && fail {
			r.Say("asked with %s", s.Token)
			return errors.New("refused s3cret-value")
		}
		var made int
		if !r.Kept("made", &made) || made != 7 {
			t.Error("what the run kept is gone")
		}
		return nil
	}
	id := f.start()
	f.e.Wait()
	v, _ := f.see("root", id)
	if v.Status != Failed || !v.CanGoOn || !v.CanUndo || v.CanStop || *v.Error != "refused ***" {
		t.Fatalf("the run is %+v", v)
	}
	if text := f.lines(id); strings.Contains(text, "s3cret") || !strings.Contains(text, "asked with ***") {
		t.Errorf("the log is %s", text)
	}
	fail = false
	if err := f.resume("root", id, false); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	v, _ = f.see("root", id)
	if got := strings.Join(f.did, " "); v.Status != Done || got != "a b b c" || v.Error != nil {
		t.Errorf("it is %s after %s", v.Status, got)
	}
	var secret, lock *string
	if err := f.k.DB.QueryRow(t.Context(), `SELECT secret_enc, lock FROM k8s_runs WHERE id = $1`, id).Scan(&secret, &lock); err != nil || secret != nil || lock != nil {
		t.Errorf("the secret %v and the lock %v are still there (%v)", secret, lock, err)
	}
	if err := f.resume("root", id, true); err == nil {
		t.Error("a run that is done was undone")
	}
	var rows int
	if err := f.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE resource_id = $1 AND action IN ('run_failed', 'run_done') AND details::text NOT LIKE '%s3cret%'`, id).Scan(&rows); err != nil || rows != 2 {
		t.Errorf("%d audit rows, %v", rows, err)
	}
}

func TestUndoGoesBackwards(t *testing.T) {
	f := setUp(t)
	f.do = func(_ *Run, step string) error {
		if step == "b" {
			return errors.New("no")
		}
		return nil
	}
	id := f.start()
	f.e.Wait()
	f.undo = func(_ *Run, step string) error {
		if step == "a" {
			return errors.New("not now")
		}
		return nil
	}
	if err := f.resume("root", id, true); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if v, _ := f.see("root", id); v.Status != Failed || !v.Undoing || v.CanGoOn || !v.CanUndo {
		t.Fatalf("the run is %+v", v)
	}
	f.undo = nil
	if err := f.resume("root", id, true); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	v, _ := f.see("root", id)
	if got := strings.Join(f.did, ", "); v.Status != Undone || got != "a, b, undo b, undo a, undo a" {
		t.Errorf("it is %s after %s", v.Status, got)
	}
}

func TestStopAndLock(t *testing.T) {
	f := setUp(t)
	at := make(chan bool)
	f.do = func(r *Run, step string) error {
		if step == "a" {
			close(at)
			return r.Sleep(time.Minute)
		}
		return nil
	}
	id := f.start()
	<-at
	if _, err := f.e.Start(apitest.Call(t, f.k, ""), New{Kind: "test", Lock: "it", Cluster: "one"}, nil); err != error(ErrBusy) {
		t.Errorf("a second run on the same thing: %v", err)
	}
	c := apitest.Call(t, f.k, "", "run", id)
	c.Caller.UserID = "ada"
	if err := f.e.halt(c); err == nil {
		t.Error("someone without rights stopped it")
	}
	if err := f.e.halt(apitest.Call(t, f.k, "", "run", id)); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if v, _ := f.see("root", id); v.Status != Stopped || v.Steps[0].Status != Stopped || v.Steps[1].Status != "waiting" {
		t.Errorf("the run is %+v", v)
	}
}

// The server stops in the middle: the run is shown as interrupted, and nothing
// goes on by itself.
func TestRestart(t *testing.T) {
	f := setUp(t)
	at := make(chan bool)
	f.do = func(r *Run, step string) error {
		if step == "b" {
			close(at)
			<-r.Through().Done()
			return r.Through().Err()
		}
		return nil
	}
	id := f.start()
	<-at
	f.e.stop()
	f.e.Wait()
	if v, _ := f.see("root", id); v.Status != Interrupted || !v.CanGoOn || v.Steps[1].Status != Interrupted {
		t.Errorf("the run is %+v", v)
	}

	// A crash writes nothing. The next start finds the row.
	f.e.life, f.e.stop = t.Context(), func() {}
	apitest.Exec(t, f.k, `UPDATE k8s_runs SET status = 'running', lock = works_on, error = NULL, started_at = now() AT TIME ZONE 'UTC' - interval '1 hour'`,
		`UPDATE k8s_run_steps SET status = 'running' WHERE key = 'b'`)
	f.e.sweep(t.Context(), time.Now())
	v, _ := f.see("root", id)
	if v.Status != Interrupted || v.Steps[1].Status != Interrupted || strings.Join(f.did, " ") != "a b" {
		t.Errorf("after a crash the run is %+v, and did %v", v, f.did)
	}
	f.do = nil
	if err := f.resume("root", id, false); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if v, _ := f.see("root", id); v.Status != Done || strings.Join(f.did, " ") != "a b b c" {
		t.Errorf("it is %s after %v", v.Status, f.did)
	}
}

func TestWhoSeesRuns(t *testing.T) {
	f := setUp(t)
	f.do = func(*Run, string) error { return errors.New("no") }
	id := f.start()
	f.e.Wait()
	if _, err := f.see("ada", id); err == nil {
		t.Error("someone without rights sees the run")
	}
	apitest.Exec(t, f.k, `INSERT INTO rbac_permissions (id, name, category, description) VALUES ('v', 'k8s.view', 'k8s', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('viewer', 'Viewer', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'viewer', id FROM rbac_permissions WHERE name = 'k8s.view'`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ada', 'ada', 'viewer', 'global', 'default', now())`)
	if v, err := f.see("ada", id); err != nil || v.Title != "A test" {
		t.Errorf("someone who may see the cluster gets %+v %v", v, err)
	}
	if err := f.resume("ada", id, false); err == nil {
		t.Error("someone who may only look let it go on")
	}
	c := apitest.Call(t, f.k, "", "run", id)
	c.Caller.Tenant = "other"
	if err := f.e.show(c, id, ""); err == nil {
		t.Error("another tenant sees the run")
	}
}

// The database was away for longer than a server may be silent.
func TestLongSilence(t *testing.T) {
	f := setUp(t)
	at, on := make(chan bool), make(chan bool)
	f.do = func(_ *Run, step string) error {
		if step == "a" {
			close(at)
			<-on
		}
		return nil
	}
	id := f.start()
	<-at
	apitest.Exec(t, f.k, `UPDATE k8s_runs SET seen_at = now() AT TIME ZONE 'UTC' - interval '1 hour'`)
	f.e.sweep(t.Context(), time.Time{})
	if v, _ := f.see("root", id); v.Status != Running {
		t.Errorf("a run that is at work is %s", v.Status)
	}
	close(on)
	f.e.Wait()
	if v, _ := f.see("root", id); v.Status != Done {
		t.Errorf("the run ended as %s", v.Status)
	}
}

// A kind whose package shows its runs itself: they belong to a tenant that must not
// read the words of Proxmox or Kubernetes, also when the provider starts one.
func TestOwnKinds(t *testing.T) {
	f := setUp(t)
	var server strings.Builder
	f.k.Log = slog.New(slog.NewTextHandler(&server, nil))
	const raw = "pve-secret-node refused: no space on ceph-1"
	fail := true
	f.e.Add("own", Kind{Resumes: true,
		Do: func(_ *Run, step string) error {
			if step == "b" && fail {
				return errors.New(raw)
			}
			return nil
		},
		Undo: func(*Run, string) error { return nil },
		Row: func(r *Run, status string, err error) audit.Entry {
			e := audit.Entry{Action: "balancer_" + status, Category: "balancer", ResourceType: "balancer", ResourceID: r.Target, ResourceName: "web"}
			if err != nil {
				e.Error = "It stopped at the step “Second”."
			}
			return e
		}})
	Register(f.k)
	apitest.Exec(t, f.k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('root', 'acme', now())`,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) SELECT 'theirs', 'acme', 'theirs', api_server_url, credential_enc, credential_type, now() FROM kubernetes_clusters`)
	begin := func(kind, tenant, cluster string) string {
		t.Helper()
		id, err := f.e.Start(apitest.Call(t, f.k, ""), New{Kind: kind, Tenant: tenant, Cluster: cluster, Title: "Make it", Target: "b1", Lock: ids.UUID(), Steps: []Step{{"a", "First"}, {"b", "Second"}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.e.Wait()
		return id
	}
	one := func(sql string, args ...any) (out string) {
		t.Helper()
		if err := f.k.DB.QueryRow(t.Context(), sql, args...).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const rows = `SELECT coalesce(string_agg(concat_ws(' ', tenant_id, action, resource_id, status, error_message), ', ' ORDER BY timestamp, action), '') FROM audit_logs WHERE category IN ('k8s', 'balancer')`

	noCluster, theirs, ours := begin("own", "acme", ""), begin("own", "acme", "theirs"), begin("own", "", "one")
	if got, want := one(rows), "acme balancer_failed b1 failure It stopped at the step “Second”., acme balancer_failed b1 failure It stopped at the step “Second”., default balancer_failed b1 failure It stopped at the step “Second”."; got != want {
		t.Errorf("the audit log has %q", got)
	}
	if got := one(`SELECT string_agg(a::text, '') FROM audit_logs a`); strings.Contains(got, "ceph-1") {
		t.Error("the raw words are in the audit log:", got)
	}
	if n := strings.Count(server.String(), raw); n != 3 {
		t.Errorf("the log of the server has the raw words %d times: %s", n, server.String())
	}

	// No route finds them, whatever the caller may do. The same requests find a run of
	// another kind.
	apitest.Exec(t, f.k, `UPDATE k8s_runs SET created_at = created_at - interval '1 day'`)
	f.do = func(*Run, string) error { return errors.New("no") }
	usual := begin("test", "", "one")
	apitest.Exec(t, f.k, `UPDATE k8s_runs SET tenant_id = 'acme', cluster_id = CASE target WHEN 'b1' THEN 'theirs' END WHERE id = '`+usual+`'`)
	// One of a kind that this program does not know any more, with a row or without.
	old := begin("own", "acme", "theirs")
	apitest.Exec(t, f.k, `UPDATE k8s_runs SET kind = 'renamed' WHERE id = '`+old+`'`)
	begun := one(`INSERT INTO k8s_runs (id, tenant_id, kind, title, target, works_on, status, plan, instance) VALUES ('early', 'acme', 'test', 'x', 'x', 'x', 'failed', '{}', 'i') RETURNING id`)
	if err := f.k.Keys.Refresh(t.Context()); err != nil { // no route answers before
		t.Fatal(err)
	}
	secret := func(tenant string) string {
		t.Helper()
		_, secret, err := f.k.Tokens.Create(t.Context(), tenant, apitoken.Request{Name: "t", Scopes: []string{"k8s:read", "k8s:provision"}, Connections: principal.Connections{All: true}, RateLimit: 1000, WriteRateLimit: 100}, "root", "")
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	acme, provider := secret("acme"), secret("default")
	byToken := func(token, path string) int {
		q := httptest.NewRequest("GET", path, nil)
		q.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		f.k.Answer(w, q)
		return w.Code
	}
	call := func(tenant, id string) *api.Call {
		c := apitest.Call(t, f.k, "", "run", id)
		c.Caller.Tenant = tenant
		return c
	}
	for _, tt := range []struct {
		tenant, token, id string
		want              int
	}{{"acme", acme, noCluster, 404}, {"acme", acme, theirs, 404}, {"default", provider, ours, 404}, {"acme", acme, old, 404}, {"acme", acme, usual, 200}, {"acme", acme, begun, 200}} {
		if err := f.e.show(call(tt.tenant, tt.id), tt.id, ""); (err == nil) != (tt.want == 200) {
			t.Errorf("reading %s: %v", tt.id, err)
		}
		if _, err := f.e.Find(call(tt.tenant, tt.id), tt.id); (err == nil) != (tt.want == 200) {
			t.Errorf("finding %s: %v", tt.id, err)
		}
		for _, path := range []string{"/api/v1/k8s/clusters/provision/" + tt.id, "/api/v1/k8s/clusters/provision/" + tt.id + "/logs"} {
			if tt.id == usual || tt.id == begun {
				continue // see below
			}
			if got := byToken(tt.token, path); got != tt.want {
				t.Errorf("%s by token: %d", path, got)
			}
		}
		cluster := map[string]string{"acme": "theirs", "default": "one"}[tt.tenant]
		if got := byToken(tt.token, "/api/v1/k8s/clusters/"+cluster+"/helm/operations/"+tt.id); tt.id != begun && got != tt.want {
			t.Errorf("the operation %s by token: %d", tt.id, got)
		}
		if tt.want == 404 {
			for name, do := range map[string]func(*api.Call) error{"stop": f.e.halt, "continue": func(c *api.Call) error { return f.e.Resume(c, false) }, "undo": func(c *api.Call) error { return f.e.Resume(c, true) }} {
				if err := do(call(tt.tenant, tt.id)); err != errNoRun {
					t.Errorf("%s %s: %v", name, tt.id, err)
				}
			}
		}
	}
	if got := byToken(acme, "/api/v1/k8s/clusters/provision/"+begun); got != 200 {
		t.Errorf("a build by token: %d", got)
	}

	// Nor do they push others out of the list.
	apitest.Exec(t, f.k, `INSERT INTO k8s_runs (id, tenant_id, kind, title, target, works_on, status, plan, instance, created_at) SELECT 'own-' || n, 'acme', 'own', 'x', 'x', 'x', 'done', '{}', 'i', now() + interval '1 day' FROM generate_series(1, 600) n`)
	c := call("acme", "")
	if err := f.e.list(c); err != nil {
		t.Fatal(err)
	}
	var listed struct{ Data []View }
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &listed); err != nil || len(listed.Data) != 2 {
		t.Errorf("the list has %d runs, %v", len(listed.Data), err)
	}

	// Its package reads a run and lets it go on by its id, and no run of others.
	v, err := f.e.Read(t.Context(), noCluster, 0)
	if err != nil || v.Status != Failed || !v.CanGoOn || !v.CanUndo || len(v.Steps) != 2 || len(v.Lines) == 0 || !strings.Contains(*v.Error, "ceph-1") {
		t.Errorf("its package reads %+v, %v", v, err)
	}
	for _, id := range []string{usual, old} {
		if _, err := f.e.Read(t.Context(), id, 0); err != errNoRun {
			t.Errorf("a run of another kind: %v", err)
		}
		if err := f.e.GoOn(call("acme", ""), id, false); err != errNoRun {
			t.Errorf("a run of another kind goes on: %v", err)
		}
		if err := f.e.Stop(t.Context(), id); err != errNoRun {
			t.Errorf("a run of another kind is stopped: %v", err)
		}
	}
	fail = false
	if err := f.e.GoOn(call("default", ""), noCluster, false); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if got := one(rows + ` AND action = 'balancer_done'`); got != "acme balancer_done b1 success" {
		t.Errorf("the audit log has %q", got)
	}
	var refused *api.Refusal
	if err := f.e.GoOn(call("default", ""), noCluster, true); !errors.As(err, &refused) || refused.Status != 409 {
		t.Errorf("a run that is done was undone: %v", err)
	}
	if err := f.e.GoOn(call("default", ""), theirs, true); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if v, err := f.e.Read(t.Context(), theirs, 0); err != nil || v.Status != Undone {
		t.Errorf("it is %+v, %v", v, err)
	}

	// Raw words would reach a tenant with a run of a kind that is shown to all.
	if _, err := f.e.Start(apitest.Call(t, f.k, ""), New{Kind: "test", Tenant: "acme", Lock: "x"}, nil); err == nil {
		t.Error("a run of a usual kind was given to a tenant")
	}
	may := func(*api.Call, *View, bool) error { return nil }
	row := func(*Run, string, error) audit.Entry { return audit.Entry{} }
	for name, k := range map[string]Kind{"both": {Do: f.do, May: may, Row: row}, "neither": {Do: f.do}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("a kind with %s was taken", name)
				}
			}()
			f.e.Add(name, k)
		}()
	}
}

func TestStopOwn(t *testing.T) {
	f := setUp(t)
	at := make(chan bool)
	f.e.Add("own", Kind{Row: func(_ *Run, status string, _ error) audit.Entry {
		return audit.Entry{Action: "it_" + status, Category: "x"}
	}, Do: func(r *Run, _ string) error {
		close(at)
		return r.Sleep(time.Minute)
	}})
	id, err := f.e.Start(apitest.Call(t, f.k, ""), New{Kind: "own", Lock: "it", Steps: []Step{{"a", "First"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-at
	if err := f.e.Stop(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	f.e.Wait()
	if v, err := f.e.Read(t.Context(), id, 0); err != nil || v.Status != Stopped || v.CanGoOn {
		t.Errorf("the run is %+v, %v", v, err)
	}
	var status string
	if err := f.k.DB.QueryRow(t.Context(), `SELECT status FROM audit_logs WHERE action = 'it_stopped'`).Scan(&status); err != nil || status != audit.Failure {
		t.Errorf("its row says %q, %v", status, err)
	}
}

// What the audit log of a tenant says about the end of a run that the provider started,
// or the tenant itself, also when the package of the kind or the whole server breaks off.
func TestOwnRows(t *testing.T) {
	f := setUp(t)
	apitest.Exec(t, f.k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`)
	var kept string
	f.e.Add("own", Kind{Resumes: true,
		Do: func(r *Run, _ string) error { return r.Keep("size", "small") },
		Row: func(r *Run, status string, err error) audit.Entry {
			if r.Target == "broken" {
				_ = err.Error() // nil after a success
			}
			r.Kept("size", &kept)
			return audit.Entry{Action: "it_" + status, Category: "x", ResourceID: r.Target}
		},
		Ended: func(r *Run, _ string) {
			if r.Target == "broken" {
				panic("ended")
			}
		}})
	begin := func(caller principal.Principal, target string) string {
		t.Helper()
		c := apitest.Call(t, f.k, "")
		c.Caller = caller
		c.R.RemoteAddr = "10.9.8.7:1234"
		c.R.Header.Set("User-Agent", "a browser")
		c.R = audit.Attach(c.R)
		audit.SetActor(c.Context(), audit.Actor{UserID: caller.UserID, Email: caller.Email, TokenID: caller.TokenID, Tenant: caller.Tenant})
		id, err := f.e.Start(c, New{Kind: "own", Tenant: "acme", Target: target, Lock: ids.UUID(), Steps: []Step{{"a", "First"}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.e.Wait()
		return id
	}
	last := func() (out string) {
		t.Helper()
		if err := f.k.DB.QueryRow(t.Context(), `WITH gone AS (DELETE FROM audit_logs RETURNING *)
			SELECT coalesce(string_agg(concat_ws(' | ', tenant_id, action, status, coalesce(resource_id, '-'), coalesce(user_id, '-'), coalesce(user_email, '-'), coalesce(api_token_id, '-'), coalesce(ip_address, '-'), coalesce(user_agent, '-'), coalesce(details::text, '-')), E'\n'), '') FROM gone`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	expect := func(what, want string) {
		t.Helper()
		if got := last(); got != want {
			t.Errorf("%s: the log has %q", what, got)
		}
	}
	provider := principal.Principal{Kind: principal.Session, UserID: "root", Email: "boss@provider.test", Tenant: "default"}
	token := principal.Principal{Kind: principal.Token, TokenID: "tok", Tenant: "default"}
	tenant := principal.Principal{Kind: principal.Session, UserID: "ada", Email: "ada@example.test", Tenant: "acme"}

	// The tenant learns who of the provider it was, and not from which machine.
	byProvider := begin(provider, "b1")
	expect("the provider", "acme | it_done | success | b1 | root | boss@provider.test | - | - | - | -")
	byToken := begin(token, "b1")
	expect("a token of the provider", "acme | it_done | success | b1 | - | - | tok | - | - | -")
	byTenant := begin(tenant, "b1")
	expect("the tenant", "acme | it_done | success | b1 | ada | ada@example.test | - | 10.9.8.7 | a browser | -")

	broken := begin(provider, "broken")
	expect("a package that breaks off", "acme | run_done | success | "+broken+" | root | boss@provider.test | - | - | - | -")
	if v, err := f.e.Read(t.Context(), broken, 0); err != nil || v.Status != Done {
		t.Errorf("its run is %+v, %v", v, err)
	}

	// The server crashed while they were at work. The next one tells of each once, and
	// says nothing about a run of a usual kind.
	usual := f.start()
	f.e.Wait()
	last()
	for id, want := range map[string]string{
		byProvider: "acme | it_interrupted | failure | b1 | root | boss@provider.test | - | - | - | -",
		byToken:    "acme | it_interrupted | failure | b1 | - | - | tok | - | - | -",
		byTenant:   "acme | it_interrupted | failure | b1 | ada | ada@example.test | - | - | - | -",
		usual:      "",
	} {
		kept = ""
		apitest.Exec(t, f.k, `UPDATE k8s_runs SET status = 'running', finished_at = NULL, started_at = now() AT TIME ZONE 'UTC' - interval '1 hour' WHERE id = '`+id+`'`)
		for range 2 {
			f.e.sweep(t.Context(), time.Now())
		}
		expect("after a crash", want)
		if v, err := f.e.one(t.Context(), runs+`true`, id); err != nil || v.Status != Interrupted || want != "" && kept != "small" {
			t.Errorf("after a crash the run is %+v with %q, %v", v, kept, err)
		}
	}
}
