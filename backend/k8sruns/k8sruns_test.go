package k8sruns

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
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
