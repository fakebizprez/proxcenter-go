package standby

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

func member(t *testing.T, k *api.Kit, name string) *Member {
	t.Helper()
	m, err := New(k.DB, slog.New(slog.NewTextHandler(io.Discard, nil)), Config{Version: "1", Getenv: func(s string) string {
		return map[string]string{"PROXCENTER_SERVER_NAME": name, "PROXCENTER_SERVER_ADDRESS": "https://" + name + ".example.test/"}[s]
	}})
	if err != nil {
		t.Fatal(err)
	}
	m.every, m.hold, m.quiet = 20*time.Millisecond, 600*time.Millisecond, 400*time.Millisecond
	return m
}

// waits lets a member wait in the background.
func waits(t *testing.T, m *Member) (inCharge <-chan error, cancel func()) {
	ctx, stop := context.WithCancel(t.Context())
	out := make(chan error, 1)
	go func() { out <- m.Wait(ctx) }()
	return out, stop
}

func within[T any](t *testing.T, c <-chan T, d time.Duration) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(d):
		t.Fatal("nothing happened")
		panic("not reached")
	}
}

func never[T any](t *testing.T, c <-chan T, d time.Duration) {
	t.Helper()
	select {
	case v := <-c:
		t.Fatalf("got %v", v)
	case <-time.After(d):
	}
}

func TestOneServerIsInCharge(t *testing.T) {
	k := apitest.New(t)
	one, two := member(t, k, "one"), member(t, k, "two")
	if err := one.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	over := one.Lead()
	second, _ := waits(t, two)
	never(t, second, time.Second)
	never(t, over, time.Millisecond)
	one.Leave()
	if err := within(t, second, 300*time.Millisecond); err != nil { // sooner than the hold ends
		t.Fatal(err)
	}
	two.Leave()
	if all, err := read(t.Context(), k.DB); err != nil || len(all) != 0 {
		t.Errorf("servers that ended in order are still listed: %+v %v", all, err)
	}
}

func TestAServerThatCrashed(t *testing.T) {
	k := apitest.New(t)
	one, two := member(t, k, "one"), member(t, k, "two")
	if err := one.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	second, _ := waits(t, two) // and the first says nothing any more
	if err := within(t, second, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(at); d < one.quiet {
		t.Errorf("the second took over after %s, while the first may still work", d)
	}
	over := two.Lead()
	defer two.Leave()
	// The first comes back to life, as a machine that was paused does.
	if err := within(t, one.Lead(), time.Second); err != ErrLost {
		t.Errorf("the first got %v", err)
	}
	one.Leave()
	never(t, over, 100*time.Millisecond)
}

// What a dead server had taken must not hold up the jobs of the next one. A proof that
// something was used once, and what no server holds, stay.
func TestJobsOfADeadServer(t *testing.T) {
	k := apitest.New(t)
	none := func(string) string { return "" }
	job := func() *lease.Lease { return lease.New(k.DB, none, "walls", time.Hour) }
	if mine, err := job().Take(t.Context()); err != nil || !mine {
		t.Fatal(mine, err)
	}
	apitest.Exec(t, k, `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('ai-action:x', 'assistant', '2100-01-01'), ('mcp-confirm:x', 'mcp', '2100-01-01')`)
	one := member(t, k, "one")
	if mine, err := job().Take(t.Context()); err != nil || mine {
		t.Fatal("before a server is in charge the job is free: ", mine, err)
	}
	if err := one.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if mine, err := job().Take(t.Context()); err != nil || !mine {
		t.Error("the job waits for a server that is dead: ", err)
	}
	var left string
	if err := k.DB.QueryRow(t.Context(), `SELECT string_agg(name, ' ' ORDER BY name) FROM scheduler_leases`).Scan(&left); err != nil || left != "ai-action:x mcp-confirm:x server walls" {
		t.Errorf("the leases are %s, %v", left, err)
	}
	// Two that wait do not free what the one in charge has.
	second, stop := waits(t, member(t, k, "two"))
	over := one.Lead()
	never(t, second, 300*time.Millisecond)
	never(t, over, time.Millisecond)
	if mine, err := job().Take(t.Context()); err != nil || mine {
		t.Error("a server that stands by has freed a job of the one in charge: ", err)
	}
	stop()
	<-second
	one.Leave()
}

func TestTheDatabaseIsAway(t *testing.T) {
	for name, tt := range map[string]struct{ others, silent, ends bool }{"alone": {false, false, false}, "with another": {true, false, true}, "with a silent one": {true, true, true}} {
		t.Run(name, func(t *testing.T) {
			k := apitest.New(t)
			one := member(t, k, "one")
			if err := one.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			if tt.others {
				two := member(t, k, "two")
				if ok, err := two.show(t.Context()); err != nil || !ok {
					t.Fatal(ok, err)
				}
				if tt.silent {
					apitest.Exec(t, k, `UPDATE servers SET beat = now() - interval '1 hour' WHERE name = 'two'`)
				}
			}
			over := one.Lead()
			time.Sleep(100 * time.Millisecond)
			apitest.Exec(t, k, `ALTER TABLE servers RENAME TO away`)
			if tt.ends {
				if err := within(t, over, time.Second); err != ErrLost {
					t.Errorf("got %v", err)
				}
			} else {
				never(t, over, time.Second)
			}
			apitest.Exec(t, k, `ALTER TABLE away RENAME TO servers`)
			one.Leave()
		})
	}
}

func TestSameName(t *testing.T) {
	k := apitest.New(t)
	one, two := member(t, k, "one"), member(t, k, "one")
	if err := one.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	over := one.Lead()
	second, cancel := waits(t, two)
	never(t, second, 900*time.Millisecond)
	never(t, over, time.Millisecond)
	cancel()
	if err := within(t, second, time.Second); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	two.Leave() // takes nothing away from the first
	never(t, over, 100*time.Millisecond)
	if all, err := read(t.Context(), k.DB); err != nil || len(all) != 1 || !all[0].Leads {
		t.Errorf("%+v %v", all, err)
	}
	one.Leave()
}

func TestHandOver(t *testing.T) {
	k := apitest.New(t)
	one, two, three := member(t, k, "one"), member(t, k, "two"), member(t, k, "three")
	if err := one.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	over := one.Lead()
	second, _ := waits(t, two)
	third, _ := waits(t, three)
	time.Sleep(100 * time.Millisecond)
	for _, name := range []string{"one", "nobody"} {
		if err := want(apitest.Call(t, k, "", "name", name)); err == nil {
			t.Errorf("%s was asked to take over", name)
		}
	}
	if err := want(apitest.Call(t, k, "", "name", "three")); err != nil {
		t.Fatal(err)
	}
	if err := within(t, over, time.Second); err != ErrWanted {
		t.Fatal(err)
	}
	never(t, third, time.Second) // the work of the first has not ended yet
	one.Leave()
	if err := within(t, third, time.Second); err != nil {
		t.Fatal(err)
	}
	overThird := three.Lead()
	defer three.Leave()
	never(t, second, 300*time.Millisecond)
	never(t, overThird, time.Millisecond) // the wish is fulfilled
}

func TestPage(t *testing.T) {
	k := apitest.New(t)
	one := member(t, k, "one")
	if err := one.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`UPDATE scheduler_leases SET expires_at = now() + interval '1 day'`,
		`INSERT INTO servers (name, holder, version, started, beat) VALUES ('old', 'x', '1', now(), now() - interval '10 minutes')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('bob', 'bob@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('bob', 'default', true, now())`)
	bob := func(params ...string) *api.Call {
		c := apitest.Call(t, k, "", params...)
		c.Caller.UserID = "bob"
		return c
	}
	for name, do := range map[string]func(*api.Call) error{"list": list, "want": want, "forget": forget} {
		if no := (*api.Refusal)(nil); !errors.As(do(bob("name", "old")), &no) || no.Status != http.StatusForbidden {
			t.Errorf("%s: %+v", name, no)
		}
	}
	c := bob()
	if err := addresses(c); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(c.W.(*httptest.ResponseRecorder).Body.String()); got != `{"data":["https://one.example.test"]}` {
		t.Error(got)
	}
	found, err := gone(t.Context(), k)
	if all := found[authz.DefaultTenant]; err != nil || len(all) != 1 || all[0].Key != "old" {
		t.Errorf("%+v %v", found, err)
	}
	if err := forget(apitest.Call(t, k, "", "name", "one")); err == nil {
		t.Error("a server that lives is forgotten")
	}
	if err := forget(apitest.Call(t, k, "", "name", "old")); err != nil {
		t.Error(err)
	}
	c = apitest.Call(t, k, "")
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	if got := c.W.(*httptest.ResponseRecorder).Body.String(); !strings.Contains(got, `"name":"one"`) || !strings.Contains(got, `"lives":true,"leads":true`) || strings.Contains(got, "old") {
		t.Error(got)
	}
}

func TestAnswer(t *testing.T) {
	for path, want := range map[string]int{"/api/health/live": 200, "/api/health?live=1": 200, "/api/health": 503, "/": 503, "/api/v1/vms": 503} {
		w := httptest.NewRecorder()
		Answer(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want || want == 503 && !strings.Contains(w.Body.String(), Code) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if _, err := New(nil, nil, Config{Getenv: func(string) string { return "https://a.example.test/path" }}); err == nil {
		t.Error("an address with a path is taken")
	}
}
