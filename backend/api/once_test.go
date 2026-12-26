package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// maker is a server with a route that makes things and takes keys.
type maker struct {
	*Kit
	ran atomic.Int32
	do  func(*Call) error // what the route does the next time
}

const things = "/api/v1/things/pve1?a=1"

func (m *maker) routes(k *Kit) {
	do := func(c *Call) error { m.ran.Add(1); return m.do(c) }
	k.Path("/api/v1/things/{node}", map[string]Route{"POST": {Do: do, Audit: &audit.Route{Category: "settings", Action: "make"}, Once: &once.Route{
		Right: "connection.view", Makes: func(r *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: "guest", ID: loose.Text(body["vmid"]), Node: r.PathValue("node")}
		},
	}}})
	k.Path("/api/v1/plain", map[string]Route{"POST": {Do: do, NoAudit: "a test"}})
}

func newMaker(t *testing.T) *maker {
	m := &maker{Kit: testKit(t)}
	m.routes(m.Kit)
	m.sql(t, `INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'u1', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`)
	m.do = made
	return m
}

func made(c *Call) error {
	body, _ := io.ReadAll(c.R.Body)
	return c.JSON(http.StatusCreated, map[string]string{"got": string(body)})
}

func (m *maker) sql(t *testing.T, statements ...string) {
	t.Helper()
	for _, sql := range statements {
		if _, err := m.DB.Exec(context.WithoutCancel(t.Context()), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
}

func (m *maker) count(t *testing.T, sql string) (n int) {
	t.Helper()
	if err := m.DB.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// request is one of the user u1, with keys as the header has them.
func (m *maker) request(t *testing.T, path, body string, keys ...string) *http.Request {
	t.Helper()
	cookie, err := m.Sessions.Seal("", map[string]any{"id": "u1", "sid": "s1", "email": "u1@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(body))
	r.Header.Set("Cookie", m.Sessions.CookieName()+"="+cookie)
	r.Header.Set("Content-Type", "application/json")
	if keys != nil {
		r.Header[once.Header] = keys
	}
	return r
}

func (m *maker) post(t *testing.T, body string, keys ...string) *answer {
	t.Helper()
	return send(m.Kit, m.request(t, things, body, keys...))
}

type answer struct {
	*httptest.ResponseRecorder
	body map[string]any
}

func send(k *Kit, r *http.Request) *answer {
	a := &answer{ResponseRecorder: httptest.NewRecorder()}
	k.front.ServeHTTP(a, r)
	_ = json.Unmarshal(a.Body.Bytes(), &a.body)
	return a
}

// is checks the status, the code and whether the answer is one of then: "true",
// "false", or "" when the key did not count.
func (a *answer) is(t *testing.T, what string, status int, code, replayed string) {
	t.Helper()
	got, _ := a.body["code"].(string)
	if a.Code != status || got != code || a.Header().Get(once.Replayed) != replayed {
		t.Errorf("%s: %d %s, replayed %q, want %d %s, replayed %q", what, a.Code, a.Body, a.Header().Get(once.Replayed), status, code, replayed)
	}
}

// looks checks what the answer says to look at.
func (a *answer) looks(t *testing.T, id string) {
	t.Helper()
	look, _ := a.body["look"].(map[string]any)
	if look["kind"] != "guest" || look["id"] != id || look["node"] != "pve1" {
		t.Errorf("look is %v, want guest %s", look, id)
	}
}

func (m *maker) runs(t *testing.T, want int32) {
	t.Helper()
	if got := m.ran.Load(); got != want {
		t.Errorf("the route ran %d times, want %d", got, want)
	}
	m.ran.Store(0)
}

func refuse(*Call) error { return Refuse(http.StatusConflict, "no") }

func TestOnce(t *testing.T) {
	const body = `{"vmid":105}`
	m := newMaker(t)

	t.Run("no key", func(t *testing.T) {
		for range 2 {
			a := m.post(t, body)
			a.is(t, "without a key", 201, "", "")
			if a.body["got"] != body {
				t.Errorf("the route got %v", a.body)
			}
		}
		m.runs(t, 2)
		if n := m.count(t, `SELECT count(*) FROM once_requests`); n != 0 {
			t.Errorf("%d rows without a key", n)
		}
		if n := m.count(t, `SELECT count(*) FROM audit_logs WHERE action = 'make'`); n != 2 {
			t.Errorf("%d audit rows, want 2", n)
		}
		// A route that does not know keys ignores them.
		for range 2 {
			send(m.Kit, m.request(t, "/api/v1/plain", body, "k", "k")).is(t, "another route", 201, "", "")
		}
		m.runs(t, 2)
	})

	t.Run("done", func(t *testing.T) {
		m.sql(t, `DELETE FROM audit_logs`)
		first := m.post(t, body, "done")
		first.is(t, "the first", 201, "", "false")
		if first.body["got"] != body {
			t.Errorf("the route got %v", first.body)
		}
		for _, key := range []string{"done", `"done"`} {
			again := m.post(t, body, key)
			again.is(t, "again", 201, "", "true")
			if again.Body.String() != first.Body.String() || again.Header().Get("Content-Type") != first.Header().Get("Content-Type") {
				t.Errorf("the second answer differs: %s %v", again.Body, again.Header())
			}
		}
		m.runs(t, 1)
		if n := m.count(t, `SELECT count(*) FROM audit_logs`); n != 1 {
			t.Errorf("%d audit rows for one change", n)
		}
		if n := m.count(t, `SELECT count(*) FROM once_requests WHERE route = 'POST /api/v1/things/{node}' AND tenant_id = 'default'`); n != 1 {
			t.Errorf("%d rows name the route", n)
		}
	})

	t.Run("another server", func(t *testing.T) {
		other := &maker{Kit: kitOn(t, m.DB), do: made}
		other.routes(other.Kit)
		send(other.Kit, m.request(t, things, body, "done")).is(t, "the other server", 201, "", "true")
		other.runs(t, 0)
	})

	t.Run("another request", func(t *testing.T) {
		m.sql(t, `DELETE FROM audit_logs`)
		for name, r := range map[string]*http.Request{
			"body": m.request(t, things, `{"vmid":106}`, "done"), "path": m.request(t, "/api/v1/things/pve2?a=1", body, "done"), "query": m.request(t, "/api/v1/things/pve1", body, "done"),
		} {
			a := send(m.Kit, r)
			a.is(t, name, 422, "ONCE_OTHER_REQUEST", "false")
			a.looks(t, "105")
		}
		m.runs(t, 0)
		if n := m.count(t, `SELECT count(*) FROM audit_logs WHERE status = 'failure'`); n != 3 {
			t.Errorf("%d rows of refusals, want 3", n)
		}
	})

	t.Run("running", func(t *testing.T) {
		inside, goOn := make(chan struct{}), make(chan struct{})
		m.do = func(c *Call) error { close(inside); <-goOn; return made(c) }
		first := make(chan *answer)
		r := m.request(t, things, body, "slow")
		go func() { first <- send(m.Kit, r) }()
		<-inside
		a := m.post(t, body, "slow")
		a.is(t, "while it runs", 409, "ONCE_RUNNING", "false")
		if a.Header().Get("Retry-After") == "" {
			t.Error("nobody says how long to wait")
		}
		close(goOn)
		(<-first).is(t, "the first", 201, "", "false")
		m.post(t, body, "slow").is(t, "afterwards", 201, "", "true")
		m.runs(t, 1)
	})

	t.Run("not a key", func(t *testing.T) {
		for _, keys := range [][]string{{""}, {"a b"}, {"a", "a"}} {
			m.post(t, body, keys...).is(t, strings.Join(keys, "+"), 400, "ONCE_BAD_KEY", "")
		}
		m.runs(t, 0)
	})

	t.Run("size", func(t *testing.T) {
		m.do = func(c *Call) error {
			n, _ := io.Copy(io.Discard, c.R.Body)
			return c.JSON(http.StatusOK, n)
		}
		m.post(t, strings.Repeat("x", once.MaxBody), "large").is(t, "the largest", 200, "", "false")
		m.post(t, strings.Repeat("x", once.MaxBody+1), "larger").is(t, "too large", 413, "", "")
		m.runs(t, 1)
		m.do = func(c *Call) error { return c.JSON(http.StatusOK, strings.Repeat("x", once.MaxAnswer)) }
		if a := m.post(t, body, "much"); a.Code != 200 || a.Body.Len() != once.MaxAnswer+2 {
			t.Errorf("a large answer: %d with %d bytes", a.Code, a.Body.Len())
		}
		a := m.post(t, body, "much")
		a.is(t, "a large answer again", 409, "ONCE_NO_ANSWER", "false")
		a.looks(t, "105")
		m.runs(t, 1)
	})

	t.Run("not signed in", func(t *testing.T) {
		r := m.request(t, things, body, "nobody")
		r.Header.Del("Cookie")
		send(m.Kit, r).is(t, "without a cookie", 401, "", "")
		m.runs(t, 0)
	})

	// The server knows only that it did nothing this time. The guest may be there
	// since the request was sent the first time.
	t.Run("not stored", func(t *testing.T) {
		m.do = made
		m.post(t, body, "sent-before").is(t, "the first", 201, "", "false")
		m.runs(t, 1)
		m.sql(t, `ALTER TABLE once_requests RENAME TO gone`)
		for _, key := range []string{"sent-before", "never-sent"} {
			a := m.post(t, body, key)
			a.is(t, key, 503, "ONCE_NOT_STORED", "")
			if text, _ := a.body["error"].(string); !strings.Contains(text, "this time") || !strings.Contains(text, "may have been done") {
				t.Errorf("%s: it says more than the server knows: %q", key, text)
			}
		}
		m.sql(t, `ALTER TABLE gone RENAME TO once_requests`)
		m.runs(t, 0)
		m.post(t, body, "sent-before").is(t, "once the database is back", 201, "", "true")
		m.post(t, body, "never-sent").is(t, "once the database is back", 201, "", "false")
		m.runs(t, 1)
	})
}

// How a route ends decides whether its key is free.
func TestOnceEnds(t *testing.T) {
	const body = `{"vmid":105}`
	m := newMaker(t)
	m.sql(t, `CREATE TABLE things (id int PRIMARY KEY, at int UNIQUE DEFERRABLE INITIALLY DEFERRED)`, `INSERT INTO things VALUES (0, 0)`)
	insert := func(c *Call, sql string) error {
		return c.Tx(func(tx pgx.Tx) error {
			_, err := tx.Exec(c.Context(), sql)
			return err
		})
	}
	for name, tt := range map[string]struct {
		do   func(*Call) error
		free bool
	}{
		"refused": {refuse, true},
		"changed something": {func(c *Call) error {
			once.Changed(c.Context())
			return refuse(c)
		}, false},
		"put it back": {func(c *Call) error {
			once.Changed(c.Context())
			once.PutBack(c.Context())
			return refuse(c)
		}, true},
		"stored something": {func(c *Call) error {
			if err := insert(c, `INSERT INTO things VALUES (1, 1)`); err != nil {
				return err
			}
			return refuse(c)
		}, false},
		"rolled back":           {func(c *Call) error { return insert(c, `INSERT INTO things VALUES (0, 2)`) }, true},
		"refused at the commit": {func(c *Call) error { return insert(c, `INSERT INTO things VALUES (3, 0)`) }, true},
		"lost at the commit": {func(c *Call) error {
			return c.Tx(func(tx pgx.Tx) error {
				var pid int
				if err := tx.QueryRow(c.Context(), `INSERT INTO things VALUES (4, 4) RETURNING pg_backend_pid()`).Scan(&pid); err != nil {
					return err
				}
				_, err := c.DB.Exec(c.Context(), `SELECT pg_terminate_backend($1, 5000)`, pid)
				return err
			})
		}, false},
		"nobody is there for a transaction": {func(c *Call) error {
			ctx, cancel := context.WithCancel(c.Context())
			cancel()
			gone := *c
			gone.R = c.R.WithContext(ctx)
			return insert(&gone, `INSERT INTO things VALUES (5, 5)`)
		}, true},
		"a list without a word about it": {func(c *Call) error {
			once.Changed(c.Context())
			return c.JSON(http.StatusBadGateway, []int{1})
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			m.do = tt.do
			key := strings.ReplaceAll(name, " ", "-")
			first := m.post(t, body, key)
			if tt.free {
				first.is(t, "the first", first.Code, "", "false")
			} else {
				first.is(t, "the first", first.Code, "ONCE_UNKNOWN", "false")
				first.looks(t, "105")
			}
			if text, _ := first.body["error"].(string); first.Code < 400 || text == "" {
				t.Errorf("the first answer is %d %s", first.Code, first.Body)
			}
			m.do = made
			second := m.post(t, body, key)
			if tt.free {
				second.is(t, "the second", 201, "", "false")
				m.runs(t, 2)
				return
			}
			second.is(t, "the second", 409, "ONCE_UNKNOWN", "false")
			second.looks(t, "105")
			if text, _ := second.body["error"].(string); !strings.Contains(text, "guest 105") {
				t.Errorf("the second answer does not name the guest: %q", text)
			}
			m.runs(t, 1)
		})
	}

	t.Run("crashed", func(t *testing.T) {
		m.do = func(*Call) error { panic("boom") }
		func() {
			defer func() {
				if recover() != "boom" {
					t.Error("the crash was swallowed")
				}
			}()
			m.post(t, body, "crash")
		}()
		m.post(t, body, "crash").is(t, "after a crash", 409, "ONCE_UNKNOWN", "false")
		m.runs(t, 1)
	})

	// What goes on after the answer belongs to its task.
	t.Run("goes on", func(t *testing.T) {
		for _, answer := range []func(*Call) error{made, refuse} {
			stop, done := make(chan struct{}), make(chan struct{})
			m.do = func(c *Call) error {
				ctx := context.WithoutCancel(c.Context())
				err := answer(c)
				go func() {
					defer close(done)
					for {
						select {
						case <-stop:
							return
						default:
							once.PutBack(ctx) // says nothing, but races if it can
						}
					}
				}()
				return err
			}
			first := m.post(t, body, "background")
			close(stop)
			<-done
			m.do = answer
			if second := m.post(t, body, "background"); (first.Code == 201) != (second.Header().Get(once.Replayed) == "true") {
				t.Errorf("first %d %s, second %d %s", first.Code, first.Body, second.Code, second.Body)
			}
			m.sql(t, `DELETE FROM once_requests`)
		}
		var late context.Context
		m.do = func(c *Call) error { late = c.Context(); return refuse(c) }
		m.post(t, body, "late").is(t, "the first", 409, "", "false")
		once.Changed(late)
		m.do = made
		m.post(t, body, "late").is(t, "after a change of the task", 201, "", "false")
	})

	t.Run("the client leaves", func(t *testing.T) {
		m.ran.Store(0)
		r := m.request(t, things, body, "leaves")
		ctx, leave := context.WithCancel(t.Context())
		m.do = func(c *Call) error {
			leave()
			if err := c.Context().Err(); err != nil {
				return err
			}
			return made(c)
		}
		send(m.Kit, r.WithContext(ctx)).is(t, "the first", 201, "", "false")
		m.post(t, body, "leaves").is(t, "again", 201, "", "true")
		m.runs(t, 1)
	})

	// However long a route takes, nobody calls its end unknown while it works.
	t.Run("takes long", func(t *testing.T) {
		m.requests.Beat = 20 * time.Millisecond
		defer func() { m.requests.Beat = 0 }()
		r := m.request(t, things, body, "long")
		ctx, leave := context.WithCancel(t.Context())
		m.do = func(c *Call) error {
			leave()
			for range 3 {
				m.sql(t, `UPDATE once_requests SET beat = now() AT TIME ZONE 'UTC' - interval '3 minutes' WHERE state = 'running'`)
				for wait := time.Now(); m.count(t, `SELECT count(*) FROM once_requests WHERE state = 'running' AND beat > now() AT TIME ZONE 'UTC' - interval '1 minute'`) != 1; time.Sleep(5 * time.Millisecond) {
					if time.Since(wait) > 10*time.Second {
						t.Error("nobody says that the route still works")
						return made(c)
					}
				}
				m.post(t, body, "long").is(t, "while it works", 409, "ONCE_RUNNING", "false")
			}
			return made(c)
		}
		send(m.Kit, r.WithContext(ctx)).is(t, "the first", 201, "", "false")
		m.runs(t, 1)
	})
}

// The areas that offer a route to others need to know whether it takes keys.
func TestOnceRoutes(t *testing.T) {
	m := newMaker(t)
	if got := m.OnceRoutes(); len(got) != 1 || got[0] != "POST /api/v1/things/{node}" {
		t.Errorf("got %v", got)
	}
}
