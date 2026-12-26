package audit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func setup(t *testing.T) (*Log, *pgxpool.Pool) {
	t.Helper()
	db := pgtest.New(t)
	return New(db, slog.New(slog.DiscardHandler)), db
}

func must(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// take returns the rows of a tenant and empties the log.
func take(t *testing.T, l *Log, tenant string) []Row {
	t.Helper()
	page, err := l.List(context.Background(), Filter{Tenant: tenant})
	if err != nil {
		t.Fatal(err)
	}
	must(t, l.db, `DELETE FROM audit_logs`)
	return page.Data
}

func one(t *testing.T, l *Log, tenant string) Row {
	t.Helper()
	rows := take(t, l, tenant)
	if len(rows) != 1 {
		t.Fatalf("%d rows, want 1", len(rows))
	}
	return rows[0]
}

func str(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func post(body string) *http.Request {
	r := httptest.NewRequest("POST", "/api/v1/x", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestWrap(t *testing.T) {
	l, _ := setup(t)
	route := Route{Category: "vms", ResourceParam: "vmid", ResourceTypeParam: "type"}
	serve := func(h http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		l.Wrap(route, h).ServeHTTP(w, r)
		return w
	}

	t.Run("the actor and the request", func(t *testing.T) {
		r := post(`{}`)
		r.Header.Set("User-Agent", "curl")
		r.Header.Set("X-Forwarded-For", "6.6.6.6")
		r.RemoteAddr = "203.0.113.9:1234"
		serve(func(_ http.ResponseWriter, r *http.Request) {
			SetActor(r.Context(), Actor{UserID: "u1", Email: "u1@x.io", Tenant: "t1"})
		}, r)
		row := one(t, l, "t1")
		if str(row.UserID) != "u1" || str(row.Email) != "u1@x.io" || str(row.IP) != "203.0.113.9" || str(row.UserAgent) != "curl" || row.TokenID != nil {
			t.Errorf("got %+v", row)
		}
		if len(row.ID) != 21 || row.Status != Success || time.Since(row.Time.Time).Abs() > time.Minute {
			t.Errorf("got %+v", row)
		}
	})

	t.Run("a request with its own row", func(t *testing.T) {
		serve(func(w http.ResponseWriter, r *http.Request) {
			SetActor(r.Context(), Actor{TokenID: "t", Tenant: "own-row"})
			HasRow(r.Context())
			w.WriteHeader(http.StatusForbidden)
		}, post(`{}`))
		if page, err := l.List(t.Context(), Filter{Tenant: "own-row"}); err != nil || len(page.Data) != 0 {
			t.Errorf("%+v, %v", page.Data, err)
		}
	})

	t.Run("a name that the route has read", func(t *testing.T) {
		named := Route{Category: "vms", ResourceParam: "vmid", ResourceNameBodyField: "name"}
		row := func(h http.HandlerFunc) Row {
			l.Wrap(named, h).ServeHTTP(httptest.NewRecorder(), post(`{"name":"what somebody wrote"}`))
			return one(t, l, "default")
		}
		fromServer := func(r Row) bool { return strings.Contains(str(r.Details), `"nameFromServer":true`) }
		if got := row(func(_ http.ResponseWriter, r *http.Request) { Called(r.Context(), "web-01") }); str(got.ResourceName) != "web-01" || !fromServer(got) {
			t.Errorf("got %s, %s", str(got.ResourceName), str(got.Details))
		}
		if got := row(func(_ http.ResponseWriter, r *http.Request) { Called(r.Context(), "") }); str(got.ResourceName) != "what somebody wrote" || fromServer(got) {
			t.Errorf("without a name the field of the body counts, got %s, %s", str(got.ResourceName), str(got.Details))
		}
		got := row(func(_ http.ResponseWriter, r *http.Request) { Made(r.Context(), "disk", "d7", "data") })
		if str(got.ResourceType) != "disk" || str(got.ResourceID) != "d7" || str(got.ResourceName) != "data" {
			t.Errorf("a row about something new is about %s %s %s", str(got.ResourceType), str(got.ResourceID), str(got.ResourceName))
		}
		Called(t.Context(), "outside of a request")
	})

	t.Run("an actor set before", func(t *testing.T) {
		r := Attach(post(`{}`))
		SetActor(r.Context(), Actor{UserID: "u1", Email: "u1@x.io", Tenant: "t1"})
		serve(func(http.ResponseWriter, *http.Request) {}, r)
		if row := one(t, l, "t1"); str(row.UserID) != "u1" || str(row.UserAgent) != "unknown" {
			t.Errorf("got %+v", row)
		}
	})

	t.Run("behind the router", func(t *testing.T) {
		for name, inside := range map[string]bool{"inside": true, "outside": false} {
			mux := http.NewServeMux()
			noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
			var h http.Handler = mux
			if inside {
				mux.Handle("DELETE /api/{type}/{vmid}/{path...}", l.Wrap(route, noop))
			} else {
				mux.Handle("DELETE /api/{type}/{vmid}/{path...}", noop)
				h = l.Wrap(route, mux)
			}
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("DELETE", "/api/lxc/1%2F2/a/b", nil))
			row := one(t, l, "default")
			want := `{"query":{},"route":"/api/lxc/1%2F2/a/b","method":"DELETE","params":{"path":["a","b"],"type":"lxc","vmid":"1/2"},"httpStatus":200}`
			if row.Category != "containers" || row.Action != "delete" || str(row.ResourceID) != "1/2" || str(row.Details) != want {
				t.Errorf("%s: got %+v %s", name, row, str(row.Details))
			}
		}
	})

	t.Run("the handler writes its own row", func(t *testing.T) {
		own := func(_ http.ResponseWriter, r *http.Request) {
			if _, err := l.Record(r.Context(), Entry{Action: "start", Category: "vms"}); err != nil {
				t.Error(err)
			}
		}
		serve(own, post(`{}`))
		if row := one(t, l, "default"); row.Action != "start" || row.Details != nil {
			t.Errorf("got %+v", row)
		}
		func() {
			defer func() { _ = recover() }()
			serve(func(w http.ResponseWriter, r *http.Request) { own(w, r); panic("after") }, post(`{}`))
		}()
		if row := one(t, l, "default"); row.Action != "start" {
			t.Errorf("got %+v", row)
		}
	})

	t.Run("a panic", func(t *testing.T) {
		boom := errors.New("no route to host")
		func() {
			defer func() {
				if p := recover(); p != boom {
					t.Errorf("recovered %v", p)
				}
			}()
			serve(func(http.ResponseWriter, *http.Request) { panic(boom) }, post(`{"a":1}`))
		}()
		row := one(t, l, "default")
		if row.Status != Failure || str(row.Error) != "no route to host" || !strings.Contains(str(row.Details), `"httpStatus":500`) {
			t.Errorf("got %+v", row)
		}
	})

	t.Run("the handler reads the whole body", func(t *testing.T) {
		for name, r := range map[string]*http.Request{
			"small": post(`{"vmid":101}`), "not JSON": post(`{bad}`),
			"large": post(`{"a":"` + strings.Repeat("z", maxBody) + `"}`), "chunked": post(`{"password":"x"}`),
		} {
			want, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(want))
			if name == "chunked" {
				r.ContentLength = -1
			}
			var got []byte
			serve(func(_ http.ResponseWriter, r *http.Request) { got, _ = io.ReadAll(r.Body) }, r)
			if !bytes.Equal(got, want) {
				t.Errorf("%s: the handler got %d bytes of %d", name, len(got), len(want))
			}
			if row := one(t, l, "default"); strings.Contains(str(row.Details), "request") != (name == "small") {
				t.Errorf("%s: %s", name, str(row.Details))
			}
		}
	})

	t.Run("a body that breaks off", func(t *testing.T) {
		r := post(`{"a":1`)
		r.ContentLength = 100
		r.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"a":1`), failing{io.ErrUnexpectedEOF}))
		serve(func(_ http.ResponseWriter, r *http.Request) {
			if got, err := io.ReadAll(r.Body); string(got) != `{"a":1` || err != io.ErrUnexpectedEOF {
				t.Errorf("the handler got %q, %v", got, err)
			}
		}, r)
		one(t, l, "default")
	})

	t.Run("a zero byte does not hide the row", func(t *testing.T) {
		route.ResourceNameBodyField = "name"
		defer func() { route.ResourceNameBodyField = "" }()
		serve(func(http.ResponseWriter, *http.Request) {}, post(`{"name":"a\u0000b","\u0000":["\u0000","\\u0000"]}`))
		row := one(t, l, "default")
		if str(row.ResourceName) != "a\ufffdb" || !strings.Contains(str(row.Details), "\"\ufffd\":[\"\ufffd\",\"\\\\u0000\"]") {
			t.Errorf("got %+v %s", row, str(row.Details))
		}
	})

	t.Run("host names", func(t *testing.T) {
		l.HideHosts = func(_ context.Context, tenant, text string) string {
			return strings.ReplaceAll(text, "pve2", "("+tenant+")")
		}
		defer func() { l.HideHosts = nil }()
		const answer = `{"z":1,"error":"now on pve2","code":"moved"}`
		for tenant, want := range map[string]string{"t1": `{"z":1,"error":"now on (t1)","code":"moved"}`, "default": answer} {
			w := serve(func(w http.ResponseWriter, r *http.Request) {
				SetActor(r.Context(), Actor{UserID: "u", Email: "e", Tenant: tenant})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				_, _ = io.WriteString(w, answer)
			}, post(`{}`))
			if w.Code != 409 || w.Body.String() != want {
				t.Errorf("%s: %d %s", tenant, w.Code, w.Body)
			}
			if row := one(t, l, tenant); str(row.Error) != "now on pve2" {
				t.Errorf("%s: the row lost the name: %s", tenant, str(row.Error))
			}
		}
	})
}

// A client that leaves stops neither the handler nor the row.
func TestClientLeaves(t *testing.T) {
	l, _ := setup(t)
	started, gone := make(chan struct{}), make(chan struct{})
	h := l.Wrap(Route{Category: "vms"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-gone
		if r.Context().Err() != nil {
			t.Error("the handler was stopped")
		}
		_, _ = io.WriteString(w, "done")
	}))
	finished := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(finished)
		go func() { <-r.Context().Done(); close(gone) }()
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	r, _ := http.NewRequestWithContext(ctx, "POST", server.URL, nil)
	go func() { <-started; cancel() }()
	if res, err := http.DefaultClient.Do(r); err == nil {
		_ = res.Body.Close()
		t.Error("the client got an answer")
	}
	<-finished
	if row := one(t, l, "default"); row.Status != Success || str(row.IP) != "127.0.0.1" {
		t.Errorf("got %+v", row)
	}

	// Record on its own is not stopped either.
	if _, err := l.Record(ctx, Entry{Action: "login", Category: "auth"}); err != nil {
		t.Error(err)
	}
	if row := one(t, l, "default"); row.IP != nil || row.UserAgent != nil {
		t.Errorf("outside a request: %+v", row)
	}
}

func TestDatabaseDown(t *testing.T) {
	l, db := setup(t)
	db.Close()
	w := httptest.NewRecorder()
	l.Wrap(Route{Category: "vms"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "made")
	})).ServeHTTP(w, post(`{}`))
	if w.Code != 201 || w.Body.String() != "made" {
		t.Errorf("the answer changed: %d %s", w.Code, w.Body)
	}
	if _, err := l.Record(context.Background(), Entry{Action: "login", Category: "auth"}); err == nil {
		t.Error("a lost row is not reported")
	}
}

func TestRecord(t *testing.T) {
	l, db := setup(t)
	ctx := context.Background()
	must(t, db, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t1', 't1', 'T', 'msp', now(), now())`)
	must(t, db, `INSERT INTO users (id, email, name, service_account, created_at, updated_at) VALUES
		('sa1', 'sa1@service-account.invalid', 'ci', true, now(), now())`)
	must(t, db, `INSERT INTO api_tokens (id, tenant_id, name, token_hash, token_prefix, service_account_id, scopes, updated_at) VALUES
		('tok', 't1', 'mine', 'h1', 'pxc_a', NULL, '[]', now()), ('tok-sa', 't1', 'deploy', 'h2', 'pxc_b', 'sa1', '[]', now())`)
	session := Actor{UserID: "u1", Email: "u1@x.io", Tenant: "t1"}

	for name, tt := range map[string]struct {
		actor  Actor
		entry  Entry
		tenant string
		want   string // user, email, token, names found when reading
	}{
		"session":              {session, Entry{}, "t1", "u1 u1@x.io <nil> <nil> <nil> <nil>"},
		"session, other email": {session, Entry{Email: "typed@x.io"}, "t1", "u1 typed@x.io <nil> <nil> <nil> <nil>"},
		"both given":           {Actor{TokenID: "tok"}, Entry{UserID: "u2", Email: "u2@x.io"}, "default", "u2 u2@x.io <nil> <nil> <nil> <nil>"},
		"nobody":               {Actor{}, Entry{}, "default", "<nil> <nil> <nil> <nil> <nil> <nil>"},
		"other tenant":         {session, Entry{Tenant: "t2"}, "t2", "u1 u1@x.io <nil> <nil> <nil> <nil>"},
		"token":                {Actor{TokenID: "tok", Tenant: "t1"}, Entry{}, "t1", "<nil> <nil> tok mine pxc_a <nil>"},
		"service account":      {Actor{TokenID: "tok-sa", Tenant: "t1"}, Entry{}, "t1", "sa1 sa1@service-account.invalid tok-sa deploy pxc_b ci"},
		"refused token":        {Actor{}, Entry{TokenID: "tok-sa"}, "default", "sa1 sa1@service-account.invalid tok-sa deploy pxc_b ci"},
		"deleted token":        {Actor{}, Entry{TokenID: "gone"}, "default", "<nil> <nil> gone <nil> <nil> <nil>"},
	} {
		r := Attach(post(""))
		SetActor(r.Context(), tt.actor)
		tt.entry.Action, tt.entry.Category = "read", "api_tokens"
		if _, err := l.Record(r.Context(), tt.entry); err != nil {
			t.Fatal(err)
		}
		row := one(t, l, tt.tenant)
		got := strings.Join([]string{str(row.UserID), str(row.Email), str(row.TokenID), str(row.TokenName), str(row.TokenPrefix), str(row.ServiceAccount)}, " ")
		if got != tt.want {
			t.Errorf("%s: got %s, want %s", name, got, tt.want)
		}
	}

	t.Run("transaction", func(t *testing.T) {
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.RecordTx(ctx, tx, Entry{Action: "apitoken.create", Category: "api_tokens"}); err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback(ctx)
		if rows := take(t, l, "default"); len(rows) != 0 {
			t.Error("the row outlived its transaction")
		}
	})

	t.Run("assistant", func(t *testing.T) {
		tagged, done := WithAssistant(ctx, "conv", "act")
		for _, step := range []struct {
			ctx     context.Context
			details map[string]any
			want    string
		}{
			{ctx, nil, "<nil>"},
			{tagged, nil, `{"via":"assistant","actionId":"act","conversationId":"conv"}`},
			{tagged, map[string]any{"via": "forged", "node": "pve1"}, `{"via":"assistant","node":"pve1","actionId":"act","conversationId":"conv"}`},
		} {
			if _, err := l.Record(step.ctx, Entry{Action: "start", Category: "vms", Details: step.details}); err != nil {
				t.Fatal(err)
			}
			if row := one(t, l, "default"); str(row.Details) != step.want {
				t.Errorf("got %s, want %s", str(row.Details), step.want)
			}
		}
		done()
		_, _ = l.Record(tagged, Entry{Action: "sync", Category: "vms", Details: map[string]any{"a": 1}})
		if row := one(t, l, "default"); str(row.Details) != `{"a":1}` {
			t.Errorf("a late row is tagged: %s", str(row.Details))
		}
	})

	t.Run("forward", func(t *testing.T) {
		var got []Row
		l.Forward = func(r Row) { got = append(got, r) }
		defer func() { l.Forward = nil }()
		id, _ := l.Record(ctx, Entry{Action: "start", Category: "vms", Status: Warning})
		if len(got) != 1 || got[0].ID != id || got[0].Status != Warning || one(t, l, "default").ID != id {
			t.Errorf("got %+v", got)
		}
	})
}

// TestViaMCP checks that every row of a change that an agent asked for says so,
// also when the change goes on in a context of its own, and none after it.
func TestViaMCP(t *testing.T) {
	l, _ := setup(t)
	details := func(ctx context.Context) string {
		t.Helper()
		if _, err := l.Record(ctx, Entry{Action: "start", Category: "vms", Details: map[string]any{"via": "forged", "tool": "forged", "node": "pve1"}}); err != nil {
			t.Fatal(err)
		}
		return str(one(t, l, "default").Details)
	}
	const tagged, plain = `{"via":"mcp","node":"pve1","tool":"start_guest"}`, `{"via":"forged","node":"pve1","tool":"forged"}`
	outer, over := WithMCP(t.Context(), "start_guest")
	if got := details(outer); got != tagged {
		t.Errorf("got %s, want %s", got, tagged)
	}
	inner, returned := WithMark(context.Background(), outer)
	over()
	if got := details(inner); got != tagged {
		t.Errorf("the change that goes on: got %s, want %s", got, tagged)
	}
	if got := details(outer); got != plain {
		t.Errorf("after it: got %s, want %s", got, plain)
	}
	returned()
	if got := details(inner); got != plain {
		t.Errorf("after the change: got %s, want %s", got, plain)
	}
}

func TestClientIP(t *testing.T) {
	for _, tt := range []struct {
		peer, sent string
		trusted    int
		want       string
	}{
		{"203.0.113.7:1", "", 1, "203.0.113.7"},
		{"203.0.113.7:1", "6.6.6.6", 1, "203.0.113.7"},
		{"10.0.0.2:1", "6.6.6.6, 203.0.113.7", 2, "203.0.113.7"},
		{"10.0.0.2:1", "", 2, ""},
		{"127.0.0.1:1", "6.6.6.6, 203.0.113.7", 1, "203.0.113.7"}, // nginx on this host
		{"127.0.0.1:1", "6.6.6.6, 203.0.113.7, 10.0.0.2", 2, "203.0.113.7"},
		{"127.0.0.1:1", "", 1, "127.0.0.1"},
		{"127.0.0.1:1", " , ", 1, ""},
		{"[::ffff:203.0.113.7]:1", "", 1, "203.0.113.7"},
		{"[fe80::1%en0]:1", "", 1, "fe80::1"},
		{"203.0.113.7:1", "1.2.3.4", 0, ""},
		{"@", "", 1, ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.peer
		r.Header.Set("X-Real-Ip", "9.9.9.9")
		if tt.sent != "" {
			r.Header.Set("X-Forwarded-For", tt.sent)
		}
		if got := ClientAddress(r, tt.trusted); got != tt.want {
			t.Errorf("%+v: got %q", tt, got)
		}
	}

	l, db := setup(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.2:1"
	r.Header["X-Forwarded-For"] = []string{"6.6.6.6", "203.0.113.9"}
	if got := l.ClientIP(r); got != "10.0.0.2" {
		t.Errorf("without a policy: %q", got)
	}
	must(t, db, `INSERT INTO security_policies (id, tenant_id, login_trusted_proxies, updated_at) VALUES ('default', 'default', 2, now())
		ON CONFLICT (id) DO UPDATE SET login_trusted_proxies = 2`)
	if got := l.ClientIP(r); got != "10.0.0.2" {
		t.Errorf("the setting is not kept: %q", got)
	}
	l.ForgetProxies()
	if got := l.ClientIP(r); got != "203.0.113.9" {
		t.Errorf("with two proxies: %q", got)
	}
}

func TestInitiators(t *testing.T) {
	l, db := setup(t)
	ctx := context.Background()
	t0 := time.Date(2026, 10, 8, 10, 0, 0, 0, time.UTC)
	seed := func(id, tenant, details string, user, email, token any, at time.Time) {
		must(t, db, `INSERT INTO audit_logs (id, tenant_id, timestamp, action, category, user_id, user_email, api_token_id, details)
			VALUES ($1, $2, $3, 'console.open', 'vms', $4, $5, $6, $7::text::jsonb)`, id, tenant, at, user, email, token, details)
	}
	seed("1", "default", `{"upid":"A"}`, "u1", "alice", nil, t0)
	seed("2", "t1", `{"upid":"B"}`, "u2", "bob", nil, t0)
	seed("3", "default", `{"upid":"A"}`, "u2", "bob", nil, t0.Add(time.Second)) // the first row wins
	seed("4", "default", `{"upid":"C"}`, nil, nil, "tok", t0)
	seed("5", "default", `{"upid":"D"}`, "u1", "alice", nil, t0.Add(-time.Hour))
	seed("6", "default", `{"upid":"E"}`, nil, nil, nil, t0)
	seed("7", "default", `{"upid":7}`, "u1", "alice", nil, t0)
	all := []string{"A", "B", "C", "D", "E", "7", "", "unknown"}
	for name, tt := range map[string]struct {
		upids  []string
		tenant string // "*" for all
		only   *Actor
		want   string
	}{
		"provider":  {all, "*", nil, "A=alice/<nil> B=bob/<nil> C=<nil>/tok"},
		"tenant":    {all, "t1", nil, "B=bob/<nil>"},
		"own rows":  {all, "*", &Actor{UserID: "u1"}, "A=alice/<nil>"},
		"own token": {all, "*", &Actor{TokenID: "tok"}, "C=<nil>/tok"},
		"nobody":    {all, "*", &Actor{}, ""},
		"no tenant": {all, "", nil, ""},
		"no tasks":  {nil, "*", nil, ""},
	} {
		found, err := l.Initiators(ctx, tt.upids, InitiatorFilter{Tenant: tt.tenant, AllTenants: tt.tenant == "*", Since: t0.Add(-time.Minute), Only: tt.only})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range all {
			if by, ok := found[u]; ok {
				got = append(got, u+"="+str(by.Email)+"/"+str(by.TokenID))
			}
		}
		if s := strings.Join(got, " "); s != tt.want {
			t.Errorf("%s: got %s, want %s", name, s, tt.want)
		}
	}
}

func TestListStaysInItsTenant(t *testing.T) {
	l, _ := setup(t)
	ctx := context.Background()
	if _, err := l.Record(ctx, Entry{Action: "login", Category: "auth", Tenant: "t1"}); err != nil {
		t.Fatal(err)
	}
	for tenant, want := range map[string]int{"t1": 1, "default": 0, "": 0} {
		page, err := l.List(ctx, Filter{Tenant: tenant, Search: "log"})
		if err != nil || page.Meta.Total != want || len(page.Data) != want || page.Data == nil {
			t.Errorf("%q: %+v, %v", tenant, page, err)
		}
	}
}

// TestFind looks for rows as a person does: by what they see, however it is written.
func TestFind(t *testing.T) {
	l, _ := setup(t)
	for _, e := range []Entry{
		{Action: "delete", Category: "containers", ResourceID: "104"},
		{Action: "delete", Category: "vms", ResourceID: "100", ResourceName: "Web-01"},
		{Action: "create", Category: "sdn", ResourceID: "prodnet", Email: "Anna@x.io"},
		{Action: "update", Category: "notes", ResourceID: "c1:qemu:pve7:512"},
		{Action: "update", Category: "notes", ResourceID: "main/acme/vm/512/1765670400"},
	} {
		if _, err := l.Record(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	for f, want := range map[Filter]int{
		{Category: "vms"}: 1, {Category: "vms,containers"}: 2, {Category: ","}: 0,
		{Search: "web-0"}: 0, {Search: "Web-0"}: 1, {Search: "104"}: 0,
		{Search: "web-0", Loose: true}: 1, {Search: "Delete", Loose: true}: 2, {Search: "ANNA", Loose: true, Category: "vms,sdn"}: 1,
		{Search: "512"}: 0, {Search: "512", Loose: true}: 2, {Search: "51", Loose: true}: 0, {Search: "pve7:512", Loose: true}: 0, {Search: "vm/512", Loose: true}: 0,
		{Search: "prodnet", Loose: true}: 1, {Search: "104", Loose: true}: 1, {Search: "prod", Loose: true}: 0, {Search: "nobody", Loose: true}: 0,
	} {
		f.Tenant = "default"
		if page, err := l.List(t.Context(), f); err != nil || page.Meta.Total != want {
			t.Errorf("%+v finds %d rows, want %d (%v)", f, page.Meta.Total, want, err)
		}
	}
}

// A row in a transaction uses the connection of the transaction. With a
// second one, as many transactions as the pool has connections block each
// other.
func TestRecordTxNeedsOneConnection(t *testing.T) {
	_, db := setup(t)
	config := db.Config()
	config.MaxConns = 1
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	small, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	l := New(small, slog.New(slog.DiscardHandler))
	tx, err := small.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	r := Attach(post(""))
	SetActor(r.Context(), Actor{TokenID: "tok"})
	start := time.Now()
	_, err = l.RecordTx(r.Context(), tx, Entry{Action: "apitoken.create", Category: "api_tokens"})
	if err != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	one(t, l, "default")
}

// Attach within Wrap keeps what Wrap looks at, so the row is not doubled.
func TestAttachInsideWrap(t *testing.T) {
	l, _ := setup(t)
	l.Wrap(Route{Category: "auth"}, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		r = Attach(r)
		SetActor(r.Context(), Actor{UserID: "u1", Email: "u1@x.io"})
		if _, err := l.Record(r.Context(), Entry{Action: "login", Category: "auth"}); err != nil {
			t.Error(err)
		}
	})).ServeHTTP(httptest.NewRecorder(), post(`{}`))
	if row := one(t, l, "default"); row.Action != "login" || str(row.UserID) != "u1" {
		t.Errorf("got %+v", row)
	}
}

// A change is in the log of the tenant it belongs to. When somebody else made it, their log
// has it too, and the tenant learns who it was, but not from where.
func TestRecordFor(t *testing.T) {
	l, db := setup(t)
	entry := Entry{Action: "take", Category: "sdn", ResourceID: "a", Details: map[string]any{"pool": "Main", "cluster": "away"}}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("User-Agent", "secret browser")
	provider := Attach(r)
	SetActor(provider.Context(), Actor{UserID: "root", Email: "root@example.test", Tenant: "default"})
	own := Attach(r)
	SetActor(own.Context(), Actor{UserID: "ann", Email: "ann@example.test", Tenant: "acme"})

	for name, tt := range map[string]struct {
		ctx                context.Context
		tenant, who, agent string
		both               bool
	}{
		"the provider": {provider.Context(), "acme", "root@example.test", "", true},
		"the tenant":   {own.Context(), "acme", "ann@example.test", "secret browser", false},
		"a job":        {t.Context(), "acme", "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			must(t, db, `DELETE FROM audit_logs`)
			if err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error { return l.RecordFor(tt.ctx, tx, tt.tenant, entry, "cluster") }); err != nil {
				t.Fatal(err)
			}
			read := func(tenant string) []Row {
				page, err := l.List(t.Context(), Filter{Tenant: tenant})
				if err != nil {
					t.Fatal(err)
				}
				return page.Data
			}
			theirs, own := read("acme"), read("default")
			if len(theirs) != 1 || (len(own) == 1) != tt.both {
				t.Fatalf("the tenant has %d rows and the provider %d", len(theirs), len(own))
			}
			row := theirs[0]
			if row.Email == nil && tt.who != "" || row.Email != nil && *row.Email != tt.who || row.UserAgent == nil && tt.agent != "" || row.UserAgent != nil && *row.UserAgent != tt.agent || row.IP != nil && tt.both || strings.Contains(str(row.Details), "away") || !strings.Contains(str(row.Details), "Main") {
				t.Errorf("the tenant reads %s, %s, %s, %s", str(row.Email), str(row.UserAgent), str(row.IP), str(row.Details))
			}
			if tt.both && (str(own[0].UserAgent) != "secret browser" || !strings.Contains(str(own[0].Details), "away")) {
				t.Errorf("the provider reads %s, %s", str(own[0].UserAgent), str(own[0].Details))
			}
		})
	}
}
