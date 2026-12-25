package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func testKit(t *testing.T) *Kit {
	t.Helper()
	k := kitOn(t, pgtest.New(t))
	for _, sql := range []string{
		`INSERT INTO tenants (id, slug, name, created_at, updated_at) VALUES ('default', 'default', 'Provider', now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('u1', 'u1@example.test', 'viewer', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u1', 'default', true, now())`,
		`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('p1', 'connection.view', 'connection', ''), ('p2', 'connection.manage', 'connection', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'one', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r1', id FROM rbac_permissions WHERE name = 'connection.view'`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g1', 'u1', 'r1', 'connection', 'c1', 'default', now())`,
	} {
		if _, err := k.DB.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	return k
}

// kitOn returns a server on a database.
func kitOn(t *testing.T, db *pgxpool.Pool) *Kit {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	getenv := func(name string) string { return map[string]string{"APP_SECRET": "unit-secret"}[name] }
	keys, err := keyring.New(db, log, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New(db, log, session.Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	front := gateway.New(http.NotFoundHandler())
	k, err := New(Config{DB: db, Log: log, Keys: keys, Sessions: sessions, Front: front, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func call(t *testing.T, k *Kit, p principal.Principal) *Call {
	return &Call{Kit: k, W: httptest.NewRecorder(), R: httptest.NewRequest("GET", "/", nil).WithContext(t.Context()), Caller: p}
}

func status(err error) int {
	var own *Refusal
	var token *apitoken.Refusal
	switch {
	case err == nil:
		return http.StatusOK
	case errors.As(err, &own):
		return own.Status
	case errors.As(err, &token):
		return token.Status
	}
	return http.StatusInternalServerError
}

func TestPermissions(t *testing.T) {
	k := testKit(t)
	all := principal.Connections{All: true}
	user := principal.Principal{Kind: principal.Session, UserID: "u1", Tenant: "default", Connections: all}
	elsewhere := user
	elsewhere.Tenant = "acme"
	token := principal.Principal{Kind: principal.Token, TokenID: "t1", Tenant: "default", Permissions: []string{"connection.view"}, Connections: all}
	limited := token
	limited.Connections = principal.Connections{IDs: []string{"c1"}}

	foreign := token
	foreign.Tenant = "acme"

	for name, tt := range map[string]struct {
		caller           principal.Principal
		here, there      int // connection.view on c1 and c2
		global, listable int // connection.view everywhere, and as a list
	}{
		"user with one connection":      {user, 200, 403, 403, 200},
		"same user in another tenant":   {elsewhere, 403, 403, 403, 403},
		"nobody":                        {principal.Principal{}, 403, 403, 403, 403},
		"token":                         {token, 200, 200, 200, 200}, // the provider reaches every connection
		"token limited to a connection": {limited, 200, 403, 403, 200},
		"token of another tenant":       {foreign, 403, 403, 200, 200},
	} {
		c := call(t, k, tt.caller)
		if got := status(c.Can("connection.view", authz.Connection("c1"))); got != tt.here {
			t.Errorf("%s on c1: %d", name, got)
		}
		if got := status(c.Can("connection.view", authz.Connection("c2"))); got != tt.there {
			t.Errorf("%s on c2: %d", name, got)
		}
		if got := status(c.CanGlobally("connection.view")); got != tt.global {
			t.Errorf("%s globally: %d", name, got)
		}
		if _, err := c.Scope("connection.view"); status(err) != tt.listable {
			t.Errorf("%s in a list: %v", name, err)
		}
		if got := status(c.Can("connection.manage", authz.Connection("c1"))); got == 200 {
			t.Errorf("%s may manage c1", name)
		}
		if got := status(c.CanGlobally("connection.manage")); got != 403 {
			t.Errorf("%s may manage everything: %d", name, got)
		}
	}
	if s, err := call(t, k, user).Scope("connection.view"); err != nil || !s.ShowsConnection("c1") || s.ShowsConnection("c2") {
		t.Errorf("the list of a user with one connection: %+v, %v", s, err)
	}
	if s, err := call(t, k, limited).Scope("connection.view"); err != nil || !s.ShowsConnection("c1") || s.ShowsConnection("c2") {
		t.Errorf("the list of a limited token: %+v, %v", s, err)
	}

	// A failed lookup refuses.
	k.DB.Close()
	c := call(t, k, user)
	if c.Can("connection.view", authz.Connection("c1")) == nil || c.CanGlobally("connection.view") == nil {
		t.Error("allowed without a database")
	}
	if _, err := c.Scope("connection.view"); err == nil {
		t.Error("listed without a database")
	}
}

func TestPathRefusesUnfinishedRoutes(t *testing.T) {
	do := func(*Call) error { return nil }
	keys := &once.Route{Right: "x", Makes: func(*http.Request, loose.Object) once.Thing { return once.Thing{} }}
	for name, methods := range map[string]map[string]Route{
		"nothing to do":         {"GET": {}},
		"no word about audit":   {"POST": {Do: do}},
		"audited and not":       {"POST": {Do: do, Audit: &audit.Route{Category: "x"}, NoAudit: "why"}},
		"unknown token entry":   {"GET": {Do: do, Token: "x"}},
		"forgotten token entry": {"GET": {Do: do}},
		"public with tokens":    {"GET": {Do: do, Public: "why", Token: "x"}},
		"own and public":        {"GET": {Do: do, Public: "why", Own: "Unauthorized"}},
		"own with tokens":       {"GET": {Do: do, Token: "x", Own: "Unauthorized"}},
		"enrolling, not own":    {"GET": {Do: do, Enrolling: true}},
		"a change with a key":   {"PUT": {Do: do, NoAudit: "why", Once: keys}},
		"a key of nobody":       {"POST": {Do: do, NoAudit: "why", Public: "why", Once: keys}},
		"a key, no secrets":     {"POST": {Do: do, NoAudit: "why", NoKeys: true, Once: keys}},
		"a key without a right": {"POST": {Do: do, NoAudit: "why", Once: &once.Route{Makes: keys.Makes}}},
		"a key for nothing":     {"POST": {Do: do, NoAudit: "why", Once: &once.Route{Right: "x"}}},
	} {
		func() {
			defer func() {
				if why, _ := recover().(string); !strings.HasPrefix(why, "api: ") {
					t.Errorf("%s: not refused: %q", name, why)
				}
			}()
			path := "/x"
			if name == "forgotten token entry" {
				path = "/api/v1/vms"
			}
			(&Kit{}).Path(path, methods)
		}()
	}
}

func TestRequestsNeedASession(t *testing.T) {
	k := testKit(t)
	reached := 0
	do := func(c *Call) error { reached++; return c.JSON(200, "ok") }
	k.Path("/api/v1/x/{id}", map[string]Route{"GET": {Do: do}, "POST": {Do: do, Audit: &audit.Route{Category: "settings"}}})
	k.Path("/api/v1/open", map[string]Route{"GET": {Do: do, Public: "a test"}})
	for _, tt := range []struct {
		method, path, token string
		want                int
	}{
		{"GET", "/api/v1/x/1", "", 401}, {"HEAD", "/api/v1/x/1", "", 401}, {"POST", "/api/v1/x/1", "", 401}, {"PUT", "/api/v1/x/1", "", 401},
		{"GET", "/api/v1/x/1", "pxc_abc", 401}, {"GET", "/api/v1/open", "", 200}, {"PUT", "/api/v1/open", "", 405},
	} {
		r := httptest.NewRequest(tt.method, tt.path, nil)
		if tt.token != "" {
			r.Header.Set("Authorization", "Bearer "+tt.token)
		}
		w := httptest.NewRecorder()
		k.front.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s %s: %d, want %d", tt.method, tt.path, w.Code, tt.want)
		}
	}
	if reached != 1 {
		t.Errorf("%d requests reached a route, want 1", reached)
	}
}

func TestFailHidesInternals(t *testing.T) {
	k := &Kit{Log: slog.New(slog.DiscardHandler)}
	c := call(t, k, principal.Principal{})
	c.fail(errors.New("password=hunter2"))
	if w := c.W.(*httptest.ResponseRecorder); w.Code != 500 || w.Body.String() != `{"error":"Server error"}` {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestRunWaitsForTheJobs(t *testing.T) {
	k := &Kit{}
	k.Run(t.Context()) // nothing to do
	var stopped atomic.Int32
	for range 2 {
		k.Background(func(ctx context.Context) { <-ctx.Done(); stopped.Add(1) })
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	k.Run(ctx)
	if stopped.Load() != 2 {
		t.Error("Run left a job behind")
	}
}

// A route about the caller's own account lets in more users, and only there.
func TestOwnRoutes(t *testing.T) {
	k := testKit(t)
	do := func(c *Call) error { return c.JSON(200, c.Caller.UserID) }
	k.Path("/api/v1/plain", map[string]Route{"GET": {Do: do}})
	k.Path("/api/v1/own", map[string]Route{"GET": {Do: do, Own: "Session over"}})
	k.Path("/api/v1/enroll", map[string]Route{"GET": {Do: do, Own: "Session over", Enrolling: true}})
	for _, sql := range []string{
		`INSERT INTO users (id, email, role, require_2fa_enrollment, created_at, updated_at) VALUES ('stray', 's@example.test', 'viewer', false, now(), now()), ('must', 'm@example.test', 'viewer', true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('must', 'default', true, now())`,
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at) SELECT id, id, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' FROM users`,
	} {
		if _, err := k.DB.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		path, user string
		enroll     bool
		want       int
	}{
		{"plain", "u1", false, 200}, {"own", "u1", false, 200}, {"plain", "stray", false, 500}, {"own", "stray", false, 200},
		{"plain", "must", true, 403}, {"own", "must", true, 403}, {"enroll", "must", true, 200}, {"own", "nobody", false, 401}, {"enroll", "", false, 401},
	} {
		r := httptest.NewRequest("GET", "/api/v1/"+tt.path, nil)
		if tt.user != "" {
			token, err := k.Sessions.Seal("", map[string]any{"id": tt.user, "sid": tt.user, "email": tt.user + "@example.test", "mustEnroll2fa": tt.enroll}, k.Sessions.Absolute())
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Cookie", k.Sessions.CookieName()+"="+token)
		}
		w := httptest.NewRecorder()
		k.front.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s as %q: %d %s, want %d", tt.path, tt.user, w.Code, w.Body, tt.want)
		}
	}
}

func TestOtherSites(t *testing.T) {
	k := testKit(t)
	do := func(c *Call) error { return c.JSON(200, "ok") }
	k.Path("/api/v1/closed", map[string]Route{"POST": {Do: do, Public: "a test", NoAudit: "a test"}})
	k.Path("/api/v1/open", map[string]Route{"POST": {Do: do, Public: "a test", NoAudit: "a test", OtherSites: "a test"}})
	for path, want := range map[string]int{"closed": 403, "open": 200} {
		r := httptest.NewRequest("POST", "/api/v1/"+path, nil)
		r.Header.Set("Origin", "https://evil.example")
		w := httptest.NewRecorder()
		k.front.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
}

func TestTokenOnAMethodForUsers(t *testing.T) {
	k := testKit(t)
	do := func(c *Call) error { return c.JSON(http.StatusOK, nil) }
	k.Path("/api/v1/firewall/ipsets/{id}/{name}", map[string]Route{
		"PUT":    {Do: do, NoAudit: "a test"}, // no token has it
		"DELETE": {Do: do, NoAudit: "a test", Token: "fw-ipset-delete"},
	})
	for token, want := range map[string]int{"pxc_abc": http.StatusMethodNotAllowed, "": http.StatusUnauthorized} {
		r := httptest.NewRequest("PUT", "/api/v1/firewall/ipsets/c1/admins", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		k.front.ServeHTTP(w, r)
		if w.Code != want || token != "" && w.Header().Get("Allow") != "DELETE" {
			t.Errorf("token %q: %d %v, want %d", token, w.Code, w.Header(), want)
		}
	}
}

func TestShared(t *testing.T) {
	type thing struct{ n int }
	k, other := &Kit{}, &Kit{}
	first := Shared(k, func() *thing { return &thing{1} })
	if again := Shared(k, func() *thing { return &thing{2} }); again != first {
		t.Error("the server has two")
	}
	if Shared(other, func() *thing { return &thing{3} }) == first {
		t.Error("two servers share one")
	}
}

func TestRenew(t *testing.T) {
	k := testKit(t)
	run := func(sql string) {
		t.Helper()
		if _, err := k.DB.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	run(`INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'u1', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '1 hour')`)
	cookie, err := k.Sessions.Seal("", map[string]any{"id": "u1", "sid": "s1", "email": "u1@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := call(t, k, principal.Principal{Kind: principal.Session, Tenant: "default", UserID: "u1", Email: "u1@example.test"})
	c.R.AddCookie(&http.Cookie{Name: k.Sessions.CookieName(), Value: cookie})
	next, err := c.Renew()
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Can("connection.view", authz.Connection("c1")); err != nil {
		t.Error(err)
	}
	var idle bool
	if err := k.DB.QueryRow(t.Context(), `SELECT last_seen_at < now() AT TIME ZONE 'UTC' - interval '50 minutes' FROM sessions`).Scan(&idle); err != nil || !idle {
		t.Error("a look at the session counted as a use of it", err)
	}
	run(`DELETE FROM rbac_user_roles`)
	if next, err = c.Renew(); err != nil {
		t.Fatal(err)
	}
	if next.Can("connection.view", authz.Connection("c1")) == nil {
		t.Error("a right that was taken away still counts")
	}
	run(`UPDATE sessions SET revoked_at = now()`)
	if _, err := c.Renew(); err == nil {
		t.Error("a session that ended goes on")
	}
}

// A grant on a tag lets nobody ask the cluster of another tenant.
func TestTagsOfAnotherTenant(t *testing.T) {
	k := testKit(t)
	asked := 0
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = w.Write([]byte(`{"data":[{"node":"n","type":"qemu","vmid":1234567,"tags":"prod"}]}`))
	}))
	t.Cleanup(cluster.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"default", "acme"} {
		if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('of-' || $1, $1, $1, 'pve', $2, true, $3, now()) RETURNING id, tenant_id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE tenant_id = 'default'`, tenant, cluster.URL, sealed); err != nil {
			t.Fatal(err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u1', 'acme', false, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g2', 'u1', 'r1', 'tag', 'prod', 'acme', now())`,
	} {
		if _, err := k.DB.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	user := principal.Principal{Kind: principal.Session, UserID: "u1", Tenant: "acme", Connections: principal.Connections{All: true}}
	may := func(connection string) int {
		return status(call(t, k, user).Can("connection.view", authz.VM(connection, "n", "qemu", "1234567")))
	}
	if got := may("of-default"); got != 403 || asked != 0 {
		t.Errorf("the cluster of another tenant: %d, asked %d times", got, asked)
	}
	if got := may("of-acme"); got != 200 || asked != 1 {
		t.Errorf("their own cluster: %d, asked %d times", got, asked)
	}
}
