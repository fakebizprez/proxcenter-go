package apitoken

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

type pepper string

func (p pepper) Pepper() string { return string(p) }

// world stands in for the packages this one asks.
type world struct {
	connections map[string][]string // by tenant
	inVDC       map[string]bool
	err         error // of every lookup
	guestsErr   error
	guests      []Guests
	events      []Event
	journalErr  error
}

func (w *world) Connections(_ context.Context, tenant string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, id := range w.connections[tenant] {
		out[id] = true
	}
	return out, w.err
}
func (w *world) InVDC(_ context.Context, tenant string) (bool, error) { return w.inVDC[tenant], w.err }
func (w *world) CheckGuests(_ context.Context, g Guests) error {
	w.guests = append(w.guests, g)
	return w.guestsErr
}
func (w *world) Record(_ context.Context, _ pgx.Tx, e Event) error {
	w.events = append(w.events, e)
	return w.journalErr
}

type fixture struct {
	*testing.T
	*world
	db     *pgxpool.Pool
	tokens *Tokens
	now    time.Time
}

func setup(t *testing.T) *fixture {
	f := &fixture{T: t, db: pgtest.New(t), now: time.Now().UTC().Truncate(time.Minute).Add(15 * time.Second),
		world: &world{connections: map[string][]string{"default": {"c1", "c2", "c3"}, "t1": {"c1", "pbs1"}, "vdc": {"c1"}}, inVDC: map[string]bool{"vdc": true}}}
	var err error
	f.tokens, err = New(Config{DB: f.db, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Pepper: pepper("unit-secret"), Tenants: f.world, Journal: f.world,
		ClientIP: func(*http.Request) string { return "192.0.2.7" }, Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	f.tokens.now = func() time.Time { return f.now }
	f.exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at)
		SELECT x, x, upper(x), CASE x WHEN 'default' THEN NULL WHEN 'vdc' THEN 'iaas' ELSE 'msp' END, now(), now() FROM unnest(ARRAY['default', 't1', 'vdc', 'off']) x ON CONFLICT DO NOTHING`)
	f.exec(`UPDATE tenants SET enabled = false WHERE id = 'off'`)
	for _, u := range []string{"root", "ann", "bob"} {
		f.exec(`INSERT INTO users (id, email, created_at, updated_at) VALUES ($1::text, $1 || '@example.test', now(), now())`, u)
	}
	f.exec(`INSERT INTO rbac_permissions (id, name, category) SELECT 'p-' || x, x, 'test' FROM unnest($1::text[]) x ON CONFLICT (name) DO NOTHING`, expand(scopeIDs(func(scope) bool { return true })))
	f.exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('role_super_admin', 'Super', true, now(), now()) ON CONFLICT DO NOTHING`)
	f.exec(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('super', 'root', 'role_super_admin', 'global', 'default', now())`)
	f.exec(`INSERT INTO user_tenants (user_id, tenant_id, joined_at) SELECT 'ann', x, now() FROM unnest(ARRAY['default', 't1', 'vdc']) x`)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.Helper()
	if _, err := f.db.Exec(context.Background(), sql, args...); err != nil {
		f.Fatalf("%v\n%s", err, sql)
	}
}

func (f *fixture) grant(user, tenant, scopeType, target string, scopes ...string) {
	f.Helper()
	f.exec(`INSERT INTO rbac_user_permissions (id, user_id, permission_id, scope_type, scope_target, tenant_id, granted_at)
		SELECT gen_random_uuid()::text, $1, id, $3, nullif($4, ''), $2, now() FROM rbac_permissions WHERE name = ANY($5) ON CONFLICT DO NOTHING`, user, tenant, scopeType, target, expand(scopes))
}

// token makes a token of a user. No connections means all of them.
func (f *fixture) token(tenant, user string, connections []string, scopes ...string) (id, secret string) {
	f.Helper()
	c := principal.Connections{All: connections == nil, IDs: connections}
	token, secret, err := f.tokens.Create(context.Background(), tenant, Request{Name: "test", Scopes: scopes, Connections: c, RateLimit: 1000, WriteRateLimit: 1000}, user, "")
	if err != nil {
		f.Fatal(err)
	}
	f.events = nil
	return token.ID, secret
}

type answer struct {
	*httptest.ResponseRecorder
	caller *principal.Principal // nil when the handler did not run
	body   string               // what the handler read
	other  bool                 // the session handler ran
}

// call sends a request to the entry's own route.
func (f *fixture) call(secret, method, path, body string) answer {
	f.Helper()
	e, _ := find(strings.Split(path, "?")[0], method)
	if e == nil {
		f.Fatalf("no entry for %s %s", method, path)
	}
	return f.serve(e, secret, method, path, body, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "{}") })
}

func (f *fixture) serve(e *entry, secret, method, path, body string, reply func(http.ResponseWriter)) answer {
	f.Helper()
	a := answer{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if secret != "" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	f.tokens.guard(e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := principal.From(r.Context())
		b, _ := io.ReadAll(r.Body)
		a.caller, a.body = &p, string(b)
		reply(w)
	}), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { a.other = true })).ServeHTTP(a, r)
	return a
}

func (f *fixture) want(a answer, status int, body string) {
	f.Helper()
	if a.Code != status || strings.TrimSpace(a.Body.String()) != body {
		f.Errorf("got %d %s\nwant %d %s", a.Code, a.Body, status, body)
	}
	if ok := status < 300; ok != (a.caller != nil) {
		f.Errorf("the handler ran: %v", a.caller != nil)
	}
}

const (
	invalidBody = `{"error":"Invalid or expired API token"}`
	vms         = "/api/v1/vms"
)

func TestAuthenticate(t *testing.T) {
	f := setup(t)
	id, secret := f.token("t1", "ann", []string{"c1"}, "vms:read", "nodes:read")
	a := f.call(secret, "GET", vms, "")
	f.want(a, 200, "{}")
	want := principal.Principal{Kind: principal.Token, Tenant: "t1", TokenID: id, CreatorID: "ann", Scopes: []string{"vms:read", "nodes:read"},
		Permissions: []string{"connection.view", "node.view", "vm.view"}, Connections: principal.Connections{IDs: []string{"c1"}}}
	if !reflect.DeepEqual(*a.caller, want) {
		t.Errorf("got  %+v\nwant %+v", *a.caller, want)
	}
	for name, value := range map[string]string{"ProxCenter-Version": "1.2.3", "RateLimit-Limit": "1000", "RateLimit-Remaining": "999", "RateLimit-Reset": "45"} {
		if got := a.Header().Get(name); got != value {
			t.Errorf("%s: %q, want %q", name, got, value)
		}
	}
	if len(f.events) != 0 {
		t.Errorf("a read was recorded: %+v", f.events)
	}
	f.want(f.call(secret, "HEAD", vms, ""), 200, "{}")

	if a := f.call("", "GET", vms, ""); !a.other || a.caller != nil {
		t.Error("a request without a token did not go to the session handler")
	}

	// Every one of these answers alike.
	last := secret[len(secret)-1:]
	swap := map[bool]string{true: "B", false: "A"}[last == "A"]
	for name, s := range map[string]string{"short": "pxc_", "unknown": "pxc_00000000" + secret[12:], "wrong": secret[:len(secret)-1] + swap, "longer": secret + "A",
		"not UTF-8": "pxc_1234567\xff" + secret[12:], "cut inside a letter": "pxc_1234567é" + secret[12:]} {
		f.events = nil
		a := f.call(s, "GET", vms, "")
		f.want(a, 401, invalidBody)
		if a.Header().Get("WWW-Authenticate") != `Bearer realm="proxcenter"` || a.Header().Get("ProxCenter-Version") != "" {
			t.Errorf("%s: headers %v", name, a.Header())
		}
		if len(f.events) != 1 || f.events[0].TokenID != "" || f.events[0].Tenant != "default" || f.events[0].Details["reason"] != "Invalid or expired API token" {
			t.Errorf("%s: recorded %+v", name, f.events)
		}
		if strings.Contains(name, "wrong") && f.events[0].Details["tokenPrefix"] != secret[:12] {
			t.Errorf("recorded %+v", f.events[0].Details)
		}
	}

	at := f.now.Truncate(time.Millisecond)
	for name, set := range map[string]string{
		"revoked": `revoked_at = now()`, "expired": `expires_at = '` + at.Format(time.RFC3339Nano) + `'`,
		"account is a person": `service_account_id = 'bob'`,
	} {
		f.exec(`UPDATE api_tokens SET ` + set)
		f.want(f.call(secret, "GET", vms, ""), 401, invalidBody)
		f.exec(`UPDATE api_tokens SET revoked_at = NULL, expires_at = NULL, service_account_id = NULL`)
		if t.Failed() {
			t.Fatal(name)
		}
	}
	f.exec(`UPDATE api_tokens SET expires_at = '` + at.Add(time.Millisecond).Format(time.RFC3339Nano) + `'`)
	f.want(f.call(secret, "GET", vms, ""), 200, "{}")

	f.events = nil
	f.exec(`UPDATE tenants SET enabled = false WHERE id = 't1'`)
	f.want(f.call(secret, "GET", vms, ""), 403, `{"error":"API token tenant is disabled or missing"}`)
	if e := f.events[0]; e.TokenID != id || e.Tenant != "t1" || !e.Failed || e.Action != "apitoken.denied" || e.ResourceType != "" {
		t.Errorf("recorded %+v", e)
	}
	f.exec(`UPDATE tenants SET enabled = true`)

	f.want(f.call(secret, "GET", "/api/v1/storage", ""), 403,
		`{"error":"Token holds none of the required scopes","requiredScopes":["storage:read"],"route":"/api/v1/storage"}`)
	f.exec(`UPDATE api_tokens SET scopes = '{"vms:read": true}'`)
	f.want(f.call(secret, "GET", vms, ""), 403, `{"error":"Token holds none of the required scopes","requiredScopes":["vms:read"],"route":"/api/v1/vms"}`)
	f.want(f.call(secret, "GET", "/api/v1/public/health", ""), 200, "{}")
}

func TestDatabaseFailureIsNotAnAnswer(t *testing.T) {
	f := setup(t)
	_, secret := f.token("default", "root", nil, "vms:read")
	f.db.Close()
	f.want(f.call(secret, "GET", vms, ""), 500, `{"error":"Server error"}`)
}

func TestServiceAccount(t *testing.T) {
	f := setup(t)
	f.exec(`INSERT INTO users (id, email, name, service_account, created_at, updated_at) VALUES ('sa', 'sa@service.test', 'Robot', true, now(), now())`)
	f.exec(`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('sa', 't1', now())`)
	token, secret, err := f.tokens.Create(context.Background(), "t1", Request{Name: "robot", Scopes: []string{"vms:read"}, Connections: principal.Connections{All: true}, RateLimit: 100}, "ann", "sa")
	if err != nil || token.ServiceAccount == nil || *token.ServiceAccount.Name != "Robot" {
		t.Fatalf("%+v, %v", token, err)
	}
	// Its account bounds even an ordinary read.
	f.want(f.call(secret, "GET", vms, ""), 403, `{"error":"Token creator no longer holds this right","scope":"vms:read"}`)
	f.grant("sa", "t1", "global", "", "vms:read")
	f.now = f.now.Add(time.Minute)
	a := f.call(secret, "GET", vms, "")
	f.want(a, 200, "{}")
	if a.caller != nil && (a.caller.CreatorID != "sa" || a.caller.ServiceAccountID != "sa") {
		t.Errorf("got %+v", a.caller)
	}
	f.want(f.call(secret, "GET", "/api/v1/public/health", ""), 200, "{}")
	f.exec(`UPDATE users SET enabled = false WHERE id = 'sa'`)
	f.want(f.call(secret, "GET", vms, ""), 401, invalidBody)
}

func TestRateLimit(t *testing.T) {
	f := setup(t)
	id, secret := f.token("default", "root", nil, "storage:read", "vms:power")
	f.exec(`UPDATE api_tokens SET rate_limit_per_min = 2, write_rate_limit_per_min = 1`)
	const power = "/api/v1/connections/c1/guests/qemu/n1/100/start"
	// A call the scopes refuse counts too.
	if a := f.call(secret, "GET", vms, ""); a.Code != 403 {
		t.Errorf("got %d", a.Code)
	}
	f.want(f.call(secret, "GET", "/api/v1/storage", ""), 200, "{}")
	a := f.call(secret, "GET", "/api/v1/storage", "")
	f.want(a, 429, `{"error":"Rate limit exceeded","retryAfter":45}`)
	for name, value := range map[string]string{"Retry-After": "45", "RateLimit-Limit": "2", "RateLimit-Remaining": "0", "RateLimit-Reset": "45"} {
		if got := a.Header().Get(name); got != value {
			t.Errorf("%s: %q, want %q", name, got, value)
		}
	}
	if e := f.events[len(f.events)-1]; e.TokenID != id || e.Details["status"] != 429 {
		t.Errorf("recorded %+v", e)
	}
	// Writes have their own count.
	f.want(f.call(secret, "POST", power, ""), 200, "{}")
	if a := f.call(secret, "POST", power, ""); a.Code != 429 || a.Header().Get("RateLimit-Limit") != "1" {
		t.Errorf("got %d %v", a.Code, a.Header())
	}
	f.now = f.now.Add(45 * time.Second)
	f.want(f.call(secret, "GET", "/api/v1/storage", ""), 200, "{}")
}

func TestLimiter(t *testing.T) {
	var l limiter
	start := time.Unix(1_700_000_040, 0) // a whole minute
	if u, ok := l.use("a", 1, start); !ok || u != (usage{1, 0, 60}) {
		t.Errorf("got %+v, %v", u, ok)
	}
	if u, ok := l.use("a", 1, start.Add(59*time.Second+time.Millisecond)); ok || u.reset != 1 {
		t.Errorf("got %+v, %v", u, ok)
	}
	if _, ok := l.use("b", 1, start); !ok {
		t.Error("one token uses up the limit of another")
	}
	if _, ok := l.use("a", 1, start.Add(time.Minute)); !ok || len(l.counted) != 1 {
		t.Errorf("the next minute starts with %v", l.counted)
	}
	// A late request must not bring back the last minute, and clear this one.
	if _, ok := l.use("a", 1, start.Add(59*time.Second)); ok {
		t.Error("counted in the old minute")
	}
	if _, ok := l.use("c", 0, start); ok {
		t.Error("a limit of zero lets a request through")
	}
}

func TestLastUse(t *testing.T) {
	f := setup(t)
	_, secret := f.token("default", "root", nil, "vms:read")
	used := func() (at time.Time) {
		t.Helper()
		var ip string
		f.want(f.call(secret, "GET", vms, ""), 200, "{}")
		if err := f.db.QueryRow(context.Background(), `SELECT last_used_at, last_used_ip FROM api_tokens`).Scan(&at, &ip); err != nil || ip != "192.0.2.7" {
			t.Fatal(ip, err)
		}
		return at
	}
	first := f.now
	if got := used(); !got.Equal(first) {
		t.Errorf("last use %v, want %v", got, first)
	}
	f.now = first.Add(time.Minute)
	if got := used(); !got.Equal(first) {
		t.Errorf("written again within a minute: %v", got)
	}
	f.now = first.Add(time.Minute + time.Millisecond)
	if got := used(); !got.Equal(f.now) {
		t.Errorf("last use %v, want %v", got, f.now)
	}
}

func TestMethods(t *testing.T) {
	h := Methods(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, tt := range []struct {
		method, path, auth string
		status             int
		allow, body        string
	}{
		{"OPTIONS", vms, "", 405, "GET, HEAD", `{"error":"Preflight not supported: API tokens are server to server","method":"OPTIONS"}`},
		{"OPTIONS", "/api/v1/favorites", "", 204, "", ""},
		{"POST", vms, "Bearer pxc_x", 405, "GET, HEAD", `{"error":"Method not allowed for this API token route","method":"POST"}`},
		{"POST", vms, "", 204, "", ""},
		{"POST", vms, "Bearer other", 204, "", ""},
		{"GET", vms, "Bearer pxc_x", 204, "", ""},
		{"HEAD", vms, "Bearer pxc_x", 204, "", ""},
		{"GET", "/api/v1/connections/c1/pools", "Bearer pxc_x", 204, "", ""},
		{"PATCH", "/api/v1/connections/c1/pools", "Bearer pxc_x", 405, "GET, POST, PUT, DELETE, HEAD", `{"error":"Method not allowed for this API token route","method":"PATCH"}`},
	} {
		w, r := httptest.NewRecorder(), httptest.NewRequest(tt.method, tt.path, nil)
		if tt.auth != "" {
			r.Header.Set("Authorization", tt.auth)
		}
		h.ServeHTTP(w, r)
		if w.Code != tt.status || w.Header().Get("Allow") != tt.allow || w.Body.String() != tt.body {
			t.Errorf("%s %s: %d %q %s", tt.method, tt.path, w.Code, w.Header().Get("Allow"), w.Body)
		}
		if want := tt.auth == "Bearer pxc_x"; Allowed(r) != want {
			t.Errorf("Allowed(%s %s) = %v", tt.method, tt.path, !want)
		}
	}
}

func TestGuardServesOnlyItsEntry(t *testing.T) {
	f := setup(t)
	_, secret := f.token("default", "root", nil, "vms:read", "storage:read")
	e, _ := find(vms, "GET")
	f.want(f.serve(e, secret, "GET", "/api/v1/storage", "", nil), 401, `{"error":"Not authenticated"}`)
	defer func() {
		if recover() == nil {
			t.Error("an unknown entry was accepted")
		}
	}()
	f.tokens.Guard("nope", nil, nil)
}

func TestConnectionLimits(t *testing.T) {
	f := setup(t)
	f.grant("ann", "t1", "global", "", scopeIDs(func(scope) bool { return true })...)
	every := scopeIDs(func(scope) bool { return true })
	_, limited := f.token("default", "root", []string{"c1", "gone"}, every...)
	_, empty := f.token("default", "root", []string{}, every...)
	_, all := f.token("default", "root", nil, every...)
	_, customer := f.token("t1", "ann", nil, every...)
	const (
		refused = `{"error":"Connection not in token scope","connection":%}`
		migrate = "/api/v1/connections/c1/guests/qemu/n1/100/remote-migrate"
		clone   = "/api/v1/connections/c1/guests/qemu/n1/100/clone"
		notes   = "/api/v1/guests/%/notes"
		jobs    = "/api/v1/guest-file-restore/jobs"
	)
	out := func(id string) string { return strings.Replace(refused, "%", id, 1) }
	for _, tt := range []struct {
		name, secret, method, path, body string
		status                           int
		want                             string
	}{
		{"in the path", limited, "POST", clone, "", 200, "{}"},
		{"another", limited, "POST", strings.Replace(clone, "c1", "c2", 1), "", 403, out(`"c2"`)},
		{"escaped once", limited, "POST", strings.Replace(clone, "c1", "%63%32", 1), "", 403, out(`"c2"`)},
		{"escaped twice", limited, "POST", strings.Replace(clone, "c1", "%2563", 1), "", 401, invalidBody},
		{"escaped twice in another segment", limited, "POST", strings.Replace(clone, "100", "1%2500", 1), "", 401, invalidBody},
		{"not UTF-8", limited, "POST", strings.Replace(clone, "n1", "%ff", 1), "", 401, invalidBody},
		{"a removed one", limited, "POST", strings.Replace(clone, "c1", "gone", 1), "", 403, out(`"gone"`)},
		{"an empty list", empty, "POST", clone, "", 403, out(`"c1"`)},
		{"no limit", all, "POST", strings.Replace(clone, "c1", "c3", 1), "", 200, "{}"},
		{"of another tenant", customer, "POST", strings.Replace(clone, "c1", "c2", 1), "", 403, out(`"c2"`)},

		{"in a key", limited, "GET", strings.Replace(notes, "%", "c1:qemu:n1:100", 1), "", 200, "{}"},
		{"in an escaped key", limited, "GET", strings.Replace(notes, "%", "c1%3Aqemu%3An1%3A100", 1), "", 200, "{}"},
		{"another in a key", limited, "GET", strings.Replace(notes, "%", "c2:qemu:n1:100", 1), "", 403, out(`"c2"`)},
		{"in a bad key", limited, "GET", strings.Replace(notes, "%", "c1:qemu:100", 1), "", 401, invalidBody},

		{"in the query", limited, "GET", jobs + "?connId=c1", "", 200, "{}"},
		{"twice in the query", limited, "GET", jobs + "?connId=c1&connId=c2", "", 403, out(`"c2"`)},
		{"missing in the query", limited, "GET", jobs + "?connId=", "", 403, out("null")},

		{"in the body", limited, "POST", "/api/v1/templates/deploy", `{"connectionId":"c1"}`, 200, "{}"},
		{"another in the body", limited, "POST", "/api/v1/templates/deploy", `{"connectionId":"c2"}`, 403, out(`"c2"`)},
		{"missing in the body", limited, "POST", "/api/v1/templates/deploy", `{}`, 403, out("null")},
		{"a list in the body", limited, "POST", "/api/v1/templates/deploy", `{"connectionId":["c1"]}`, 403, out("null")},
		{"not an object", limited, "POST", "/api/v1/templates/deploy", `[1]`, 403, out("null")},

		{"target", limited, "POST", migrate, `{"targetConnectionId":"c1"}`, 200, "{}"},
		{"other target", limited, "POST", migrate, `{"targetConnectionId":"c2"}`, 403, out(`"c2"`)},
		{"no target", limited, "POST", migrate, `{"targetConnectionId":null}`, 200, "{}"},
		{"empty target", limited, "POST", migrate, `{"targetConnectionId":""}`, 200, "{}"},
		{"not JSON", limited, "POST", migrate, `not json{`, 200, "{}"},
		{"cut short", limited, "POST", migrate, `{"targetConnectionId":"c2"`, 200, "{}"},
		{"no body", limited, "POST", migrate, ``, 200, "{}"},
		// What a Go handler would read must be what was checked.
		{"other spelling", limited, "POST", migrate, `{"TARGETconnectionid":"c2"}`, 403, out(`"c2"`)},
		{"twice", limited, "POST", migrate, `{"targetConnectionId":"c2","targetConnectionId":null}`, 403, out(`"c2"`)},
		{"with more after it", limited, "POST", migrate, `{"targetConnectionId":"c2"} x`, 403, out(`"c2"`)},
		// A number too large for a float must not hide the fields around it.
		{"beside a huge number", limited, "POST", migrate, `{"x":1e999,"targetConnectionId":"c2"}`, 403, out(`"c2"`)},

		{"everywhere, limited", limited, "GET", "/api/v1/k8s/clusters", "", 403, `{"error":"` + fleetOnly + `"}`},
		{"everywhere, empty", empty, "GET", "/api/v1/k8s/clusters", "", 403, `{"error":"` + fleetOnly + `"}`},
		{"everywhere, no limit", all, "GET", "/api/v1/k8s/clusters", "", 200, "{}"},
		{"nothing named", limited, "GET", vms, "", 200, "{}"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.T, f.events = t, nil
			a := f.call(tt.secret, tt.method, tt.path, tt.body)
			f.want(a, tt.status, tt.want)
			if a.caller != nil {
				if a.body != tt.body {
					t.Errorf("the handler read %q", a.body)
				}
				return
			}
			if a.Header().Get("ProxCenter-Version") != "1.2.3" || a.Header().Get("RateLimit-Limit") != "" {
				t.Errorf("headers %v", a.Header())
			}
			if len(f.events) != 1 || f.events[0].Details["entry"] == nil || f.events[0].TokenID == "" {
				t.Errorf("recorded %+v", f.events)
			}
			if tt.status == 401 && f.events[0].Details["reason"] != "invalid" {
				t.Errorf("recorded %+v", f.events[0].Details)
			}
		})
	}
	f.T = t
	f.err = errors.New("down")
	f.want(f.call(limited, "POST", clone, ""), 503, `{"error":"Unable to verify token scope"}`)
	f.want(f.call(limited, "GET", vms, ""), 200, "{}") // looks nothing up
	f.err = nil

	// Node checks no limit when the stored list is damaged.
	f.exec(`UPDATE api_tokens SET connection_ids = '{"c1": true}'`)
	f.want(f.call(limited, "POST", clone, ""), 403, out(`"c1"`))
	f.exec(`UPDATE api_tokens SET connection_ids = 'null'`)
	f.want(f.call(limited, "POST", clone, ""), 200, "{}")
}

func TestBodyTooLarge(t *testing.T) {
	f := setup(t)
	_, secret := f.token("default", "root", nil, "vms:migrate")
	w, r := httptest.NewRecorder(), httptest.NewRequest("POST", "/api/v1/connections/c1/guests/qemu/n1/100/remote-migrate", strings.NewReader(`{"targetConnectionId":"c2"}`))
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Body = http.MaxBytesReader(w, r.Body, 5)
	f.tokens.Guard("vm-remote-migrate", http.NotFoundHandler(), http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 413 {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
}

func TestVirtualDatacenters(t *testing.T) {
	f := setup(t)
	every := scopeIDs(func(scope) bool { return true })
	f.grant("ann", "vdc", "global", "", every...)
	f.grant("ann", "t1", "global", "", every...)
	_, vdc := f.token("vdc", "ann", nil, every...)
	_, msp := f.token("t1", "ann", nil, every...)
	const guest = "/api/v1/connections/c1/guests/qemu/n%2D1/100/config"

	f.want(f.call(vdc, "GET", "/api/v1/connections/c1/ha/groups", ""), 403, `{"error":"`+clusterObject+`"}`)
	f.want(f.call(msp, "GET", "/api/v1/connections/c1/ha/groups", ""), 200, "{}")
	f.want(f.call(msp, "PUT", guest, ""), 200, "{}")
	if len(f.guests) != 0 {
		t.Errorf("checked the guests of a tenant with its own clusters: %+v", f.guests)
	}

	for _, tt := range []struct {
		method, path, body string
		want               Guests
	}{
		{"PUT", guest, "", Guests{"vdc", "c1", "qemu", "n-1", []string{"100"}, false}},
		{"GET", guest, "", Guests{"vdc", "c1", "qemu", "n-1", []string{"100"}, true}},
		{"GET", "/api/v1/guests/c1:lxc:n2:205/notes", "", Guests{"vdc", "c1", "lxc", "n2", []string{"205"}, false}},
		{"POST", "/api/v1/connections/c1/nodes/n1/vzdump", `{"vmid":100}`, Guests{"vdc", "c1", "", "", []string{"100"}, false}},
		{"POST", "/api/v1/connections/c1/nodes/n1/vzdump", `{"vmid":1e2}`, Guests{"vdc", "c1", "", "", []string{"100"}, false}},
		{"POST", "/api/v1/connections/c1/nodes/n1/vzdump", `{"vmid":"100, 101"}`, Guests{"vdc", "c1", "", "", []string{"100", "101"}, false}},
	} {
		f.guests = nil
		f.want(f.call(vdc, tt.method, tt.path, tt.body), 200, "{}")
		if !reflect.DeepEqual(f.guests, []Guests{tt.want}) {
			t.Errorf("%s %s: %+v", tt.method, tt.path, f.guests)
		}
	}
	f.guests = nil
	for _, body := range []string{`{}`, `{"vmid":"100;rm"}`, `{"vmid":true}`, `{"vmid":[100]}`, `{"vmid":1.5}`, `{"vmid":1e999}`, `{"vmid":"100,"}`} {
		f.want(f.call(vdc, "POST", "/api/v1/connections/c1/nodes/n1/vzdump", body), 403, `{"error":"Guest outside your vDC scope"}`)
	}
	if len(f.guests) != 0 {
		t.Errorf("asked about %+v", f.guests)
	}

	f.guestsErr = &Refusal{Status: 404, Message: "Guest not found"}
	f.want(f.call(vdc, "PUT", guest, ""), 404, `{"error":"Guest not found"}`)
	f.guestsErr = errors.New("no answer")
	f.want(f.call(vdc, "PUT", guest, ""), 503, `{"error":"Unable to verify guest vDC scope"}`)
}

func TestCreator(t *testing.T) {
	f := setup(t)
	const power = "/api/v1/connections/c1/guests/qemu/n1/100/start"
	lost := func(what, name string) string {
		return `{"error":"Token creator no longer holds this right","` + what + `":"` + name + `"}`
	}
	later := func() { f.now = f.now.Add(time.Minute) }

	_, secret := f.token("t1", "ann", []string{"c1"}, "vms:power", "vms:read", "ipam:read", "nodes:read")
	f.want(f.call(secret, "POST", power, ""), 403, lost("scope", "vms:power"))
	f.want(f.call(secret, "GET", vms, ""), 200, "{}") // an ordinary read needs no check
	f.grant("ann", "t1", "connection", "c1", "vms:power")
	f.want(f.call(secret, "POST", power, ""), 403, lost("scope", "vms:power")) // remembered
	later()
	f.want(f.call(secret, "POST", power, ""), 200, "{}")
	f.exec(`DELETE FROM rbac_user_permissions`)
	f.want(f.call(secret, "POST", power, ""), 200, "{}")
	later()
	f.want(f.call(secret, "POST", power, ""), 403, lost("scope", "vms:power"))

	// A scope that opens the route does not shield one that shows more.
	f.want(f.call(secret, "GET", "/api/v1/connections/c1/nodes/n1/network", ""), 200, "{}")
	f.want(f.call(secret, "GET", "/api/v1/vdcs/v1/vnets", ""), 403, lost("scope", "ipam:read"))

	// All of the token's connections must be covered, and by whole grants.
	f.grant("ann", "t1", "node", "c1:n1", "vms:power")
	f.grant("ann", "t1", "connection", "c10", "vms:power")
	later()
	f.want(f.call(secret, "POST", power, ""), 403, lost("scope", "vms:power"))

	f.grant("ann", "t1", "global", "", "vms:power")
	later()
	f.want(f.call(secret, "POST", power, ""), 200, "{}")
	for name, sql := range map[string][2]string{
		"left the tenant": {`DELETE FROM user_tenants WHERE tenant_id = 't1'`, `INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('ann', 't1', now())`},
		"disabled":        {`UPDATE users SET enabled = false WHERE id = 'ann'`, `UPDATE users SET enabled = true`},
	} {
		f.exec(sql[0])
		later()
		f.want(f.call(secret, "POST", power, ""), 403, lost("scope", "vms:power"))
		f.exec(sql[1])
		if t.Failed() {
			t.Fatal(name)
		}
	}

	// Permissions the handler checks on top, when the token has them.
	_, restore := f.token("t1", "ann", nil, "backups:restore", "vms:delete")
	_, plain := f.token("t1", "ann", nil, "backups:restore")
	f.grant("ann", "t1", "global", "", "backups:restore")
	const path = "/api/v1/connections/c1/nodes/n1/restore"
	f.want(f.call(restore, "POST", path, "{}"), 403, lost("permission", "vm.delete"))
	f.want(f.call(plain, "POST", path, "{}"), 200, "{}")

	// A super admin passes without being a member.
	_, super := f.token("t1", "root", nil, "vms:power")
	f.want(f.call(super, "POST", power, ""), 200, "{}")
	later()
	f.exec(`DELETE FROM users WHERE id = 'root'`)
	f.want(f.call(super, "POST", power, ""), 403, lost("scope", "vms:power"))
}

func TestWritesAreRecorded(t *testing.T) {
	f := setup(t)
	id, secret := f.token("default", "root", nil, "vms:power")
	const path = "/api/v1/connections/c1/guests/qemu/n1/100/start"
	e, _ := find(path, "POST")
	for _, tt := range []struct {
		name, kind string
		status     int
		body       string
		upid       any
		upids      []string
	}{
		{"task", "application/json", 200, `{"data":"UPID:n1:1"}`, "UPID:n1:1", nil},
		{"task inside", "application/json", 202, `{"data":{"upid":"UPID:n1:2"}}`, "UPID:n1:2", nil},
		{"not a task", "application/json", 200, `{"data":{"upid":"other"}}`, nil, nil},
		{"tasks", "application/json", 200, `{"data":{"tasks":[{"upid":"UPID:a"},{"upid":"x"},{},7,{"upid":"UPID:b"}]}}`, nil, []string{"UPID:a", "UPID:b"}},
		{"failure", "application/json", 409, `{"error":"no"}`, nil, nil},
		{"text", "text/plain", 200, `{"data":"UPID:n1:1"}`, nil, nil},
		{"empty", "", 204, ``, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.T, f.events = t, nil
			a := f.serve(e, secret, "POST", path, "", func(w http.ResponseWriter) {
				if tt.kind != "" {
					w.Header().Set("Content-Type", tt.kind)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
				if len(f.events) != 0 {
					t.Error("recorded before the handler was done")
				}
			})
			if a.Code != tt.status || a.Body.String() != tt.body || a.Header().Get("RateLimit-Limit") != "1000" {
				t.Errorf("got %d %s %v", a.Code, a.Body, a.Header())
			}
			details := map[string]any{"entry": "vm-power", "method": "POST", "path": path, "httpStatus": tt.status, "upid": tt.upid}
			if tt.upids != nil {
				details["upids"] = tt.upids
			}
			want := []Event{{Action: "apitoken.write", Tenant: "default", TokenID: id, ResourceType: "api_token", ResourceID: id, Failed: tt.status > 299, Details: details}}
			if !reflect.DeepEqual(f.events, want) {
				t.Errorf("recorded %+v\nwant     %+v", f.events, want)
			}
		})
	}
	f.T, f.events = t, nil
	func() {
		defer func() { _ = recover() }()
		f.serve(e, secret, "POST", path, "", func(http.ResponseWriter) { panic("broken") })
	}()
	if len(f.events) != 1 || f.events[0].Details["httpStatus"] != 500 {
		t.Errorf("a panic recorded %+v", f.events)
	}
	f.journalErr = errors.New("down")
	f.want(f.call(secret, "POST", path, ""), 200, "{}")
}

func TestCheck(t *testing.T) {
	w := &world{connections: map[string][]string{"t1": {"c1", "pbs1"}}}
	tokens := &Tokens{Config: Config{Tenants: w, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	token := func(tenant string, connections ...string) principal.Principal {
		return principal.Principal{Kind: principal.Token, Tenant: tenant, Permissions: []string{"vm.view"},
			Connections: principal.Connections{All: connections == nil, IDs: connections}}
	}
	vm := authz.VM("c1", "n1", "qemu", "100")
	for _, tt := range []struct {
		name       string
		p          principal.Principal
		permission string
		r          authz.Resource
		status     int
	}{
		{"no limit", token("default"), "vm.view", vm, 0},
		{"no permission", token("default"), "vm.start", vm, 403},
		{"a session", principal.Principal{Kind: principal.Session, Permissions: []string{"vm.view"}, Connections: principal.Connections{All: true}}, "vm.view", vm, 403},
		{"limited, inside", token("default", "c1"), "vm.view", vm, 0},
		{"limited, outside", token("default", "c2"), "vm.view", vm, 403},
		{"limited, no resource", token("default", "c1"), "vm.view", authz.Resource{}, 403},
		{"limited, damaged id", token("default", ""), "vm.view", authz.Resource{Kind: authz.KindVM, ID: ":n1:qemu:100"}, 403},
		{"a raw id is not cut", token("default", "c1"), "vm.view", authz.Connection("c1:n1"), 403},
		{"pbs", token("t1"), "vm.view", authz.Resource{Kind: authz.KindPBS, ID: "pbs1"}, 0},
		{"of the tenant", token("t1"), "vm.view", vm, 0},
		{"of another tenant", token("t1"), "vm.view", authz.Node("c2", "n1"), 403},
		{"listed, of another tenant", token("t1", "c2"), "vm.view", authz.Node("c2", "n1"), 403},
		{"a cluster of the tenant", token("t1"), "vm.view", authz.Resource{Kind: authz.KindK8sCluster, ID: "k1"}, 0},
	} {
		err := tokens.Check(context.Background(), tt.p, tt.permission, tt.r)
		refused, _ := errors.AsType[*Refusal](err)
		if (err == nil) != (tt.status == 0) || refused != nil && (refused.Status != tt.status || refused.Message != "Permission denied: "+tt.permission) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
	w.err = errors.New("down")
	if refused, _ := errors.AsType[*Refusal](tokens.Check(context.Background(), token("t1"), "vm.view", vm)); refused == nil || refused.Status != 503 {
		t.Errorf("a failed lookup: %+v", refused)
	}
	if _, err := tokens.Visible(context.Background(), token("t1")); err == nil {
		t.Error("a failed lookup shows connections")
	}
	w.err = nil

	items := [][]string{{"c1"}, {"c2"}, {"c1", "pbs1"}, {"c1", "c2"}, {""}, {}}
	same := func(v []string) []string { return v }
	got, err := Filter(context.Background(), tokens, token("t1"), items, same)
	if err != nil || !reflect.DeepEqual(got, [][]string{{"c1"}, {"c1", "pbs1"}, {}}) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := Filter(context.Background(), tokens, principal.Principal{Kind: principal.Session}, items, same); err != nil || len(got) != len(items) {
		t.Errorf("a session got %v, %v", got, err)
	}
	if got, _ := Filter(context.Background(), tokens, principal.Principal{}, items, same); len(got) != 0 && !reflect.DeepEqual(got, [][]string{{}}) {
		t.Errorf("nobody got %v", got)
	}
}

func TestParseRequest(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	tokens := &Tokens{now: func() time.Time { return now }}
	text, day := "why", now.AddDate(0, 0, 1)
	half := now.Add(12 * time.Hour)
	all := principal.Connections{All: true}
	for _, tt := range []struct {
		body, refused string
		want          Request
	}{
		{body: `{"name":" a ","scopes":["vms:read"]}`, want: Request{Name: "a", Scopes: []string{"vms:read"}, Connections: all, RateLimit: 600, WriteRateLimit: 60}},
		{body: `{"name":"a","description":"why","scopes":["vms:read"],"connectionIds":["c1"],"expiresInDays":1,"rateLimitPerMin":5.9,"writeRateLimitPerMin":"7"}`,
			want: Request{Name: "a", Description: &text, Scopes: []string{"vms:read"}, Connections: principal.Connections{IDs: []string{"c1"}}, Expires: &day, RateLimit: 5, WriteRateLimit: 7}},
		{body: `{"name":"a","scopes":["vms:read"],"connectionIds":[],"expiresInDays":"0.5","rateLimitPerMin":0,"writeRateLimitPerMin":-1}`,
			want: Request{Name: "a", Scopes: []string{"vms:read"}, Connections: principal.Connections{IDs: []string{}}, Expires: &half, RateLimit: 600, WriteRateLimit: 60}},
		{body: `{"name":"a","scopes":["users:write"],"connectionIds":null,"expiresInDays":null,"rateLimitPerMin":null,"writeRateLimitPerMin":"x"}`,
			want: Request{Name: "a", Scopes: []string{"users:write"}, Connections: all, RateLimit: 600, WriteRateLimit: 60}},
		{body: `null`, refused: "name is required"},
		{body: `[]`, refused: "name is required"},
		{body: `{"name":"  ","scopes":["vms:read"]}`, refused: "name is required"},
		{body: `{"name":7,"scopes":["vms:read"]}`, refused: "name is required"},
		{body: `{"name":"a"}`, refused: "scopes must be a non-empty array of known scope ids"},
		{body: `{"name":"a","scopes":[]}`, refused: "scopes must be a non-empty array of known scope ids"},
		{body: `{"name":"a","scopes":["vms:read","nope"]}`, refused: "scopes must be a non-empty array of known scope ids"},
		{body: `{"name":"a","scopes":["vms:read",1]}`, refused: "scopes must be a non-empty array of known scope ids"},
		{body: `{"name":"a","scopes":["vms:read"],"connectionIds":"c1"}`, refused: "connectionIds must be null or an array of connection ids"},
		{body: `{"name":"a","scopes":["vms:read"],"connectionIds":[""]}`, refused: "connectionIds must be null or an array of connection ids"},
		{body: `{"name":"a","scopes":["vms:read","k8s:read"],"connectionIds":["c1"]}`, refused: "k8s:read reaches every connection: it needs a token not restricted to connections"},
		{body: `{"name":"a","scopes":["vms:read"],"expiresInDays":0}`, refused: "expiresInDays must be a positive number"},
		{body: `{"name":"a","scopes":["vms:read"],"expiresInDays":"soon"}`, refused: "expiresInDays must be a positive number"},
		{body: `{"name":"a","scopes":["vms:read"],"expiresInDays":1e300}`, refused: "expiresInDays must be a positive number"},
		{body: `{"name":"a","scopes":["vms:read"],"expiresInDays":50000000}`, refused: "expiresInDays must be a positive number"},
		{body: `{"name":"a","scopes":["vms:read"],"rateLimitPerMin":1e10}`, refused: "rateLimitPerMin is too large"},
	} {
		var body any
		if err := json.Unmarshal([]byte(tt.body), &body); err != nil {
			t.Fatal(err)
		}
		got, refused := tokens.ParseRequest(body)
		if tt.refused != "" {
			if refused == nil || refused.Status != 400 || refused.Message != tt.refused {
				t.Errorf("%s: %+v", tt.body, refused)
			}
		} else if refused != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s:\ngot  %+v (%v)\nwant %+v", tt.body, got, refused, tt.want)
		}
	}
	_, refused := tokens.ParseRequest(map[string]any{"name": "a", "scopes": []any{"k8s:read"}, "connectionIds": []any{"c1"}})
	w := httptest.NewRecorder()
	refused.Write(w)
	if want := `{"error":"k8s:read reaches every connection: it needs a token not restricted to connections","scope":"k8s:read"}`; w.Body.String() != want {
		t.Errorf("got %s", w.Body)
	}
}

func TestMintable(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.exec(`INSERT INTO "Connection" (id, tenant_id, name, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 't1', 'one', 'https://one.test', 'x', now()), ('c2', 'off', 'two', 'https://two.test', 'x', now())`)
	some := func(ids ...string) principal.Connections { return principal.Connections{IDs: ids} }
	all := principal.Connections{All: true}
	for _, tt := range []struct {
		tenant      string
		scope       string
		connections principal.Connections
		refused     string
	}{
		{"t1", "vms:read", all, ""}, {"t1", "vms:read", some(), ""}, {"t1", "vms:read", some("c1", "c1"), ""},
		{"t1", "vms:read", some("c1", "c2"), "connectionIds must belong to the target tenant"},
		{"t1", "vms:read", some("gone"), "connectionIds must belong to the target tenant"},
		{"t1", "vdcs:evpn", all, "vdcs:evpn only works on a provider token"},
		{"default", "vdcs:evpn", all, ""},
	} {
		refused, err := f.tokens.Mintable(ctx, tt.tenant, Request{Scopes: []string{tt.scope}, Connections: tt.connections})
		got := ""
		if refused != nil {
			got = refused.Message
		}
		if err != nil || got != tt.refused {
			t.Errorf("%+v: %q, %v", tt, got, err)
		}
	}

	for tenant, open := range map[string]bool{"default": true, "t1": false, "nope": false} {
		if refused, err := f.tokens.SelfService(ctx, tenant); err != nil || (refused == nil) != open || refused != nil && refused.Status != 403 {
			t.Errorf("%s manages its tokens: %v, %v", tenant, refused, err)
		}
	}
	f.exec(`UPDATE tenants SET api_self_service = true WHERE id = 't1'`)
	if refused, err := f.tokens.SelfService(ctx, "t1"); err != nil || refused != nil {
		t.Errorf("got %v, %v", refused, err)
	}

	f.grant("ann", "t1", "connection", "c1", "vms:write", "users:read")
	ask := []string{"vms:read", "vms:write", "vms:delete", "users:read"}
	for _, tt := range []struct {
		user        string
		connections principal.Connections
		want        []string
	}{
		{"ann", some("c1"), []string{"vms:delete", "users:read"}}, // a connection never gives an administration right
		{"ann", some("c1", "c2"), []string{"vms:write", "vms:delete", "users:read"}},
		{"ann", some(), []string{"vms:write", "vms:delete", "users:read"}},
		{"ann", all, []string{"vms:write", "vms:delete", "users:read"}},
		{"root", all, nil},
		{"", all, []string{"vms:write", "vms:delete", "users:read"}},
	} {
		if got, err := f.tokens.Ungrantable(ctx, tt.user, "t1", ask, tt.connections); err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s over %+v cannot grant %v, %v", tt.user, tt.connections, got, err)
		}
	}
	if got, err := f.tokens.NotHeld(ctx, "bob", "t1", []string{"vms:read", "nope"}, all); err != nil || len(got) != 2 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestLifeOfAToken(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	expires := f.now.Add(24 * time.Hour)
	req := Request{Name: "ci", Scopes: []string{"vms:read"}, Connections: principal.Connections{IDs: []string{"c1"}}, Expires: &expires, RateLimit: 5, WriteRateLimit: 6}
	token, secret, err := f.tokens.Create(ctx, "t1", req, "ann", "")
	if err != nil {
		t.Fatal(err)
	}
	shown, _ := json.Marshal(token)
	stamp := func(at time.Time) string { return at.Format(`"2006-01-02T15:04:05.000Z"`) }
	want := `{"id":"` + token.ID + `","tenantId":"t1","tenant":{"name":"T1"},"name":"ci","description":null,"tokenPrefix":"` + secret[:12] +
		`","scopes":["vms:read"],"connectionIds":["c1"],"expiresAt":` + stamp(expires) + `,"revokedAt":null,"lastUsedAt":null,"lastUsedIp":null,"rateLimitPerMin":5,"writeRateLimitPerMin":6,` +
		`"createdByUserId":"ann","createdByEmail":"ann@example.test","serviceAccountId":null,"serviceAccount":null,"createdAt":` + stamp(f.now) + `}`
	if string(shown) != want || len(token.ID) != 21 {
		t.Errorf("got  %s\nwant %s", shown, want)
	}
	if e := f.events[0]; e.Action != "apitoken.create" || e.ResourceID != token.ID || e.ResourceName != "ci" || e.Details["tenantId"] != "t1" {
		t.Errorf("recorded %+v", e)
	}
	if b, _ := json.Marshal(f.events); strings.Contains(string(b), secret) {
		t.Error("the secret is in the audit log")
	}
	var hash string
	if err := f.db.QueryRow(ctx, `SELECT token_hash FROM api_tokens`).Scan(&hash); err != nil || strings.Contains(hash, secret) {
		t.Error(err)
	}

	rotated, next, err := f.tokens.Rotate(ctx, token.ID, "bob")
	if err != nil || next == secret || rotated.ID != token.ID || *rotated.CreatedByEmail != "bob@example.test" || rotated.RateLimit != 5 {
		t.Fatalf("%+v, %v", rotated, err)
	}
	if e := f.events[1]; e.Action != "apitoken.rotate" || !maps.Equal(e.Details, map[string]any{"previousPrefix": secret[:12], "tokenPrefix": next[:12]}) {
		t.Errorf("recorded %+v", e)
	}
	f.want(f.call(secret, "GET", vms, ""), 401, invalidBody)
	f.want(f.call(next, "GET", vms, ""), 200, "{}")

	// No record, no change.
	f.journalErr = errors.New("down")
	if _, _, err := f.tokens.Create(ctx, "t1", req, "ann", ""); err == nil {
		t.Error("created without a record")
	}
	if _, _, err := f.tokens.Rotate(ctx, token.ID, "ann"); err == nil {
		t.Error("rotated without a record")
	}
	if err := f.tokens.Delete(ctx, token.ID); err == nil {
		t.Error("deleted without a record")
	}
	f.journalErr = nil
	f.want(f.call(next, "GET", vms, ""), 200, "{}")
	if all, err := f.tokens.List(ctx, ""); err != nil || len(all) != 1 {
		t.Errorf("%+v, %v", all, err)
	}
	if other, err := f.tokens.List(ctx, "default"); err != nil || len(other) != 0 {
		t.Errorf("%+v, %v", other, err)
	}

	f.events = nil
	if err := f.tokens.Delete(ctx, token.ID); err != nil {
		t.Fatal(err)
	}
	if e := f.events[0]; e.Action != "apitoken.delete" || e.ResourceName != "ci" || e.Details["tokenPrefix"] != next[:12] {
		t.Errorf("recorded %+v", e)
	}
	f.want(f.call(next, "GET", vms, ""), 401, invalidBody)
	_, _, rotateErr := f.tokens.Rotate(ctx, token.ID, "ann")
	_, getErr := f.tokens.Get(ctx, token.ID)
	for _, err := range []error{rotateErr, getErr, f.tokens.Delete(ctx, token.ID)} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("a token that is gone: %v", err)
		}
	}
}

func TestMadeBy(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.exec(`INSERT INTO users (id, email, service_account, created_at, updated_at) VALUES ('sa', 'sa@service.test', true, now(), now())`)
	one, _ := f.token("t1", "ann", nil, "vms:read")
	f.now = f.now.Add(time.Second)
	two, _ := f.token("default", "ann", nil, "vms:read")
	bobs, _ := f.token("t1", "bob", nil, "vms:read")
	for _, set := range []string{`revoked_at = now()`, `expires_at = '2020-01-01'`, `service_account_id = 'sa'`} {
		id, _ := f.token("t1", "ann", nil, "vms:read")
		f.exec(`UPDATE api_tokens SET `+set+` WHERE id = $1`, id)
	}
	ids := func(tokens []Token, err error) []string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, token := range tokens {
			out = append(out, token.ID)
		}
		return out
	}
	if got := ids(f.tokens.ListMadeBy(ctx, "ann", "")); !slices.Equal(got, []string{two, one}) {
		t.Errorf("got %v", got)
	}
	if got := ids(f.tokens.ListMadeBy(ctx, "ann", "t1")); !slices.Equal(got, []string{one}) {
		t.Errorf("got %v", got)
	}
	removed, err := deleteMadeBy(f, "ann", "t1")
	if err != nil || len(removed) != 1 || removed[0].ID != one || removed[0].Name != "test" || len(removed[0].Prefix) != 12 {
		t.Errorf("%+v, %v", removed, err)
	}
	if removed, err := deleteMadeBy(f, "ann", ""); err != nil || len(removed) != 1 || removed[0].ID != two {
		t.Errorf("%+v, %v", removed, err)
	}
	if left := ids(f.tokens.List(ctx, "")); len(left) != 4 || !slices.Contains(left, bobs) {
		t.Errorf("left %v", left)
	}
}

func FuzzMembers(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `{"a":{"a":2},"A":[3]}`, `{"a":1,"a":null}`, `{"a":1} x`, `{"b":1e999,"a":1}`, `[`, ``, `{"a"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var used struct {
			Name any `json:"a"`
		}
		if json.NewDecoder(strings.NewReader(s)).Decode(&used) != nil || used.Name == nil {
			return
		}
		// Whatever a handler reads, the check has seen.
		for name, values := range members([]byte(s)) {
			if strings.EqualFold(name, "a") && slices.ContainsFunc(values, func(v any) bool { return v != nil }) {
				return
			}
		}
		t.Errorf("a handler reads %v from %q unseen", used.Name, s)
	})
}

func deleteMadeBy(f *fixture, user, tenant string) (removed []Removed, err error) {
	err = pgx.BeginFunc(context.Background(), f.tokens.DB, func(tx pgx.Tx) error {
		removed, err = f.tokens.DeleteMadeBy(context.Background(), tx, user, tenant)
		return err
	})
	return removed, err
}
