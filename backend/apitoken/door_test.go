package apitoken

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// TestIdentify checks a token without a route.
func TestIdentify(t *testing.T) {
	f := setup(t)
	id, secret := f.token("t1", "ann", []string{"c1"}, "vms:read", "vms:power")
	f.exec(`UPDATE api_tokens SET rate_limit_per_min = 2, write_rate_limit_per_min = 1`)
	ask := func(header string) (principal.Principal, *httptest.ResponseRecorder) {
		t.Helper()
		r, w := httptest.NewRequest("POST", "/mcp", nil), httptest.NewRecorder()
		r.AddCookie(&http.Cookie{Name: "next-auth.session-token", Value: "x"})
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		p, err := f.tokens.Identify(r, "mcp")
		var refused *Refusal
		if errors.As(err, &refused) {
			refused.Write(w)
		} else if err != nil {
			t.Fatal(err)
		}
		return p, w
	}
	want := func(header string, status int, body string) *httptest.ResponseRecorder {
		t.Helper()
		p, w := ask(header)
		if w.Code != status || w.Body.String() != body || (status == 200) != (p.Kind == principal.Token) {
			t.Errorf("got %d %s, caller %+v\nwant %d %s", w.Code, w.Body, p, status, body)
		}
		return w
	}
	p, _ := ask("Bearer " + secret)
	if whole := (principal.Principal{Kind: principal.Token, Tenant: "t1", TokenID: id, CreatorID: "ann", Scopes: []string{"vms:read", "vms:power"},
		Permissions: []string{"connection.view", "vm.restart", "vm.start", "vm.stop", "vm.suspend", "vm.view"}, Connections: principal.Connections{IDs: []string{"c1"}}}); !reflect.DeepEqual(p, whole) {
		t.Errorf("got  %+v\nwant %+v", p, whole)
	}
	var used bool
	if err := f.db.QueryRow(t.Context(), `SELECT last_used_ip = '192.0.2.7' FROM api_tokens`).Scan(&used); err != nil || !used {
		t.Errorf("the last use: %v, %v", used, err)
	}

	// It has a count of its own, with the limit for reading.
	want("Bearer "+secret, 200, "")
	w := want("Bearer "+secret, 429, `{"error":"Rate limit exceeded","retryAfter":45}`)
	if w.Header().Get("Retry-After") != "45" || len(f.events) != 1 || f.events[0].TokenID != id || f.events[0].Tenant != "t1" || f.events[0].Details["status"] != 429 {
		t.Errorf("headers %v, recorded %+v", w.Header(), f.events)
	}
	f.want(f.call(secret, "GET", vms, ""), 200, "{}")
	f.want(f.call(secret, "GET", vms, ""), 200, "{}")
	if a := f.call(secret, "GET", vms, ""); a.Code != 429 {
		t.Errorf("the count of the API: %d", a.Code)
	}
	f.now = f.now.Add(time.Minute)

	// Who sends no token of ours is nobody, and leaves no row.
	f.events = nil
	for _, header := range []string{"", "Bearer other", "Basic cHhjXzp4", secret} {
		if w := want(header, 401, `{"error":"Not authenticated"}`); w.Header().Get("WWW-Authenticate") != `Bearer realm="proxcenter"` {
			t.Errorf("headers %v", w.Header())
		}
	}
	if len(f.events) != 0 {
		t.Errorf("recorded %+v", f.events)
	}
	want("Bearer "+secret+"x", 401, invalidBody)
	if len(f.events) != 1 || f.events[0].Action != "apitoken.denied" || f.events[0].Details["tokenPrefix"] != secret[:12] {
		t.Errorf("recorded %+v", f.events)
	}
	f.exec(`UPDATE api_tokens SET revoked_at = now()`)
	want("Bearer "+secret, 401, invalidBody)
	f.exec(`UPDATE api_tokens SET revoked_at = NULL`)
	f.exec(`UPDATE tenants SET enabled = false WHERE id = 't1'`)
	want("Bearer "+secret, 403, `{"error":"API token tenant is disabled or missing"}`)

	f.db.Close()
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	if _, err := f.tokens.Identify(r, "mcp"); err == nil || errors.As(err, new(*Refusal)) {
		t.Errorf("a database that is away: %v", err)
	}
}

// TestOpens goes through the reasons why a token cannot use an entry.
func TestOpens(t *testing.T) {
	f := setup(t)
	ids := []string{"vms-list", "vm-power", "vm-config-update", "k8s-clusters-list", "fw-cluster-get", "public-health", "tenants-list"}
	opens := func(id string) []string {
		t.Helper()
		token, err := f.tokens.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		found, err := f.tokens.Opens(t.Context(), token.Principal(), ids)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, id := range ids {
			if found[id] {
				out = append(out, id)
			}
		}
		return out
	}
	every := []string{"vms:read", "vms:power", "nodes:read", "k8s:read", "tenants:read"}
	for name, tt := range map[string]struct {
		tenant, user string
		connections  []string
		scopes       []string
		want         []string
	}{
		"everything":                    {"default", "root", nil, every, []string{"vms-list", "vm-power", "k8s-clusters-list", "fw-cluster-get", "public-health", "tenants-list"}},
		"another scope":                 {"default", "root", nil, []string{"alerts:read"}, []string{"public-health"}},
		"some connections":              {"default", "root", []string{"c1"}, []string{"vms:read", "nodes:read", "k8s:read"}, []string{"vms-list", "fw-cluster-get", "public-health"}},
		"a virtual datacenter":          {"vdc", "root", nil, []string{"vms:read", "nodes:read"}, []string{"vms-list", "public-health"}},
		"a maker who has lost it":       {"t1", "ann", nil, []string{"vms:read", "vms:power", "k8s:read"}, []string{"vms-list", "public-health"}},
		"a maker without another right": {"t1", "bob", nil, []string{"vms:write", "vms:nic"}, []string{"public-health"}},
	} {
		if name == "a maker without another right" {
			f.exec(`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('bob', 't1', now())`)
			f.grant("bob", "t1", "global", "", "vms:write")
		}
		id, _ := f.token(tt.tenant, tt.user, tt.connections, tt.scopes...)
		if got := opens(id); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
	// The same maker with a token that never had the other right goes on to the
	// route, which refuses what needs it.
	id, _ := f.token("t1", "bob", nil, "vms:write")
	if got := opens(id); !slices.Equal(got, []string{"vm-config-update", "public-health"}) {
		t.Errorf("without the other right: %v", got)
	}
	if len(f.events) != 0 {
		t.Errorf("recorded %+v", f.events)
	}
	f.world.err = errors.New("away")
	if _, err := f.tokens.Opens(t.Context(), principal.Principal{Kind: principal.Token, Tenant: "vdc", Scopes: []string{"nodes:read"}}, ids); err == nil {
		t.Error("a tenant that cannot be looked up counts as one")
	}
}

func TestEntryIsKnown(t *testing.T) {
	e, ok := EntryOf("vm-delete")
	if !ok || e.Method != "DELETE" || e.Path != "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}" || !slices.Equal(e.Scopes, []string{"vms:delete"}) {
		t.Errorf("got %+v, %v", e, ok)
	}
	if _, ok := EntryOf("nothing"); ok {
		t.Error("an entry that is not there")
	}
	for id, want := range map[string]GuestParts{
		"vm-delete": {Connection: "id", Type: "type", Node: "node", Number: "vmid"}, "vm-notes-get": {Key: "vmid"},
		"fw-vm-get": {Connection: "connectionId", Type: "vmType", Node: "node", Number: "vmid"}, "vm-backup-now": {Connection: "id", Node: "node", Number: "vmid"}, "vms-list": {},
	} {
		if e, _ := EntryOf(id); e.Guest != want {
			t.Errorf("%s takes its guest in %+v", id, e.Guest)
		}
	}
	n := 0
	for range AllEntries() {
		n++
	}
	if n != len(allowlist)+len(ownEntries) {
		t.Errorf("%d entries", n)
	}
}
