package tenantdns

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

type object = map[string]any

// stage is a provider with a DNS server, and two tenants. v1 and v3 belong to
// acme, v2 to beta. ann, olga and vic have the roles of a tenant in acme, bob is
// the administrator of beta, and root is the provider.
type stage struct {
	*testing.T
	*api.Kit
	dns   *dnstest.Server
	world *dnstest.World
	env   map[string]string
}

func newStage(t *testing.T) *stage {
	t.Helper()
	k := apitest.New(t)
	s := &stage{t, k, dnstest.New(t), dnstest.NewWorld(t), map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_URL": "https://panel.provider.com", "APP_URL": "https://panel.provider.com"}}
	k.Getenv = func(name string) string { return s.env[name] }
	Register(k)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	apitest.Connect(t, k, "c1", "https://127.0.0.1:1", "x")
	apitest.Connect(t, k, "c2", "https://127.0.0.1:1", "x")
	s.exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop'), ('v2', 'beta', 'c1', 'Two', 'two', 'vdc-beta-two'), ('v3', 'acme', 'c2', 'Lab', 'lab', 'vdc-acme-lab')`)
	s.user("ann", "acme", "role_tenant_admin", "global", "")
	s.user("olga", "acme", "role_tenant_operator", "global", "")
	s.user("vic", "acme", "role_tenant_viewer", "global", "")
	s.user("bob", "beta", "role_tenant_admin", "global", "")
	return s
}

func (s *stage) exec(statements ...string) { s.Helper(); apitest.Exec(s.T, s.Kit, statements...) }

// user makes somebody with one role, on everything of a tenant or on one part.
func (s *stage) user(id, tenant, role, scope, target string) {
	s.Helper()
	s.exec(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('`+id+`', '`+id+`@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+id+`', '`+tenant+`', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('`+id+`', '`+id+`', '`+role+`', '`+scope+`', nullif('`+target+`', ''), '`+tenant+`', now())`)
}

// role makes a role with some permissions.
func (s *stage) role(id string, permissions ...string) {
	s.Helper()
	s.exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('` + id + `', '` + id + `', false, now(), now())`)
	for _, p := range permissions {
		s.exec(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('` + id + `', '` + p + `')`)
	}
}

type reply struct {
	*httptest.ResponseRecorder
	body object
}

func (r reply) text(key string) string { s, _ := r.body[key].(string); return s }

// ask sends a request as a user. body is text, or something to encode.
func (s *stage) ask(user, method, path string, body any, headers ...string) reply {
	s.Helper()
	text, ok := body.(string)
	if !ok && body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			s.Fatal(err)
		}
		text = string(raw)
	}
	w := apitest.Ask(s.T, s.Kit, user, method, "/api/v1"+path, text, headers...)
	r := reply{w, nil}
	_ = json.Unmarshal(w.Body.Bytes(), &r.body)
	if strings.Contains(w.Body.String(), s.dns.Key) {
		s.Errorf("%s %s shows the key: %s", method, path, w.Body)
	}
	return r
}

// want is ask for an answer that must have a status.
func (s *stage) want(status int, user, method, path string, body any, headers ...string) reply {
	s.Helper()
	r := s.ask(user, method, path, body, headers...)
	if r.Code != status {
		s.Fatalf("%s %s %s: %d %s, want %d", user, method, path, r.Code, r.Body, status)
	}
	return r
}

// settings are those of a server that works.
func (s *stage) settings() object {
	return object{"name": "Main", "apiUrl": s.dns.URL, "apiKey": s.dns.Key, "nameServers": []string{"ns1.provider.com", "ns2.provider.com"},
		"soa": object{"contact": "hostmaster@provider.com"}, "parents": []string{"cust.net"}}
}

// server makes one with these settings, and lets v1, v2 and v3 use it.
func (s *stage) server(change object) string {
	s.Helper()
	body := s.settings()
	for key, v := range change {
		body[key] = v
	}
	id := s.want(201, "root", "POST", "/admin/dns-servers", body).text("id")
	for vdc, most := range map[string]int{"v1": 5, "v2": 5, "v3": 5} {
		s.grant(id, vdc, most)
	}
	return id
}

func (s *stage) grant(server, vdc string, most int) {
	s.Helper()
	s.want(200, "root", "PUT", "/admin/dns-servers/"+server+"/grants/"+vdc, object{"most": most, "parents": []string{"cust.net"}})
}

func one[T any](s *stage, sql string, args ...any) T {
	s.Helper()
	var v T
	if err := s.DB.QueryRow(s.Context(), sql, args...).Scan(&v); err != nil {
		s.Fatalf("%s: %v", sql, err)
	}
	return v
}

// later moves everything that was written into the past.
func (s *stage) later(d time.Duration) {
	s.Helper()
	by := `interval '` + d.String() + `'`
	s.exec(`UPDATE dns_zones SET looked_at = looked_at - `+by+`, sent_at = sent_at - `+by+`, until = until - `+by+`, created_at = created_at - `+by,
		`UPDATE dns_freed SET until = until - `+by, `UPDATE dns_servers SET looked_at = looked_at - `+by)
}
