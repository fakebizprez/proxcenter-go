package publicips

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// An address costs from the moment it is taken until it is given back, on a guest or not.
// While it rests nobody pays for it.
func TestCount(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	count := func() (out []string) {
		t.Helper()
		all, err := readings(s.Kit)(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if r.Item == "" || r.Quantity != 1 || r.Since.IsZero() {
				t.Errorf("a reading says too little: %+v", r)
			}
			out = append(out, r.VDC+" "+r.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := count(); len(got) != 0 {
		t.Errorf("without an address %q count", got)
	}
	onGuest, idle, balancer, back := s.take(pool, "203.0.113.10"), s.take(pool, "203.0.113.11"), s.take(pool, "203.0.113.12"), s.take(pool, "203.0.113.13")
	s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": pool, "address": "203.0.113.14"})
	s.on(onGuest, 100, "public")
	s.exec(`UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b' WHERE id = '` + balancer + `'`)
	s.want(200, "ann", "DELETE", mine+"/"+back, nil)
	want := "[v1 203.0.113.10 v1 203.0.113.11 v1 203.0.113.12 v2 203.0.113.14]"
	if got := fmt.Sprint(count()); got != want {
		t.Errorf("%s count, want %s", got, want)
	}
	s.exec(`UPDATE vdcs SET enabled = false WHERE id = 'v1'`) // what it has goes on
	if got := fmt.Sprint(count()); got != want {
		t.Errorf("once the virtual datacenter is off %s count, want %s", got, want)
	}
	s.exec(`UPDATE vdcs SET enabled = true WHERE id = 'v1'`)
	s.want(200, "ann", "DELETE", mine+"/"+idle, nil)
	if got := len(count()); got != 3 {
		t.Errorf("after one more was given back %d count", got)
	}
	// The provider can set a price, so the costs know the meter.
	showback.Register(s.Kit)
	if r := s.ask("root", "GET", "/admin/showback/meters", nil); r.Code != 200 || !strings.Contains(r.Body.String(), `"public-ip"`) {
		t.Errorf("the meters are %d %s", r.Code, r.Body)
	}
}

func (s *stage) token(tenant, maker string, connections principal.Connections, scopes ...string) []string {
	s.Helper()
	_, secret, err := s.Tokens.Create(s.Context(), tenant, apitoken.Request{Name: fmt.Sprint(scopes), Scopes: scopes, Connections: connections, RateLimit: 1000, WriteRateLimit: 1000}, maker, "")
	if err != nil {
		s.Fatal(err)
	}
	return []string{"Authorization", "Bearer " + secret}
}

// A token does what its scopes say, as long as its maker may do the same. To put an
// address on a guest it takes the scope that changes guests too.
func TestPublicIPsWithAToken(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	all := principal.Connections{All: true}
	reads, writes := s.token("acme", "ann", all, "publicips:read"), s.token("acme", "ann", all, "publicips:write")
	both := s.token("acme", "ann", all, "publicips:write", "vms:write")
	ask := func(status int, token []string, method, path string, body any) reply {
		t.Helper()
		return s.want(status, "", method, path, body, token...)
	}
	order := object{"pool": pool, "address": "203.0.113.10"}
	ask(403, reads, "POST", mine, order)
	ask(403, s.token("acme", "ann", all, "vms:write"), "GET", mine, nil)
	id := ask(201, writes, "POST", mine, order).text("id")
	for _, token := range [][]string{reads, writes} {
		if r := ask(200, token, "GET", mine, nil); fmt.Sprint(len(r.body["addresses"].([]any))) != "1" {
			t.Errorf("a token sees %s", r.Body)
		}
		ask(200, token, "GET", mine+"/"+id, nil)
	}
	ask(403, reads, "PUT", mine+"/"+id, object{"note": "x"})
	ask(200, writes, "PUT", mine+"/"+id, object{"note": "x"})
	ask(403, s.token("acme", "ann", principal.Connections{IDs: []string{"c2"}}, "publicips:read"), "GET", mine, nil)
	ask(404, s.token("beta", "bob", all, "publicips:read"), "GET", mine, nil)

	plan := mine + "/" + id + "/plan?type=qemu&vmid=100&way=public"
	body := object{"type": "qemu", "vmid": 100, "way": "public"}
	ask(403, writes, "GET", plan, nil)
	ask(403, writes, "POST", mine+"/"+id+"/attach", body)
	body["seen"] = ask(200, both, "GET", plan, nil).text("seen")
	ask(202, both, "POST", mine+"/"+id+"/attach", body)
	s.until(id, "attached")
	ask(403, writes, "POST", mine+"/"+id+"/detach", nil)
	// Whoever made a token and lost the right on guests since.
	s.role("only", "publicip.view", "publicip.manage", "vm.view")
	s.user("moe", "acme", "role_tenant_admin", "global", "")
	lost := s.token("acme", "moe", all, "publicips:write", "vms:write")
	s.exec(`UPDATE rbac_user_roles SET role_id = 'only' WHERE user_id = 'moe'`)
	ask(200, lost, "GET", mine, nil)
	ask(403, lost, "GET", plan, nil)
	ask(403, lost, "POST", mine+"/"+id+"/detach", nil)
	ask(202, both, "POST", mine+"/"+id+"/detach", nil)
	s.until(id, "held")
	ask(403, reads, "DELETE", mine+"/"+id, nil)
	ask(200, writes, "DELETE", mine+"/"+id, nil)
	for _, path := range []string{adminPools, adminPools + "/" + pool} {
		if r := s.ask("", "GET", path, nil, s.token("default", "root", all, "publicips:write")...); r.Code != 403 && r.Code != 404 && r.Code != 401 {
			t.Errorf("a token reaches the routes of the provider: %d %s", r.Code, r.Body)
		}
	}
}
