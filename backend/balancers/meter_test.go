package balancers

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// A balancer costs by the size and the number of its machines, from the moment it served for
// the first time until somebody deletes it.
func TestMeter(t *testing.T) {
	s := newStage(t)
	pool := s.opens(object{"most": 9})
	count := func() (out []string) {
		t.Helper()
		all, err := readings(s.Kit)(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if r.Item == "" || r.Since.IsZero() {
				t.Errorf("a reading says too little: %+v", r)
			}
			out = append(out, fmt.Sprint(r.VDC, " ", r.Name, " ", r.Quantity))
		}
		slices.Sort(out)
		return out
	}
	if got := count(); len(got) != 0 {
		t.Errorf("without a balancer %q count", got)
	}
	small := s.make(asked(pool, object{"name": "small", "machines": 1}))
	s.make(asked(pool, object{"name": "large", "size": "large"}))
	s.make(asked(pool, object{"name": "medium", "size": "medium", "machines": 1}))
	s.lab.Trouble = trouble("POST", "/clone", &lab.Trouble{Status: 500, Message: "no"})
	s.make(asked(pool, object{"name": "never made"}))
	s.lab.Trouble = nil
	s.want(202, "bob", "POST", "/vdcs/v2/balancers", asked(pool, object{"networkId": "theirs", "listeners": []object{}}))
	k8sruns.Of(s.Kit).Wait()
	want := []string{"v1 large 8", "v1 medium 2", "v1 small 1", "v2 web 2"}
	if got := count(); !slices.Equal(got, want) {
		t.Errorf("%q count, want %q", got, want)
	}
	s.exec(`UPDATE vdcs SET enabled = false WHERE id = 'v1'`, `UPDATE balancers SET state = 'down' WHERE name = 'large'`) // both go on
	if got := count(); !slices.Equal(got, want) {
		t.Errorf("of a virtual datacenter that is off %q count, want %q", got, want)
	}
	s.exec(`UPDATE vdcs SET enabled = true WHERE id = 'v1'`)

	// Its deletion does not come to an end, and costs nothing any more.
	s.lab.Trouble = trouble("POST", "/status/stop", &lab.Trouble{Status: 500, Message: "no"})
	s.away(small.text("id"), "small")
	s.lab.Trouble = nil
	if got := count(); !slices.Equal(got, []string{"v1 large 8", "v1 medium 2", "v2 web 2"}) {
		t.Errorf("while one is being deleted %q count", got)
	}
	// The tenant reads how much a size counts, and the provider can set a price.
	if r := s.want(200, "vic", "GET", mine, nil); !strings.Contains(r.Body.String(), `"units":4`) {
		t.Errorf("the sizes are %v", r.body["sizes"])
	}
	showback.Register(s.Kit)
	if r := s.ask("root", "GET", "/admin/showback/meters", nil); r.Code != 200 || !strings.Contains(r.Body.String(), `"balancer"`) {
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

// A token does what its scopes say, as long as its maker may do the same. A program that
// renews certificates needs nothing else.
func TestBalancersWithAToken(t *testing.T) {
	s := newStage(t)
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	pool := s.opens()
	all := principal.Connections{All: true}
	reads, writes := s.token("acme", "ann", all, "balancers:read"), s.token("acme", "ann", all, "balancers:write")
	ask := func(status int, token []string, method, path string, body any) reply {
		t.Helper()
		return s.want(status, "", method, path, body, token...)
	}
	ask(403, reads, "POST", mine, asked(pool))
	ask(403, s.token("acme", "ann", all, "publicips:write", "vms:write"), "GET", mine, nil)
	id := ask(202, writes, "POST", mine, asked(pool, object{"machines": 1})).text("id") // with a guest as its target
	k8sruns.Of(s.Kit).Wait()
	one := mine + "/" + id
	for _, token := range [][]string{reads, writes} {
		for _, path := range []string{mine, one, one + "/health", certificates} {
			ask(200, token, "GET", path, nil)
		}
	}
	cert := ask(201, writes, "POST", certificates, paperOf(t, nil, "www.example.test").body("shop")).text("id")
	ask(200, writes, "PUT", certificates+"/"+cert, paperOf(t, nil, "www.example.test").body("shop"))
	ask(202, writes, "PUT", one, object{"version": 1, "name": "shop"})
	for _, r := range [][3]any{{"PUT", one, object{"version": 2, "name": "x"}}, {"DELETE", one + "?name=shop", nil}, {"POST", one + "/renew", nil}, {"POST", one + "/continue", nil},
		{"POST", certificates, object{}}, {"PUT", certificates + "/" + cert, object{}}, {"DELETE", certificates + "/" + cert, nil}} {
		ask(403, reads, r[0].(string), r[1].(string), r[2])
	}
	ask(200, writes, "DELETE", certificates+"/"+cert, nil)
	ask(409, writes, "POST", one+"/continue", nil)
	ask(403, s.token("acme", "ann", principal.Connections{IDs: []string{"c2"}}, "balancers:read"), "GET", mine, nil)
	ask(404, s.token("beta", "bob", all, "balancers:write"), "GET", one, nil)

	// Whoever made a token and lost the right since.
	s.user("moe", "acme", "role_tenant_admin", "global", "")
	lost := s.token("acme", "moe", all, "balancers:write")
	s.exec(`UPDATE rbac_user_roles SET role_id = 'role_tenant_viewer' WHERE user_id = 'moe'`)
	ask(403, lost, "DELETE", one+"?name=shop", nil)
	for _, path := range []string{every, platforms, platforms + "/c1/compare"} {
		if r := s.ask("", "GET", path, nil, s.token("default", "root", all, "balancers:write")...); r.Code != 403 && r.Code != 404 && r.Code != 401 {
			t.Errorf("a token reaches %s of the provider: %d %s", path, r.Code, r.Body)
		}
	}
	ask(202, writes, "POST", one+"/renew", nil)
	k8sruns.Of(s.Kit).Wait()
	ask(202, writes, "DELETE", one+"?name=shop", nil)
	k8sruns.Of(s.Kit).Wait()
	ask(404, writes, "GET", one, nil)
}
