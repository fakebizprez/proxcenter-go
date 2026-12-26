package showback

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

func TestCostsWithAToken(t *testing.T) {
	k := stage(t)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	show(t, k, "acme", "2026-12")
	for _, vdc := range []string{"v1", "v2", "v3"} {
		usage(t, k, vdc, day(1), day(3), 1, 0, 0, 0, `{}`)
	}
	carded(t, k, "v1", "render", 104, "l4", day(1), day(2), 3600, 0)
	member(t, k, "max", "acme", "role_tenant_viewer", "global", "")
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	token := func(tenant, maker, scopes string, connections ...string) string {
		t.Helper()
		_, secret, err := k.Tokens.Create(t.Context(), tenant, apitoken.Request{Name: "t", Scopes: strings.Fields(scopes), Connections: principal.Connections{All: connections == nil, IDs: connections}, RateLimit: 1000, WriteRateLimit: 1000}, maker, "")
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + secret
	}
	lost := token("acme", "max", "costs:read")
	apitest.Exec(t, k, `DELETE FROM rbac_user_roles WHERE user_id = 'max'`)

	const yes, no, none = 200, 403, 404
	for name, tc := range map[string]struct {
		secret string
		want   [3]int // on v1 and v2 of acme, and v3 of beta
	}{
		"with the scope":                            {token("acme", "ann", "costs:read"), [3]int{yes, yes, none}},
		"without it":                                {token("acme", "ann", "vms:read reports:read vdcs:read"), [3]int{no, no, no}},
		"of another tenant":                         {token("beta", "bob", "costs:read"), [3]int{none, none, none}}, // that sees no costs
		"for one connection":                        {token("acme", "ann", "costs:read", "c1"), [3]int{yes, no, none}},
		"for another connection":                    {token("acme", "ann", "costs:read", "c2"), [3]int{no, yes, none}},
		"whose maker lost the right":                {lost, [3]int{no, no, no}},
		"of the provider with costs only":           {token("default", "root", "costs:read"), [3]int{no, no, no}},
		"of the provider that reads reports":        {token("default", "root", "costs:read reports:read"), [3]int{yes, yes, yes}},
		"of the provider, for one connection of it": {token("default", "root", "costs:read reports:read", "c1"), [3]int{yes, no, yes}},
	} {
		for i, vdc := range []string{"v1", "v2", "v3"} {
			for _, path := range []string{"/costs", "/costs/export"} {
				w := apitest.Ask(t, k, "", "GET", "/api/v1/vdcs/"+vdc+path, "", "Authorization", tc.secret)
				if w.Code != tc.want[i] {
					t.Errorf("a token %s, on %s%s: %d %s", name, vdc, path, w.Code, w.Body)
				}
				if name == "with the scope" && strings.Contains(w.Body.String(), "render") {
					t.Errorf("a token without vm.view gets the names of guests: %s", w.Body)
				}
			}
		}
		// Nothing can be changed with a token.
		for _, path := range []string{"/api/v1/vdcs/v1/costs/budget", "/api/v1/admin/showback/tenants/acme", "/api/v1/admin/showback/meters"} {
			if w := apitest.Ask(t, k, "", "PUT", path, `{"amount": 5}`, "Authorization", tc.secret); w.Code != 403 && w.Code != 401 && w.Code != 405 {
				t.Errorf("a token %s changes %s: %d %s", name, path, w.Code, w.Body)
			}
		}
	}
	both := token("acme", "ann", "costs:read vms:read")
	if w := apitest.Ask(t, k, "", "GET", "/api/v1/vdcs/v1/costs", "", "Authorization", both); !strings.Contains(w.Body.String(), "render") {
		t.Errorf("a token with vm.view gets no names: %s", w.Body)
	}
	if n := one[int](t, k, `SELECT count(*) FROM vdc_budgets`); n != 0 {
		t.Error("a token set a budget")
	}
}
