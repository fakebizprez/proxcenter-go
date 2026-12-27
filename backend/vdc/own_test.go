package vdc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// places has the vDCs v1 of acme and v2 of beta on two clusters, o2 of acme, which the
// provider switched off, and the usage of v1 and of v0, which was deleted.
func places(t *testing.T) *api.Kit {
	t.Helper()
	k := apitest.New(t)
	apitest.Connect(t, k, "c1", "https://192.0.2.1:8006", "root@pam!t=x")
	apitest.Connect(t, k, "c2", "https://192.0.2.2:8006", "root@pam!t=x")
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'Shop', 'shop', 'vdc-acme-shop'), ('v2', 'beta', 'c2', 'Two', 'two', 'vdc-beta-two')`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('o2', 'acme', 'c2', 'Off', 'off', 'vdc-acme-off', false)`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v1', 'pve1')`,
		`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at) VALUES
			('a', 'v1', 'Old name', 'acme', 'Acme', 'c1', 'x', now()),
			('b', 'v0', 'First', 'beta', 'Beta', 'c2', 'y', now() - interval '2 days'), ('c', 'v0', 'Last', 'acme', 'Acme', 'c1', 'vdc-acme-last', now() - interval '1 day')`)
	return k
}

func status(err error) int {
	var own *api.Refusal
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

func TestByID(t *testing.T) {
	k := places(t)
	for id, want := range map[string]Place{
		"o2": {ID: "o2", Name: "Off", Tenant: "acme", Connection: "c2", Pool: "vdc-acme-off", Off: true},
		"v1": {ID: "v1", Name: "Shop", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-shop", Nodes: []string{"pve1"}},
		"v0": {ID: "v0", Name: "Last", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-last", Gone: true},
	} {
		got, err := ByID(t.Context(), k.DB, id)
		if err != nil || got.ID != want.ID || got.Name != want.Name || got.Tenant != want.Tenant || got.Connection != want.Connection || got.Pool != want.Pool ||
			strings.Join(got.Nodes, " ") != strings.Join(want.Nodes, " ") || got.Gone != want.Gone || got.Off != want.Off {
			t.Errorf("%s: %+v, %v", id, got, err)
		}
	}
	if got, err := ByID(t.Context(), k.DB, "v9"); status(err) != http.StatusNotFound {
		t.Errorf("one that never was: %+v, %v", got, err)
	}

	// The provider reads the history of a deleted one. Whoever works on a vDC does
	// not find it.
	for id, want := range map[string]int{"v1": 200, "v0": 200, "v9": 404} {
		c := apitest.Call(t, k, "", "id", id)
		err := AnyHistory(c)
		if status(err) != want || err == nil && strings.Contains(c.W.(*httptest.ResponseRecorder).Body.String(), `"deleted":true`) != (id == "v0") {
			t.Errorf("the history of %s: %v", id, err)
		}
	}
	apitest.Exec(t, k, `INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('root', 'acme', now())`)
	for id, want := range map[string]int{"v1": 200, "v0": 404, "v9": 404, "v2": 403} {
		c := apitest.Call(t, k, "", "id", id)
		c.Caller.Tenant = "acme"
		if _, err := Own(c); status(err) != want {
			t.Errorf("working on %s: %v", id, err)
		}
	}

	k.DB.Close()
	if _, err := ByID(t.Context(), k.DB, "v1"); err == nil || status(err) == http.StatusNotFound {
		t.Errorf("a lookup that fails says: %v", err)
	}
}

// grant gives a user a permission in a tenant, on one kind of place.
func grant(t *testing.T, k *api.Kit, user, tenant, permission, scope, target string) {
	t.Helper()
	apitest.Exec(t, k,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('`+user+`', '`+user+`@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('`+user+`', '`+tenant+`', now())`,
		`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('`+permission+`', '`+permission+`', 'x', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('`+permission+`', '`+permission+`', true, now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('`+permission+`', '`+permission+`') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('`+user+`', '`+user+`', '`+permission+`', '`+scope+`', nullif('`+target+`', ''), '`+tenant+`', now())`)
}

func TestMay(t *testing.T) {
	k := places(t)
	const right = "sdn.vnet.edit"
	for user, on := range map[string][3]string{
		"whole": {"acme", "global"}, "cluster": {"acme", "connection", "c1"}, "elsewhere": {"acme", "connection", "c2"},
		"pool": {"acme", "pool", "vdc-acme-shop"}, "foreignpool": {"acme", "pool", "vdc-beta-two"},
		"guest": {"acme", "vm", "c1:pve1:qemu:100"}, "node": {"acme", "node", "c1:pve1"}, "tag": {"acme", "tag", "web"}, "storage": {"acme", "storage", "c1:ceph"},
		"neighbor": {"beta", "global"}, "provider": {"default", "global"}, "providerpool": {"default", "pool", "vdc-acme-shop"}, "helper": {"default", "pool", "vdc-beta-two"},
	} {
		grant(t, k, user, on[0], right, on[1], on[2])
	}
	session := func(user, tenant string) principal.Principal {
		return principal.Principal{Kind: principal.Session, UserID: user, Tenant: tenant, Connections: principal.Connections{All: true}}
	}
	token := func(tenant, permission string, connections ...string) principal.Principal {
		return principal.Principal{Kind: principal.Token, TokenID: "t", Tenant: tenant, Permissions: []string{permission}, Connections: principal.Connections{All: connections == nil, IDs: connections}}
	}
	grant(t, k, "offpool", "acme", right, "pool", "vdc-acme-off")
	const yes, no, none = http.StatusOK, http.StatusForbidden, http.StatusNotFound
	for name, tt := range map[string]struct {
		caller principal.Principal
		want   [5]int // on v1 of acme, v2 of beta, o2 that is off, v0 that was deleted, and one that never was
		gone   [2]int // on v0 and o2 for MayAlsoGone, because what is off goes on costing
	}{
		"the whole tenant":                {session("whole", "acme"), [5]int{yes, none, none, none, none}, [2]int{yes, yes}},
		"the connection":                  {session("cluster", "acme"), [5]int{yes, none, none, none, none}, [2]int{yes, no}},
		"another connection":              {session("elsewhere", "acme"), [5]int{no, none, none, none, none}, [2]int{no, yes}},
		"the pool of the vDC":             {session("pool", "acme"), [5]int{yes, none, none, none, none}, [2]int{no, no}},
		"the pool of the one that is off": {session("offpool", "acme"), [5]int{no, none, none, none, none}, [2]int{no, yes}},
		"the pool of another one":         {session("foreignpool", "acme"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"one guest":                       {session("guest", "acme"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"one node":                        {session("node", "acme"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"a tag":                           {session("tag", "acme"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"a storage":                       {session("storage", "acme"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"nothing at all":                  {session("neighbor", "acme"), [5]int{500, 500, 500, 500, 500}, [2]int{500, 500}}, // no member there
		"another tenant":                  {session("neighbor", "beta"), [5]int{none, yes, none, none, none}, [2]int{none, none}},
		"the provider":                    {session("provider", "default"), [5]int{yes, yes, yes, none, none}, [2]int{yes, yes}},
		"the provider, for this vDC":      {session("providerpool", "default"), [5]int{yes, no, no, none, none}, [2]int{no, no}},
		"the provider, for another vDC":   {session("helper", "default"), [5]int{no, yes, no, none, none}, [2]int{no, no}},
		"a super admin":                   {session("root", "default"), [5]int{yes, yes, yes, none, none}, [2]int{yes, yes}},
		"a token":                         {token("acme", right), [5]int{yes, none, none, none, none}, [2]int{yes, no}},
		"a token for the connection":      {token("acme", right, "c1"), [5]int{yes, none, none, none, none}, [2]int{yes, no}},
		"a token for another connection":  {token("acme", right, "c2"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"a token without the permission":  {token("acme", "vm.view"), [5]int{no, none, none, none, none}, [2]int{no, no}},
		"a token of the provider":         {token("default", right), [5]int{yes, yes, yes, none, none}, [2]int{yes, yes}},
		"a limited token of the provider": {token("default", right, "c2"), [5]int{no, yes, yes, none, none}, [2]int{no, yes}},
	} {
		for i, id := range []string{"v1", "v2", "o2", "v0", "v9"} {
			c := apitest.Call(t, k, "")
			c.Caller = tt.caller
			p, err := May(c, right, id)
			if status(err) != tt.want[i] || err == nil && (p.ID != id || p.Connection != "c"+id[1:] || p.Off != (id == "o2")) {
				t.Errorf("%s on %s: %+v, %v", name, id, p, err)
			}
			if tt.want[i] == none && (err == nil || err.Error() != errNoVDC.Error()) {
				t.Errorf("%s on %s: the answer tells the two apart: %v", name, id, err)
			}
			// v0 was in the tenant of v1, on its connection, and in a pool of its own. o2
			// is on the other connection, which a token of the tenant loses with it.
			want := tt.want[i]
			switch id {
			case "v0":
				want = tt.gone[0]
			case "o2":
				want = tt.gone[1]
			}
			p, err = MayAlsoGone(c, right, id)
			if status(err) != want || err == nil && (p.ID != id || p.Gone != (id == "v0")) {
				t.Errorf("%s on %s, which may be deleted: %+v, %v", name, id, p, err)
			}
		}
	}
	// No right at all, but a member.
	apitest.Exec(t, k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('guestbook', 'g@example.test', 'user', now(), now())`, `INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('guestbook', 'acme', now())`)
	c := apitest.Call(t, k, "")
	c.Caller = session("guestbook", "acme")
	if _, err := May(c, right, "v1"); status(err) != no {
		t.Errorf("a member without any right: %v", err)
	}

	k.DB.Close()
	if _, err := May(apitest.Call(t, k, ""), right, "v1"); err == nil || status(err) == none {
		t.Errorf("a lookup that fails says: %v", err)
	}
}
