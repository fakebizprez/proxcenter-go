package rbac

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

// After an update, the built-in roles have rights that a role copied from one of
// them lacks. Nobody gets a right that nobody gave them, so whoever has the copy
// can no longer give the built-in ones. docs/install.md tells a super admin to
// add the rights to the copy, and that must be enough.
func TestCopiedAdministrator(t *testing.T) {
	k := apitest.New(t)
	start := func() {
		t.Helper()
		if err := seed.Run(t.Context(), k.DB); err != nil {
			t.Fatal(err)
		}
	}
	rights := func(role string) []string {
		t.Helper()
		rows, _ := k.DB.Query(t.Context(), `SELECT permission_id FROM rbac_role_permissions WHERE role_id = $1 ORDER BY 1`, role)
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	start()
	apitest.Exec(t, k,
		`DELETE FROM rbac_permissions WHERE id = ANY('{costs.view,costs.manage,dns.view}')`, // as before the update
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO rbac_roles (id, name, tenant_id, created_at, updated_at) VALUES ('copy', 'Tenant Admin copy', 'acme', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'copy', permission_id FROM rbac_role_permissions WHERE role_id = 'role_tenant_admin'`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['ann', 'bob']) u`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT u, 'acme', true, now() FROM unnest(ARRAY['ann', 'bob']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g1', 'ann', 'copy', 'global', 'acme', now()), ('g2', 'bob', 'role_tenant_viewer', 'global', 'acme', now())`)
	before := rights("copy")

	in := func(user, body string, params ...string) *api.Call {
		c := apitest.Call(t, k, body, params...)
		c.Caller.UserID, c.Caller.Tenant = user, "acme"
		return c
	}
	may := func(when string, want bool) {
		t.Helper()
		for _, role := range []string{"role_tenant_viewer", "role_tenant_operator", "role_tenant_admin"} {
			err := Check(in("ann", ""), k.DB, Grant{Role: role, Tenant: "acme", User: "bob", Scope: authz.Scope{Type: authz.ScopeGlobal}})
			if no := (*api.Refusal)(nil); (err == nil) != want || !want && (!errors.As(err, &no) || no.Status != http.StatusForbidden) {
				t.Errorf("%s, giving %s: %v", when, role, err)
			}
		}
		err := HoldsAllOf(in("ann", ""), k.DB, "bob")
		if no := (*api.Refusal)(nil); (err == nil) != want || !want && (!errors.As(err, &no) || no.Status != http.StatusForbidden) {
			t.Errorf("%s, setting the password of a viewer: %v", when, err)
		}
	}
	may("before the update", true)
	start()
	if after := rights("copy"); !slices.Equal(after, before) {
		t.Errorf("the update changed a role that people made: %v", after)
	}
	may("after the update", false)

	body, err := json.Marshal(map[string]any{"permissions": rights("role_tenant_admin")})
	if err != nil {
		t.Fatal(err)
	}
	if no := (*api.Refusal)(nil); !errors.As(changeRole(in("ann", string(body), "id", "copy")), &no) || no.Status != http.StatusForbidden {
		t.Error("an administrator of a tenant adds rights to the own role")
	}
	if err := changeRole(in("root", string(body), "id", "copy")); err != nil {
		t.Fatalf("a super admin adds the rights: %v", err)
	}
	may("with the rights added", true)
}
