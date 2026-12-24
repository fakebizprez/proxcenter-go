package rbac

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// Two requests for the same assignment take turns, and the second is refused.
func TestSameAssignmentAtOnce(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now())`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'One', false, now(), now())`)
	err := apitest.Behind(t, k, []string{
		`SELECT 1 FROM users WHERE id = 'ann' FOR UPDATE`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('first', 'ann', 'r1', 'global', 'default', now())`,
	}, func() error {
		return assign(apitest.Call(t, k, `{"user_id": "ann", "role_id": "r1", "scope_type": "global"}`))
	})
	if err == nil {
		t.Error("the second request made another one")
	}
	var n int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM rbac_user_roles WHERE user_id = 'ann'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d assignments, %v", n, err)
	}
}
