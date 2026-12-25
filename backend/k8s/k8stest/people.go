package k8stest

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Person makes a user who holds permissions everywhere.
func Person(t *testing.T, k *api.Kit, id string, permissions ...string) {
	t.Helper()
	for _, sql := range []string{
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ($1, $1 || '@example.test', 'user', now(), now())`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('r-' || $1, 'r-' || $1, now(), now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g-' || $1, $1, 'r-' || $1, 'global', 'default', now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ($1, 'default', now())`,
	} {
		if _, err := k.DB.Exec(t.Context(), sql, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range permissions {
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO rbac_permissions (id, name, category) VALUES ('p-' || $1, $1, 'test') ON CONFLICT DO NOTHING`, p); err != nil {
			t.Fatal(err)
		}
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r-' || $1, id FROM rbac_permissions WHERE name = $2`, id, p); err != nil {
			t.Fatal(err)
		}
	}
}

// Story returns how a run ended, and all that the database has of it, or of the
// newest one when id is empty.
func Story(t *testing.T, k *api.Kit, id string) (status, all string) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), `SELECT status, coalesce(error, '') || E'\n' || plan::text || kept::text || coalesce(secret_enc, '') || E'\n' || coalesce((SELECT string_agg(text, E'\n' ORDER BY number) FROM k8s_run_lines WHERE run_id = r.id), '')
		FROM k8s_runs r WHERE id = $1 OR $1 = '' ORDER BY created_at DESC LIMIT 1`, id).Scan(&status, &all); err != nil {
		t.Fatal(err)
	}
	return status, all
}
