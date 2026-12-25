package harness

import (
	"os/exec"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// TestSeed compares the first rows of an installation, and what a later start
// makes of rows that were changed. The permissions that Node does not have are
// tested in backend/seed.
func TestSeed(t *testing.T) {
	seeds := map[string]func(*pgxpool.Pool){
		"Go": func(db *pgxpool.Pool) {
			if err := seed.Run(t.Context(), db); err != nil {
				t.Fatal(err)
			}
		},
		"Node": func(db *pgxpool.Pool) {
			cmd := exec.Command("node", "node_modules/tsx/dist/cli.mjs", "prisma/seed.ts")
			cmd.Dir, cmd.Env = app(), environment("DATABASE_URL="+pgtest.URL(db))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		},
	}
	tables := []string{
		`SELECT to_jsonb(t) - 'created_at' - 'updated_at' FROM tenants t ORDER BY id`,
		`SELECT to_jsonb(t) - 'updated_at' FROM security_policies t ORDER BY id`,
		`SELECT to_jsonb(t) - 'created_at' FROM rbac_permissions t WHERE ` + oursAbsent("id") + ` ORDER BY id`,
		`SELECT to_jsonb(t) - 'created_at' - 'updated_at' FROM rbac_roles t ORDER BY id`,
		`SELECT to_jsonb(t) FROM rbac_role_permissions t WHERE ` + oursAbsent("permission_id") + ` ORDER BY role_id, permission_id`,
	}
	found := map[string][][]any{}
	for name, run := range seeds {
		db := pgtest.New(t)
		look := func() {
			for _, sql := range tables {
				rows, err := db.Query(t.Context(), sql)
				if err != nil {
					t.Fatal(err)
				}
				list, err := pgx.CollectRows(rows, pgx.RowTo[any])
				if err != nil {
					t.Fatal(err)
				}
				found[name] = append(found[name], list)
			}
		}
		run(db)
		look()
		for _, sql := range []string{
			`UPDATE tenants SET name = 'Mine', description = NULL`, `UPDATE security_policies SET password_min_length = 20`,
			`UPDATE rbac_permissions SET description = 'x', is_dangerous = true WHERE id = 'vm.view'`,
			`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('old.one', 'old.one', 'old', 'gone from the catalogue')`,
			`UPDATE rbac_roles SET name = 'x', color = 'x', is_system = false WHERE id = 'role_viewer'`,
			`DELETE FROM rbac_role_permissions WHERE role_id = 'role_viewer'`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('role_viewer', 'vm.delete'), ('role_viewer', 'old.one')`,
			`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('mine', 'Mine', now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('mine', 'vm.delete')`,
		} {
			if _, err := db.Exec(t.Context(), sql); err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
		}
		run(db)
		look()
	}
	for i := range found["Go"] {
		if a, b := found["Node"][i], found["Go"][i]; len(a) == 0 || !reflect.DeepEqual(a, b) {
			t.Errorf("round %d, %s\nNode: %v\nGo:   %v", i/len(tables)+1, tables[i%len(tables)], a, b)
		}
	}
}
