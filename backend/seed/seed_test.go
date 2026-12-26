package seed

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

const (
	superAdmin     = "role_super_admin"
	providerAdmin  = "role_provider_admin"
	vmAdmin        = "role_vm_admin"
	tenantAdmin    = "role_tenant_admin"
	tenantOperator = "role_tenant_operator"
	tenantViewer   = "role_tenant_viewer"
)

// ours are the permissions that Node does not have.
var ours = []string{"costs.view", "costs.manage", "vm.walls", "vm.firewall", "publicip.view", "publicip.manage",
	"balancer.view", "balancer.manage", "dns.view", "dns.manage", "database.view", "database.manage"}

func started(t *testing.T) *pgxpool.Pool {
	t.Helper()
	db := pgtest.New(t)
	start(t, db)
	return db
}

func start(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	if err := Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
}

func texts(t *testing.T, db *pgxpool.Pool, sql string, args ...any) []string {
	t.Helper()
	rows, err := db.Query(t.Context(), sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// held compares the roles that have a permission, besides the two that have
// every one. So a role that got too much fails here too.
func held(t *testing.T, db *pgxpool.Pool, permission, category string, roles ...string) {
	t.Helper()
	if got := texts(t, db, `SELECT category FROM rbac_permissions WHERE id = $1 AND name = $1 AND description <> ''`, permission); !slices.Equal(got, []string{category}) {
		t.Errorf("%s is in the categories %v, want %s", permission, got, category)
	}
	want := append([]string{superAdmin, providerAdmin}, roles...)
	slices.Sort(want)
	got := texts(t, db, `SELECT role_id FROM rbac_role_permissions WHERE permission_id = $1`, permission)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("%s is held by %v, want %v", permission, got, want)
	}
}

func TestCostRoles(t *testing.T) {
	db := started(t)
	held(t, db, "costs.view", "costs", tenantAdmin, tenantOperator, tenantViewer)
	held(t, db, "costs.manage", "costs", tenantAdmin)
}

func TestWallRoles(t *testing.T) {
	held(t, started(t), "vm.walls", "vm", tenantAdmin, vmAdmin)
}

func TestFirewallRole(t *testing.T) {
	held(t, started(t), "vm.firewall", "vm", tenantAdmin)
}

func TestPublicIPRoles(t *testing.T) {
	db := started(t)
	held(t, db, "publicip.view", "sdn", tenantAdmin, tenantOperator, tenantViewer)
	held(t, db, "publicip.manage", "sdn", tenantAdmin)
}

func TestBalancerRoles(t *testing.T) {
	db := started(t)
	held(t, db, "balancer.view", "balancer", tenantAdmin, tenantOperator, tenantViewer)
	held(t, db, "balancer.manage", "balancer", tenantAdmin)
}

func TestDNSRoles(t *testing.T) {
	db := started(t)
	held(t, db, "dns.view", "dns", tenantAdmin, tenantOperator, tenantViewer)
	held(t, db, "dns.manage", "dns", tenantAdmin)
}

func TestDatabaseRoles(t *testing.T) {
	db := started(t)
	held(t, db, "database.view", "database", tenantAdmin, tenantOperator, tenantViewer)
	held(t, db, "database.manage", "database", tenantAdmin)
}

// Whoever makes a role is warned of these.
func TestDangerous(t *testing.T) {
	got := texts(t, started(t), `SELECT id FROM rbac_permissions WHERE is_dangerous AND id = ANY($1) ORDER BY id`, ours)
	if want := []string{"balancer.manage", "database.manage", "dns.manage", "publicip.manage", "vm.firewall", "vm.walls"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// An installation from before gets what is new at its next start. What people
// made themselves stays as it is.
func TestNextStart(t *testing.T) {
	db := started(t)
	const all = `SELECT role_id || ' ' || permission_id FROM rbac_role_permissions ORDER BY ctid`
	want := texts(t, db, all)
	for _, sql := range []string{
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('mine', 'Mine', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('mine', 'vm.view')`,
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	// The rows of the roles go with the permissions.
	tag, err := db.Exec(t.Context(), `DELETE FROM rbac_permissions WHERE id = ANY($1)`, ours)
	if err != nil || int(tag.RowsAffected()) != len(ours) {
		t.Fatalf("%d of %d permissions were there, %v", tag.RowsAffected(), len(ours), err)
	}

	start(t, db)
	got := texts(t, db, all)
	slices.Sort(got)
	slices.Sort(want)
	if mine := "mine vm.view"; !slices.Contains(got, mine) || !slices.Equal(slices.DeleteFunc(got, func(s string) bool { return s == mine }), want) {
		t.Errorf("after the next start\ngot  %v\nwant %v and %s", got, want, mine)
	}

	const roles = `SELECT concat_ws(' ', id, name, description, color, is_system, updated_at) FROM rbac_roles ORDER BY id`
	rights, rows := texts(t, db, all), texts(t, db, roles)
	start(t, db)
	if again := texts(t, db, all); !slices.Equal(again, rights) {
		t.Errorf("a further start changed the rights\n%v\nto\n%v", rights, again)
	}
	if again := texts(t, db, roles); !slices.Equal(again, rows) {
		t.Errorf("a further start changed the roles\n%v\nto\n%v", rows, again)
	}
}

func TestSays(t *testing.T) {
	if got := Says("vm.start"); got != "Start a VM" {
		t.Errorf("vm.start: %q", got)
	}
	if got := Says("nothing"); got != "" {
		t.Errorf("a permission that is not there: %q", got)
	}
}
