package tasks

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// Someone with a grant on some objects gets the migrations that land there,
// also when many newer ones are elsewhere, and the numbers count only those.
func TestCenterOfALimitedUser(t *testing.T) {
	k := apitest.New(t)
	const job = `INSERT INTO migration_jobs (id, source_connection_id, source_vm_id, target_connection_id, target_node, target_vmid, target_storage, status, created_at, updated_at) `
	apitest.Exec(t, k,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'one', 'pve', 'https://192.0.2.1', '', now()), ('c2', 'two', 'pve', 'https://192.0.2.2', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO rbac_permissions (id, name, category, created_at) VALUES ('p', 'tasks.view', 'tasks', now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'r', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions WHERE name = 'tasks.view'`,
		job+`SELECT 'other-' || n, 'e', 'vm', 'c2', 'pve1', NULL, 'local', 'completed', now(), now() FROM generate_series(1, 80) n`,
		job+`VALUES ('one', 'e', 'vm', 'c1', 'pve1', 100, 'local', 'completed', now() - interval '1 day', now()), ('two', 'e', 'vm', 'c1', 'pve2', 101, 'local', 'transferring', now() - interval '2 days', now())`)
	list := func() (ids []string, total int) {
		c := apitest.Call(t, k, "")
		if err := center(c); err != nil {
			t.Fatal(err)
		}
		var answer struct {
			Data  []struct{ ID string }
			Stats map[string]int
		}
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		for _, w := range answer.Data {
			ids = append(ids, w.ID)
		}
		return ids, answer.Stats["total"]
	}
	if ids, total := list(); len(ids) != 51 || total != 51 || ids[0] != "two" {
		t.Errorf("an administrator got %d of %d", len(ids), total)
	}
	for scope, want := range map[string][]string{"connection c1": {"two", "one"}, "node c1:pve1": {"one"}, "vm c1:pve2:qemu:101": {"two"}, "vm c1:pve2:qemu:100": nil, "connection c3": nil} {
		kind, target, _ := strings.Cut(scope, " ")
		apitest.Exec(t, k, `DELETE FROM rbac_user_roles`, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g', 'root', 'r', '`+kind+`', '`+target+`', 'default', now())`)
		if ids, total := list(); !slices.Equal(ids, want) || total != len(want) {
			t.Errorf("%s: got %v of %d, want %v", scope, ids, total, want)
		}
	}
}
