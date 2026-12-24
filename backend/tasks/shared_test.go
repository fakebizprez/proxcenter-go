package tasks

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestLabel(t *testing.T) {
	text := func(s string) *string { return &s }
	id := 7
	for want, j := range map[string]job{
		"web (vCenter -> Proxmox)":   {VMName: text("web"), VM: "vm-1", SourceType: text("vcenter")},
		"vm-1 (weird -> Proxmox)":    {VMName: text(""), VM: "vm-1", SourceType: text("weird")},
		"7 (External -> Proxmox)":    {VMID: &id},
		" (Hyper-V -> Proxmox)":      {SourceType: text("hyperv")},
		"vm-1 (External -> Proxmox)": {VM: "vm-1", VMID: &id},
	} {
		if got := j.label(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Newer migrations the caller may not see do not push theirs off the list.
func TestSharedJobsOfALimitedUser(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c1', 'one', 'pve', 'https://192.0.2.1', '', now()), ('c2', 'two', 'pve', 'https://192.0.2.1', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO rbac_permissions (id, name, category, created_at) VALUES ('p', 'tasks.view', 'tasks', now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'r', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions WHERE name = 'tasks.view'`,
		`INSERT INTO migration_jobs (id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, updated_at)
			SELECT 'other-' || n, 'e', 'vm', 'c2', 'pve1', 'local', 'transferring', now() AT TIME ZONE 'UTC' FROM generate_series(1, 120) n`,
		`INSERT INTO migration_jobs (id, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, updated_at)
			VALUES ('mine', 'e', 'vm', 'c1', 'pve1', 'local', 'transferring', now() AT TIME ZONE 'UTC' - interval '1 hour')`)
	list := func() string {
		c := apitest.Call(t, k, "")
		if err := listShared(c); err != nil {
			t.Fatal(err)
		}
		return c.W.(*httptest.ResponseRecorder).Body.String()
	}
	if got := strings.Count(list(), `"kind"`); got != 100 {
		t.Errorf("got %d jobs, want 100 at most", got)
	}
	apitest.Exec(t, k, `DELETE FROM rbac_user_roles`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g', 'root', 'r', 'connection', 'c1', 'default', now())`)
	if got := list(); strings.Count(got, `"kind"`) != 1 || !strings.Contains(got, `"mine"`) {
		t.Errorf("got %s", got)
	}
}
