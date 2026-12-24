package assistant

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// The harness compares these two tools as one text, which differs from Node's on
// purpose. This says what the text must be.
func TestToolsStayWithinTheRightsOfTheCaller(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('p1', 'node.view', 'x', ''), ('p2', 'vm.migrate', 'x', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'one', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r1', id FROM rbac_permissions WHERE name IN ('node.view', 'vm.migrate')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('u', 'u@example.test', 'viewer', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g', 'u', 'r1', 'node', 'c1:pve1', 'default', now())`,
		`INSERT INTO migration_jobs (id, tenant_id, source_vm_name, source_connection_id, source_vm_id, target_connection_id, target_node, target_storage, status, created_at, updated_at)
			SELECT n, 'default', n, 's', n, 'c1', n, 'x', 'failed', now(), now() FROM unnest(ARRAY['pve1', 'pve2']) n`)
	seen := snapshot{clusters: []cluster{{id: "c1", name: "lab", hosts: 2}}, hosts: []host{{conn: "c1", cluster: "lab", name: "pve1", status: "online"}, {conn: "c1", cluster: "lab", name: "pve2", status: "online"}}}
	for _, tt := range []struct {
		user       string
		moves      string
		restricted bool
		ceph       bool
	}{{"root", "pve1 pve2", false, true}, {"u", "pve1", true, false}} {
		c := apitest.Call(t, k, "")
		c.Caller = principal.Principal{Kind: principal.Session, UserID: tt.user, Tenant: "default", Connections: principal.Connections{All: true}}
		q := &question{Call: c, a: &assistant{Kit: k}}
		q.seen = seen
		q.seen.restricted = tt.restricted
		found, err := listMigrations(q, args{})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := encode(found.value)
		var got struct{ Jobs []struct{ TargetNode string } }
		_ = json.Unmarshal(raw, &got)
		var nodes []string
		for _, j := range got.Jobs {
			nodes = append(nodes, j.TargetNode)
		}
		if len(nodes) > 1 && nodes[0] > nodes[1] {
			nodes[0], nodes[1] = nodes[1], nodes[0]
		}
		if strings.Join(nodes, " ") != tt.moves {
			t.Errorf("%s sees moves to %v", tt.user, nodes)
		}
		// There is no connection to read, so root gets an error.
		status, err := getCephStatus(q, args{})
		if err == nil {
			raw, _ = encode(status.value)
		}
		if refused := err == nil && strings.Contains(string(raw), "You do not have the permission"); refused == tt.ceph {
			t.Errorf("%s asks about Ceph: %s, %v", tt.user, raw, err)
		}
	}
}
