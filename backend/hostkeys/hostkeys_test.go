package hostkeys

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

func TestBare(t *testing.T) {
	for host, want := range map[string]string{" Node1.example:22 ": "node1.example", "node1": "node1", "fe80::1:22": "fe80::1", "fe80::1:": "fe80::1:", "[::1]:22": "[::1]", "a:0x16": "a:0x16", "a:123456": "a:123456"} {
		if got := bare(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}

// The admin of a tenant with clusters of its own decides about their hosts only,
// and nobody does without a name for the row.
func TestWhoDecides(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'acme', true, now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('p1', 'connection.manage', 'connection'), ('p2', 'connection.view', 'connection') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'All', true, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('ann', 'ann', 'r', 'global', 'acme', now())`,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('mine', 'mine', 'pve', 'https://mine.example:8006', 'x', 'acme', now())`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('theirs', 'theirs', 'pve', 'https://theirs.example:8006', 'x', 'default', now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, "sshAddress", "updatedAt") VALUES ('h1', 'mine', 'a', 'mine.example', now()), ('h2', 'theirs', 'b', 'theirs.example', now())`,
		`INSERT INTO ssh_host_keys (id, host, key_type, key_data, last_used_at) VALUES ('k1', 'mine.example:22', 'ssh-rsa', 'a', now()), ('k2', 'theirs.example:22', 'ssh-rsa', 'b', now())`)
	ask := func(user, tenant, email string, do func(*api.Call) error, body, host string) int {
		c := apitest.Call(t, k, body, "host", host)
		c.Caller = principal.Principal{Kind: principal.Session, UserID: user, Email: email, Tenant: tenant, Connections: principal.Connections{All: true}}
		err := do(c)
		var refusal *api.Refusal
		if errors.As(err, &refusal) {
			return refusal.Status
		}
		if err != nil {
			t.Fatal(err)
		}
		return http.StatusOK
	}
	print := `"fingerprint":"SHA256:` + strings.Repeat("A", 43) + `"}`
	for _, tt := range []struct {
		name string
		got  int
		want int
	}{
		{"confirm without a name", ask("root", "default", "", confirm, `{"host":"theirs.example:22",`+print, ""), 403},
		{"a host of the provider", ask("ann", "acme", "ann@example.test", forget, "", "theirs.example"), 404},
		{"a host of nobody", ask("ann", "acme", "ann@example.test", forget, "", "other.example"), 404},
		{"its own host", ask("ann", "acme", "ann@example.test", forget, "", "mine.example"), 200},
		{"the provider", ask("root", "default", "root@example.test", forget, "", "theirs.example"), 200},
	} {
		if tt.got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}
