package rbac

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
)

func TestFingerprint(t *testing.T) {
	k := apitest.New(t)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO rbac_roles (id, name, tenant_id, created_at, updated_at) VALUES ('own', 'Own', 'acme', now(), now()), ('house', 'House', 'default', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('own', 'vm.view'), ('own', 'vm.start')`)
	look := func(role string) Likeness {
		t.Helper()
		l, err := Look(t.Context(), k.DB, role)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	was := look("own")
	if was.Name != "Own" || was.Print == "" || !was.OfTenant || look("house").OfTenant || look("role_tenant_viewer").OfTenant {
		t.Errorf("%+v %+v", was, look("house"))
	}
	for _, step := range []struct {
		sql     string
		changes bool
	}{
		{`UPDATE rbac_roles SET name = 'Another', color = '#000000', updated_at = now() + interval '1 day' WHERE id = 'own'`, false},
		{`DELETE FROM rbac_role_permissions WHERE role_id = 'own' AND permission_id = 'vm.view'`, true},
		{`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('own', 'vm.view')`, true},
		{`UPDATE rbac_roles SET default_scopes = '[]' WHERE id = 'own'`, false}, // the whole tenant, as without any
		{`UPDATE rbac_roles SET default_scopes = '[{"scopeType": "connection", "scopeTarget": "c"}]' WHERE id = 'own'`, true},
		{`UPDATE rbac_roles SET default_scopes = '[{"scopeType": "connection", "scopeTarget": "d"}]' WHERE id = 'own'`, true},
	} {
		apitest.Exec(t, k, step.sql)
		now := look("own")
		if (now.Print != was.Print) != step.changes {
			t.Errorf("%s: changes is %v", step.sql, !step.changes)
		}
		was = now
	}
	if _, err := Look(t.Context(), k.DB, "none"); !errors.Is(err, errNoRole) {
		t.Errorf("no role: %v", err)
	}
}

// placeStage has a tenant of each kind: acme has a virtual datacenter, mia has a cluster.
func placeStage(t *testing.T) *api.Kit {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now()), ('mia', 'mia', 'Mia', 'msp', now(), now())`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', 'https://c', '', now()), ('d', 'd', 'pve', 'https://d', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('m', 'm', 'pve', 'https://m', '', 'mia', now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('v1', 'acme', 'c', 'One', 'one', 'acme-one', true), ('v2', 'beta', 'c', 'Two', 'two', 'beta-two', true), ('v3', 'acme', 'd', 'Off', 'off', 'acme-off', false)`,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('k1', 'acme', 'k1', 'https://k', '', 'token', now()), ('k2', 'beta', 'k2', 'https://k', '', 'token', now())`,
		`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, updated_at) VALUES ('p1', 'acme', 'k1', 'p1', now()), ('p2', 'beta', 'k2', 'p2', now())`)
	return k
}

func TestReadScope(t *testing.T) {
	k := placeStage(t)
	const role = "role_tenant_viewer"
	for _, tc := range []struct {
		tenant, role      string
		kind, target, vdc string
		want              string // the scope, or "" for a refusal
	}{
		{"acme", role, "", "", "", "inherit "},
		{"acme", role, "inherit", "", "", "inherit "},
		{"acme", role, "global", "", "", "global "},
		{"acme", role, "", "", "v1", "pool acme-one"},
		{"acme", role, "", "", "v2", ""},
		{"acme", role, "", "", "v3", ""},
		{"acme", role, "global", "", "v1", ""},
		{"acme", role, "pool", "acme-one", "", "pool acme-one"},
		{"acme", role, "pool", "beta-two", "", ""},
		{"acme", role, "pool", "acme-off", "", ""},
		{"mia", role, "pool", "anything", "", "pool anything"},
		{"acme", role, "tag", "prod", "", "tag prod"},
		{"acme", role, "connection", "c", "", "connection c"},
		{"acme", role, "connection", "d", "", ""},
		{"acme", role, "node", "c:n", "", "node c:n"},
		{"acme", role, "node", "m:n", "", ""},
		{"acme", role, "vm", "c:n:qemu:100", "", "vm c:n:qemu:100"},
		{"acme", role, "vm", "d:n:qemu:100", "", ""},
		{"acme", role, "storage", "m:local", "", ""},
		{"mia", role, "storage", "m:local", "", "storage m:local"},
		{"mia", role, "connection", "c", "", ""},
		{"default", role, "connection", "m", "", "connection m"},
		{"default", role, "connection", "none", "", ""},
		{"acme", role, "connection", "", "", ""},
		{"acme", role, "nonsense", "c", "", ""},
		// A target that would be ignored is a mistake, and the role would hold in the
		// whole tenant.
		{"acme", role, "", "acme-one", "", ""},
		{"acme", role, "", "c:n:qemu:100", "", ""},
		{"acme", role, "inherit", "acme-one", "", ""},
		{"acme", role, "global", "c:n:qemu:100", "", ""},
		{"acme", role, "", "acme-one", "v1", ""},
		{"acme", "role_k8s_viewer", "k8s_cluster", "k1", "", "k8s_cluster k1"},
		{"acme", "role_k8s_viewer", "k8s_cluster", "k2", "", ""},
		{"acme", "role_k8s_project_member", "k8s_project", "p1", "", "k8s_project p1"},
		{"acme", "role_k8s_project_member", "k8s_project", "p2", "", ""},
		{"acme", "role_k8s_project_member", "", "", "", ""},
		{"acme", "role_k8s_project_owner", "global", "", "", ""},
		{"acme", "role_k8s_project_viewer", "k8s_cluster", "k1", "", ""},
	} {
		s, err := ReadScope(apitest.Call(t, k, ""), tc.tenant, tc.role, tc.kind, tc.target, tc.vdc)
		got := s.Type + " " + s.Target
		var no *api.Refusal
		if err != nil && !errors.As(err, &no) {
			t.Fatal(err)
		}
		if err != nil {
			got = ""
		}
		if got != tc.want {
			t.Errorf("%+v: %q, %v", tc, got, err)
		}
		if err == nil {
			if err := CheckScope(apitest.Call(t, k, ""), tc.tenant, tc.role, s); err != nil {
				t.Errorf("%+v: a second look says %v", tc, err)
			}
		}
	}
	// What was right then may be wrong now.
	apitest.Exec(t, k, `UPDATE vdcs SET tenant_id = 'beta', connection_id = 'd' WHERE id = 'v1'`)
	for _, s := range []authz.Scope{{Type: "pool", Target: "acme-one"}, {Type: "connection", Target: "c"}} {
		if err := CheckScope(apitest.Call(t, k, ""), "acme", role, s); err == nil {
			t.Errorf("%+v still counts", s)
		}
	}
}

func TestGive(t *testing.T) {
	k := placeStage(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'One', true, now(), now())`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`)
	give := func(g Grant) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), k.DB, func(tx pgx.Tx) error { return Give(t.Context(), tx, g, "root") }); err != nil {
			t.Fatal(err)
		}
	}
	held := func() string {
		t.Helper()
		rows, err := k.DB.Query(t.Context(), `SELECT concat_ws(' ', tenant_id, role_id, scope_type, scope_target, granted_by, expires_at::date) FROM rbac_user_roles WHERE user_id = 'ann' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		all, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(all, ", ")
	}
	whole, pool := authz.Scope{Type: authz.ScopeInherit}, authz.Scope{Type: authz.ScopePool, Target: "acme-one"}
	for range 2 {
		give(Grant{Role: "r1", Tenant: "acme", User: "ann", Scope: whole})
		give(Grant{Role: "r1", Tenant: "acme", User: "ann", Scope: pool})
	}
	if got := held(); got != "acme r1 inherit root, acme r1 pool acme-one root" {
		t.Error(got)
	}
	// A grant that ends, and one that the groups of an identity provider or the
	// service desk may take away, is not the same as one that stays.
	for id, end := range map[string]string{"old": `'2020-01-01'`, "oidc_1": `NULL`, "ldap_1": `NULL`, "sd_1": `NULL`} {
		apitest.Exec(t, k, `DELETE FROM rbac_user_roles WHERE user_id = 'ann'`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at, expires_at) VALUES ('`+id+`', 'ann', 'r1', 'inherit', 'acme', now(), `+end+`)`)
		give(Grant{Role: "r1", Tenant: "acme", User: "ann", Scope: whole})
		if got := held(); !strings.Contains(got, "acme r1 inherit root") {
			t.Errorf("beside %s: %s", id, got)
		}
	}
}
