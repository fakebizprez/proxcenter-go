package rbac

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func TestIncludes(t *testing.T) {
	s := func(kind, target string) authz.Scope { return authz.Scope{Type: kind, Target: target} }
	for _, test := range []struct {
		outer, inner authz.Scope
		want         bool
	}{
		{s("global", ""), s("tag", "x"), true},
		{s("inherit", ""), s("inherit", ""), true},
		{s("inherit", ""), s("vm", "c1:n:qemu:1"), false},
		{s("connection", "c1"), s("vm", "c1:n:qemu:1"), true},
		{s("connection", "c1"), s("storage", "c1:local"), true},
		{s("connection", "c1"), s("node", "c10:n"), false},
		{s("connection", "c1"), s("global", ""), false},
		{s("connection", "c1"), s("tag", "c1:x"), false},
		{s("node", "c1:n"), s("vm", "c1:n:qemu:1"), true},
		{s("node", "c1:n"), s("connection", "c1"), false},
		{s("vm", "c1:n:qemu:1"), s("node", "c1:n"), false},
	} {
		if got := includes(test.outer, test.inner); got != test.want {
			t.Errorf("includes(%v, %v) = %v, want %v", test.outer, test.inner, got, test.want)
		}
	}
}

func TestReach(t *testing.T) {
	now, desk, tenant := time.Now(), "service_desk", "tenant"
	customers := []string{"a", "b", "c"}
	for name, test := range map[string]struct {
		d    deskAssignment
		want []string
	}{
		"everywhere":      {deskAssignment{Audience: &desk, PublishAll: true, AllTenants: true}, customers},
		"where published": {deskAssignment{Audience: &desk, Published: []string{"b", "gone"}, AllTenants: true}, []string{"b"}},
		"a list narrows":  {deskAssignment{Audience: &desk, Published: []string{"a", "b"}, Tenants: []string{"b", "c"}}, []string{"b"}},
		"another kind":    {deskAssignment{Audience: &tenant, PublishAll: true, AllTenants: true}, []string{}},
		"no audience":     {deskAssignment{PublishAll: true, AllTenants: true}, []string{}},
		"ended":           {deskAssignment{Audience: &desk, PublishAll: true, AllTenants: true, Expires: &web.Time{Time: now}}, []string{}},
	} {
		if got := test.d.reach(customers, now); !slices.Equal(got, test.want) {
			t.Errorf("%s: got %v, want %v", name, got, test.want)
		}
	}
}

func TestParseWidgets(t *testing.T) {
	if _, sent := parseWidgets(map[string]any{}); sent {
		t.Error("nothing was sent")
	}
	if w, sent := parseWidgets(map[string]any{"widget_overrides": map[string]any{"hidden": []any{" "}}}); w != nil || !sent {
		t.Errorf("got %s, %v", w, sent)
	}
}

func TestFieldsKeepTheirOrder(t *testing.T) {
	if got := fieldsOf([]byte(`{"name": "x", "color": {"a": 1}, "audience": null, "name": "y"}`)); !slices.Equal(got, []string{"name", "color", "audience"}) {
		t.Errorf("got %v", got)
	}
}

func TestParseScope(t *testing.T) {
	for _, tc := range []struct {
		kind, target string
		ok           bool
	}{
		{"connection", "c", true}, {"connection", "c:n", false}, {"connection", "c:", false},
		{"node", "c:n", true}, {"node", "c", false}, {"node", "c:n:qemu:1", false}, {"node", ":n", false},
		{"vm", "c:n:qemu:1", true}, {"vm", "c:n", false},
		{"storage", "c:s", true}, {"storage", "c", false},
		{"tag", "a:b", true}, {"pool", "x", true}, {"global", "", true},
	} {
		if _, err := parseScope(tc.kind, tc.target); (err == nil) != tc.ok {
			t.Errorf("%s %q: %v", tc.kind, tc.target, err)
		}
	}
}

// Only a super admin may prolong a grant that lets somebody change addresses of
// network cards. Others may still end it sooner.
func TestProlongSensitiveGrant(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['admin.rbac', 'vm.config.nic.mac']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('admin', 'admin', now(), now()), ('mac', 'mac', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT r.id, p.id FROM rbac_permissions p, (VALUES ('admin'), ('mac')) r(id) WHERE p.name = 'vm.config.nic.mac' OR p.name = 'admin.rbac' AND r.id = 'admin'`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['ann', 'bob']) u`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT u, 'default', true, now() FROM unnest(ARRAY['ann', 'bob']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at, expires_at) VALUES ('g1', 'ann', 'admin', 'global', 'default', now(), NULL), ('g2', 'bob', 'mac', 'global', 'default', now(), '2030-01-02')`)
	change := func(user, body string) error {
		c := apitest.Call(t, k, body, "id", "g2")
		c.Caller.UserID = user
		return changeAssignment(c)
	}
	for _, body := range []string{`{"expires_at": null}`, `{"expires_at": "2031-01-01T00:00:00Z"}`} {
		if no := (*api.Refusal)(nil); !errors.As(change("ann", body), &no) || no.Status != http.StatusForbidden {
			t.Errorf("an administrator of roles sends %s", body)
		}
	}
	if err := change("ann", `{"expires_at": "2030-01-01T00:00:00Z"}`); err != nil {
		t.Errorf("an earlier end: %v", err)
	}
	if err := change("root", `{"expires_at": null}`); err != nil {
		t.Errorf("a super admin: %v", err)
	}
}

func TestDefaultScopes(t *testing.T) {
	for target, ok := range map[string]bool{"c": true, "c:n": false} {
		if _, err := parseDefaults([]any{map[string]any{"scopeType": "connection", "scopeTarget": target}}); (err == nil) != ok {
			t.Errorf("%q: %v", target, err)
		}
	}
}

// The roles that a page of a tenant offers. The routes refuse the others.
func TestForTenants(t *testing.T) {
	for id, want := range map[string]bool{
		"role_tenant_admin": true, "role_tenant_operator": true, "role_tenant_viewer": true, "role_k8s_viewer": true, "one_that_people_made": true,
		"role_super_admin": false, "role_provider_admin": false, "role_operator": false, "role_vm_admin": false, "role_viewer": false, "role_vm_user": false,
		"role_k8s_project_owner": false, "role_k8s_project_member": false, "role_k8s_project_viewer": false,
	} {
		if got := ForTenants(id); got != want {
			t.Errorf("%s: %v", id, got)
		}
	}
}
