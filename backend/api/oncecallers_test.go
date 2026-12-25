package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// A key and its answer belong to one caller in one tenant, and only while the
// caller may still make such a thing.
func TestOnceCallers(t *testing.T) {
	k := apitest.New(t)
	ran := 0
	k.Path("/api/v1/connections/{id}/guests/{type}/{node}", map[string]api.Route{"POST": {
		Do: func(c *api.Call) error {
			ran++
			return c.JSON(http.StatusOK, map[string]any{"data": c.Caller.UserID + c.Caller.TokenID, "run": ran})
		},
		Token: "vm-create", Audit: &audit.Route{Category: "vms", Action: "create"},
		Once: &once.Route{Right: "vm.create", Makes: func(_ *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: "guest", ID: loose.Text(body["vmid"])}
		}},
	}})
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category, description) VALUES ('p1', 'vm.create', 'vm', ''), ('p2', 'vm.view', 'vm', ''), ('p3', 'connection.view', 'connection', '') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('maker', 'maker', false, now(), now()), ('viewer', 'viewer', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'maker', id FROM rbac_permissions WHERE name = 'vm.create'`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'viewer', id FROM rbac_permissions WHERE name = 'vm.view'`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT id, id || '@example.test', 'user', now(), now() FROM unnest(ARRAY['ann', 'bob', 'pool']) id`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now()), ('ann', 'acme', false, now()), ('bob', 'default', true, now()), ('pool', 'acme', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('a1', 'ann', 'maker', 'global', 'default', now()), ('a2', 'ann', 'maker', 'global', 'acme', now()), ('b1', 'bob', 'maker', 'global', 'default', now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('p1', 'pool', 'maker', 'pool', 'vdc-1', 'acme', now())`)
	apitest.Connect(t, k, "c1", "https://pve", "root@pam!t=x")

	const path, body = "/api/v1/connections/c1/guests/qemu/pve1", `{"vmid":105}`
	ask := func(user, body string, headers ...string) (status int, answer, replayed string) {
		t.Helper()
		w := apitest.Ask(t, k, user, "POST", path, body, append([]string{once.Header, "one"}, headers...)...)
		return w.Code, w.Body.String(), w.Header().Get(once.Replayed)
	}
	// Each has a key of their own, although all are called "one".
	runs := func(who, user string, headers ...string) (answer string) {
		t.Helper()
		before := ran
		status, first, replayed := ask(user, body, headers...)
		if status != 200 || replayed != "false" || ran != before+1 {
			t.Errorf("%s, first: %d %s, replayed %q", who, status, first, replayed)
		}
		status, again, replayed := ask(user, body, headers...)
		if status != 200 || replayed != "true" || again != first || ran != before+1 {
			t.Errorf("%s, again: %d %s, replayed %q", who, status, again, replayed)
		}
		return first
	}
	token := func(tenant string) string {
		t.Helper()
		_, secret, err := k.Tokens.Create(t.Context(), tenant, apitoken.Request{Name: "t", Scopes: []string{"vms:write"}, Connections: principal.Connections{All: true}, RateLimit: 100, WriteRateLimit: 100}, "root", "")
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + secret
	}
	mine, other := token("default"), token("default")
	runs("a user", "ann")
	runs("another user", "bob")
	runs("a token", "", "Authorization", mine)
	runs("another token", "", "Authorization", other)
	runs("a super admin", "root")
	runs("who may only in one virtual datacenter", "pool")
	if n := ran; n != 6 {
		t.Errorf("%d ran", n)
	}
	apitest.Exec(t, k, `UPDATE user_tenants SET is_default = (tenant_id = 'acme') WHERE user_id = 'ann'`)
	runs("the same user in another tenant", "ann")
	apitest.Exec(t, k, `UPDATE user_tenants SET is_default = (tenant_id = 'default') WHERE user_id = 'ann'`)

	// Who lost the right hears nothing: neither the answer nor what it was about.
	before := ran
	apitest.Exec(t, k, `UPDATE rbac_user_roles SET role_id = 'viewer' WHERE id IN ('a1', 'p1')`)
	for _, user := range []string{"ann", "pool"} {
		for _, sent := range []string{body, `{"vmid":106}`} {
			if status, answer, replayed := ask(user, sent); status != 403 || replayed != "false" || strings.Contains(answer, "look") {
				t.Errorf("%s without the right: %d %s, replayed %q", user, status, answer, replayed)
			}
		}
	}
	if status, _, replayed := ask("bob", body); status != 200 || replayed != "true" {
		t.Errorf("who kept it: %d, replayed %q", status, replayed)
	}
	apitest.Exec(t, k, `UPDATE rbac_user_roles SET role_id = 'maker' WHERE id = 'a1'`)
	if status, _, replayed := ask("ann", body); status != 200 || replayed != "true" {
		t.Errorf("who got it back: %d, replayed %q", status, replayed)
	}
	// Whoever cannot come in any more does not come as far as the key.
	apitest.Exec(t, k, `UPDATE api_tokens SET revoked_at = now()`, `UPDATE users SET enabled = false WHERE id = 'bob'`)
	for name, who := range map[string][]string{"a dead token": {"", "Authorization", mine}, "a user who was locked": {"bob"}, "nobody": {""}} {
		if status, _, replayed := ask(who[0], body, who[1:]...); status != 401 || replayed != "" {
			t.Errorf("%s: %d, replayed %q", name, status, replayed)
		}
	}
	if ran != before {
		t.Errorf("%d more ran", ran-before)
	}
	// A token has a row for each request, and a user one for the request that ran.
	var tokens, users int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE action = 'apitoken.write'), count(*) FILTER (WHERE action = 'create' AND user_id = 'bob') FROM audit_logs`).Scan(&tokens, &users); err != nil {
		t.Fatal(err)
	}
	if tokens != 4 || users != 1 {
		t.Errorf("%d rows of tokens, want 4, and %d of bob, want 1", tokens, users)
	}
}
