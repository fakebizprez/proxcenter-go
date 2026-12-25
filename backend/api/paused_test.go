package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// An error can word itself for who reads it: a tenant learns that its change has
// to wait, and only who manages the cluster learns for what.
func TestPausedAnswer(t *testing.T) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['connection.manage', 'connection.view']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('manage', 'manage', now(), now()), ('view', 'view', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('manage', 'connection.manage'), ('manage', 'connection.view'), ('view', 'connection.view')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['manager', 'elsewhere', 'viewer', 'tenant']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('1', 'manager', 'manage', 'connection', 'c1', 'default', now()), ('2', 'elsewhere', 'manage', 'connection', 'c2', 'default', now()),
			('3', 'viewer', 'view', 'connection', 'c1', 'default', now()), ('4', 'tenant', 'manage', 'connection', 'c1', 'acme', now())`)
	all := principal.Connections{All: true}
	user := func(id, tenant string) principal.Principal {
		return principal.Principal{Kind: principal.Session, UserID: id, Tenant: tenant, Connections: all}
	}
	token := principal.Principal{Kind: principal.Token, TokenID: "t", Tenant: "default", Permissions: []string{"connection.manage"}, Connections: all}

	var who principal.Principal
	var err error
	k.Path("/api/v1/unit/paused", map[string]api.Route{"GET": {Public: "for this test", Do: func(c *api.Call) error { c.Caller = who; return err }}})
	ask := func() (int, map[string]any, string) {
		t.Helper()
		w := httptest.NewRecorder()
		k.Answer(w, httptest.NewRequest("GET", "/api/v1/unit/paused", nil))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v", w.Body, err)
		}
		return w.Code, body, w.Body.String()
	}

	look := netguard.Look{Waiting: []netguard.Change{{Kind: "zone", ID: "secret", State: "new"}}, Ours: []netguard.Change{{Kind: "vnet", ID: "theirs", State: "new"}}, Unread: []string{"pve-hidden"}, Digest: "5b1f"}
	for _, late := range []bool{false, true} {
		code := map[bool]string{false: "NETWORK_PAUSED", true: "NETWORK_CHANGE_WAITS"}[late]
		err = fmt.Errorf("make a network: %w", &netguard.Paused{Look: look, Connection: "c1", Late: late})
		who = user("manager", "default")
		status, body, text := ask()
		if status != http.StatusConflict || body["code"] != code || body["digest"] != "5b1f" || body["connectionId"] != "c1" || len(body["waiting"].([]any)) != 1 || len(body["unread"].([]any)) != 1 || strings.Contains(text, "theirs") {
			t.Errorf("the provider: %d %s", status, text)
		}
		for name, p := range map[string]principal.Principal{"a tenant": user("tenant", "acme"), "a viewer": user("viewer", "default"), "a manager of another cluster": user("elsewhere", "default"), "an API token": token, "nobody": {}} {
			who = p
			status, body, text := ask()
			if status != http.StatusConflict || body["code"] != code || len(body) != 2 || strings.Contains(text, "secret") || strings.Contains(text, "pve-hidden") || strings.Contains(text, "c1") || body["error"] == "" {
				t.Errorf("%s: %d %s", name, status, text)
			}
		}
	}
	err, who = api.Refuse(http.StatusTeapot, "as before"), user("tenant", "acme")
	if status, body, _ := ask(); status != http.StatusTeapot || body["error"] != "as before" {
		t.Errorf("another error: %d %v", status, body)
	}
}
