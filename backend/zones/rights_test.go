package zones

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// closed reports whether an error keeps somebody out, whatever the request says.
func closed(err error) bool {
	var no *api.Refusal
	var out *tenant.Refusal
	return errors.As(err, &out) || errors.Is(err, proxmox.ErrNotFound) || errors.As(err, &no) && (no.Status == http.StatusForbidden || no.Status == http.StatusNotFound && no.Error() != "There is no such run" && no.Error() != "There is no such zone")
}

func TestRights(t *testing.T) {
	s := standing(t)
	apitest.Connect(t, s.k, "m", s.lab.URL, lab.Token)
	apitest.Exec(t, s.k, `INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['node.view', 'node.manage', 'vm.view', 'vm.config']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'MSP', 'msp', now(), now()), ('iaas', 'iaas', 'IaaS', 'iaas', now(), now())`,
		`DO $$ BEGIN DELETE FROM provider_connections WHERE connection_id = 'm'; UPDATE "Connection" SET tenant_id = 'msp' WHERE id = 'm'; END $$`)
	add := func(user, tenant, scope, target string, permissions ...string) {
		apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%[1]s', '%[1]s@example.test', 'user', now(), now())`, user),
			fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, user, tenant),
			fmt.Sprintf(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('%[1]s', '%[1]s', now(), now())`, user),
			fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%[1]s', '%[1]s', '%[1]s', '%[2]s', nullif('%[3]s', ''), '%[4]s', now())`, user, scope, target, tenant))
		for _, p := range permissions {
			apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('%s', '%s')`, user, p))
		}
	}
	add("viewer", "default", "connection", "c", "node.view")
	add("manager", "default", "connection", "c", "node.view", "node.manage")
	add("of-a-node", "default", "node", "c:near1", "node.view", "node.manage")
	add("of-guests", "default", "global", "", "vm.view", "vm.config")
	add("msp-manager", "msp", "global", "", "node.view", "node.manage")
	add("iaas-manager", "iaas", "global", "", "node.view", "node.manage")
	call := func(user, connection string) *api.Call {
		c := apitest.Call(t, s.k, `{}`, "connection", connection, "zone", "x", "run", "x")
		c.Caller.UserID = user
		if of, _, special := strings.Cut(user, "-manager"); special {
			c.Caller.Tenant = of
		}
		return c
	}
	users := []string{"viewer", "manager", "of-a-node", "of-guests", "msp-manager", "iaas-manager"}
	seen := 0
	for path, methods := range s.e.routes() {
		for method, route := range methods {
			if !strings.Contains(path, "{connection}") {
				continue
			}
			seen++
			may := []string{"manager"}
			if method == http.MethodGet {
				may = []string{"viewer", "manager"}
			}
			for connection, want := range map[string][]string{"c": may, "m": {"msp-manager"}} {
				var got []string
				for _, user := range users {
					if !closed(route.Do(call(user, connection))) {
						got = append(got, user)
					}
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s %s on %s is open to %q, not %q", method, path, connection, got, want)
				}
			}
			if (route.Audit == nil) != (method == http.MethodGet) {
				t.Errorf("%s %s is not audited as it should be", method, path)
			}
		}
	}
	if seen != 12 {
		t.Errorf("%d routes were tried", seen)
	}
	for user, want := range map[string][2]string{
		"viewer": {`"id":"c"`, `"mayChange":false`}, "manager": {`"id":"c"`, `"mayChange":true`}, "msp-manager": {`"id":"m"`, `"mayChange":true`},
		"of-a-node": {`"data":[]`}, "of-guests": {}, "iaas-manager": {},
	} {
		c := call(user, "")
		err := clusters(c)
		text := c.W.(*httptest.ResponseRecorder).Body.String()
		if (err != nil) != (want[0] == "") || !strings.Contains(text, want[0]) || !strings.Contains(text, want[1]) || strings.Count(text, `"id"`) > 1 {
			t.Errorf("%s sees %s %v, not %q", user, text, err, want)
		}
	}
}

// A guest that goes from one zone to another is not refused by either for a
// moment, as long as both allow it.
func TestFromZoneToZone(t *testing.T) {
	s := standing(t)
	s.three(enforced)
	s.apply()
	s.set("Web", enforced, public)
	s.set("Front", enforced, public, 100)
	s.set("App", enforced, fromWeb+`,{"source":"zone","zone":"<Front>","proto":"tcp","ports":"8080"}`, 101)
	check := s.guard()
	before := s.passes()
	s.apply()
	check()
	s.through(before...)
	s.same("the rules of web", s.lab.Rules(100)[1:], []string{"group pcz-front [pc-microseg] zone pcz-front", "in DROP notice [pc-microseg] rest pcz-front"})
	for name, rows := range s.lab.Shelves() {
		if strings.HasPrefix(name, "set/pcz-web") && len(rows) != 0 {
			t.Errorf("the old zone still has the address: %q", rows)
		}
	}
	if p := s.plan(""); p.Settles {
		t.Errorf("something is left: %s", text(p))
	}
}
