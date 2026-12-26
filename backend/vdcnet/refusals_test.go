package vdcnet

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// asked is an answer with its audit row.
type asked struct {
	status int
	text   string
	body   row
	audit  string
}

func (a asked) names(what string) bool { return strings.Contains(a.text+a.audit, what) }

// signedIn sends a request through its route, as root for the provider or as mia,
// who may do everything with the networks of acme.
func (g *grounds) signedIn(user, method, path, body string) (a asked) {
	g.Helper()
	apitest.Exec(g.T, g.w.Kit, `TRUNCATE audit_logs CASCADE`)
	w := apitest.Ask(g.T, g.w.Kit, user, method, path, body)
	a.status, a.text = w.Code, w.Body.String()
	if err := json.Unmarshal(w.Body.Bytes(), &a.body); err != nil {
		g.Fatalf("%s: %v", a.text, err)
	}
	a.audit = g.one(`SELECT coalesce(json_agg(a)::text, '') FROM audit_logs a`)
	return a
}

func signers(t *testing.T) *grounds {
	g := ground(t)
	Register(g.w.Kit)
	RegisterEVPN(g.w.Kit)
	apitest.Exec(t, g.w.Kit,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['sdn.vnet.view', 'sdn.vnet.create', 'sdn.vnet.edit', 'sdn.vnet.delete', 'connection.manage']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('nets', 'nets', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'nets', id FROM rbac_permissions WHERE id LIKE 'sdn.vnet.%' OR id = 'connection.manage'`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('mia', 'mia@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('mia', 'acme', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('mia', 'mia', 'nets', 'global', 'acme', now())`)
	return g
}

// The guard reads the networks of everybody. A tenant whose change is refused
// learns of none of them, neither from the answer nor from its audit log.
func TestRefusalNamesNothing(t *testing.T) {
	g := signers(t)
	g.near.Stage("vnets", "provsec", row{"type": "vnet", "zone": "za", "tag": 77})
	g.near.Settle()
	const nets = "/api/v1/vdcs/v1/vnets"
	if a := g.signedIn("mia", "POST", nets, `{"displayName": "web"}`); a.status != http.StatusCreated {
		t.Fatalf("%d %s", a.status, a.text)
	}
	g.changes()
	refused := func(what, user, method, path, body string, status int, code, text string) asked {
		t.Helper()
		before := g.book()
		a := g.signedIn(user, method, path, body)
		if a.status != status || a.body["code"] != code || !strings.Contains(a.text, text) {
			t.Errorf("%s: %d %s", what, a.status, a.text)
		}
		if len(g.changes()) != 0 || g.book() != before {
			t.Errorf("%s: something was changed", what)
		}
		if !strings.Contains(a.audit, `"status":"failure"`) || !strings.Contains(a.audit, fmt.Sprintf(`"httpStatus": %d`, status)) || !strings.Contains(a.audit, text) {
			t.Errorf("%s: the audit log has %s", what, a.audit)
		}
		return a
	}
	calls := []struct{ what, method, path, body string }{
		{"add", "POST", nets, `{"displayName": "two"}`},
		{"add to several vDCs", "POST", nets, `{"displayName": "two", "type": "evpn"}`},
		{"delete", "DELETE", nets + "/web", ``},
	}

	// The names of networks are in the paths that the guard reads, and Proxmox
	// repeats them.
	for _, trouble := range []lab.Trouble{{Status: 500, Message: "got timeout"}, {Status: 596, Message: "Connection timed out"}, {Status: 403, Message: "Permission check failed (/sdn/zones/za/provsec, SDN.Audit)"}, {Away: true}} {
		g.near.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/cluster/sdn/vnets/provsec/subnets" {
				return &trouble
			}
			return nil
		}
		for _, c := range calls {
			a := refused(c.what, "mia", c.method, c.path, c.body, http.StatusBadGateway, "NETWORK_UNKNOWN", "Nothing was changed")
			if a.names("provsec") || a.names("PVE") || a.names("near1") || len(a.body) != 2 {
				t.Errorf("%s: a tenant reads %s, and in the log %s", c.what, a.text, a.audit)
			}
			a = refused(c.what, "root", c.method, c.path, c.body, http.StatusBadGateway, "NETWORK_UNKNOWN", "Nothing was changed")
			if a.body["connectionId"] != "c1" || a.body["reason"] == nil || trouble.Status != 0 && !strings.Contains(a.text, "provsec") {
				t.Errorf("%s: the provider reads %s", c.what, a.text)
			}
		}
	}
	g.near.Trouble = nil

	g.near.Stage(foreign, "provzon", row{"type": "simple"})
	for _, c := range calls {
		a := refused(c.what, "mia", c.method, c.path, c.body, http.StatusConflict, "NETWORK_PAUSED", "Nothing was changed")
		if a.names("provzon") || a.names("provsec") || len(a.body) != 2 {
			t.Errorf("%s: a tenant reads %s, and in the log %s", c.what, a.text, a.audit)
		}
		if a = refused(c.what, "root", c.method, c.path, c.body, http.StatusConflict, "NETWORK_PAUSED", "Nothing was changed"); !strings.Contains(a.text, "provzon") {
			t.Errorf("%s: the provider reads %s", c.what, a.text)
		}
	}
}

// When nobody can tell what waits right before the apply, nothing is applied and
// the change waits, as with one of somebody else.
func TestUnknownInBetween(t *testing.T) {
	g := signers(t)
	g.near.Changed = func(call string) {
		if strings.HasPrefix(call, "POST /cluster/sdn/vnets") {
			g.near.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
				if path == "/cluster/sdn/zones" {
					return &lab.Trouble{Status: 500, Message: "got timeout"}
				}
				return nil
			}
		}
	}
	a := g.signedIn("mia", "POST", "/api/v1/vdcs/v1/vnets", `{"displayName": "web"}`)
	if a.status != http.StatusCreated || a.body["notApplied"] != true || a.names("got timeout") {
		t.Errorf("%d %s", a.status, a.text)
	}
	g.near.Changed, g.near.Trouble = nil, nil
	for _, call := range g.changes() {
		if !strings.HasPrefix(call, "POST ") {
			t.Errorf("sent: %s", call)
		}
	}
	p, err := g.w.cluster("c1")
	if err == nil {
		err = p.apply()
	}
	if err != nil {
		t.Fatal(err)
	}
	g.walled("the next apply")
}
