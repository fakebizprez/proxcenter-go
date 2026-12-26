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
			a := refused(c.what, "mia", c.method, c.path, c.body, http.StatusServiceUnavailable, "NETWORK_UNKNOWN", "Nothing was changed")
			if a.names("provsec") || a.names("PVE") || a.names("near1") || len(a.body) != 2 {
				t.Errorf("%s: a tenant reads %s, and in the log %s", c.what, a.text, a.audit)
			}
			a = refused(c.what, "root", c.method, c.path, c.body, http.StatusServiceUnavailable, "NETWORK_UNKNOWN", "Nothing was changed")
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

// Somebody comes between when a shared network is on some of its vDCs already.
// Then the answer says where it is now, and not that nothing was changed.
func TestPartlySpread(t *testing.T) {
	g := signers(t)
	third := lab.New(t, "third1", nil)
	third.Stage("controllers", "ec1", row{"type": "evpn", "asn": 65000, "peers": "10.0.0.1"})
	third.Stage("zones", "evz", row{"type": "evpn", "controller": "ec1", "vrf-vxlan": 7000})
	third.Settle()
	apitest.Connect(t, g.w.Kit, "c3", third.URL, lab.Token)
	apitest.Exec(t, g.w.Kit, `INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller) VALUES ('m3', 'ez', 'c3', 'ec1')`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, evpn_zone_id) VALUES ('v3', 'acme', 'c3', 'C', 'c', 'c', 'ez')`)
	if a := g.signedIn("mia", "POST", "/api/v1/vdcs/v1/vnets", `{"displayName": "wide", "type": "evpn", "vdcIds": ["v1"]}`); a.status != http.StatusCreated {
		t.Fatalf("%d %s", a.status, a.text)
	}
	path := "/api/v1/vdcs/v1/evpn-networks/" + g.one(`SELECT id FROM tenant_networks WHERE name = 'wide'`)
	// between puts something aside on one cluster as soon as another is changed.
	between := func(changed, paused *lab.Cluster) {
		changed.Changed = func(call string) {
			if strings.HasPrefix(call, "POST ") || strings.HasPrefix(call, "DELETE ") {
				paused.Stage(foreign, "provzon", row{"type": "simple"})
			}
		}
	}
	partly := func(what string, a asked, carriers string) {
		t.Helper()
		if a.status != http.StatusConflict || a.body["code"] != "NETWORK_PARTLY_CHANGED" || fmt.Sprint(a.body["vdcIds"]) != carriers || strings.Contains(a.text, "Nothing was changed") {
			t.Errorf("%s: %d %s", what, a.status, a.text)
		}
		if got := g.one(`SELECT string_agg(vdc_id, ' ' ORDER BY vdc_id) FROM tenant_network_members`); "["+got+"]" != carriers {
			t.Errorf("%s: the database has %s", what, got)
		}
	}
	between(g.far, third)
	a := g.signedIn("mia", "PUT", path, `{"vdcIds": ["v1", "v2", "v3"]}`)
	if partly("two more", a, "[v1 v2]"); a.names("provzon") {
		t.Errorf("a tenant reads %s", a.text)
	}
	// The next one finds it before the first change.
	g.far.Changed = nil
	if a = g.signedIn("mia", "PUT", path, `{"vdcIds": ["v1", "v2", "v3"]}`); a.status != http.StatusConflict || a.body["code"] != "NETWORK_PAUSED" {
		t.Errorf("again: %d %s", a.status, a.text)
	}
	third.Stage(foreign, "provzon", nil)

	// A cluster that stops to answer is no better.
	third.Changed = func(call string) {
		if strings.HasPrefix(call, "POST ") {
			g.far.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
				if path == "/cluster/sdn/controllers" {
					return &lab.Trouble{Status: 500, Message: "got timeout"}
				}
				return nil
			}
		}
	}
	a = g.signedIn("mia", "PUT", path, `{"vdcIds": ["v1", "v3"]}`)
	if partly("one more and one less", a, "[v1 v2 v3]"); a.names("got timeout") {
		t.Errorf("a tenant reads %s", a.text)
	}
	third.Changed, g.far.Trouble = nil, nil

	between(g.near, g.far)
	if a = g.signedIn("root", "PUT", path, `{"vdcIds": ["v3"]}`); !strings.Contains(a.text, "provzon") {
		t.Errorf("the provider reads %s", a.text)
	}
	partly("two less", a, "[v2 v3]")
	g.near.Changed = nil
	g.far.Stage(foreign, "provzon", nil)
	if a = g.signedIn("root", "PUT", path, `{"vdcIds": ["v3"]}`); a.status != http.StatusOK || a.body["notApplied"] != nil {
		t.Errorf("the rest: %d %s", a.status, a.text)
	}
	g.walled("the rest")
}
