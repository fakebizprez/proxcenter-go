package vdcnet

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type row = map[string]any

// grounds are two clusters that keep their networks as Proxmox does. The tenant
// acme has the vDC v1 on the near one and v2 on the far one. Both have a zone of
// their own and are in one EVPN zone.
type grounds struct {
	*testing.T
	w         networks
	near, far *lab.Cluster
}

func ground(t *testing.T) *grounds {
	t.Helper()
	k := apitest.New(t)
	g := &grounds{T: t, w: working(t.Context(), k), near: lab.New(t, "near1", nil), far: lab.New(t, "far1", nil)}
	for id, c := range map[string]*lab.Cluster{"c1": g.near, "c2": g.far} {
		apitest.Connect(t, k, id, c.URL, lab.Token)
		own := map[string]string{"c1": "za", "c2": "zb"}[id]
		c.Stage("zones", own, row{"type": "vxlan", "peers": "127.0.0.1"})
		c.Stage("controllers", "ec1", row{"type": "evpn", "asn": 65000, "peers": "10.0.0.1"})
		c.Stage("zones", "evz", row{"type": "evpn", "controller": "ec1", "vrf-vxlan": 7000})
		c.Settle()
	}
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 7000, 7001, 7009)`,
		`INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller) VALUES ('m1', 'ez', 'c1', 'ec1'), ('m2', 'ez', 'c2', 'ec1')`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, evpn_zone_id) VALUES ('v1', 'acme', 'c1', 'A', 'a', 'a', 'za', 'ez'), ('v2', 'acme', 'c2', 'B', 'b', 'b', 'zb', 'ez')`,
		`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('p', 'v1', 'vmbr0', 100, 109)`)
	return g
}

// book writes down everything of the networks in the database.
func (g *grounds) book() string {
	g.Helper()
	var out string
	if err := g.w.DB.QueryRow(g.w.ctx, `SELECT concat_ws(E'\n', (SELECT json_agg(x ORDER BY x.id) FROM vdc_vnets x), (SELECT json_agg(x ORDER BY x.id) FROM vdc_subnets x), (SELECT json_agg(x ORDER BY x.id) FROM tenant_networks x),
		(SELECT json_agg(x ORDER BY x.id) FROM tenant_network_members x), (SELECT json_agg(x ORDER BY x.id) FROM sdn_evpn_zones x), (SELECT json_agg(x ORDER BY x.id) FROM sdn_evpn_zone_members x), (SELECT json_agg(x ORDER BY x.id) FROM sdn_vlan_zones x))`).Scan(&out); err != nil {
		g.Fatal(err)
	}
	return out
}

func (g *grounds) one(sql string) (out string) {
	g.Helper()
	if err := g.w.DB.QueryRow(g.w.ctx, sql).Scan(&out); err != nil {
		g.Fatalf("%s: %v", sql, err)
	}
	return out
}

// stretched writes down a network over several clusters that no vDC carries yet.
func (g *grounds) stretched() {
	g.Helper()
	if _, err := g.ask(createNetwork, `{"tenantId": "acme", "name": "long", "subnet": {"cidr": "10.0.0.0/24", "gateway": "10.0.0.1"}}`, ""); err != nil {
		g.Fatal(err)
	}
}

func (g *grounds) long() string {
	g.Helper()
	return g.one(`SELECT id FROM tenant_networks WHERE name = 'long'`)
}

// ask calls a route and returns its answer.
func (g *grounds) ask(do func(*api.Call) error, body, query string, params ...string) (string, error) {
	c := apitest.Call(g.T, g.w.Kit, body, params...)
	c.R.URL = &url.URL{Path: "/", RawQuery: query}
	err := do(c)
	return c.W.(*httptest.ResponseRecorder).Body.String(), err
}

func (g *grounds) changes() []string { return append(g.near.Changes(), g.far.Changes()...) }

// waits lists what waits on both clusters.
func (g *grounds) waits() []string {
	g.Helper()
	out := []string{}
	for _, id := range []string{"c1", "c2"} {
		conn, err := g.w.pve(id)
		if err != nil {
			g.Fatal(err)
		}
		l, err := netguard.Of(g.w.Kit).Look(g.w.ctx, conn)
		if err != nil {
			g.Fatal(err)
		}
		for _, c := range append(l.Waiting, l.Ours...) {
			out = append(out, id+" "+c.Kind+" "+c.ID+" "+c.State)
		}
	}
	return out
}

// walled fails for networks that run without the firewall the database promises,
// and for those that still wait for it.
func (g *grounds) walled(what string) {
	g.Helper()
	for id, c := range map[string]*lab.Cluster{"c1": g.near, "c2": g.far} {
		running, _ := c.Net("vnets")
		for name := range running {
			if g.one(`SELECT EXISTS (SELECT FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.pve_name = '`+name+`' AND v.connection_id = '`+id+`' AND n.firewall)::text`) == "true" && !c.Walled(name) {
				g.Errorf("%s: %s runs on %s without its firewall", what, name, id)
			}
		}
	}
	if n := g.one(`SELECT count(*)::text FROM vnet_firewall_waits`); n != "0" {
		g.Errorf("%s: %s networks wait for their firewall", what, n)
	}
}

const (
	foreign = "zones" // a zone that somebody else makes
	theirs  = "lab"
)

var acme1 = place{vdc: "v1", tenant: "acme"}

// deed is a change with the clusters it touches.
type deed struct {
	name  string
	near  bool
	far   bool
	do    func(*grounds) error
	first func(*grounds) // makes the need for it
}

// act calls a route. A part that begins with SELECT is looked up first, and in a
// body it ends with a semicolon.
func act(do func(*api.Call) error, body, query string, params ...string) func(*grounds) error {
	return func(g *grounds) error {
		body, params := body, slices.Clone(params)
		for i, p := range params {
			if strings.HasPrefix(p, "SELECT") {
				params[i] = g.one(p)
			}
		}
		if before, rest, ok := strings.Cut(body, "SELECT"); ok {
			sql, after, _ := strings.Cut(rest, ";")
			body = before + g.one("SELECT"+sql) + after
		}
		_, err := g.ask(do, body, query, params...)
		return err
	}
}

// deeds are all changes that put something aside, in an order in which each
// works when nobody else is changing the network.
var deeds = []deed{
	{name: "add a network", near: true, do: func(g *grounds) error {
		_, err := g.w.add(acme1, wishes{name: "web", kind: "vxlan", firewall: true})
		return err
	}},
	{name: "add a VLAN network", near: true, do: func(g *grounds) error {
		_, err := g.w.add(acme1, wishes{name: "lan", kind: "vlan", bridge: "vmbr0"})
		return err
	}},
	{name: "give a network another number", near: true, do: act(renumber, `{"vdcVnetId": "SELECT id FROM vdc_vnets WHERE display_name = 'web';"}`, "")},
	{name: "delete a network", near: true, do: func(g *grounds) error { return g.w.remove(acme1, "web") }},
	{name: "add a shared network", near: true, far: true, do: func(g *grounds) error {
		_, err := g.w.add(acme1, wishes{name: "wide", kind: "evpn", allVDCs: true})
		return err
	}},
	{name: "take a shared network from one vDC", near: true, do: func(g *grounds) error { return g.w.remove(acme1, "wide") }},
	{name: "spread a shared network", near: true, far: true, do: func(g *grounds) error {
		zone, err := g.w.shared(acme1)
		if err != nil {
			return err
		}
		_, err = g.w.spread(zone, zone.Networks[0], []string{"v1"}) // from the far one to the near one
		return err
	}},
	{name: "stretch a network to a first vDC", near: true, do: func(g *grounds) error {
		_, err := g.w.addMember(g.long(), "v1")
		return err
	}},
	{name: "stretch it to a second vDC", near: true, far: true, do: act(join, `{"vdcId": "v2"}`, "", "id", `SELECT id FROM tenant_networks WHERE name = 'long'`)},
	{name: "sync the zones", near: true, far: true, do: act(syncZones, "", "", "id", `SELECT id FROM tenant_networks WHERE name = 'long'`), first: func(g *grounds) {
		apitest.Exec(g.T, g.w.Kit, `UPDATE vdcs SET vxlan_mtu = 1400`) // so both zones differ
	}},
	{name: "take a stretched network away", near: true, far: true, do: act(leave, "", "vdcId=v2", "id", `SELECT id FROM tenant_networks WHERE name = 'long'`)},
	{name: "make an EVPN zone", near: true, far: true, do: act(createZone, `{"name": "Two", "zoneName": "ev2", "vrfVxlan": 8000, "vniStart": 8001, "vniEnd": 8009, "members": [
		{"connectionId": "c1", "controller": {"mode": "existing", "name": "ec1"}}, {"connectionId": "c2", "controller": {"mode": "create", "name": "ec2", "asn": 65001, "peers": "10.0.0.2"}}]}`, "")},
	{name: "take a zone from a cluster", far: true, do: act(shrinkZone, "", "connectionId=c2", "id", `SELECT id FROM sdn_evpn_zones WHERE name = 'Two'`)},
	{name: "add a cluster to a zone", far: true, do: act(extendZone, `{"connectionId": "c2", "controller": {"mode": "existing", "name": "ec2"}}`, "", "id", `SELECT id FROM sdn_evpn_zones WHERE name = 'Two'`)},
	{name: "make a zone again that is gone", far: true, do: act(resyncZone, `{"connectionId": "c2"}`, "", "id", `SELECT id FROM sdn_evpn_zones WHERE name = 'Two'`), first: func(g *grounds) {
		g.far.Stage("zones", "ev2", nil)
		g.far.Settle()
	}},
	{name: "delete an EVPN zone", near: true, far: true, do: act(deleteZone, "", "", "id", `SELECT id FROM sdn_evpn_zones WHERE name = 'Two'`)},
}

// While somebody else changes the network of a cluster, nothing is written there,
// and nothing on any other cluster of the same change.
func TestPaused(t *testing.T) {
	g := ground(t)
	g.stretched()
	for _, d := range deeds {
		if d.first != nil {
			d.first(g)
		}
		for id, c := range map[string]*lab.Cluster{"c1": g.near, "c2": g.far} {
			if id == "c1" && !d.near || id == "c2" && !d.far {
				continue
			}
			g.changes()
			c.Stage(foreign, theirs, row{"type": "simple"})
			before := g.book()
			err := d.do(g)
			var paused *netguard.Paused
			if !errors.As(err, &paused) || paused.Late || paused.Connection != id {
				t.Errorf("%s while %s is paused: %v", d.name, id, err)
			}
			if got := g.changes(); len(got) != 0 {
				t.Errorf("%s while %s is paused: %q", d.name, id, got)
			}
			if now := g.book(); now != before {
				t.Errorf("%s while %s is paused changed the database:\n%s\n%s", d.name, id, before, now)
			}
			c.Stage(foreign, theirs, nil)
		}
		// The same is done when nobody is in the way.
		if err := d.do(g); err != nil {
			t.Fatalf("%s: %v", d.name, err)
		}
		if got := g.changes(); !slices.Contains(got, "PUT /cluster/sdn") {
			t.Errorf("%s was not applied: %q", d.name, got)
		}
		if got := g.waits(); len(got) != 0 {
			t.Errorf("%s leaves something behind: %q", d.name, got)
		}
	}
}

// A network that something needs is refused for that, also while its cluster is
// paused, and nobody asks a cluster anything.
func TestInUseWhilePaused(t *testing.T) {
	g := ground(t)
	if _, err := g.w.add(acme1, wishes{name: "web", kind: "vxlan"}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.w.add(acme1, wishes{name: "wide", kind: "evpn", allVDCs: true}); err != nil {
		t.Fatal(err)
	}
	g.stretched()
	if _, err := g.w.addMember(g.long(), "v1"); err != nil {
		t.Fatal(err)
	}
	zone, err := g.w.shared(acme1)
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, g.w.Kit, `INSERT INTO settings (key, tenant_id, value) SELECT 'test.holds.' || id, 'default', '"shop"' FROM vdc_vnets`)
	what := ""
	for _, c := range []*lab.Cluster{g.near, g.far} {
		c.Stage(foreign, theirs, row{"type": "simple"})
		c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			t.Errorf("%s: asked %s %s", what, method, path)
			return nil
		}
	}
	before := g.book()
	for name, do := range map[string]func(*grounds) error{
		"delete a network":        act(deleteVNet, "", "", "id", "v1", "vnet", "web"),
		"delete a shared network": act(deleteVNet, "", "", "id", "v1", "vnet", "wide"),
		"spread a shared network": func(g *grounds) error {
			_, err := g.w.spread(zone, zone.Networks[0], []string{"v2"})
			return mapped(err, changeStatus)
		},
		"take a stretched network from a vDC": act(leave, "", "vdcId=v1", "id", g.long()),
	} {
		what = name
		err := do(g)
		var r *api.Refusal
		if !errors.As(err, &r) || r.Status != 409 || !strings.Contains(fmt.Sprint(r.Body), "IN_USE") || !strings.Contains(fmt.Sprint(r.Body), "shop") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if g.book() != before {
		t.Error("something was changed in the database")
	}
}

// What needs no apply goes on while a cluster is paused.
func TestNotPaused(t *testing.T) {
	g := ground(t)
	if _, err := g.w.add(acme1, wishes{name: "web", kind: "vxlan"}); err != nil {
		t.Fatal(err)
	}
	g.changes()
	g.near.Stage(foreign, theirs, row{"type": "simple"})
	on := true
	if _, err := g.w.change(acme1, "web", nil, &on, nil, false); err != nil {
		t.Errorf("the firewall of a network: %v", err)
	}
	if got := g.changes(); len(got) != 1 || !strings.HasSuffix(got[0], "/firewall/options enable=1") {
		t.Errorf("the firewall of a network: %q", got)
	}
	text := "x"
	if _, err := g.w.change(acme1, "web", &text, nil, nil, false); err != nil {
		t.Errorf("the description of a network: %v", err)
	}
	// A vDC on the other cluster has nothing to do with it.
	if _, err := g.w.add(place{vdc: "v2", tenant: "acme"}, wishes{name: "own", kind: "vxlan"}); err != nil {
		t.Errorf("on another cluster: %v", err)
	}
}

// Whoever cannot be asked is not paused, and nothing is changed either.
func TestClusterThatDoesNotSay(t *testing.T) {
	g := ground(t)
	g.near.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if path == "/cluster/sdn/route-maps/entries" {
			return &lab.Trouble{Status: 500, Message: "got timeout"}
		}
		return nil
	}
	before := g.book()
	_, err := g.w.add(acme1, wishes{name: "web", kind: "vxlan"})
	var unknown *netguard.Unknown
	if _, ok := words(err); ok || !errors.As(err, &unknown) || strings.Contains(err.Error(), "got timeout") {
		t.Errorf("%v", err)
	}
	if got := g.changes(); len(got) != 0 || g.book() != before {
		t.Errorf("something was changed: %q", got)
	}
}

// A cluster of a stretched network that is down is named for its zone, as before.
func TestStretchBesideDeadCluster(t *testing.T) {
	g := ground(t)
	g.stretched()
	id := g.long()
	if _, err := g.w.addMember(id, "v2"); err != nil {
		t.Fatal(err)
	}
	g.far.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	m, err := g.w.addMember(id, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(m.Zones); !strings.Contains(got, "cannot read the node addresses") {
		t.Errorf("%s", got)
	}
}

// A zone that waits and is what the database wants is ours, whoever put it
// aside. One that waits to be deleted is not brought to its end.
func TestResync(t *testing.T) {
	g := ground(t)
	apitest.Exec(t, g.w.Kit, `UPDATE sdn_evpn_zones SET mtu = 1400`)
	sync := func() error {
		_, err := g.ask(resyncZone, `{"connectionId": "c1"}`, "", "id", "ez")
		return err
	}
	g.near.Stage("zones", "evz", row{"mtu": 1400})
	if err := sync(); err != nil {
		t.Errorf("a change by hand that is right: %v", err)
	}
	if got := g.changes(); !slices.Equal(got, []string{"PUT /cluster/sdn"}) {
		t.Errorf("a change by hand that is right: %q", got)
	}

	g.near.Stage("zones", "evz", row{"mtu": 1500})
	if err := sync(); err == nil || isPaused(err) || !strings.Contains(err.Error(), "MTU 1500") {
		t.Errorf("a change by hand that parts the zone from the database: %v", err)
	}
	apitest.Exec(t, g.w.Kit, `UPDATE sdn_evpn_zones SET mtu = 1450`)
	g.near.Stage("zones", "evz", row{"mtu": 1450, "exitnodes": "near1"})
	if err := sync(); !isPaused(err) {
		t.Errorf("with a field nobody compared: %v", err)
	}
	g.near.Stage("zones", "evz", nil)
	if err := sync(); !isPaused(err) {
		t.Errorf("a zone that waits to be deleted: %v", err)
	}
	if got := g.changes(); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

// Somebody puts something aside between our first write and our apply. Then
// nothing is applied, our change stays, the answer says so, and the next apply
// that may run takes it.
func TestForeignInBetween(t *testing.T) {
	g := ground(t)
	g.stretched()
	if _, err := g.w.addMember(g.long(), "v2"); err != nil {
		t.Fatal(err)
	}
	meddle := func(c *lab.Cluster) {
		c.Changed = func(call string) {
			if strings.HasPrefix(call, "POST /cluster/sdn") || strings.HasPrefix(call, "DELETE /cluster/sdn") || strings.HasPrefix(call, "PUT /cluster/sdn/zones") || strings.HasPrefix(call, "PUT /cluster/sdn/vnets") {
				c.Stage(foreign, theirs, row{"type": "simple"})
			}
		}
	}
	id := func(name string) string { return g.one(`SELECT id FROM vdc_vnets WHERE display_name = '` + name + `'`) }
	const paused = "Network changes are paused on this cluster"
	for _, tt := range []struct {
		name    string
		do      func() (string, error)
		answer  []string // what the answer has, or the error when it is late
		late    bool
		cluster *lab.Cluster
	}{
		{"add a network", func() (string, error) { return g.ask(addVNet, `{"displayName": "web"}`, "", "id", "v1") }, []string{`"displayName":"web"`, `"notApplied":true`}, false, g.near},
		{"give it another number", func() (string, error) { return g.ask(renumber, `{"vdcVnetId": "`+id("web")+`"}`, "") }, []string{"Your change is written down and waits"}, true, g.near},
		{"delete it", func() (string, error) { return g.ask(deleteVNet, "", "", "id", "v1", "vnet", "web") }, []string{`"success":true`, `"notApplied":true`}, false, g.near},
		{"add a shared network", func() (string, error) {
			return g.ask(addVNet, `{"displayName": "wide", "type": "evpn"}`, "", "id", "v1")
		}, []string{`"displayName":"wide"`, `"notApplied":true`}, false, g.far},
		{"spread it", func() (string, error) {
			return g.ask(spreadShared, `{"vdcIds": ["v1"]}`, "", "id", "v1", "networkId", g.one(`SELECT id FROM tenant_networks WHERE name = 'wide'`))
		}, []string{`"vdcIds":["v1"]`, `"notApplied":true`}, false, g.far},
		{"stretch a network", func() (string, error) { return g.ask(join, `{"vdcId": "v1"}`, "", "id", g.long()) }, []string{`"zoneSync":[`, `"notApplied":true`}, false, g.near},
		{"sync its zones", func() (string, error) {
			apitest.Exec(t, g.w.Kit, `UPDATE vdcs SET vxlan_mtu = 1400`)
			return g.ask(syncZones, "", "", "id", g.long())
		}, []string{`"changed":true`, `"error":"` + paused, `"notApplied":true`}, false, g.far},
		{"take it away", func() (string, error) { return g.ask(leave, "", "vdcId=v1", "id", g.long()) }, []string{`"notApplied":true`}, false, g.near},
		{"make an EVPN zone", func() (string, error) {
			return g.ask(createZone, `{"name": "Two", "zoneName": "ev2", "vrfVxlan": 8000, "vniStart": 8001, "vniEnd": 8009, "members": [{"connectionId": "c1", "controller": {"mode": "existing", "name": "ec1"}}]}`, "")
		}, []string{`"applyErrors":[{"connectionName":"c1","error":"` + paused}, false, g.near},
		{"delete it", func() (string, error) {
			return g.ask(deleteZone, "", "", "id", g.one(`SELECT id FROM sdn_evpn_zones WHERE name = 'Two'`))
		}, []string{`"applyErrors":[{"connectionName":"c1","error":"` + paused}, false, g.near},
	} {
		g.changes()
		meddle(tt.cluster)
		text, err := tt.do()
		tt.cluster.Changed = nil
		var waits *netguard.Paused
		if tt.late != errors.As(err, &waits) || tt.late != (err != nil) || tt.late && !waits.Late {
			t.Errorf("%s: %v", tt.name, err)
			continue
		} else if tt.late {
			text = err.Error()
		}
		for _, part := range tt.answer {
			if !strings.Contains(text, part) {
				t.Errorf("%s: no %s in %s", tt.name, part, text)
			}
		}
		if got := tt.cluster.Changes(); slices.Contains(got, "PUT /cluster/sdn") || len(got) == 0 {
			t.Errorf("%s: %q", tt.name, got)
		}
		p, err := g.w.cluster(map[*lab.Cluster]string{g.near: "c1", g.far: "c2"}[tt.cluster])
		if err != nil {
			t.Fatal(err)
		}
		look := func() netguard.Look {
			l, err := netguard.Of(g.w.Kit).Look(g.w.ctx, p.conn)
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		if l := look(); len(l.Ours) == 0 || len(l.Waiting) != 1 || l.Waiting[0].ID != theirs {
			t.Errorf("%s: %+v", tt.name, l)
		}
		tt.cluster.Stage(foreign, theirs, nil)
		if err := p.apply(); err != nil {
			t.Errorf("%s: the next apply: %v", tt.name, err)
		}
		if l := look(); len(l.Ours)+len(l.Waiting) != 0 {
			t.Errorf("%s: left after the next apply: %+v", tt.name, l)
		}
		g.walled(tt.name)
	}
	// Nothing was held back, so the answer is as it always was.
	if text, err := g.ask(addVNet, `{"displayName": "calm"}`, "", "id", "v1"); err != nil || strings.Contains(text, "notApplied") {
		t.Errorf("%s, %v", text, err)
	}
	if text, err := g.ask(deleteVNet, "", "", "id", "v1", "vnet", "calm"); err != nil || strings.TrimSpace(text) != `{"success":true}` {
		t.Errorf("%s, %v", text, err)
	}
}

// A network that waits gets its firewall whoever applies it, also after a restart
// of the server. Until then nobody asks Proxmox for it.
func TestFirewallLater(t *testing.T) {
	for name, apply := range map[string]func(*grounds, proxmox.Connection) error{
		"the change of another tenant": func(g *grounds, _ proxmox.Connection) error {
			_, err := g.w.add(place{vdc: "v3", tenant: "globex"}, wishes{name: "other", kind: "vxlan", firewall: true})
			return err
		},
		"a person who confirms": func(g *grounds, conn proxmox.Connection) error {
			g.near.Stage(foreign, theirs, row{"type": "simple"})
			guard := netguard.Of(g.w.Kit)
			_, seen, err := guard.Confirm(g.w.ctx, conn, "")
			if !errors.Is(err, netguard.ErrConfirm) {
				return fmt.Errorf("without a list: %w", err)
			}
			_, _, err = guard.Confirm(g.w.ctx, conn, seen.Digest)
			return err
		},
		"a restart": func(g *grounds, conn proxmox.Connection) error {
			return netguard.Of(apitest.Restart(g.T, g.w.Kit)).Apply(g.w.ctx, conn)
		},
		"somebody in Proxmox": func(g *grounds, _ proxmox.Connection) error {
			guard := netguard.Of(g.w.Kit)
			guard.CatchUp(g.w.ctx)
			if got := g.changes(); len(got) != 0 {
				g.Errorf("sent for networks that do not run: %q", got)
			}
			g.near.Settle()
			guard.CatchUp(g.w.ctx)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := ground(t)
			apitest.Exec(t, g.w.Kit,
				`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('globex', 'globex', 'Globex', 'iaas', now(), now())`,
				`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v3', 'globex', 'c1', 'C', 'c', 'c', 'zc')`)
			g.near.Stage("zones", "zc", row{"type": "vxlan", "peers": "127.0.0.1"})
			g.near.Settle()
			g.stretched()
			waiting := func(what, want string) {
				t.Helper()
				if n := g.one(`SELECT count(*)::text FROM vnet_firewall_waits`); n != want {
					t.Errorf("%s: %s networks wait for their firewall, want %s", what, n, want)
				}
			}
			for _, one := range []string{"web", "open", "long"} {
				g.near.Changed = func(call string) {
					if strings.HasPrefix(call, "POST ") {
						g.near.Stage(foreign, theirs, row{"type": "simple"})
					}
				}
				var err error
				if one == "long" {
					_, err = g.w.addMember(g.long(), "v1")
				} else {
					_, err = g.w.add(acme1, wishes{name: one, kind: "vxlan", firewall: true})
				}
				if err != nil {
					t.Fatalf("%s: %v", one, err)
				}
				g.near.Changed = nil
				g.near.Stage(foreign, theirs, nil)
			}
			waiting("three were made", "3")

			// The provider may think again while a network waits.
			g.near.Stage(foreign, theirs, row{"type": "simple"})
			for _, on := range []bool{false, true, false} {
				if _, err := g.w.change(acme1, "open", nil, &on, nil, false); err != nil {
					t.Errorf("switch the firewall %v while the network waits: %v", on, err)
				}
				waiting(fmt.Sprintf("switched %v", on), map[bool]string{true: "3", false: "2"}[on])
			}
			g.near.Stage(foreign, theirs, nil)
			g.changes()

			conn, err := g.w.pve("c1")
			if err != nil {
				t.Fatal(err)
			}
			if err := apply(g, conn); err != nil {
				t.Fatal(err)
			}
			g.walled("applied")
			if running, _ := g.near.Net("vnets"); len(running) < 3 {
				t.Errorf("%d networks run", len(running))
			}
			if g.near.Walled(g.one(`SELECT pve_name FROM vdc_vnets WHERE display_name = 'open'`)) {
				t.Error("a network has a firewall that the provider took away")
			}
		})
	}
}

// The deletion of an EVPN zone waits, and it is declared again. Then it is made
// anew, and not taken for one that runs: the next apply would delete it.
func TestDeclareAgain(t *testing.T) {
	g := ground(t)
	declare := func() (string, error) {
		return g.ask(createZone, `{"name": "Two", "zoneName": "ev2", "vrfVxlan": 8000, "vniStart": 8001, "vniEnd": 8009, "members": [{"connectionId": "c1", "controller": {"mode": "existing", "name": "ec1"}}]}`, "")
	}
	if _, err := declare(); err != nil {
		t.Fatal(err)
	}
	g.near.Changed = func(string) { g.near.Stage(foreign, theirs, row{"type": "simple"}) }
	if text, err := g.ask(deleteZone, "", "", "id", g.one(`SELECT id FROM sdn_evpn_zones WHERE name = 'Two'`)); err != nil || !strings.Contains(text, "Network changes are paused") {
		t.Fatalf("%s, %v", text, err)
	}
	g.near.Changed = nil
	if _, err := declare(); !isPaused(err) {
		t.Errorf("while the cluster is paused: %v", err)
	}
	g.near.Stage(foreign, theirs, nil)
	g.changes()
	if text, err := declare(); err != nil || !strings.Contains(text, `"adopted":false`) || !strings.Contains(text, `"applyErrors":[]`) {
		t.Errorf("%s, %v", text, err)
	}
	if got := g.changes(); len(got) != 2 || !strings.HasPrefix(got[0], "POST /cluster/sdn/zones ") || got[1] != "PUT /cluster/sdn" {
		t.Errorf("%q", got)
	}
	if running, _ := g.near.Net("zones"); running["ev2"] == nil {
		t.Error("the zone does not run")
	}
	if got := g.waits(); len(got) != 0 {
		t.Errorf("left: %q", got)
	}
}

// A firewall that Proxmox did not turn on is not forgotten, unless the cluster is
// too old to have one for networks.
func TestFirewallRefused(t *testing.T) {
	g := ground(t)
	g.stretched()
	trouble := lab.Trouble{Status: 500, Message: "got lock request timeout"}
	g.near.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/firewall/options") {
			return &trouble
		}
		return nil
	}
	if _, err := g.w.addMember(g.long(), "v1"); err != nil {
		t.Fatal(err)
	}
	if n := g.one(`SELECT count(*)::text FROM vnet_firewall_waits`); n != "1" {
		t.Errorf("%s networks wait for their firewall", n)
	}
	g.near.Trouble = nil
	netguard.Of(g.w.Kit).CatchUp(g.w.ctx)
	g.walled("a minute later")

	// The tenant of a network of its own is told, and gets none without it.
	trouble = lab.Trouble{Status: 501, Message: "Method 'PUT /cluster/sdn/vnets/web/firewall/options' not implemented"}
	g.near.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if strings.HasSuffix(path, "/firewall/options") {
			return &trouble
		}
		return nil
	}
	if _, err := g.w.add(acme1, wishes{name: "web", kind: "vxlan", firewall: true}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("an old cluster: %v", err)
	}
	// Several at once share an apply, and each is told.
	var work sync.WaitGroup
	for i := range 6 {
		work.Go(func() {
			name := fmt.Sprintf("web%d", i)
			if _, err := working(g.w.ctx, g.w.Kit).add(acme1, wishes{name: name, kind: "vxlan", firewall: true}); err == nil || !strings.Contains(err.Error(), "not supported") {
				t.Errorf("%s on an old cluster: %v", name, err)
			}
		})
	}
	work.Wait()
	if n := g.one(`SELECT count(*)::text FROM vdc_vnets WHERE display_name LIKE 'web%'`); n != "0" {
		t.Error("a network without its firewall stays")
	}
	if _, err := g.w.add(acme1, wishes{name: "wide", kind: "evpn", vdcs: []string{"v1"}}); err != nil {
		t.Errorf("a shared network on an old cluster: %v", err)
	}
	if n := g.one(`SELECT count(*)::text FROM vnet_firewall_waits`); n != "0" {
		t.Errorf("%s networks wait for what never comes", n)
	}
	if got := g.waits(); len(got) != 0 {
		t.Errorf("left: %q", got)
	}
}

// Two tenants change their networks on one cluster at the same time. Neither is
// somebody else to the other.
func TestTwoAtOnce(t *testing.T) {
	g := ground(t)
	apitest.Exec(t, g.w.Kit,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('globex', 'globex', 'Globex', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v3', 'globex', 'c1', 'C', 'c', 'c', 'zc')`)
	g.near.Stage("zones", "zc", row{"type": "vxlan", "peers": "127.0.0.1"})
	g.near.Settle()
	g.near.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		time.Sleep(time.Duration(len(path)%5) * time.Millisecond) // so that looks, writes and applies cross
		return nil
	}
	const rounds = 6
	var work sync.WaitGroup
	for _, at := range []place{acme1, {vdc: "v3", tenant: "globex"}} {
		for hand := range 2 {
			work.Go(func() {
				w := working(g.w.ctx, g.w.Kit)
				for i := range rounds {
					name := fmt.Sprintf("n%d-%d", hand, i)
					if _, err := w.add(at, wishes{name: name, kind: "vxlan", firewall: true}); err != nil {
						t.Errorf("%s adds %s: %v", at.tenant, name, err)
						return
					}
					if i%2 == 0 {
						if err := w.remove(at, name); err != nil {
							t.Errorf("%s deletes %s: %v", at.tenant, name, err)
						}
					}
				}
				if w.late.Load() {
					t.Errorf("a change of %s was not applied", at.tenant)
				}
			})
		}
	}
	work.Wait()
	g.near.Trouble = nil
	if got := g.waits(); len(got) != 0 {
		t.Errorf("left: %q", got)
	}
	if running, _ := g.near.Net("vnets"); len(running) != 2*2*rounds/2 {
		t.Errorf("%d networks run", len(running))
	}
}
