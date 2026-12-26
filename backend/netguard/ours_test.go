package netguard

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	zonesPath = "/cluster/sdn/zones"
	vnetsPath = "/cluster/sdn/vnets"
)

// put sends a change as ProxCenter.
func (g *Guard) put(t *testing.T, conn proxmox.Connection, method, path, form string) error {
	t.Helper()
	var f proxmox.Form
	for part := range strings.SplitSeq(form, "&") {
		if key, v, ok := strings.Cut(part, "="); ok {
			f.Add(key, v)
		}
	}
	_, err := g.Send(t.Context(), conn, method, path, f)
	return err
}

func (g *Guard) must(t *testing.T, conn proxmox.Connection, method, path, form string) {
	t.Helper()
	if err := g.put(t, conn, method, path, form); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
}

func TestOurs(t *testing.T) {
	g, c, conn := stage(t)
	expect := func(what string, ours, waiting []string) {
		t.Helper()
		l := g.see(t, conn)
		if got := brief(l.Ours); !slices.Equal(got, append([]string{}, ours...)) {
			t.Errorf("%s: ours\n got %q\nwant %q", what, got, ours)
		}
		if got := brief(l.Waiting); !slices.Equal(got, append([]string{}, waiting...)) {
			t.Errorf("%s: waiting\n got %q\nwant %q", what, got, waiting)
		}
	}
	must := func(method, path, form string) { t.Helper(); g.must(t, conn, method, path, form) }
	type list = []string

	must("POST", zonesPath, "zone=ours&type=vxlan&peers=10.0.0.1")
	must("POST", vnetsPath, "vnet=v1&zone=ours&tag=5&type=vnet")
	must("POST", "/cluster/sdn/controllers", "controller=ec1&type=evpn&asn=65000")
	c.Stage("zones", "theirs", row{"type": "simple"})
	expect("what we made", list{"zone ours new peers:->10.0.0.1 type:->vxlan", "vnet v1 new tag:->5 type:->vnet zone:->ours", "controller ec1 new asn:->65000 type:->evpn"}, list{"zone theirs new type:->simple"})
	c.Stage("zones", "theirs", nil)

	// A field that somebody else adds to our new zone, or changes in it, is not ours.
	rest := list{"vnet v1 new tag:->5 type:->vnet zone:->ours", "controller ec1 new asn:->65000 type:->evpn"}
	c.Stage("zones", "ours", row{"nodes": "pve1"})
	expect("a field in our new zone", rest, list{"zone ours new nodes:->pve1 peers:->10.0.0.1 type:->vxlan"})
	c.Stage("zones", "ours", row{"nodes": nil, "peers": "6.6.6.6"})
	expect("another value in our new zone", rest, list{"zone ours new peers:->6.6.6.6 type:->vxlan"})
	c.Stage("zones", "ours", row{"nodes": "pve1", "peers": "10.0.0.1"})

	// Somebody applied it all, so a change of it by hand is not ours any more.
	c.Settle()
	expect("applied by somebody", nil, nil)
	c.Stage("zones", "ours", row{"nodes": "pve2"})
	c.Stage("vnets", "v1", nil)
	expect("after that", nil, list{"zone ours changed nodes:pve1>pve2", "vnet v1 deleted"})
	c.Stage("zones", "ours", row{"nodes": "pve1"})
	c.Stage("vnets", "v1", row{"type": "vnet", "zone": "ours", "tag": "5"})

	must("PUT", zonesPath+"/ours", "peers=10.0.0.2&mtu=1400")
	must("PUT", vnetsPath+"/v1", "tag=6")
	expect("what we changed", list{"zone ours changed mtu:->1400 peers:10.0.0.1>10.0.0.2", "vnet v1 changed tag:5>6"}, nil)
	c.Stage("zones", "ours", row{"nodes": "pve2"})
	expect("with a field of somebody else", list{"vnet v1 changed tag:5>6"}, list{"zone ours changed mtu:->1400 nodes:pve1>pve2 peers:10.0.0.1>10.0.0.2"})
	c.Stage("zones", "ours", row{"nodes": "pve1"})
	c.Settle()
	must("PUT", zonesPath+"/ours", "peers=10.0.0.2&delete=mtu")
	expect("a field that we took away", list{"zone ours changed mtu:1400>-"}, nil)

	must("POST", vnetsPath, "vnet=v2&zone=ours&tag=7&type=vnet")
	c.Stage("subnets", "lab-10.0.0.0-24", row{"type": "subnet", "vnet": "web", "gateway": "10.0.0.1"})
	c.Settle()
	expect("quiet again", nil, nil)
	must("DELETE", vnetsPath+"/web/subnets/lab-10.0.0.0-24", "")
	expect("a subnet that we deleted", list{"subnet lab-10.0.0.0-24 in web deleted"}, nil)
	c.Stage("subnets", "lab-10.0.0.0-24", row{"type": "subnet", "vnet": "web", "gateway": "10.0.0.1"})
	expect("made again by hand", nil, nil)
	c.Stage("subnets", "lab-10.0.0.0-24", nil)
	expect("deleted by hand", nil, list{"subnet lab-10.0.0.0-24 in web deleted"})
	must("DELETE", vnetsPath+"/web", "")
	c.Stage("vnets", "v2", nil)
	expect("a network that we deleted takes its subnets with it", list{"vnet web deleted", "subnet lab-10.0.0.0-24 in web deleted"}, list{"vnet v2 deleted"})

	// Our network was deleted, and somebody else made one with its name.
	c.Settle()
	c.Stage("vnets", "web", row{"type": "vnet", "zone": "lab", "tag": 11})
	expect("the name of a network that is gone", nil, list{"vnet web new tag:->11 type:->vnet zone:->lab"})
}

// A note is about what was written, and not about the field. Nothing here looks
// between our write and that of somebody else, so no look forgets the note.
func TestOnlyOurValue(t *testing.T) {
	const zone = zonesPath + "/lab"
	for what, tt := range map[string]struct {
		do   func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection)
		ours bool
	}{
		"another value over ours": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			g.must(t, conn, "PUT", zone, "peers=10.0.0.2")
			c.Stage("zones", "lab", row{"peers": "6.6.6.6"})
		}},
		"our value, written in another order": {ours: true, do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			g.must(t, conn, "PUT", zone, "peers=10.0.0.2,10.0.0.1")
			c.Stage("zones", "lab", row{"peers": "10.0.0.1, 10.0.0.2"})
		}},
		"a value of ours that we replaced": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			g.must(t, conn, "PUT", zone, "peers=10.0.0.2")
			g.must(t, conn, "PUT", zone, "peers=10.0.0.3")
			c.Stage("zones", "lab", row{"peers": "10.0.0.2"})
		}},
		"our second value": {ours: true, do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			g.must(t, conn, "PUT", zone, "peers=10.0.0.2&mtu=1400")
			g.must(t, conn, "PUT", zone, "peers=10.0.0.3")
		}},
		"a value where we took the field away": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			c.Stage("zones", "lab", row{"mtu": 1400})
			c.Settle()
			g.must(t, conn, "PUT", zone, "delete=mtu")
			c.Stage("zones", "lab", row{"mtu": 9000})
		}},
		"a field that we wrote is taken away": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			c.Stage("zones", "lab", row{"mtu": 1400})
			c.Settle()
			g.must(t, conn, "PUT", zone, "mtu=1500")
			c.Stage("zones", "lab", row{"mtu": nil})
		}},
		"after an apply without an answer": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			g.must(t, conn, "PUT", zone, "peers=10.0.0.2")
			c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble { return lostPut[method] }
			if err := g.Apply(t.Context(), conn); !proxmox.MaybeDone(err) {
				t.Fatal(err)
			}
			c.Trouble = nil
			c.Stage("zones", "lab", row{"peers": "7.7.7.7"})
		}},
		"after somebody applied our new network": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			g.must(t, conn, "POST", vnetsPath, "vnet=v1&zone=lab&tag=5&type=vnet")
			c.Settle()
			c.Stage("vnets", "v1", row{"tag": 99})
		}},
		// The database has this zone too, which must not count while we know better.
		"another value in the new zone of a vDC": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			apitest.Exec(t, g.kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
				`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 'acme', 'c', 'A', 'a', 'a', 'za')`)
			g.must(t, conn, "POST", zonesPath, "zone=za&type=vxlan&peers=10.0.0.1")
			c.Stage("zones", "za", row{"peers": "6.6.6.6"})
		}},
		"what we compared, and then another value": {do: func(t *testing.T, g *Guard, c *lab.Cluster, conn proxmox.Connection) {
			c.Stage("zones", "lab", row{"peers": "10.0.0.9"})
			g.Claim(conn, Zone, "lab", map[string]any{"peers": "10.0.0.9"})
			c.Stage("zones", "lab", row{"peers": "6.6.6.6"})
		}},
	} {
		t.Run(what, func(t *testing.T) {
			g, c, conn := stage(t)
			tt.do(t, g, c, conn)
			c.Changes()
			err := g.Apply(t.Context(), conn)
			if sent := len(c.Changes()) > 0; tt.ours != (err == nil) || tt.ours != sent {
				t.Errorf("applied %v, sent %v, want %v: %v", err == nil, sent, tt.ours, err)
			}
		})
	}
}

var lostPut = map[string]*lab.Trouble{"PUT": {Lost: true}}

// An object that we deleted, and made again before an apply took that, loses the
// fields we do not write any more. Nobody else did that.
func TestMadeAgain(t *testing.T) {
	g, c, conn := stage(t)
	c.Stage("zones", "old", row{"type": "vxlan", "peers": "10.0.0.1", "mtu": 1400})
	c.Stage("controllers", "ec1", row{"type": "evpn", "asn": 65000})
	c.Stage("zones", "ev", row{"type": "evpn", "controller": "ec1", "vrf-vxlan": 7000, "mac": "BC:24:11:AA:AA:AA"})
	c.Settle()
	expect := func(what string, waiting ...string) {
		t.Helper()
		if l := g.see(t, conn); !slices.Equal(brief(l.Waiting), append([]string{}, waiting...)) {
			t.Errorf("%s: waiting %q, ours %q", what, brief(l.Waiting), brief(l.Ours))
		}
	}
	for range 2 { // also when that happens twice
		g.must(t, conn, "DELETE", zonesPath+"/old", "")
		expect("deleted")
		g.must(t, conn, "POST", zonesPath, "zone=old&type=vxlan&peers=10.0.0.1")
		expect("made again without its size")
	}
	c.Changed = func(call string) {
		if strings.HasPrefix(call, "POST") {
			expect("made again, and not answered yet")
		}
	}
	g.must(t, conn, "DELETE", zonesPath+"/ev", "")
	g.must(t, conn, "POST", zonesPath, "zone=ev&type=evpn&controller=ec1&vrf-vxlan=7000") // Proxmox gives it another address
	c.Changed = nil
	expect("an EVPN zone")

	c.Stage("zones", "old", row{"peers": nil})
	expect("a field that we wrote is taken away", "zone old changed mtu:1400>- peers:10.0.0.1>-")
	c.Stage("zones", "old", row{"peers": "10.0.0.1", "nodes": "pve1"})
	expect("a field of somebody else", "zone old changed mtu:1400>- nodes:->pve1")
	c.Stage("zones", "old", row{"nodes": nil})
	if err := g.Apply(t.Context(), conn); err != nil {
		t.Fatal(err)
	}
	c.Stage("zones", "old", row{"peers": nil})
	c.Stage("zones", "ev", row{"mac": "BC:24:11:BB:BB:BB"})
	expect("after the apply", "zone ev changed mac:BC:24:11:00:00:01>BC:24:11:BB:BB:BB", "zone old changed peers:10.0.0.1>-")
}

// The form is for the software defined network alone, and other calls leave no
// note.
func TestSendOther(t *testing.T) {
	g, c, conn := stage(t)
	if err := g.put(t, conn, "PUT", vnetsPath+"/web/firewall/options", "enable=1"); err != nil {
		t.Fatal(err)
	}
	for call, form := range map[string]string{"PUT /cluster/sdn": "", "POST /cluster/sdn/fabrics/fabric": "id=f1", "POST /cluster/sdn/vnets/web/subnets": "subnet=10.0.0.0/24", "PUT /cluster/sdn/zones": "", "POST /cluster/sdn/rollback": ""} {
		method, path, _ := strings.Cut(call, " ")
		if err := g.put(t, conn, method, path, form); err == nil || !strings.Contains(err.Error(), "nobody can tell") {
			t.Errorf("%s: %v", call, err)
		}
	}
	if n := len(g.at(conn).notes); n != 0 {
		t.Errorf("%d notes", n)
	}
	if got := c.Changes(); len(got) != 1 {
		t.Errorf("a write that the guard does not know was sent: %q", got)
	}
}

func TestRefusedWrite(t *testing.T) {
	g, c, conn := stage(t)
	c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && path == vnetsPath {
			return &lab.Trouble{Status: 500, Message: "cfs-lock 'domain-sdn' error: got lock request timeout"}
		}
		if method == "DELETE" {
			return &lab.Trouble{Status: 400, Message: "Parameter verification failed."}
		}
		return nil
	}
	if err := g.put(t, conn, "POST", vnetsPath, "vnet=v1&zone=lab&tag=5&type=vnet"); err == nil {
		t.Fatal("made")
	}
	if err := g.put(t, conn, "DELETE", vnetsPath+"/web", ""); err == nil {
		t.Fatal("deleted")
	}
	c.Stage("vnets", "v1", row{"type": "vnet", "zone": "lab", "tag": 5})
	c.Stage("vnets", "web", nil)
	if l := g.see(t, conn); len(l.Ours) != 0 || len(l.Waiting) != 2 {
		t.Errorf("ours %q, waiting %q", brief(l.Ours), brief(l.Waiting))
	}
}

// A write whose answer got lost may be done, and then it is ours.
func TestLostWrite(t *testing.T) {
	for what, trouble := range map[string]lab.Trouble{"lost": {Lost: true}, "a node that is slow": {Status: 596, Message: "Connection timed out"}} {
		g, c, conn := stage(t)
		c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "POST" {
				return &trouble
			}
			return nil
		}
		if err := g.put(t, conn, "POST", vnetsPath, "vnet=v1&zone=lab&tag=5&type=vnet"); !proxmox.MaybeDone(err) {
			t.Fatal(err)
		}
		c.Trouble = nil
		if trouble.Status != 0 { // it is done a moment later
			c.Stage("vnets", "v1", row{"type": "vnet", "zone": "lab", "tag": 5})
		}
		if l := g.see(t, conn); len(l.Ours) != 1 || len(l.Waiting) != 0 {
			t.Errorf("%s: ours %q, waiting %q", what, brief(l.Ours), brief(l.Waiting))
		}
		c.Stage("vnets", "v1", nil)
		g.see(t, conn)
		if n := len(g.at(conn).notes); n != 0 {
			t.Errorf("%s: %d notes are left for nothing", what, n)
		}
	}
}

// A write that is on its way keeps its note, also when a look finds nothing.
func TestWriteUnderWay(t *testing.T) {
	g, c, conn := stage(t)
	c.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && path == vnetsPath {
			if l := g.see(t, conn); len(l.Ours)+len(l.Waiting) != 0 {
				t.Errorf("before it is there: %+v", l)
			}
		}
		return nil
	}
	c.Changed = func(call string) {
		if !strings.HasPrefix(call, "POST "+vnetsPath) {
			return
		}
		if l := g.see(t, conn); len(l.Ours) != 1 || len(l.Waiting) != 0 {
			t.Errorf("before it is answered: ours %q, waiting %q", brief(l.Ours), brief(l.Waiting))
		}
	}
	if err := g.put(t, conn, "POST", vnetsPath, "vnet=v1&zone=lab&tag=5&type=vnet"); err != nil {
		t.Fatal(err)
	}
}

// After a restart the notes are gone, and the database knows what ProxCenter
// made.
func TestOursAfterRestart(t *testing.T) {
	g, c, conn := stage(t)
	apitest.Exec(t, g.kit,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 7000, 7001, 7009), ('e2', 'Other', 'ev2', 8000, 8001, 8009)`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 'acme', 'c', 'A', 'a', 'a', 'za')`,
		`INSERT INTO sdn_evpn_zone_members (id, zone_id, connection_id, controller, controller_created) VALUES ('m', 'ez', 'c', 'ec1', true)`,
		`INSERT INTO sdn_vlan_zones (id, connection_id, bridge, zone_name) VALUES ('l', 'c', 'vmbr0', 'vl1')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v', 'net1', 10, 'vxlan', 'za'), ('n2', 'v', 'net2', 11, 'vxlan', 'za'), ('n3', 'v', 'net3', 12, 'vxlan', NULL)`)
	c.Stage("controllers", "ec1", row{"type": "evpn", "asn": 65000})
	c.Stage("zones", "za", row{"type": "vxlan", "peers": "10.0.0.1"})
	c.Stage("zones", "vl1", row{"type": "vlan", "bridge": "vmbr0"})
	c.Stage("zones", "evz", row{"type": "evpn", "controller": "ec1", "vrf-vxlan": 7000})
	c.Stage("vnets", "net1", row{"type": "vnet", "zone": "za", "tag": "10"})
	c.Stage("vnets", "net3", row{"type": "vnet", "zone": "za", "tag": 12})
	l := g.see(t, conn)
	if len(l.Ours) != 6 || len(l.Waiting) != 0 {
		t.Errorf("ours %q, waiting %q", brief(l.Ours), brief(l.Waiting))
	}
	if by := l.Ours[slices.IndexFunc(l.Ours, func(c Change) bool { return c.ID == "net1" })].Owner; by == nil || *by != (Owner{"vdc", "A"}) {
		t.Errorf("the owner of a network: %v", by)
	}

	// ProxCenter writes no other fields, so somebody else added these.
	for part, add := range map[string][3]string{"zones": {"za", "nodes", "pve1"}, "controllers": {"ec1", "loopback", "lo1"}, "vnets": {"net1", "isolate-ports", "1"}} {
		c.Stage(part, add[0], row{add[1]: add[2]})
		if l := g.see(t, conn); len(l.Ours) != 5 || len(l.Waiting) != 1 || l.Waiting[0].ID != add[0] {
			t.Errorf("%s with %s: ours %q, waiting %q", add[0], add[1], brief(l.Ours), brief(l.Waiting))
		}
		c.Stage(part, add[0], row{add[1]: nil})
	}

	// The same names with other numbers are not what the database has.
	c.Stage("controllers", "ec1", nil)
	c.Stage("controllers", "ec2", row{"type": "evpn"})
	c.Stage("controllers", "ec1", row{"type": "bgp"})
	c.Stage("zones", "za", row{"type": "simple"})
	c.Stage("zones", "vl1", row{"bridge": "vmbr1"})
	c.Stage("zones", "evz", row{"vrf-vxlan": 7001})
	c.Stage("zones", "ev2", row{"type": "evpn", "controller": "ec2", "vrf-vxlan": 8000}) // not on this cluster
	c.Stage("vnets", "net1", row{"tag": 99})
	c.Stage("vnets", "net2", row{"type": "vnet", "zone": "lab", "tag": 11})
	c.Stage("vnets", "net3", nil)
	c.Stage("vnets", "net4", row{"type": "vnet", "zone": "za", "tag": 13})
	if l := g.see(t, conn); len(l.Ours) != 0 || len(l.Waiting) != 9 {
		t.Errorf("ours %q, waiting %q", brief(l.Ours), brief(l.Waiting))
	}

	// What was changed or deleted before the restart needs a person.
	c.Stage("zones", "za", row{"type": "vxlan"})
	c.Settle()
	c.Stage("zones", "za", row{"peers": "10.0.0.2"})
	c.Stage("vnets", "net1", nil)
	if l := g.see(t, conn); len(l.Ours) != 0 || len(l.Waiting) != 2 {
		t.Errorf("ours %q, waiting %q", brief(l.Ours), brief(l.Waiting))
	}
}

func TestClaim(t *testing.T) {
	g, c, conn := stage(t)
	c.Stage("zones", "lab", row{"peers": "10.0.0.9", "mtu": 1400})
	pending := map[string]any{"peers": "10.0.0.9", "mtu": 1400.0} // as JSON has it
	drop := g.Claim(conn, Zone, "lab", pending)
	if l := g.see(t, conn); len(l.Ours) != 1 || l.Paused() {
		t.Errorf("what we compared: %+v", l)
	}
	drop()
	if l := g.see(t, conn); len(l.Ours) != 0 || !l.Paused() {
		t.Errorf("what we did not take after all: %+v", l)
	}
	// A claim that is taken back leaves a change of our own alone.
	g.must(t, conn, "PUT", zonesPath+"/lab", "peers=10.0.0.9&mtu=1400")
	g.Claim(conn, Zone, "lab", pending)()
	if l := g.see(t, conn); len(l.Ours) != 1 || l.Paused() {
		t.Errorf("our own change after a claim: %+v", l)
	}
	c.Settle()
	g.see(t, conn)
	c.Stage("zones", "lab", row{"mtu": nil})
	if g.Claim(conn, Zone, "lab", map[string]any{"mtu": "deleted"}); g.see(t, conn).Paused() {
		t.Error("a field that goes away")
	}
	c.Stage("zones", "lab", nil)
	if l := g.see(t, conn); len(l.Ours) != 0 || !l.Paused() {
		t.Errorf("a zone that is to be deleted: %+v", l)
	}
}

// Both addresses of a cluster that is connected twice are the same cluster when
// they are the same text.
func TestConnectedTwice(t *testing.T) {
	g, c, conn := stage(t)
	apitest.Connect(t, g.kit, "again", c.URL, lab.Token)
	if err := g.put(t, conn, http.MethodPost, vnetsPath, "vnet=v1&zone=lab&tag=5&type=vnet"); err != nil {
		t.Fatal(err)
	}
	if l := g.see(t, load(t, g.kit, "again")); len(l.Ours) != 1 || l.Paused() {
		t.Errorf("%+v", l)
	}
}

// While ProxCenter writes an interface on a node and loads it, that is not
// somebody else's change to the rest. What is left there afterwards is.
func TestLoading(t *testing.T) {
	g, c, conn := stage(t)
	done := g.Loading(conn, "pve1")
	c.Cards("pve1", "+iface eno1.7")
	if l := g.see(t, conn); len(l.Ours) != 1 || l.Paused() {
		t.Errorf("while it loads: %+v", l)
	}
	c.Cards("pve2", "+iface vmbr7")
	if l := g.see(t, conn); len(l.Ours) != 1 || !slices.Equal(brief(l.Waiting), []string{"node pve2 changed"}) {
		t.Errorf("another node: %+v", l)
	}
	c.Cards("pve2", "")
	// A look that read the node before it was done still knows it.
	once := false
	c.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/nodes/pve2/network" && !once {
			once = true
			done()
		}
		return nil
	}
	if l := g.see(t, conn); l.Paused() {
		t.Errorf("it ends during a look: %+v", l)
	}
	if l := g.see(t, conn); len(l.Ours) != 0 || len(l.Waiting) != 1 {
		t.Errorf("it did not load: %+v", l)
	}
	if n := len(g.at(conn).notes); n != 0 {
		t.Errorf("%d notes", n)
	}
}
