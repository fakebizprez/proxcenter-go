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
	must := func(method, path, form string) {
		t.Helper()
		if err := g.put(t, conn, method, path, form); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	type list = []string

	must("POST", zonesPath, "zone=ours&type=vxlan&peers=10.0.0.1")
	must("POST", vnetsPath, "vnet=v1&zone=ours&tag=5&type=vnet")
	must("POST", "/cluster/sdn/controllers", "controller=ec1&type=evpn&asn=65000")
	c.Stage("zones", "theirs", row{"type": "simple"})
	expect("what we made", list{"zone ours new peers:->10.0.0.1 type:->vxlan", "vnet v1 new tag:->5 type:->vnet zone:->ours", "controller ec1 new asn:->65000 type:->evpn"}, list{"zone theirs new type:->simple"})
	c.Stage("zones", "theirs", nil)

	// Everything in a new object is ours.
	c.Stage("zones", "ours", row{"nodes": "pve1"})
	expect("a field in our new zone", list{"zone ours new nodes:->pve1 peers:->10.0.0.1 type:->vxlan", "vnet v1 new tag:->5 type:->vnet zone:->ours", "controller ec1 new asn:->65000 type:->evpn"}, nil)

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
	drop := g.Claim(conn, Zone, "lab", "peers", "mtu")
	if l := g.see(t, conn); len(l.Ours) != 1 || l.Paused() {
		t.Errorf("what we compared: %+v", l)
	}
	drop()
	if l := g.see(t, conn); len(l.Ours) != 0 || !l.Paused() {
		t.Errorf("what we did not take after all: %+v", l)
	}
	g.Claim(conn, Zone, "lab", "peers", "mtu")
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
