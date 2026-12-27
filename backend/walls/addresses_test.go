package walls

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type config = map[string]any

const (
	mac     = "BC:24:11:00:00:01"
	link    = "fe80::be24:11ff:fe00:1"
	pairMAC = "BC:24:11:00:00:05" // of a balancer, which no guest number stands for
)

// networks makes the tenant network front, 10.0.0.0/28 with the gateway
// 10.0.0.1. Guest 101 has 10.0.0.2, and a balancer 10.0.0.5 and 10.0.0.6. The
// vDC of the network back is disabled, and nobody manages the addresses of bare.
// The network wide is stretched over the clusters c and far.
func networks(t *testing.T) *api.Kit {
	t.Helper()
	k := apitest.New(t)
	apitest.Exec(t, k, `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', 'https://x', 'x', now()), ('far', 'far', 'pve', 'https://y', 'x', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now()), ('u', 'u', 'U', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, enabled) VALUES ('v', 't', 'c', 'v', 'v', 'p', 'z', true), ('off', 'u', 'c', 'off', 'off', 'q', 'y', false), ('there', 't', 'far', 'there', 'there', 'r', 'x', true)`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n', 'v', 'front', 'Front', 1), ('m', 'off', 'back', 'Back', 2), ('o', 'v', 'bare', 'Bare', 3), ('w', 'v', 'wide', 'Wide', 4), ('x', 'there', 'wide', 'Wide', 4)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, ipam_enabled) VALUES ('s', 'n', '10.0.0.0/28', '10.0.0.1', true), ('r', 'm', '10.0.1.0/28', '10.0.1.1', true), ('u', 'o', '10.0.2.0/28', '10.0.2.1', false), ('sw', 'w', '10.0.3.0/28', '10.0.3.1', true), ('sx', 'x', '10.0.3.0/28', '10.0.3.1', true)`,
		`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('tn', 't', 'Wide', 'wide', 4)`,
		`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('a', 'tn', 'v', 'w'), ('b', 'tn', 'there', 'x')`,
		`INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('shared', 'tn', '10.0.3.0/28', '10.0.3.1')`,
		gives("s", "c", "10.0.0.2", "BC:24:11:00:00:02", "101"), gives("s", "c", "10.0.0.5", pairMAC, "NULL"), gives("s", "c", "10.0.0.6", "BC:24:11:00:00:06", "NULL"))
	return k
}

func gives(subnet, connection, ip, mac, vmid string) string {
	b := netip.MustParseAddr(ip).As4()
	return fmt.Sprintf(`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('%s', 'v', '%s', 'n', '%s', '%s', %d, '%s', %s)`, subnet+ip, subnet, connection, ip, binary.BigEndian.Uint32(b[:]), mac, vmid)
}

func ip(text string) netip.Prefix {
	a := netip.MustParseAddr(text)
	return netip.PrefixFrom(a, a.BitLen())
}

// ways are the packets a card tries, and through which firewalls each gets.
type ways map[string]lab.Firewalls

var (
	person   = For{Kind: Person}
	balancer = For{Kind: Balancer, ID: "b"}
	public   = For{Kind: Public, ID: "p"}
)

func TestAddressesOfCard(t *testing.T) {
	everything := "0.0.0.0/1 128.0.0.0/1 ::/1 8000::/1 fe80::/11 fea0::/11"
	free := "0.0.0.0 10.0.0.0 10.0.0.3 10.0.0.4 10.0.0.7 10.0.0.8/29 " + link
	older := lab.Firewalls{Early: true, Older: true}
	machine := func(bridge, address string) config {
		c := config{"net0": "virtio=" + strings.ToLower(mac) + ",bridge=" + bridge + ",firewall=1"}
		if address != "" {
			c["ipconfig0"] = address
		}
		return c
	}
	container := func(bridge, address string) config {
		return config{"net0": "name=eth0,bridge=" + bridge + ",hwaddr=" + mac + ",firewall=1," + address}
	}
	// Some other guest has them, or this one when the number is 100.
	needs := func(vmid int, card, subnet string, who For, address string) claim {
		c := claim{Connection: "c", VMID: vmid, Card: card, Subnet: subnet, Who: who}
		if address != "" {
			c.Net = ip(address)
		}
		return c
	}
	for name, test := range map[string]struct {
		kind    string // qemu when empty
		config  config
		card    string // net0 when empty
		rows    []string
		claims  []claim
		off     bool // the protection is switched off
		how     string
		list    string
		refused string
		ways    ways
	}{
		"its address was given out": {
			config: machine("front", ""), rows: []string{gives("s", "c", "10.0.0.3", mac, "100")}, how: Held, list: "10.0.0.3 " + link,
			ways: ways{"10.0.0.3": lab.All, "10.0.0.4": lab.None, "10.0.0.2": lab.None, "10.0.0.1": lab.None, "10.0.0.5": lab.None, link: lab.All, "fe80::1": lab.None, "2001:db8::1": lab.None}},
		"another one was given out than the one it says": {
			config: machine("front", "ip=10.0.0.4/28,gw=10.0.0.1"), rows: []string{gives("s", "c", "10.0.0.3", mac, "100")}, how: Held, list: "10.0.0.3 " + link, refused: "10.0.0.4 other",
			ways: ways{"10.0.0.3": lab.All, "10.0.0.4": lab.None}},
		"its address is in the configuration": {
			config: machine("front", "ip=10.0.0.9/28,gw=10.0.0.1"), how: Held, list: "10.0.0.9 " + link,
			ways: ways{"10.0.0.9": lab.All, "10.0.0.10": lab.None}},
		"its configuration has the address of another guest": {
			config: machine("front", "ip=10.0.0.2/28"), how: Wide, list: free, refused: "10.0.0.2 taken",
			ways: ways{"10.0.0.2": lab.None, "10.0.0.3": lab.All}},
		"its configuration has the address of a balancer": {
			config: machine("front", "ip=10.0.0.5/28"), how: Wide, list: free, refused: "10.0.0.5 taken",
			ways: ways{"10.0.0.5": lab.None}},
		"its configuration has the gateway": {
			config: machine("front", "ip=10.0.0.1/28"), how: Wide, list: free, refused: "10.0.0.1 gateway",
			ways: ways{"10.0.0.1": lab.None}},
		"its configuration has an address of elsewhere": {
			config: machine("front", "ip=192.0.2.7/24"), how: Wide, list: free, refused: "192.0.2.7 outside",
			ways: ways{"192.0.2.7": lab.None}},
		"its configuration has the address for everybody": {
			config: machine("front", "ip=10.0.0.15/28"), how: Wide, list: free, refused: "10.0.0.15 outside"},
		"it has the hardware address of a balancer": {
			config: config{"net0": "virtio=" + pairMAC + ",bridge=front,firewall=1"}, how: Wide, list: strings.Replace(free, link, "fe80::be24:11ff:fe00:5", 1),
			ways: ways{"10.0.0.5": lab.None}},
		"it asks for a lease beside a guest, a balancer and an extra address": {
			config: machine("front", "ip=dhcp"), claims: []claim{needs(102, "net0", "s", person, "10.0.0.9"), needs(103, "net0", "r", person, "10.0.0.3")}, how: Wide, list: "0.0.0.0 10.0.0.0 10.0.0.3 10.0.0.4 10.0.0.7 10.0.0.8 10.0.0.10/31 10.0.0.12/30 " + link,
			ways: ways{"0.0.0.0": lab.All, "10.0.0.3": lab.All, "10.0.0.8": lab.All, "10.0.0.14": lab.All, "10.0.0.1": lab.None, "10.0.0.2": lab.None, "10.0.0.5": lab.None, "10.0.0.6": lab.None, "10.0.0.9": lab.None, "10.0.1.3": lab.None, "192.0.2.7": lab.None}},
		"nobody manages the addresses of its network": {
			config: machine("bare", "ip=10.0.2.4/28"), how: Open, list: everything,
			ways: ways{"10.0.2.4": lab.All, "192.0.2.7": lab.All, "2001:db8::1": lab.All, "fe80::1234": lab.All, "0.0.0.0": lab.All}},
		"a network of the provider": {
			config: machine("vmbr0", ""), how: Open, list: everything},
		"the protection is off": {
			config: machine("front", "ip=10.0.0.9/28"), off: true, how: Open, list: everything,
			ways: ways{"10.0.0.2": lab.All}},
		"the vDC is disabled": {
			config: machine("back", "ip=10.0.1.4/28"), how: Held, list: "10.0.1.4 " + link,
			ways: ways{"10.0.1.4": lab.All, "10.0.1.5": lab.None}},
		"a balancer while the protection is off": {
			config: machine("front", ""), claims: []claim{needs(100, "net0", "s", balancer, "10.0.0.5")}, off: true, how: Held, list: "10.0.0.5",
			ways: ways{"10.0.0.5": lab.All, "10.0.0.6": lab.None, "10.0.0.2": lab.None, "10.0.0.1": lab.None, "192.0.2.7": lab.None, link: older}},
		"another card of a balancer": {
			config: config{"net0": "virtio=" + mac + ",bridge=front,firewall=1", "net1": "virtio=BC:24:11:00:01:01,bridge=vmbr1,firewall=1"}, card: "net1", claims: []claim{needs(100, "net0", "s", balancer, "10.0.0.5")}, off: true, how: Open, list: everything},
		"a public address": {
			config: machine("vmbr1", "ip=203.0.113.10/24"), claims: []claim{needs(100, "net0", "", public, "203.0.113.10")}, how: Held, list: "203.0.113.10",
			ways: ways{"203.0.113.10": lab.All, "203.0.113.11": lab.None, "203.0.113.1": lab.None}},
		"a public address that was taken back": {
			config: machine("vmbr1", "ip=203.0.113.10/24"), claims: []claim{needs(100, "net0", "", public, "")}, how: Stopped, list: "255.255.255.255",
			ways: ways{"203.0.113.10": lab.None, "203.0.113.1": lab.None}},
		"an address that two guests share": {
			config: machine("front", "ip=10.0.0.9/28"), claims: []claim{needs(100, "net0", "s", person, "10.0.0.10"), needs(102, "net0", "s", person, "10.0.0.10")}, how: Held, list: "10.0.0.9 10.0.0.10 " + link,
			ways: ways{"10.0.0.10": lab.All, "10.0.0.11": lab.None}},
		"extra addresses that it must not have any more": {
			config: machine("front", "ip=10.0.0.9/28"), claims: []claim{needs(100, "net0", "s", person, "10.0.0.1"), needs(100, "net0", "s", person, "10.0.0.2"), needs(100, "net0", "s", person, "10.0.0.5"), needs(100, "net0", "s", person, "10.0.1.4"), needs(100, "net1", "s", person, "10.0.0.12"), needs(100, "net0", "s", person, "fe80::1")}, how: Held, list: "10.0.0.9 " + link,
			refused: "10.0.0.1 gateway, 10.0.0.2 taken, 10.0.0.5 taken, 10.0.1.4 outside, fe80::1 outside",
			ways:    ways{"10.0.0.1": lab.None, "10.0.0.2": lab.None, "10.0.0.5": lab.None, "fe80::1": lab.None, "10.0.0.12": lab.None}},
		"the address of its configuration is an extra one of another guest": {
			config: machine("front", "ip=10.0.0.10/28"), claims: []claim{needs(102, "net0", "s", person, "10.0.0.10")}, how: Wide, list: "0.0.0.0 10.0.0.0 10.0.0.3 10.0.0.4 10.0.0.7 10.0.0.8/31 10.0.0.11 10.0.0.12/30 " + link, refused: "10.0.0.10 taken",
			ways: ways{"10.0.0.10": lab.None}},
		"IPv6": {
			config: machine("front", "ip=10.0.0.9/28,ip6=FD00::9/64"), claims: []claim{needs(100, "net0", "s", person, "fd00::10")}, how: Held, list: "10.0.0.9 fd00::9 fd00::10 " + link,
			ways: ways{"fd00::9": lab.All, "fd00::10": lab.All, "fd00::11": lab.None, link: lab.All, "fe80::1234": lab.None}},
		"IPv6 of another guest": {
			config: machine("front", "ip=10.0.0.9/28,ip6=fd00::9/64"), claims: []claim{needs(102, "net0", "s", person, "fd00::9")}, how: Held, list: "10.0.0.9 " + link, refused: "fd00::9 taken",
			ways: ways{"fd00::9": lab.None}},
		"IPv6 by itself": {
			config: machine("front", "ip=10.0.0.9/28,ip6=auto"), how: Held, list: "10.0.0.9 " + link},
		"a container": {
			kind: "lxc", config: container("front", "ip=10.0.0.9/28,gw=10.0.0.1,ip6=fd00::9/64"), claims: []claim{needs(100, "net0", "s", For{Kind: Itself}, "10.0.0.9")}, how: Held, list: "10.0.0.9 fd00::9 " + link,
			ways: ways{"10.0.0.9": lab.All, "fd00::9": lab.All, "10.0.0.10": lab.None}},
		"a container that asks for a lease": {
			kind: "lxc", config: container("front", "ip=dhcp"), claims: []claim{needs(102, "net0", "s", For{Kind: Itself}, "10.0.0.3")}, how: Wide, list: strings.Replace(free, "10.0.0.3 ", "", 1),
			ways: ways{"0.0.0.0": lab.All, "10.0.0.3": lab.None}},
		// Proxmox adds the address to the set by itself, so the list cannot take it
		// away. That is why such a container must not be made.
		"a container with the address of another guest": {
			kind: "lxc", config: container("front", "ip=10.0.0.2/28"), how: Wide, list: free, refused: "10.0.0.2 taken",
			ways: ways{"10.0.0.2": older, "10.0.0.5": lab.None}},
		"a container with the address of another container": {
			kind: "lxc", config: container("front", "ip=10.0.0.9/28"), claims: []claim{needs(100, "net0", "s", For{Kind: Itself}, "10.0.0.9"), needs(102, "net0", "s", For{Kind: Itself}, "10.0.0.9")}, how: Wide,
			list: "0.0.0.0 10.0.0.0 10.0.0.3 10.0.0.4 10.0.0.7 10.0.0.8 10.0.0.10/31 10.0.0.12/30 " + link, refused: "10.0.0.9 taken"},
		"a stretched network, with its number on another cluster": {
			config: machine("wide", "ip=10.0.3.4/28"), rows: []string{gives("shared", "far", "10.0.3.4", "BC:24:11:00:00:44", "100")}, how: Wide, list: "0.0.0.0 10.0.3.0 10.0.3.2/31 10.0.3.5 10.0.3.6/31 10.0.3.8/29 " + link, refused: "10.0.3.4 taken",
			ways: ways{"10.0.3.4": lab.None, "10.0.3.5": lab.All}},
		"a second card of a guest in the same network": {
			config: machine("front", "ip=dhcp"), rows: []string{gives("s", "c", "10.0.0.3", "BC:24:11:00:00:33", "100")}, how: Wide, list: free,
			ways: ways{"10.0.0.3": lab.All}},
	} {
		t.Run(name, func(t *testing.T) {
			k := networks(t)
			apitest.Exec(t, k, test.rows...)
			card, kind := "net0", "qemu"
			if test.card != "" {
				card = test.card
			}
			if test.kind != "" {
				kind = test.kind
			}
			g := Guest{Conn: proxmox.Connection{ID: "c"}, Kind: kind, Node: "pve1", VMID: 100}
			nets, err := networksOf(t.Context(), k.DB, g.Conn.ID, test.config)
			if err != nil {
				t.Fatal(err)
			}
			all := g.cards(test.config, nets, test.claims, !test.off)
			got, there := all[card]
			if len(all) != strings.Count(fmt.Sprint(test.config), "bridge=") || !there {
				t.Fatalf("the cards are %v", all)
			}
			if list := strings.Join(got.Entries(), " "); got.How != test.how || list != test.list {
				t.Errorf("%s with %s\nwant %s with %s", got.How, list, test.how, test.list)
			}
			var refused []string
			for _, r := range got.Refused {
				refused = append(refused, r.IP.String()+" "+r.Why)
			}
			if text := strings.Join(refused, ", "); text != test.refused {
				t.Errorf("refused is %q, want %q", text, test.refused)
			}

			c := lab.New(t, "pve1", nil)
			c.Firewall(true)
			c.Put(100, lab.Guest{Kind: kind, Status: "running", Config: test.config})
			c.Wall(100, map[string]any{"enable": 1, "ipfilter": 1})
			for card, a := range all {
				c.GuestSet(100, "ipfilter-"+card, "", a.Entries()...)
			}
			for from, want := range test.ways {
				p := lab.Packet{VMID: 100, Card: card, From: from, To: "192.0.2.1", Proto: "tcp", Port: 443}
				if left := c.Leaves(p); left != want {
					t.Errorf("a packet from %s leaves through %s, want %s", from, left, want)
				}
				p.Proto = "arp"
				if left := c.Leaves(p); !strings.Contains(from, ":") && left != want {
					t.Errorf("ARP from %s leaves through %s, want %s", from, left, want)
				}
			}
		})
	}
}

// The network of public addresses is for cards that got one.
func TestPublicNetworkIsNotOpen(t *testing.T) {
	g, n := Guest{Conn: proxmox.Connection{ID: "c"}, Kind: "qemu", VMID: 100}, &network{Public: true}
	for _, on := range []bool{true, false} {
		if got := g.uses(card{name: "net1", bridge: "vmbr1", mac: mac}, n, nil, on); got.How != Stopped || strings.Join(got.Entries(), " ") != "255.255.255.255" {
			t.Errorf("a card without an address has %+v", got)
		}
	}
	mine := []claim{{Connection: "c", VMID: 100, Card: "net1", Who: public, Net: ip("203.0.113.10")}}
	if got := g.uses(card{name: "net1"}, n, mine, false); got.How != Held || strings.Join(got.Entries(), " ") != "203.0.113.10" {
		t.Errorf("a card with an address has %+v", got)
	}
}

// The look-up of ipam does not see a disabled vDC, whose guests still run.
func TestNetworkOfDisabledVDC(t *testing.T) {
	k := networks(t)
	if s, err := ipam.ByBridge(t.Context(), k.DB, "c", "back"); s != nil || err != nil {
		t.Fatalf("ipam finds %v %v", s, err)
	}
	n, err := networkOf(t.Context(), k.DB, "c", "back")
	if err != nil || n == nil || n.Subnet != "r" || n.Gateway != netip.MustParseAddr("10.0.1.1") {
		t.Fatalf("%+v %v", n, err)
	}
	for _, bridge := range []string{"", "bare", "nothing"} {
		if n, err := networkOf(t.Context(), k.DB, "c", bridge); n != nil || err != nil {
			t.Errorf("%q: %+v %v", bridge, n, err)
		}
	}
	apitest.Exec(t, k, `UPDATE vdc_subnets SET gateway = 'none' WHERE id = 's'`)
	if n, err := networkOf(t.Context(), k.DB, "c", "front"); err == nil {
		t.Errorf("a network without a readable gateway is %+v", n)
	}
}

// Entries writes the list as Proxmox keeps it.
func (a Allowed) Entries() []string {
	out := []string{}
	for _, p := range a.List {
		out = append(out, text(p))
	}
	return out
}
