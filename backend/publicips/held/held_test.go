package held

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// One network has several names, and a card without a VLAN gets those of its bridge.
func TestNetwork(t *testing.T) {
	tagged := Network{Name: "vmbr1", Bridge: "vmbr1", VLAN: 200, VNets: map[string]int{"same": 200, "other": 300, "all": 0}}
	plain := Network{Name: "vmbr1", Bridge: "vmbr1", VNets: map[string]int{"other": 300, "all": 0}}
	vnet := Network{Name: "public", Bridge: "vmbr1", VLAN: 200, VNets: map[string]int{"public": 200, "other": 300}}
	alone := Network{Name: "routed", Bridge: "routed", VNets: map[string]int{"routed": 0}}
	for _, tt := range []struct {
		card string
		on   [4]bool // tagged, plain, vnet, alone
	}{
		{"virtio=BC:24:11:00:00:01,bridge=vmbr1,tag=200,firewall=1", [4]bool{true, false, true, false}},
		{"name=eth1,bridge=vmbr1,hwaddr=BC:24:11:00:00:01,tag=200", [4]bool{true, false, true, false}},
		{"virtio,bridge=vmbr1", [4]bool{true, true, true, false}},
		{"virtio,bridge=vmbr1,tag=300", [4]bool{}},
		{"virtio,bridge=vmbr1,trunks=100;150-250", [4]bool{true, true, true, false}},
		{"virtio,bridge=vmbr1,trunks=100;300-400", [4]bool{false, true, false, false}},
		{"virtio,bridge=vmbr1,tag=300,trunks=200", [4]bool{true, false, true, false}},
		{"virtio,bridge=vmbr1,tag=300,trunks=what", [4]bool{true, false, true, false}}, // what cannot be read may be it
		{"virtio,bridge=vmbr10,tag=200", [4]bool{}},
		{"virtio,bridge=public", [4]bool{false, false, true, false}},
		{"virtio,bridge=same", [4]bool{true, false, false, false}},
		{"virtio,bridge=other", [4]bool{}},
		{"virtio,bridge=all", [4]bool{true, true, false, false}},
		{"virtio,bridge=routed", [4]bool{false, false, false, true}},
		{"virtio", [4]bool{}},
		{"", [4]bool{}},
	} {
		for i, n := range []Network{tagged, plain, vnet, alone} {
			if got := n.Has(tt.card); got != tt.on[i] {
				t.Errorf("%q on %s (%s, %d): %v", tt.card, n.Name, n.Bridge, n.VLAN, got)
			}
		}
	}

	for name, on := range map[string][4]bool{
		"vmbr1": {true, true, true, false}, "same": {true, false, false, false}, "other": {false, true, false, false}, "all": {true, true, false, false},
		"public": {false, false, true, false}, "routed": {false, false, false, true}, "vmbr2": {},
	} {
		for i, n := range []Network{tagged, plain, vnet, alone} {
			if got := n.Under(name); got != on[i] {
				t.Errorf("who may use %s reaches %s (%s, %d): %v", name, n.Name, n.Bridge, n.VLAN, got)
			}
		}
	}

	for _, tt := range []struct {
		bridge      string
		first, last int
		on          [3]bool // tagged, plain, vnet
	}{
		{"vmbr1", 100, 199, [3]bool{false, true, false}}, {"vmbr1", 100, 200, [3]bool{true, true, true}}, {"vmbr1", 200, 200, [3]bool{true, true, true}},
		{"vmbr1", 201, 300, [3]bool{false, true, false}}, {"vmbr2", 100, 300, [3]bool{}},
		{"public", 1, 9, [3]bool{false, false, true}}, {"same", 1, 9, [3]bool{true, false, false}}, {"other", 1, 9, [3]bool{}},
	} {
		for i, n := range []Network{tagged, plain, vnet} {
			if got := n.Meets(tt.bridge, tt.first, tt.last); got != tt.on[i] {
				t.Errorf("VLANs %d-%d of %s and %s (%d): %v", tt.first, tt.last, tt.bridge, n.Name, n.VLAN, got)
			}
		}
	}
}

func TestNetworks(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "c1", "https://127.0.0.1:1", "x")
	apitest.Connect(t, k, "c2", "https://127.0.0.1:1", "x")
	if got, err := Networks(t.Context(), k.DB, "c1"); err != nil || len(got) != 0 {
		t.Errorf("without a pool: %v, %v", got, err)
	}
	apitest.Exec(t, k, `INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, rest_hours, created_at, updated_at) VALUES
		('p1', 'Main', 'c1', 'vmbr1', 200, 'vmbr1', 200, '{"same": 200}', '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now()),
		('p2', 'Else', 'c2', 'vmbr1', NULL, 'vmbr1', 0, '{}', '198.51.100.0/24', '198.51.100.1', '198.51.100.10', '198.51.100.20', 24, now(), now())`)
	want := []Network{{Pool: "Main", Name: "vmbr1", Bridge: "vmbr1", VLAN: 200, VNets: map[string]int{"same": 200}}}
	if got, err := Networks(t.Context(), k.DB, "c1"); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("the networks are %v, %v", got, err)
	}
}

// A card on a public network is a guest's own only while a row says so: with this
// number, this card and this hardware address.
func TestStray(t *testing.T) {
	k := apitest.New(t)
	apitest.Connect(t, k, "c1", "https://127.0.0.1:1", "x")
	apitest.Connect(t, k, "c2", "https://127.0.0.1:1", "x")
	type config = map[string]any
	const mac, other = "BC:24:11:00:00:01", "BC:24:11:00:00:02"
	public := func(mac string) string { return "virtio=" + mac + ",bridge=vmbr1,tag=200,firewall=1" }
	stray := func(connection string, vmid int, c config, want ...string) {
		t.Helper()
		if got, err := Stray(t.Context(), k.DB, connection, "qemu", vmid, c); err != nil || !slices.Equal(got, want) {
			t.Errorf("guest %d of %s with %v: %q, %v, want %q", vmid, connection, c, got, err, want)
		}
	}
	stray("c1", 100, config{"net0": public(mac)}) // no pool
	apitest.Exec(t, k, `INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, rest_hours, created_at, updated_at) VALUES
			('p1', 'Main', 'c1', 'vmbr1', 200, 'vmbr1', 200, '{"same": 200}', '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now()), ('p2', 'More', 'c1', 'routed', NULL, 'routed', 0, '{"routed": 0}', '198.51.100.0/24', '198.51.100.1', '198.51.100.10', '198.51.100.20', 24, now(), now())`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, owner_kind, mac, taken_at, busy) VALUES ('a', '203.0.113.10', 'p1', 'Main', 'v', 'V', 't', 'T', '', '`+mac+`', now(), true), ('b', '203.0.113.11', 'p1', 'Main', 'v', 'V', 't', 'T', 'balancer', '`+mac+`', now(), true)`,
		`INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, identity, card, mac, state, way, owned, created_at, updated_at) VALUES ('a', 'a', 'c1', 100, 'qemu', 'x', 'net1', '`+mac+`', 'attached', 'public', false, now(), now()), ('b', 'b', 'c1', 900, 'qemu', 'y', 'net1', '`+mac+`', 'attached', 'public', true, now(), now())`)

	stray("c1", 101, config{"name": "web", "net0": "virtio=" + mac + ",bridge=vmbr0", "net2": "virtio=" + mac + ",bridge=vmbr1,tag=300", "ipconfig0": "ip=203.0.113.10/24"})
	stray("c1", 101, nil)
	stray("c1", 101, config{"net1": public(mac)}, "net1")
	stray("c1", 101, config{"net10": "name=eth1,hwaddr=" + other + ",bridge=same", "net2": "virtio=" + other + ",bridge=routed", "net0": "virtio=" + other + ",bridge=vmbr1", "netx": public(mac), "net": public(mac)}, "net0", "net10", "net2")
	stray("c2", 101, config{"net1": public(mac)})

	stray("c1", 100, config{"net1": public(mac)})
	stray("c1", 100, config{"net1": "name=eth1,bridge=vmbr1,hwaddr=" + strings.ToLower(mac) + ",tag=200"})
	stray("c1", 100, config{"net1": public(other)}, "net1")
	stray("c1", 100, config{"net1": "virtio,bridge=vmbr1,tag=200"}, "net1")
	stray("c1", 100, config{"net2": public(mac)}, "net2")
	stray("c1", 100, config{"net1": public(mac), "net2": "virtio=" + mac + ",bridge=routed"}, "net2")
	stray("c1", 900, config{"net1": public(mac)}) // of a balancer
	// A container that has the number by now, with the card from an old backup.
	if got, err := Stray(t.Context(), k.DB, "c1", "lxc", 100, config{"net1": "name=eth1,bridge=vmbr1,hwaddr=" + mac + ",tag=200"}); err != nil || len(got) != 1 {
		t.Errorf("another guest with the number: %q, %v", got, err)
	}
	for _, state := range []string{"attaching", "detaching"} {
		apitest.Exec(t, k, `UPDATE public_ip_cards SET state = '`+state+`'`)
		stray("c1", 100, config{"net1": public(mac)})
	}

	card, err := On(t.Context(), k.DB, "c1", "qemu", 100)
	if err != nil || card == nil || card.Address != "203.0.113.10" || card.VDC != "v" || card.Tenant != "t" || card.Kind != "qemu" || card.Identity != "x" || card.Card != "net1" || card.MAC != mac || card.State != "detaching" || card.Way != "public" {
		t.Fatalf("the card is %+v, %v", card, err)
	}
	if card, err := On(t.Context(), k.DB, "c1", "qemu", 900); err != nil || card == nil || card.Owner != "balancer" {
		t.Errorf("the card of a balancer is %+v, %v", card, err)
	}
	for _, guest := range []struct {
		connection, kind string
		vmid             int
	}{{"c1", "qemu", 101}, {"c2", "qemu", 100}, {"c1", "lxc", 100}} {
		if card, err := On(t.Context(), k.DB, guest.connection, guest.kind, guest.vmid); err != nil || card != nil {
			t.Errorf("%v has %+v, %v", guest, card, err)
		}
	}
	// It is the guest with the card until something says for certain that it is another one.
	for name, tt := range map[string]struct {
		config config
		of     bool
	}{
		"the guest":                             {config{"smbios1": "uuid=X", "net1": public(mac)}, true},
		"it lost the card":                      {config{"smbios1": "uuid=X"}, true},
		"it lost its identifier":                {config{"net1": public(mac)}, true},
		"it lost both":                          {config{"net0": "virtio=" + other + ",bridge=vmbr0"}, true},
		"it has another identifier":             {config{"smbios1": "uuid=z", "net1": public(mac)}, true},
		"another one that is on the network":    {config{"smbios1": "uuid=z", "net3": public(other)}, true},
		"another one":                           {config{"smbios1": "uuid=z", "net1": "virtio=" + other + ",bridge=vmbr0"}, false},
		"another one without any network cards": {config{"smbios1": "uuid=z"}, false},
	} {
		if got := card.Of(tt.config); got != tt.of {
			t.Errorf("%s: %v", name, got)
		}
	}
	for tenant, want := range map[string]string{"t": "the public address 203.0.113.10", "default": "the public address 203.0.113.10", "other": "a public address", "": "a public address"} {
		if got := card.Called(tenant); got != want {
			t.Errorf("%q hears of %s", tenant, got)
		}
	}
	k.DB.Close()
	if got, err := Stray(t.Context(), k.DB, "c1", "qemu", 101, config{"net1": public(mac)}); err == nil {
		t.Errorf("without a database it says %q", got)
	}
	if card, err := On(t.Context(), k.DB, "c1", "qemu", 100); err == nil {
		t.Errorf("without a database it says %+v", card)
	}
}

// The provider can have guests of its own on the public network. Of theirs only those cards
// count that came from here, or have an address of somebody else. In a virtual datacenter
// every card counts.
func TestForeign(t *testing.T) {
	const given, unknown = "BC:24:11:00:01:02", "BC:24:11:00:01:99"
	k := apitest.New(t)
	apitest.Connect(t, k, "c1", "https://192.0.2.1", "x")
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('v', 't', 'c1', 'V', 'v', 'shop', false)`,
		`INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, rest_hours, created_at, updated_at) VALUES ('p1', 'Main', 'c1', 'vmbr1', 200, 'vmbr1', 200, '{}', '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, given_back_at, busy) VALUES ('a', '203.0.113.10', 'p1', 'Main', 'v', 'V', 't', 'T', '`+given+`', now(), now(), false), ('b', '203.0.113.11', 'p1', 'Main', 'v', 'V', 't', 'T', 'BC:24:11:00:01:03', now(), NULL, true)`)
	for name, tt := range map[string]struct {
		pool, mac, address string
		foreign            bool
	}{
		"a router":                         {"", unknown, "203.0.113.3", false},
		"a router in a pool of its own":    {"own", unknown, "203.0.113.3", false},
		"in a virtual datacenter":          {"shop", unknown, "203.0.113.3", true},
		"a card from here":                 {"", given, "203.0.113.3", true},
		"an address that was given back":   {"", unknown, "203.0.113.10", false},
		"an address that somebody has now": {"", unknown, "203.0.113.11", true},
	} {
		for kind, c := range map[string]map[string]any{
			"qemu": {"net3": "virtio=" + strings.ToLower(tt.mac) + ",bridge=vmbr1,tag=200", "ipconfig3": "ip=" + tt.address + "/24,gw=203.0.113.1"},
			"lxc":  {"net3": "name=eth3,bridge=vmbr1,hwaddr=" + tt.mac + ",ip=" + tt.address + "/24,tag=200"},
		} {
			got, err := Foreign(t.Context(), k.DB, "c1", tt.pool, kind, 105, c)
			if err != nil || (len(got) == 1) != tt.foreign {
				t.Errorf("%s of a %s: %q, %v", name, kind, got, err)
			}
			// The same cards at a guest from another cluster, also on a network of no pool.
			got, err = Carried(t.Context(), k.DB, "c1", tt.pool, kind, 105, c)
			if err != nil || (len(got) == 1) != tt.foreign {
				t.Errorf("%s of a %s from elsewhere: %q, %v", name, kind, got, err)
			}
			c["net3"] = strings.Replace(c["net3"].(string), "vmbr1", "vmbr7", 1)
			got, err = Carried(t.Context(), k.DB, "c1", tt.pool, kind, 105, c)
			if err != nil || (len(got) == 1) != (tt.mac == given) {
				t.Errorf("%s of a %s on another network: %q, %v", name, kind, got, err)
			}
			if words := Words(c, []string{"net3"}); words != "net3 with the public address "+tt.address {
				t.Errorf("it is called %q", words)
			}
		}
	}
}
