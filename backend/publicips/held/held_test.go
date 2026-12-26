package held

import (
	"reflect"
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
