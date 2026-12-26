// Package heldtest puts public addresses into a database, for the tests of packages that
// have to leave them alone. It asks no cluster: a test gives its guest the card.
package heldtest

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

const (
	Address = "203.0.113.10"
	MAC     = "BC:24:11:0A:00:10"

	// Card and Cloud are the lines net1 and ipconfig1 of a machine that has the address,
	// and Box is the line net1 of a container.
	Card  = "virtio=" + MAC + ",bridge=vmbr1,tag=200,firewall=1"
	Cloud = "ip=" + Address + "/24,gw=203.0.113.1"
	Box   = "name=eth1,hwaddr=" + MAC + ",bridge=vmbr1,tag=200," + Cloud + ",firewall=1"
)

// Pool makes the pool Main on a cluster: 203.0.113.10 to 203.0.113.20 on the VLAN 200 of
// vmbr1, where the VNet pubnet is another name for it. vmbr1 is missing on the node bare.
func Pool(t *testing.T, k *api.Kit, connection string) {
	t.Helper()
	apitest.Exec(t, k, `INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, rest_hours, looked_at, missing_on, created_at, updated_at)
		VALUES ('main', 'Main', '`+connection+`', 'vmbr1', 200, 'vmbr1', 200, '{"pubnet": 200}', '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now() AT TIME ZONE 'UTC', '{bare}', now(), now())`)
}

// Give writes down that a guest of a virtual datacenter has the address at net1. identity
// is what it is known by, as package known has it. took is what its private card gave up, as public_ip_cards has it, such as
// {"gateways": [{"card": "net0", "bridge": "net", "ip": "10.0.0.3/24", "gateway": "10.0.0.1"}]}.
func Give(t *testing.T, k *api.Kit, connection, vdc, kind string, vmid int, identity, took string) {
	t.Helper()
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, busy)
		SELECT 'address', $1, 'main', 'Main', v.id, v.name, v.tenant_id, v.tenant_id, $2, now(), true FROM vdcs v WHERE v.id = $3`, Address, MAC, vdc); err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, identity, card, mac, state, way, took, created_at, updated_at)
		VALUES ('card', 'address', $1, $2, $3, $6, 'net1', $4, 'attached', 'public', $5, now(), now())`, connection, vmid, kind, MAC, took, identity); err != nil {
		t.Fatal(err)
	}
}
