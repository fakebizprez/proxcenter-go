package servertest

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// NewWalled starts a cluster that keeps a firewall, with the guests of the virtual
// datacenter "Shop": the machine web (100) with an address, the container box (101)
// with one, and the machine app (102) that asks for a lease. None has a wall. Call
// Walled once the server knows the cluster.
func NewWalled(t testing.TB) *lab.Cluster {
	t.Helper()
	c := lab.New(t, "pve1", nil)
	c.Pools("vdc-acme-shop")
	c.Firewall(true)
	c.NameServers("192.0.2.53")
	c.Put(100, lab.Guest{Kind: "qemu", Status: "running", Pool: "vdc-acme-shop", Config: map[string]any{"name": "web", "smbios1": "uuid=web", "agent": "1", "net0": "virtio=BC:24:11:00:01:00,bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.3/28,gw=10.0.0.1"}})
	c.Put(101, lab.Guest{Kind: "lxc", Status: "running", Pool: "vdc-acme-shop", Config: map[string]any{"hostname": "box", "net0": "name=eth0,bridge=front,firewall=1,hwaddr=BC:24:11:00:01:01,ip=10.0.0.4/28,gw=10.0.0.1"}})
	c.Put(102, lab.Guest{Kind: "qemu", Status: "running", Pool: "vdc-acme-shop", Config: map[string]any{"name": "app", "smbios1": "uuid=app", "net0": "virtio=BC:24:11:00:01:02,bridge=front,firewall=1", "ipconfig0": "ip=dhcp"}})
	return c
}

// Walled gives a tenant the virtual datacenter "Shop" (v1) of NewWalled, whose network
// "front" has the addresses of 10.0.0.0/28.
func Walled(t testing.TB, db *pgxpool.Pool, tenant, cluster string) {
	t.Helper()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v1', $1, $2, 'Shop', 'shop', 'vdc-acme-shop', 'z')`, []any{tenant, cluster}},
		{`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1') ON CONFLICT DO NOTHING`, nil},
		{`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n', 'v1', 'front', 'Front', 1)`, nil},
		{`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s', 'n', '10.0.0.0/28', '10.0.0.1')`, nil},
	} {
		if _, err := db.Exec(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
}
