package servertest

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// StartAddressed is StartDB for a server that waits only a moment for the nodes before
// a public address goes on.
func StartAddressed(t testing.TB) (*httptest.Server, *pgxpool.Pool) {
	t.Helper()
	was := publicips.Taking
	publicips.Taking = 50 * time.Millisecond
	t.Cleanup(func() { publicips.Taking = was }) // runs after the server has stopped
	return StartDB(t)
}

// NewAddressed is NewWalled with a second node, pve2, and the bridge vmbr1 for a public
// network with the VLAN 200, which only pve1 has. Some of 203.0.113.0/24 is in use
// already: .12 by the provider's machine router (110), .20 by pve1 itself. The machine
// app has a card there that nobody got from ProxCenter.
func NewAddressed(t testing.TB) *lab.Cluster {
	t.Helper()
	c := NewWalled(t)
	c.AddNode("pve2")
	c.Shared()
	c.Wire("pve1", map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1},
		map[string]any{"iface": "vmbr1.200", "type": "vlan", "address": "203.0.113.20", "cidr": "203.0.113.20/24"})
	c.Put(110, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "router", "smbios1": "uuid=router", "net1": "virtio=BC:24:11:00:01:10,bridge=vmbr1,tag=200", "ipconfig1": "ip=203.0.113.12/24,gw=203.0.113.1"}})
	c.Change(102, func(g *lab.Guest) { g.Config["net1"] = "virtio=BC:24:11:00:01:12,bridge=vmbr1,tag=200" })
	return c
}

// Assign lets the virtual datacenter v1 take an address of a pool, puts it on a machine
// and waits until it is there. ask sends a request as somebody who may, and returns what
// is under data.
func Assign(t testing.TB, ask func(method, path string, body any) (map[string]any, error), pool, address string, vmid int) (id string) {
	t.Helper()
	const mine = "/api/v1/vdcs/v1/public-ips"
	do := func(method, path string, body any) map[string]any {
		t.Helper()
		out, err := ask(method, mine+path, body)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return out
	}
	id = do("POST", "", map[string]any{"pool": pool, "address": address, "note": "shop"})["id"].(string)
	plan := do("GET", fmt.Sprintf("/%s/plan?type=qemu&vmid=%d&way=public", id, vmid), nil)
	do("POST", "/"+id+"/attach", map[string]any{"type": "qemu", "vmid": vmid, "way": "public", "seen": plan["seen"]})
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		a := do("GET", "/"+id, nil)
		if a["state"] == "attached" {
			return id
		}
		if time.Now().After(end) {
			t.Fatalf("the address is not on the guest: %v", a)
		}
	}
}
