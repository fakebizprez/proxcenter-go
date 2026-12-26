package balance

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// A guest with a public address goes only where the network of that address is, whoever
// the address is for.
func TestPublicNetworkIsMissing(t *testing.T) {
	k := apitest.New(t)
	c := lab.New(t, "a", nil)
	c.AddNode("bare")
	apitest.Connect(t, k, "c1", c.URL, lab.Token)
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'c1', 'V', 'v', 'shop')`)
	heldtest.Pool(t, k, "c1")
	c.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "web", "smbios1": "uuid=one", "net1": heldtest.Card}})
	c.Put(101, lab.Guest{Kind: "lxc", Status: "running", Config: map[string]any{"hostname": "box", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02", "net1": heldtest.Box}})
	c.Put(102, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "plain", "smbios1": "uuid=two"}})
	conn, err := k.Loader.PVE(t.Context(), proxmox.System("default"), "c1")
	if err != nil {
		t.Fatal(err)
	}
	where := func() (string, []Stuck) {
		t.Helper()
		moves, stuck, err := Leaving(t.Context(), k, conn, "a")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range moves {
			out = append(out, m.Name+" "+m.To)
		}
		return strings.Join(out, ", "), stuck
	}
	heldtest.Give(t, k, "c1", "v", "lxc", 101, "bc:24:11:00:00:02", `{}`)
	for _, tt := range []struct{ name, change, stays string }{
		{"a container", `SELECT 1`, "box"},
		{"a machine", `UPDATE public_ip_cards SET kind = 'qemu', vmid = 100, identity = 'one'`, "web"},
		{"a machine of a balancer", `WITH a AS (UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b') UPDATE public_ip_cards SET owned = true, way = 'shared'`, "web"},
	} {
		apitest.Exec(t, k, tt.change)
		moves, stuck := where()
		if strings.Contains(moves, tt.stays) || !strings.Contains(moves, "plain bare") || len(stuck) != 1 || stuck[0].Name != tt.stays || stuck[0].Reason != "The node bare does not have the network of its public address." {
			t.Errorf("%s: %s, stuck %+v", tt.name, moves, stuck)
		}
	}
	// A node with the network takes it.
	c.AddNode("good")
	if moves, stuck := where(); !strings.Contains(moves, "web good") || len(stuck) != 0 {
		t.Errorf("with another node: %s, stuck %+v", moves, stuck)
	}
	// Another guest that has the number by now is not held back.
	c.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "new", "smbios1": "uuid=three"}})
	c.Power("good", false)
	if moves, stuck := where(); !strings.Contains(moves, "new bare") || len(stuck) != 0 {
		t.Errorf("another guest: %s, stuck %+v", moves, stuck)
	}
}
