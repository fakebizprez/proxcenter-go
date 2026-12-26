package lab

import (
	"fmt"
	"testing"
)

// What the tests of public addresses need of a cluster, see
// docs/public-addresses.md.
func TestPublicStage(t *testing.T) {
	t.Run("snapshots", publicSnapshots)
	t.Run("no quorum", publicQuorum)
	t.Run("resource pools", publicPools)
	t.Run("networks", publicNetworks)
}

// A snapshot has the cards of its time and not the firewall. A rollback brings them
// back and stops the guest.
func publicSnapshots(t *testing.T) {
	c := street(t)
	const guest = "/nodes/pve1/qemu/100"
	names := func() (out []string) {
		for _, row := range does(t, c, "GET", guest+"/snapshot").([]any) {
			out = append(out, fmt.Sprint(row.(obj)["name"], "<", row.(obj)["parent"]))
		}
		return out
	}
	was := c.Guest(100).Config["net1"]
	does(t, c, "POST", guest+"/snapshot", "snapname", "first", "description", "before")
	refuses(t, c, 500, "snapshot name 'first' already used", "POST", guest+"/snapshot", "snapname", "first")
	does(t, c, "PUT", guest+"/config", "delete", "net1", "ipconfig0", "ip=10.0.0.9/24")
	does(t, c, "POST", guest+"/snapshot", "snapname", "second")
	c.GuestSet(100, "ipfilter-net0", "[pc-wall]", "10.0.0.10")
	if got := fmt.Sprint(names()); got != "[first<<nil> second<first current<second]" {
		t.Errorf("the snapshots are %s", got)
	}
	if old := does(t, c, "GET", guest+"/snapshot/first/config").(obj); old["net1"] != was || old["ipconfig0"] != nil || old["snaptime"] == nil {
		t.Errorf("the first snapshot has %v", old)
	}
	refuses(t, c, 500, "snapshot 'none' does not exist", "GET", guest+"/snapshot/none/config")
	refuses(t, c, 500, "snapshot 'none' does not exist", "POST", guest+"/snapshot/none/rollback")

	does(t, c, "PUT", guest+"/config", "description", "of today")
	does(t, c, "POST", guest+"/snapshot/first/rollback")
	g := c.Guest(100)
	if g.Status != "stopped" || g.Config["net1"] != was || g.Config["ipconfig0"] != nil || g.Config["description"] != "of today" || g.Config["snaptime"] != nil {
		t.Errorf("after a rollback it is %s with %v", g.Status, g.Config)
	}
	if got := c.Sets(100); len(got) != 1 {
		t.Errorf("a rollback changed the firewall: %v", got)
	}
	if got := fmt.Sprint(names()); got != "[first<<nil> second<first current<first]" {
		t.Errorf("after a rollback the snapshots are %s", got)
	}
	does(t, c, "POST", guest+"/snapshot/second/rollback", "start", "1")
	if g := c.Guest(100); g.Status != "running" || g.Config["net1"] != nil {
		t.Errorf("after a rollback with a start it is %s with %v", g.Status, g.Config)
	}
	does(t, c, "DELETE", guest+"/snapshot/first")
	if got := fmt.Sprint(names()); got != "[second<<nil> current<second]" {
		t.Errorf("after a deletion the snapshots are %s", got)
	}
	does(t, c, "POST", guest+"/status/stop")
	does(t, c, "POST", guest+"/clone", "newid", "300")
	if got := does(t, c, "GET", "/nodes/pve1/qemu/300/snapshot").([]any); len(got) != 1 {
		t.Errorf("a clone has the snapshots %v", got)
	}
}

// Without a quorum a cluster still answers questions, and changes nothing.
func publicQuorum(t *testing.T) {
	c := street(t)
	c.AddNode("pve2")
	state := func() string {
		rows := does(t, c, "GET", "/cluster/status").([]any)
		return fmt.Sprint(rows[0].(obj)["quorate"], rows[1].(obj)["online"], rows[2].(obj)["online"])
	}
	c.Power("pve2", false)
	if got := state(); got != "1 1 0" {
		t.Errorf("with one node off: %s", got)
	}
	c.Quorum(false)
	if got := state(); got != "0 1 0" {
		t.Errorf("without a quorum: %s", got)
	}
	refuses(t, c, 500, "no quorum", "PUT", "/nodes/pve1/qemu/100/config", "name", "other")
	refuses(t, c, 500, "no quorum", "POST", "/nodes/pve1/qemu/100/firewall/ipset", "name", "x")
	if does(t, c, "GET", "/cluster/nextid", "vmid", "555") != "555" || c.Guest(100).name() != "web" {
		t.Error("it changed something, or does not answer")
	}
	c.Quorum(true)
	does(t, c, "PUT", "/nodes/pve1/qemu/100/config", "name", "other")
}

// A guest is in the same pool wherever somebody asks, however it came there.
func publicPools(t *testing.T) {
	c := street(t)
	c.Pool("shop", 100)
	c.Change(101, func(g *Guest) { g.Pool = "shop" })
	c.Put(102, Guest{Kind: "qemu"})
	in := func() string {
		var listed, members []string
		for _, row := range does(t, c, "GET", "/cluster/resources", "type", "vm").([]any) {
			listed = append(listed, fmt.Sprintf("%v %v", row.(obj)["vmid"], row.(obj)["pool"]))
		}
		for _, row := range does(t, c, "GET", "/pools/shop").(obj)["members"].([]any) {
			members = append(members, fmt.Sprint(row.(obj)["id"]))
		}
		return fmt.Sprint(listed, members)
	}
	if got := in(); got != "[100 shop 101 shop 102 <nil>] [qemu/100 lxc/101]" {
		t.Errorf("the pool has %s", got)
	}
	does(t, c, "PUT", "/pools/shop", "vms", "102")
	does(t, c, "PUT", "/pools/shop", "vms", "101,100", "delete", "1")
	if got := in(); got != "[100 <nil> 101 <nil> 102 shop] [qemu/102]" {
		t.Errorf("after two changes the pool has %s", got)
	}
	refuses(t, c, 500, "not empty", "DELETE", "/pools/shop")
	refuses(t, c, 500, "does not exist", "GET", "/pools/other")
}

// A bridge can be on some nodes only, and a VNet is there once it runs.
func publicNetworks(t *testing.T) {
	c := street(t)
	c.AddNode("pve2")
	c.Wire("pve2", obj{"iface": "vmbr5", "type": "bridge"}, obj{"iface": "vmbr5.7", "type": "vlan", "address": "10.7.0.2"})
	has := func(path, key string, pairs ...string) (out []string) {
		for _, row := range does(t, c, "GET", path, pairs...).([]any) {
			out = append(out, fmt.Sprint(row.(obj)[key]))
		}
		return out
	}
	if one, two := has("/nodes/pve1/network", "iface"), has("/nodes/pve2/network", "iface"); fmt.Sprint(one, two) != "[vmbr0 vmbr9] [vmbr0 vmbr9 vmbr5 vmbr5.7]" {
		t.Errorf("the nodes have %v and %v", one, two)
	}
	c.Stage("zones", "vlz", obj{"type": "vlan", "bridge": "vmbr5"})
	c.Stage("vnets", "public", obj{"type": "vnet", "zone": "vlz", "tag": 200})
	if got := has("/cluster/sdn/vnets", "vnet", "running", "1"); len(got) != 0 {
		t.Errorf("before it is applied %v runs", got)
	}
	c.Settle()
	if got := has("/cluster/sdn/vnets", "tag", "running", "1"); fmt.Sprint(got) != "[200]" {
		t.Errorf("once it is applied %v runs", got)
	}
}
