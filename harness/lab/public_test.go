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
