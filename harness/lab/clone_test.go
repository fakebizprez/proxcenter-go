package lab

import (
	"fmt"
	"strings"
	"testing"
)

// A full clone can go to another storage. It can go to another node only when that one
// reaches the disks too.
func TestCloneElsewhere(t *testing.T) {
	c := New(t, "pve1", nil)
	c.AddNode("pve2")
	c.Storage("fast", obj{"type": "lvmthin", "content": "images"})
	c.Put(9000, Guest{Kind: "qemu", Config: obj{"name": "base", "template": 1, "smbios1": "uuid=aa", "scsi0": "disks:base-9000-disk-0,size=8G", "ide2": "disks:vm-9000-cloudinit,media=cdrom"}})
	const clone = "/nodes/pve1/qemu/9000/clone"
	refuses(t, c, 500, "storage 'none' does not exist", "POST", clone, "newid", "101", "full", "1", "storage", "none")
	refuses(t, c, 500, "can't clone to non-shared storage 'disks'", "POST", clone, "newid", "101", "full", "1", "target", "pve2")
	refuses(t, c, 500, "no such cluster node 'pve3'", "POST", clone, "newid", "101", "full", "1", "target", "pve3")
	if c.Guest(101) != nil {
		t.Fatal("a refusal made a machine")
	}
	does(t, c, "POST", clone, "newid", "101", "name", "one", "full", "1", "storage", "fast")
	g := c.Guest(101)
	if g.Node != "pve1" || g.Config["scsi0"] != "fast:vm-101-disk-0,size=8G" || g.Config["ide2"] != "fast:vm-101-cloudinit,media=cdrom" || g.Config["storage"] != nil || g.Config["name"] != "one" || g.Config["smbios1"] == "uuid=aa" {
		t.Errorf("the clone on another storage: %+v", g)
	}
	c.Shared()
	does(t, c, "POST", clone, "newid", "102", "full", "1", "target", "pve2")
	if g := c.Guest(102); g.Node != "pve2" || g.Config["target"] != nil || g.Config["scsi0"] != "disks:vm-102-disk-0,size=8G" {
		t.Errorf("the clone on another node: %+v", g)
	}
	task := fmt.Sprint(does(t, c, "GET", "/nodes/pve1/tasks", "typefilter", "qmclone", "vmid", "9000", "source", "all"))
	if strings.Count(task, "UPID:pve1:") != 2 {
		t.Errorf("the tasks are those of the node of the source: %s", task)
	}
}

// The bridges of a node are its own, and the VNets of the zones that it is in.
func TestBridges(t *testing.T) {
	c := New(t, "pve1", nil)
	c.AddNode("pve2")
	c.Wire("pve1", obj{"iface": "vmbr2", "type": "bridge"}, obj{"iface": "eno3", "type": "eth"})
	c.Stage("zones", "all", obj{"type": "vxlan"})
	c.Stage("zones", "some", obj{"type": "vlan", "nodes": "pve2,pve3"})
	c.Stage("vnets", "front", obj{"zone": "all"})
	c.Stage("vnets", "back", obj{"zone": "some"})
	names := func(node string, pairs ...string) string {
		var out []string
		for _, row := range does(t, c, "GET", "/nodes/"+node+"/network", pairs...).([]any) {
			out = append(out, row.(obj)["iface"].(string))
		}
		return strings.Join(out, " ")
	}
	if got := names("pve1", "type", "any_bridge"); got != "vmbr0 vmbr9 vmbr2" {
		t.Errorf("before the VNets are applied: %s", got)
	}
	c.Settle()
	for node, want := range map[string]string{"pve1": "vmbr0 vmbr9 vmbr2 front", "pve2": "vmbr0 vmbr9 back front"} {
		if got := names(node, "type", "any_bridge"); got != want {
			t.Errorf("%s has the bridges %s", node, got)
		}
	}
	if got := names("pve1"); got != "vmbr0 vmbr9 eno3 vmbr2" {
		t.Errorf("all interfaces of pve1: %s", got)
	}
}
