package lab

import "testing"

// Every card needs SDN.Use on its network, with its VLAN: a new one, one that is changed
// or taken out, and those of a copy.
func TestCardsNeedARight(t *testing.T) {
	c := New(t, "pve1", nil)
	c.Stage("zones", "vlz", obj{"type": "vlan", "bridge": "vmbr1"})
	c.Stage("vnets", "pubnet", obj{"type": "vnet", "zone": "vlz", "tag": 200})
	c.Settle()
	c.Put(100, Guest{Kind: "qemu", Status: "stopped", Config: obj{"name": "web", "net0": "virtio=" + webMAC + ",bridge=vmbr0,tag=7"}})
	const qemu = "/nodes/pve1/qemu"
	c.Denied("SDN.Use /sdn/zones/localnetwork/vmbr0", "SDN.Use /sdn/zones/vlz")
	refuses(t, c, 403, "/sdn/zones/localnetwork/vmbr0/7, SDN.Use", "PUT", qemu+"/100/config", "net0", "virtio="+webMAC+",bridge=vmbr9")
	refuses(t, c, 403, "/sdn/zones/localnetwork/vmbr0/7, SDN.Use", "PUT", qemu+"/100/config", "delete", "net0")
	refuses(t, c, 403, "/sdn/zones/vlz/pubnet, SDN.Use", "PUT", qemu+"/100/config", "net1", "virtio,bridge=pubnet")
	refuses(t, c, 403, "SDN.Use", "POST", qemu+"/100/clone", "newid", "101", "full", "1")
	refuses(t, c, 403, "SDN.Use", "POST", qemu, "vmid", "102", "net0", "virtio,bridge=pubnet")
	does(t, c, "PUT", qemu+"/100/config", "cores", "2", "net1", "virtio,bridge=vmbr9")
	if c.Guest(101) != nil || c.Guest(102) != nil || c.Guest(100).Config["net1"] == nil {
		t.Error("what was refused is there, or what may be is not")
	}
}
