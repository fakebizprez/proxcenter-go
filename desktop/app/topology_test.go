package app

import (
	"fmt"
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestDraw(t *testing.T) {
	office, dmz := client.Segment{Key: "vlan-20", Name: "VLAN 20", Via: "vmbr0"}, client.Segment{Key: "bridge-vmbr1", Name: "vmbr1", Via: "vmbr1"}
	c := client.Cluster{Nodes: []client.Node{
		{Name: "pve1", Guests: []client.Guest{{Kind: "qemu", VMID: 101, Name: "b"}, {Kind: "qemu", VMID: 100, Name: "a"}}},
		{Name: "pve2", Guests: []client.Guest{{Kind: "lxc", VMID: 200, Name: "c"}, {Kind: "lxc", VMID: 201, Name: "d"}}},
	}}
	every := func(client.Node, client.Guest) bool { return true }
	d := draw(c, map[string][]client.Segment{"qemu/100": {office, dmz}, "qemu/101": {office}, "lxc/200": {}}, every)
	if len(d.rows) != 6 || d.rows[1].name != "a" || d.silent != 1 || d.more != 0 || fmt.Sprint(d.lines) != "[{1 0} {1 1} {2 0}]" {
		t.Errorf("%+v", d)
	}
	if len(d.nets) != 2 || d.nets[0].guests != 2 || d.nets[1].at+netHigh+netGap > d.nets[0].at && d.nets[0].at+netHigh+netGap > d.nets[1].at {
		t.Errorf("networks lie on each other: %+v", d.nets)
	}
	if d.height < 6*rowHigh || d.nets[0].at < 0 || d.nets[1].at < 0 {
		t.Errorf("%+v does not fit", d)
	}
	for i := range 2 * mostDrawn {
		c.Nodes[0].Guests = append(c.Nodes[0].Guests, client.Guest{Kind: "qemu", VMID: 1000 + i, Name: fmt.Sprint(i)})
	}
	if d := draw(c, nil, every); len(d.rows) != mostDrawn+2 || d.more != mostDrawn+4 {
		t.Errorf("%d rows, %d left out", len(d.rows), d.more)
	}
}

func TestTopology(t *testing.T) {
	w, _, pve, _ := ada(t)
	pve.Answer("GET /nodes/pve1/qemu/100/config", map[string]any{"name": "web", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20", "net1": "virtio=BC:24:11:00:00:02,bridge=vmbr1"})
	pve.Answer("GET /nodes/pve2/lxc/200/config", map[string]any{"hostname": "dns", "net0": "name=eth0,bridge=vmbr0,tag=20,ip=10.0.0.5/24"})
	w.click("Topology")
	w.until("VLAN 20", true)
	w.until("vmbr0, 2 guests", true)
	w.until("vmbr1", true)
	w.picture("topology")
	w.click("vmbr1")
	w.picture("topology-net")
	w.fill("Search the picture", "dns")
	w.until("vmbr1", false)
	w.click("dns")
	w.click("Open the guest")
	w.until("Container 200 on pve2", true)
	w.tracked()
}
