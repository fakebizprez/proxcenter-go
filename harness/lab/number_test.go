package lab

import "testing"

// The sentences are those of PVE::API2::Cluster and PVE::GuestID.
func TestNumbers(t *testing.T) {
	c := New(t, "pve1", nil)
	c.Put(100, Guest{Kind: "qemu", Config: obj{"name": "web"}})
	c.Put(101, Guest{Kind: "qemu", Config: obj{"name": "old"}})
	c.Drop(101)
	const ask, qemu = "/cluster/nextid", "/nodes/pve1/qemu"
	refuses(t, c, 400, "guest ID 100 is already in use", "GET", ask, "vmid", "100")
	if does(t, c, "GET", ask, "vmid", "101") != "101" || does(t, c, "GET", ask) != "101" {
		t.Error("without the option a number is free again")
	}
	c.GivesNumbers(NextID{Enforce: true, Unique: true, Lower: 100, Upper: 200})
	refuses(t, c, 400, "guest ID 100 is already in use", "GET", ask, "vmid", "100")
	refuses(t, c, 400, "guest ID 101 was used before", "GET", ask, "vmid", "101")
	refuses(t, c, 400, "guest ID 200 is not below the upper boundary 200", "GET", ask, "vmid", "200")
	refuses(t, c, 500, "guest ID 101 was used before", "POST", qemu, "vmid", "101")
	refuses(t, c, 500, "guest ID 101 was used before", "POST", qemu+"/100/clone", "newid", "101", "full", "1")
	if does(t, c, "GET", ask) != "102" {
		t.Error("a retired number is offered")
	}
	c.GivesNumbers(NextID{Enforce: true, Lower: 150})
	refuses(t, c, 400, "guest ID 120 is below the lower boundary 150", "GET", ask, "vmid", "120")
}
