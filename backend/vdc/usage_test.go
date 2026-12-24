package vdc

import (
	"encoding/json"
	"testing"
)

func TestDriveSize(t *testing.T) {
	for drive, want := range map[string]float64{
		"local-lvm:vm-1-disk-0,size=32G": 32 << 30,
		"a:b,size=528K,efitype=4m":       528 << 10,
		"a:b,size=1.5TiB":                1.5 * (1 << 40),
		"a:b,size=1048576":               1 << 20,
		"a:b,size=big":                   0,
		"a:b":                            0,
	} {
		if got := driveSize(drive); got != want {
			t.Errorf("driveSize(%q) = %v, want %v", drive, got, want)
		}
	}
}

func TestAttachedDisks(t *testing.T) {
	vm := map[string]any{
		"scsi0": "x:1,size=1M", "virtio12": "x:2,size=1M", "efidisk0": "x:3,size=1M", "tpmstate0": "x:4,size=1M",
		"ide0": "none,media=cdrom,size=1M", "ide1": "cdrom,size=1M", "ide2": "local:iso/a.iso,size=1M", "sata0": "x:a.ISO,size=1M",
		"ide3": "x:cloudinit,media=cdrom,size=1M", "unused0": "x:5,size=1M", "scsihw": "size=1M", "memory": 5.0, "mp0": "x:6,size=1M",
	}
	if got := attachedDisks(vm, "qemu"); got != 5<<20 {
		t.Errorf("a VM has %v bytes, want 5 MB", got)
	}
	ct := map[string]any{"rootfs": "x:1,size=1M", "mp0": "x:2.iso,size=1M", "scsi0": "x:3,size=1M", "mp1": "/mnt/host,mp=/data"}
	if got := attachedDisks(ct, "lxc"); got != 2<<20 {
		t.Errorf("a container has %v bytes, want 2 MB", got)
	}
}

func TestCleanTransport(t *testing.T) {
	const plain = `{"mode":"cluster","sharing":"shared","vniRangeStart":null,"vniRangeEnd":null,"peers":[],"mtu":1400,"vlanId":null,"device":null,"cidr":null,"nodeAddresses":{}}`
	for name, tc := range map[string]struct{ in, want string }{
		"cluster":            {`{"mode":"cluster","sharing":"shared","mtu":1400,"peers":["10.0.0.1"],"vlanId":5}`, plain},
		"unknown mode":       {`{"mode":"x","sharing":"x","mtu":1400}`, plain},
		"dedicated cluster":  {`{"mode":"cluster","sharing":"dedicated","mtu":1400}`, plain},
		"half a range":       {`{"mode":"cluster","mtu":1400,"vniRangeStart":5}`, plain},
		"peers without one":  {`{"mode":"peers","mtu":1400,"peers":[" "]}`, plain},
		"peer that is none":  {`{"mode":"peers","mtu":1400,"peers":["host"]}`, plain},
		"device too long":    {`{"mode":"transport","mtu":1400,"vlanId":4000,"device":"enp65s0f0np0","cidr":"10.0.0.0/24","nodeAddresses":{"a":"10.0.0.1"}}`, plain},
		"node outside":       {`{"mode":"transport","mtu":1400,"vlanId":40,"device":"bond0","cidr":"10.0.0.0/24","nodeAddresses":{"a":"10.0.1.1"}}`, plain},
		"address used twice": {`{"mode":"transport","mtu":1400,"vlanId":40,"device":"bond0","cidr":"10.0.0.0/24","peers":["10.0.0.1"],"nodeAddresses":{"a":"10.0.0.1"}}`, plain},
		"peers": {`{"mode":"peers","sharing":"dedicated","mtu":1400,"vniRangeStart":5,"vniRangeEnd":6,"peers":["010.0.0.1","FD00::1","fd00::1"]}`,
			`{"mode":"peers","sharing":"dedicated","vniRangeStart":null,"vniRangeEnd":null,"peers":["010.0.0.1","fd00::1"],"mtu":1400,"vlanId":null,"device":null,"cidr":null,"nodeAddresses":{}}`},
		"transport": {`{"mode":"transport","mtu":1400,"vniRangeStart":5,"vniRangeEnd":6,"vlanId":40,"device":" bond0 ","cidr":"10.0.0.7/24","peers":["192.0.2.1"],"nodeAddresses":{"a":"10.0.0.1","b":""}}`,
			`{"mode":"transport","sharing":"shared","vniRangeStart":5,"vniRangeEnd":6,"peers":["192.0.2.1"],"mtu":1400,"vlanId":40,"device":"bond0","cidr":"10.0.0.0/24","nodeAddresses":{"a":"10.0.0.1"}}`},
	} {
		var in Transport
		if err := json.Unmarshal([]byte(tc.in), &in); err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(in.clean()); string(got) != tc.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, tc.want)
		}
	}
}
