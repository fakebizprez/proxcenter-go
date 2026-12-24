package k8snodes

import (
	"fmt"
	"testing"
)

func TestAddresses(t *testing.T) {
	for _, c := range []struct {
		kind   string
		config map[string]any
		want   string
	}{
		{"qemu", map[string]any{"net0": "virtio", "ipconfig0": "gw=10.0.0.1,ip=10.0.0.5/24"}, "[10.0.0.5]"},
		{"qemu", map[string]any{"ipconfig0": "ip=10.0.0.5/24"}, "[]"}, // no such card
		{"qemu", map[string]any{"net1": "virtio", "ipconfig1": "ip=dhcp,ip6=fd00::5/64"}, "[]"},
		{"qemu", map[string]any{"net0": "ip=10.0.0.5/24"}, "[]"},
		{"lxc", map[string]any{"net0": "name=eth0,ip=10.0.0.6"}, "[10.0.0.6]"},
		{"lxc", map[string]any{"net0": 5.0}, "[]"},
	} {
		if got := fmt.Sprint(addresses(c.config, c.kind)); got != c.want {
			t.Errorf("%s %v: %s", c.kind, c.config, got)
		}
	}
}

func TestUUIDOf(t *testing.T) {
	for line, want := range map[any]string{
		"serial=x,uuid=AAAAAAAA-2222-4333-8444-555555555555": "aaaaaaaa-2222-4333-8444-555555555555", "uuid=aaaa": "", nil: "",
	} {
		if got := uuidOf(map[string]any{"smbios1": line}); got != want {
			t.Errorf("%v: %q", line, got)
		}
	}
}
