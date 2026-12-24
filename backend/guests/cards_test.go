package guests

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func TestFirewallCards(t *testing.T) {
	for name, tt := range map[string]struct {
		config object
		want   Cards
	}{
		"none":    {object{"name": "firewall=1", "netx": "firewall=1"}, Cards{0, false, []int{}}},
		"one on":  {object{"net0": "virtio=x,firewall=0,tag=20", "net1": "firewall=1,tag=7", "net2": "tag=20"}, Cards{3, true, []int{7, 20}}},
		"similar": {object{"net0": "virtio=x,firewall=10,vtag=3", "net1": 5.0}, Cards{2, false, []int{}}},
	} {
		if got := firewallCards(tt.config); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestConfigurationCopies(t *testing.T) {
	inv := &inventory{agents: &agents{}}
	c := Copies{inv.of(proxmox.Connection{ID: "c1"}), proxmox.Connection{ID: "c1"}}
	if _, ok := c.Cards("qemu", "100"); ok || c.SetFirewall("qemu", "100", true) {
		t.Error("a guest nobody read is known")
	}
	c.Keep("qemu", "100", 5, object{"net0": "virtio=x"})
	c.Keep("qemu", "101", 5, object{"name": "no cards"})
	if !c.SetFirewall("qemu", "100", true) || !c.SetFirewall("qemu", "101", true) {
		t.Error("a copy is missing")
	}
	if got, _ := c.Cards("qemu", "100"); !got.Firewall {
		t.Error("the copy did not follow")
	}
	if got, _ := c.Cards("qemu", "101"); got.Firewall {
		t.Error("a guest without cards counts as filtered")
	}
	if k := c.fleet.configs["qemu/100"]; !k.fresh(5) || k.fresh(6) {
		t.Error("the list of guests would read it again, or trust it after a resize")
	}
}

func TestReadsStop(t *testing.T) {
	c := Copies{(&inventory{agents: &agents{}}).of(proxmox.Connection{ID: "c1"}), proxmox.Connection{ID: "c1"}}
	reads := c.Reads(time.Now().Add(time.Minute))
	calls := 0
	read := func(err error) error {
		return reads.Do(context.Background(), "qemu", "pve1", "100", func() error { calls++; return err })
	}
	if refused := errors.New("no"); !errors.Is(read(refused), refused) || read(nil) != nil {
		t.Error("a refusal stopped the reads")
	}
	if read(&proxmox.ConnError{Class: proxmox.NoAnswer}) == nil || read(nil) == nil || calls != 3 {
		t.Errorf("%d calls, want none after a timeout", calls)
	}
	late := c.Reads(time.Now().Add(-time.Second))
	if late.Do(context.Background(), "qemu", "pve1", "100", func() error { return nil }) == nil {
		t.Error("a read began too late")
	}
}
