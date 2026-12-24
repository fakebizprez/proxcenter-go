package sdn

import (
	"net/netip"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

func TestRanges(t *testing.T) {
	network := netip.MustParsePrefix("10.0.0.0/24")
	for _, bad := range []any{"10.0.0.1-", "-", "10.0.0.1-10.0.0.2-10.0.0.3", []any{Row{"start": "10.0.0.1"}}, "10.0.0.1-fd00::1"} {
		if got, err := wantedRanges(bad, network); err == nil && len(got) > 0 {
			t.Errorf("%v gives %v", bad, got)
		}
	}
	got, err := wantedRanges("10.0.0.1-10.0.0.2\n 10.0.0.5 - 10.0.0.9,", network)
	if err != nil || len(got) != 2 || got[1] != (addressRange{"10.0.0.5", "10.0.0.9"}) {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestDNSName(t *testing.T) {
	for name, want := range map[string]bool{"a": true, "a.b-c.d": true, "a.": false, "-a": false, "a b": false} {
		if dnsName(name) != want {
			t.Errorf("dnsName(%q) = %v", name, !want)
		}
	}
}

// A change must not put characters into the form that a check has not seen.
func TestZoneFormRefusesOddText(t *testing.T) {
	for _, o := range []loose.Object{
		{"nodes": "pve1\x00"}, {"nodes": []any{"a/b"}}, {"ipam": "pve&x=1"}, {"mtu": "1500.5"}, {"mtu": true}, {"mtu": []any{1500.0}},
	} {
		if form, err := zoneForm(o, false, "simple"); err == nil {
			t.Errorf("%v gives %v", o, form)
		}
	}
	if _, err := zoneForm(loose.Object{"bridge": "vmbr0/../x"}, false, "vlan"); err == nil {
		t.Error("a bridge may hold a path")
	}
	if _, err := zoneForm(loose.Object{"peers": "fe80::1%eth0"}, false, "vxlan"); err == nil {
		t.Error("a peer may name an interface")
	}
}
