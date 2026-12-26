package vdcnet

import (
	"strings"
	"testing"
)

// The VLAN of public addresses counts as taken on its bridge, also when somebody gave a
// vDC a pool of VLANs with it past the checks.
func TestVLANPoolOverPublicVLAN(t *testing.T) {
	w, calls, _ := stage(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := w.DB.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	pool := func(tag string) {
		t.Helper()
		exec(`DELETE FROM public_ip_pools`)
		exec(`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, created_at, updated_at)
			VALUES ('p', 'Main', 'c1', 'vmbr1', 'vmbr1', ` + tag + `, '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`)
	}
	exec(`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('a', 'v1', 'vmbr1', 200, 202), ('b', 'v2', 'vmbr1', 200, 202), ('c', 'v1', 'vmbr2', 200, 202)`)
	add := func(vdc, bridge string, tag int) (int, error) {
		t.Helper()
		in := wishes{name: "web", kind: "vlan", bridge: bridge}
		if tag != 0 {
			in.vlan = &tag
		}
		n, err := w.add(place{vdc: vdc, tenant: "acme"}, in)
		if err != nil {
			return 0, err
		}
		exec(`DELETE FROM vdc_vnets`)
		*calls = nil
		return n.Tag, nil
	}
	pool("200")
	if tag, err := add("v1", "vmbr1", 200); err == nil || !strings.Contains(err.Error(), "already in use") || len(*calls) > 0 {
		t.Errorf("the public VLAN became a network of a tenant: %d, %v, %q", tag, err, *calls)
	}
	for _, tt := range []struct {
		vdc, bridge string
		wanted, tag int
	}{{"v1", "vmbr1", 0, 201}, {"v1", "vmbr1", 202, 202}, {"v1", "vmbr2", 200, 200}, {"v2", "vmbr1", 200, 200}} {
		if tag, err := add(tt.vdc, tt.bridge, tt.wanted); err != nil || tag != tt.tag {
			t.Errorf("%s on %s with %d: %d, %v", tt.vdc, tt.bridge, tt.wanted, tag, err)
		}
	}
	pool("0")
	for _, wanted := range []int{0, 201} {
		if tag, err := add("v1", "vmbr1", wanted); err == nil {
			t.Errorf("a network beside a public one without a VLAN: %d", tag)
		}
	}
}
