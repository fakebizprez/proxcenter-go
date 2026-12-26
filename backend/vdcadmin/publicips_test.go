package vdcadmin

import (
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// aPool is a pool of public addresses on vmbr1. Of the VNets there, one is the same
// network.
func aPool(t *testing.T, k *api.Kit, vlan string) {
	t.Helper()
	apitest.Exec(t, k, `DELETE FROM public_ip_pools`, `INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, rest_hours, created_at, updated_at)
		VALUES ('p', 'Main', 'c1', 'vmbr1', nullif(`+vlan+`, 0), 'vmbr1', `+vlan+`, '{"same": 200, "other": 300}', '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`)
}

// clashes tries a part of a vDC on every route that takes it, and reports how each
// answers. A vDC that was made is forgotten again.
func clashes(t *testing.T, k *api.Kit, s *stand, part string) (made, changed int) {
	t.Helper()
	s.took()
	err := create(apitest.Call(t, k, strings.TrimSuffix(newVDC, "}")+", "+part+"}"))
	if made = status(err); err == nil {
		apitest.Exec(t, k, `DELETE FROM vdcs WHERE id <> 'v1'`)
	} else if calls := s.took(); len(calls) > 0 {
		t.Errorf("%s: Proxmox got %q", part, calls)
	}
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('other', 'other', 'Other', 'iaas', now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'other', 'c1', 'A', 'a', 'p1') ON CONFLICT DO NOTHING`)
	if err = change(apitest.Call(t, k, "{"+part+"}", "id", "v1")); err != nil && status(err) == 0 {
		t.Errorf("%s: %v", part, err)
	}
	return made, status(err)
}

// The bridge of a pool belongs to the pool alone, whatever the VLAN.
func TestSharedBridgeOfPool(t *testing.T) {
	k, s := stage(t)
	try := func(bridge string, want int) {
		t.Helper()
		if made, changed := clashes(t, k, s, `"sharedBridges": [{"bridge": "vmbr5"}, {"bridge": "`+bridge+`"}]`); made != want || changed != want {
			t.Errorf("sharing %s answers %d and %d, want %d", bridge, made, changed, want)
		}
		apitest.Exec(t, k, `DELETE FROM vdc_shared_bridges`)
		if got := status(setBridges(apitest.Call(t, k, `{"bridges": [{"bridge": " `+bridge+` "}]}`, "id", "v1"))); got != want {
			t.Errorf("the route of its own for %s answers %d, want %d", bridge, got, want)
		}
		if n := count(t, k, "vdc_shared_bridges"); (n > 0) != (want == 0) {
			t.Errorf("%s: %d bridges are shared", bridge, n)
		}
		apitest.Exec(t, k, `DELETE FROM vdc_shared_bridges`)
	}
	try("vmbr1", 0) // no pool
	aPool(t, k, "200")
	try("vmbr1", http.StatusConflict)
	try("same", http.StatusConflict)
	try("other", 0)
	try("vmbr2", 0)
	aPool(t, k, "0")
	try("vmbr1", http.StatusConflict)
	try("other", http.StatusConflict) // a card of the pool gets every VLAN of the bridge
	try("vmbr2", 0)
}

// A tenant chooses the VLANs of its networks itself, so its pools of VLANs may not have
// that of public addresses.
func TestVLANPoolOverPublicVLAN(t *testing.T) {
	k, s := stage(t)
	try := func(bridge, first, last string, want int) {
		t.Helper()
		if made, changed := clashes(t, k, s, `"vlanPools": [{"bridge": "`+bridge+`", "rangeStart": `+first+`, "rangeEnd": `+last+`}]`); made != want || changed != want {
			t.Errorf("the VLANs %s-%s on %s answer %d and %d, want %d", first, last, bridge, made, changed, want)
		}
		apitest.Exec(t, k, `DELETE FROM vdc_vlan_pools`)
	}
	try("vmbr1", "150", "250", 0) // no pool
	aPool(t, k, "200")
	try("vmbr1", "150", "250", http.StatusConflict)
	try("vmbr1", "200", "200", http.StatusConflict)
	try("vmbr1", "201", "250", 0)
	try("vmbr2", "150", "250", 0)
	aPool(t, k, "0")
	try("vmbr1", "201", "250", http.StatusConflict)
	try("vmbr2", "150", "250", 0)
}
