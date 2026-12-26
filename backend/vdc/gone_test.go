package vdc

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// The usage history is deleted after a time, and there can be none at all. What a
// deleted vDC cost is still there, so it can still be found.
func TestByIDWithoutSamples(t *testing.T) {
	k := places(t)
	apitest.Exec(t, k,
		`INSERT INTO meter_hours (hour, meter, vdc_id, item, amount, item_name, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name) VALUES
			('2026-11-01', 'x', 'counted', 'a', 1, 'a', 'Before', 'acme', 'Acme', 'c1', 'p'), ('2026-11-02', 'x', 'counted', 'a', 1, 'a', 'Counted', 'acme', 'Acme', 'c1', 'vdc-acme-counted'),
			('2026-11-01', 'x', 'v0', 'a', 1, 'a', 'Older', 'beta', 'Beta', 'c2', 'p'), ('2026-11-01', 'x', 'v1', 'a', 1, 'a', 'Older', 'beta', 'Beta', 'c2', 'p')`,
		`INSERT INTO cost_months (vdc_id, month, tenant_id, vdc_name, connection_id, pve_pool_name, currency, lines, closed_at) VALUES
			('closed', '2026-10', 'acme', 'Before', 'c1', 'p', 'EUR', '[]', now()), ('closed', '2026-11', 'acme', 'Closed', 'c1', 'vdc-acme-closed', 'EUR', '[]', now()),
			('counted', '2026-10', 'acme', 'Older', 'c1', 'p', 'EUR', '[]', now())`)
	for id, want := range map[string]Place{
		"counted": {Name: "Counted", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-counted", Gone: true},
		"closed":  {Name: "Closed", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-closed", Gone: true},
		"v0":      {Name: "Last", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-last", Gone: true},
		"v1":      {Name: "Shop", Tenant: "acme", Connection: "c1", Pool: "vdc-acme-shop"},
	} {
		got, err := ByID(t.Context(), k.DB, id)
		if err != nil || got.ID != id || got.Name != want.Name || got.Tenant != want.Tenant || got.Connection != want.Connection || got.Pool != want.Pool || got.Gone != want.Gone {
			t.Errorf("%s: %+v, %v", id, got, err)
		}
	}
	// Whoever works on a vDC still finds only those that are there.
	for _, id := range []string{"counted", "closed"} {
		if _, err := May(apitest.Call(t, k, ""), "vm.view", id); status(err) != 404 {
			t.Errorf("working on %s: %v", id, err)
		}
	}
}
