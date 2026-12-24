package app

import (
	"strings"
	"testing"
)

const usedVDC = `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage, interval_minutes)
	SELECT t || n, 'v' || t, 'Lab of ' || t, t, t, 'c1', 'p', date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month' + n * interval '1 hour', 4, 8192, 102400, 2, 0, 0, '{"ceph": 102400}', 60 FROM generate_series(0, 47) n, unnest(ARRAY['Acme', 'Globex']) t`

func TestCostsPage(t *testing.T) {
	w, _, _, _ := ada(t, usedVDC)
	w.click("Costs")
	w.until("Nothing was measured in this month.", true)
	w.click("Earlier")
	w.until("These have no price yet", true)
	w.click("Prices")
	w.until("Usual prices", true)
	w.fill("Processor, an hour", "cheap")
	w.click("Save")
	w.until("Prices are numbers from 0 up, or empty.", true)
	w.click("Cancel")
	w.click("Prices")
	w.until("Usual prices", true)
	w.fill("Processor, an hour", "0,02")
	w.fill("GB memory, an hour", "0.005")
	w.picture("prices")
	w.click("Save")
	w.until("The prices are saved", true)
	w.until("Together 11.52 EUR", true)
	w.picture("costs")
	w.click("Tenant")
	w.click("Acme")
	w.until("Together 5.76 EUR", true)
	w.until("Lab of Globex", false)
	files := w.saves()
	w.click("Save as a table")
	w.until("is saved", true)
	w.click("Save for a cost program")
	w.until("“costs-focus-", true)
	files.Range(func(name, v any) bool {
		if want := map[bool]string{true: "BilledCost", false: "cost_EUR"}[strings.Contains(name.(string), "focus")]; !strings.Contains(v.(string), want) {
			t.Errorf("%s holds %.100q", name, v)
		}
		return true
	})
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}
