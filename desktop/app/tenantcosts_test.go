package app

import (
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

func TestCostsForTenants(t *testing.T) {
	server, db := servertest.StartMetered(t)
	w, c, cluster := adaOn(t, server, db, servertest.NewCluster(t).Connection())
	ctx := t.Context()
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := tenantCalled(t, c, "Acme")
	servertest.Billed(t, db, acme.ID, cluster)
	now := time.Now().UTC()
	last := now.AddDate(0, 0, -now.Day())
	view := func() client.CostView {
		t.Helper()
		all, _, err := c.CostViews(ctx)
		if err != nil || len(all) != 1 {
			t.Fatalf("%+v %v", all, err)
		}
		return all[0]
	}

	// What is wrong shows first, and nobody sees anything yet.
	w.click("Costs")
	w.until("What tenants see", true)
	w.click("What tenants see")
	w.until("There are no prices yet for processors", true)
	w.until("Acme", true)
	w.exactly("no")
	w.click("Acme")
	w.click("Change")
	w.until("What “Acme” sees", true)
	w.until("It never sees the months before", false)
	w.click("It sees what its virtual datacenters cost")
	w.until("It never sees the months before", true)
	w.exactly(now.Format("January 2006"))
	w.fill("Note under the costs", "Without VAT.")
	w.picture("costs-shown")
	w.click("Cancel")
	if v := view(); v.Shown || v.Note != "" {
		t.Errorf("a dialog that was closed stored %+v", v)
	}
	w.click("Change")
	w.click("It sees what its virtual datacenters cost")
	w.fill("Note under the costs", "Without VAT.")
	w.click("Save")
	w.until("“Acme” sees its costs from "+now.Format("January 2006"), true)
	w.until("by ada@example.test", true)
	if v := view(); !v.Shown || v.Since != now.Format("2006-01") || v.Note != "Without VAT." {
		t.Errorf("stored %+v", v)
	}

	// The view of the tenant, also for a month that it does not see.
	w.click("Look as the tenant")
	w.until("As “Acme” sees it", true)
	w.exactly("Shop")
	w.until("Your note: Without VAT.", true)
	w.until("The tenant does not see this month", false)
	w.click("Earlier")
	w.until("The tenant does not see this month, because it sees its costs only from "+now.Format("January 2006")+" on.", true)
	w.until("Together 1.92 EUR", true)
	w.until("The month is closed. Later prices do not change it.", true)
	w.until("192.0 hours of a processor", true)
	w.picture("costs-as-tenant")
	files := w.saves()
	w.click("Save as a table")
	w.until("is saved", true)
	if v, _ := files.Load("costs-of-v1-" + last.Format("2006-01") + ".csv"); v == nil || !strings.Contains(v.(string), "Shop") {
		t.Errorf("the file holds %v", v)
	}
	w.click("Back")

	// From another month on.
	w.until("by ada@example.test", true)
	w.click("Acme")
	w.click("Change")
	w.click("Earlier")
	w.exactly(last.Format("January 2006"))
	w.click("Save")
	w.until("“Acme” sees its costs from "+last.Format("January 2006"), true)

	// The prices of what a meter counts.
	w.click("All costs")
	w.click("Earlier")
	w.until("missing here: lab addresses, memory, storage, processors, guests.", true)
	w.until("Prices of services", true)
	w.click("Prices of services")
	w.until("Lab addresses", true)
	w.until("For one month of one, in Address-Months.", true)
	w.fill("Lab addresses", "cheap")
	w.click("Save")
	w.until("Prices are numbers from 0 up, or empty.", true)
	w.overwrite("Lab addresses", "7,3")
	w.scrolls(900) // the prices of all meters stand above
	w.takes("Datacenter", "Shop for Acme")
	w.takes("What", "Lab addresses")
	w.fill("Its price", "14.6")
	w.picture("prices-services")
	w.click("Add price")
	w.until("Shop for Acme: Lab addresses 14.6", true)
	w.picture("prices-services-2")
	w.click("Save")
	w.until("The prices are saved", true)
	m, err := c.Meters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range m.All {
		if one.Name != "lab-address" {
			if one.Price != nil || len(one.Own) > 0 {
				t.Errorf("%s got a price too: %+v", one.Name, one)
			}
			continue
		}
		if one.Price == nil || *one.Price != 7.3 || len(one.Own) != 1 || one.Own[0] != (client.OwnPrice{VDC: "v1", Price: 14.6}) {
			t.Errorf("the price is %+v", one)
		}
	}
	w.click("Prices")
	w.until("Usual prices", true)
	w.until("A new price counts for the whole of each month that is not closed yet.", true)
	w.fill("Processor hour", "0.02")
	w.click("Save")
	for p, err := c.Prices(ctx); p.Usual.CPU == nil; p, err = c.Prices(ctx) {
		if w.Frame(); err != nil {
			t.Fatal(err)
		}
	}

	// A closed month, with what it was and what it is.
	w.click("What tenants see")
	w.until("by ada@example.test", true)
	w.until("There are no prices yet", false)
	w.click("Acme")
	w.click("Work a month out again")
	w.until("The tenant has these costs already.", true)
	w.exactly(last.Format("January 2006"))
	w.picture("costs-again")
	w.click("Cancel")
	if v, err := c.Statement(ctx, "v1", last.Format("2006-01")); err != nil || *v.Total != 1.92 {
		t.Errorf("worked out without a click: %+v %v", v, err)
	}
	w.click("Work a month out again")
	w.click("Replace the costs")
	// 192 hours of a processor at 0.02, and 73 of an address at 14.60 for 730.
	w.until("Before: 1.92 EUR", true)
	w.until("Now: 5.30 EUR", true)
	w.picture("costs-worked-out")
	w.click("Close")
	w.click("Look as the tenant")
	w.exactly("Shop")
	w.click("Earlier")
	w.until("Together 5.30 EUR", true)
	w.until("The tenant does not see this month", false)
	w.until("Lab addresses", true)
	w.until("These have no price, so they are missing in the sum: memory, storage, guests.", true)
	w.picture("costs-as-tenant-2")

	// The report of the provider names the meter too.
	w.click("All costs")
	w.click("Earlier")
	w.until("Together 5.30 EUR", true)
	w.until("0.1 Address-Months", true)
	w.until("lab-address", false)
	w.tracked()
}

// What the running month will cost, what is used up of a budget that the tenant set,
// and its graphics cards.
func TestRunningMonth(t *testing.T) {
	server, db := servertest.StartDB(t)
	w, c, cluster := adaOn(t, server, db, servertest.NewCluster(t).Connection())
	ctx := t.Context()
	if err := c.SaveTenant(ctx, client.Tenant{Name: "Acme", Slug: "acme", Kind: client.Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := tenantCalled(t, c, "Acme")
	servertest.Billed(t, db, acme.ID, cluster)
	p, err := c.Prices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hour := 0.02
	p.Usual.CPU = &hour
	if err := c.SetPrices(ctx, p); err != nil {
		t.Fatal(err)
	}
	cards, err := c.CardPrices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cards.Counting, cards.Prices = true, []client.CardPrice{{Model: "0x10de:0x2204", Name: "GeForce RTX 3090", Running: 1.5, Reserved: 0.5}}
	if err := c.SetCardPrices(ctx, cards); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage, interval_minutes)
			SELECT 'now', vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, greatest(date_trunc('month', now() AT TIME ZONE 'UTC'), now() AT TIME ZONE 'UTC' - interval '1 minute'), 4, 8192, 102400, 2, 0, 0, '{}', 60 FROM vdc_usage_history WHERE id = 'billed0'`,
		`INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds)
			SELECT 'card' || n, date_trunc('hour', now() AT TIME ZONE 'UTC') - n * interval '1 hour', connection_id, 'lab', 'pve1', 100, 'web', 'lab:pve1:0000:01:00', '0x10de:0x2204', 'GeForce RTX 3090', vdc_id, vdc_name, tenant_id, tenant_name, 3600, 0 FROM vdc_usage_history, generate_series(0, 1) n WHERE id = 'now'`,
		`INSERT INTO settings (key, tenant_id, value) VALUES ('gpu.billing.lastPass', 'default', to_jsonb(to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))) ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`,
		`INSERT INTO vdc_budgets (vdc_id, amount, currency, updated_at) VALUES ('v1', 1000, 'EUR', now())`,
	} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	w.click("Costs")
	w.until("What tenants see", true)
	w.click("What tenants see")
	w.until("Acme", true)
	w.click("Acme")
	w.click("Look as the tenant")
	w.exactly("Shop")
	w.until("So far ", true)
	w.until(" EUR for the whole month, if nothing changes. It has graphics cards, and a guest that stops pays another price for them. It is more, because something has no price.", true)
	w.until("The tenant set a budget of 1000.00 EUR a month. ", true)
	w.until(" % of it are used.", true)
	w.until("Graphics card GeForce RTX 3090, guest running", true)
	w.until("hours of a card", true)
	w.picture("costs-running-month")
	if _, err := db.Exec(ctx, `UPDATE vdc_budgets SET currency = 'USD'`); err != nil {
		t.Fatal(err)
	}
	w.click("Earlier")
	w.until("The month is closed.", true)
	w.until("for the whole month", false)
	w.click("Later")
	w.until("This budget is in USD, and the prices are in EUR now.", true)
	w.tracked()
}

func TestHowMuch(t *testing.T) {
	for n, want := range map[float64]string{0: "0.0", 24.0 / 730: "0.0329", 0.1: "0.1", 0.0004: "0.0004", 1.0 / 3: "0.333", 1.04: "1.04", 9.999: "10.0", 9.5: "9.5", 10: "10.0", 192: "192.0", 1234.56: "1234.6"} {
		if got := howMuch(n); got != want {
			t.Errorf("%v shows as %q, want %q", n, got, want)
		}
	}
}
