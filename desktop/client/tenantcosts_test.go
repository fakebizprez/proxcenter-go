package client

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// owner starts a server that counts addresses, with the tenant Acme, and returns
// the client of its first administrator, the tenant and the id of the cluster.
func owner(t *testing.T) (c *Client, acme Tenant, cluster string, exec func(sql string, args ...any)) {
	t.Helper()
	server, db := servertest.StartMetered(t)
	c, _, cluster = billedOn(t, server, db)
	if err := c.SaveTenant(t.Context(), Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme = theTenant(t.Context(), t, c, "acme")
	servertest.Billed(t, db, acme.ID, cluster)
	return c, acme, cluster, func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTenantCosts(t *testing.T) {
	c, acme, _, exec := owner(t)
	ctx := t.Context()
	bob := memberOf(t, c, acme, "bob@example.test", "role_tenant_admin")
	now := time.Now().UTC()
	this := now.Format("2006-01")
	last := now.AddDate(0, 0, -now.Day()).Format("2006-01")

	// Nothing is shown until the provider says so.
	views, wrong, err := c.CostViews(ctx)
	if err != nil || len(views) != 1 || views[0].Tenant != acme.ID || views[0].Name != "Acme" || views[0].Shown || views[0].Since != "" || !slices.Equal(views[0].Closed, []string{last}) {
		t.Fatalf("who sees costs %+v %v", views, err)
	}
	if len(wrong) != 1 || wrong[0].Code != "NO_PRICES" || !strings.Contains(wrong[0].Text, "no prices yet") {
		t.Errorf("wrong is %+v", wrong)
	}
	_, err = bob.Statement(ctx, "v1", "")
	refusedWith(t, err, http.StatusNotFound, "not shown")
	refusedWith(t, c.ShowCosts(ctx, CostView{Tenant: acme.ID, Shown: true}), http.StatusBadRequest, "since")
	if err := c.ShowCosts(ctx, CostView{Tenant: acme.ID, Shown: true, Since: last, Note: "Without VAT."}); err != nil {
		t.Fatal(err)
	}
	if views, _, err = c.CostViews(ctx); err != nil || !views[0].Shown || views[0].Since != last || views[0].Note != "Without VAT." || views[0].By != "ada@example.test" || views[0].Changed == nil {
		t.Errorf("stored %+v %v", views, err)
	}

	// The provider sees what the tenant gets.
	for who, one := range map[string]*Client{"the provider": c, "the tenant": bob} {
		v, err := one.Statement(ctx, "v1", last)
		if err != nil || v.Name != "Shop" || !v.Closed || v.Total == nil || *v.Total != 1.92 || v.Currency != "EUR" || v.Note != "Without VAT." || len(v.Lines) != 1 || *v.Lines[0].Price != 0.01 || len(v.Days) != 1 || v.Days[0].Costs["vcpu"] != 1.92 {
			t.Errorf("%s sees %+v %v", who, v, err)
		}
		raw, err := one.StatementFile(ctx, "v1", last)
		if err != nil || !strings.Contains(string(raw), "Shop") {
			t.Errorf("%s gets the file %.200q %v", who, raw, err)
		}
	}
	if v, err := c.Statement(ctx, "v1", ""); err != nil || v.Month != this || v.Closed || len(v.Months) != 1 || v.Months[0].Month != last || !v.Months[0].Closed || *v.Months[0].Total != 1.92 {
		t.Errorf("this month is %+v %v", v, err)
	}

	// The prices of what a meter counts, in general and for one datacenter.
	lab := func() *Meter {
		t.Helper()
		m, err := c.Meters(ctx)
		if err != nil || m.Currency != "EUR" {
			t.Fatalf("meters %+v %v", m, err)
		}
		i := slices.IndexFunc(m.All, func(m Meter) bool { return m.Name == "lab-address" })
		if i < 0 {
			t.Fatalf("meters %+v", m)
		}
		return &m.All[i]
	}
	m := lab()
	if m.Title != "Lab addresses" || m.Unit != "Address-Months" || !m.Monthly || m.Price != nil || len(m.Own) != 0 {
		t.Fatalf("the meter is %+v", m)
	}
	price, negative := 7.3, -1.0
	m.Price, m.Own = &price, []OwnPrice{{"v2", 1}}
	if err := c.SetMeters(ctx, []Meter{*m}); err != nil {
		t.Fatal(err)
	}
	if m = lab(); m.Price == nil || *m.Price != 7.3 || !slices.Equal(m.Own, []OwnPrice{{"v2", 1}}) {
		t.Errorf("the stored prices are %+v", m)
	}
	refusedWith(t, c.SetMeters(ctx, []Meter{{Name: "lab-address", Price: &negative}}), http.StatusBadRequest, "price must be")

	// A closed month changes only when somebody works it out again.
	_, err = c.Rework(ctx, acme.ID, last)
	refusedWith(t, err, http.StatusConflict, "no prices now")
	p, err := c.Prices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cpu := 0.02
	p.Usual.CPU = &cpu
	if err := c.SetPrices(ctx, p); err != nil {
		t.Fatal(err)
	}
	if v, err := bob.Statement(ctx, "v1", last); err != nil || *v.Total != 1.92 {
		t.Errorf("a new price changed a closed month: %+v %v", v, err)
	}
	// 192 hours of a processor at 0.02, and 73 of an address at 7.3 for 730.
	done, err := c.Rework(ctx, acme.ID, last)
	if err != nil || len(done) != 1 || done[0].Name != "Shop" || done[0].Before.Words() != "1.92 EUR" || done[0].After.Words() != "4.57 EUR" {
		t.Errorf("worked out again: %+v %v", done, err)
	}
	v, err := bob.Statement(ctx, "v1", last)
	if err != nil || *v.Total != 4.57 || !slices.Equal(v.Unpriced, []string{"ram", "storage", "vm"}) {
		t.Errorf("the tenant sees %+v %v", v, err)
	}
	if i := slices.IndexFunc(v.Lines, func(l StatementLine) bool { return l.Kind == "lab-address" }); i < 0 || v.Lines[i].Name != "Lab addresses" || len(v.Lines[i].Items) != 1 || v.Lines[i].Items[0].Name != "192.0.2.7" {
		t.Errorf("the addresses are %+v", v.Lines)
	}
	report, err := c.Costs(ctx, last)
	if err != nil || report.Total != 4.57 || !slices.ContainsFunc(report.Tenants[0].VDCs[0].Lines, func(l Cost) bool { return l.Title == "Lab addresses" && l.Unit == "Address-Months" && l.Cost == 0.73 }) {
		t.Errorf("the report of the provider is %+v %v", report, err)
	}
	_, err = c.Rework(ctx, acme.ID, this)
	refusedWith(t, err, http.StatusNotFound, "not closed")

	// With a sample of now there is a forecast.
	exec(`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, interval_minutes)
		SELECT 'now', id, name, tenant_id, 'Acme', connection_id, pve_pool_name, now() AT TIME ZONE 'UTC', 4, 8192, 0, 2, 0, 0, 15 FROM vdcs WHERE id = 'v1'`)
	if v, err = c.Statement(ctx, "v1", ""); err != nil || v.Forecast == nil || !slices.Contains(v.Forecast.Rough, "noPrice") || v.Until == nil {
		t.Errorf("this month with a forecast is %+v %v", v, err)
	}

	// Only the provider decides, and nobody else learns what is wrong.
	for what, f := range map[string]func(context.Context, *Client) error{
		"list":   func(ctx context.Context, c *Client) error { _, _, err := c.CostViews(ctx); return err },
		"show":   func(ctx context.Context, c *Client) error { return c.ShowCosts(ctx, CostView{Tenant: acme.ID}) },
		"meters": func(ctx context.Context, c *Client) error { _, err := c.Meters(ctx); return err },
		"prices": func(ctx context.Context, c *Client) error { return c.SetMeters(ctx, []Meter{*m}) },
		"rework": func(ctx context.Context, c *Client) error { _, err := c.Rework(ctx, acme.ID, last); return err },
	} {
		if err := f(ctx, bob); !Forbidden(err) {
			t.Errorf("a tenant may %s: %v", what, err)
		}
	}
}
