package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// billed is signedIn with rows in the database that take time to come about.
func billed(t *testing.T, sql ...string) (*Client, *servertest.Cluster, string) {
	t.Helper()
	server, db := servertest.StartDB(t)
	return billedOn(t, server, db, sql...)
}

func billedOn(t *testing.T, server *httptest.Server, db *pgxpool.Pool, sql ...string) (*Client, *servertest.Cluster, string) {
	t.Helper()
	pve := servertest.NewCluster(t)
	c, ctx := trusted(t, server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	a, err := Send[data[struct{ ID string }]](ctx, c, http.MethodPost, "/api/v1/connections", pve.Connection())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range sql {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	return c, pve, a.Data.ID
}

const usedVDC = `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage, interval_minutes)
	SELECT 'u' || n, 'v1', 'Lab', 'acme', 'Acme', 'c1', 'p', timestamp '2026-02-01' + n * interval '1 hour', 4, 8192, 102400, 2, 0, 0, '{"ceph": 102400}', 60 FROM generate_series(0, 47) n`

func TestCosts(t *testing.T) {
	c, _, _ := billed(t, usedVDC)
	ctx := t.Context()
	v, err := c.Costs(ctx, "2026-02")
	if err != nil || v.Total != 0 || len(v.Unpriced) != 4 {
		t.Fatalf("without prices %+v %v", v, err)
	}
	p, err := c.Prices(ctx)
	if err != nil || p.Currency != "EUR" || p.Usual.CPU != nil {
		t.Fatalf("prices %+v %v", p, err)
	}
	cpu, own, memory := 0.01, 0.02, 0.005
	p.Currency, p.Usual, p.Own, p.Provider = "USD", Rates{CPU: &cpu, Memory: &memory}, []OwnRates{{"v1", Rates{CPU: &own}}}, "Ada Hosting"
	p.Storages = []StorageRate{{"ceph", 0.1}}
	if err := c.SetPrices(ctx, p); err != nil {
		t.Fatal(err)
	}
	// 48 hours of 4 processors at 0.02, 8 GB at 0.005, and 100 GB at 0.1 a month.
	v, err = c.Costs(ctx, "2026-02")
	if err != nil || v.Currency != "USD" || v.Total != 6.42 || len(v.Tenants) != 1 || len(v.Tenants[0].VDCs[0].Lines) != 3 || strings.Join(v.Unpriced, " ") != "vm" {
		t.Errorf("%+v %v", v, err)
	}
	negative := -1.0
	p.Usual.CPU = &negative
	refusedWith(t, c.SetPrices(ctx, p), http.StatusBadRequest, "Invalid showback settings")
	_, err = c.Costs(ctx, "last")
	refusedWith(t, err, http.StatusBadRequest, "month must be")
	for focus, want := range map[bool]string{false: "cost_USD", true: "BilledCost"} {
		if raw, err := c.CostsFile(ctx, "2026-02", focus); err != nil || !strings.Contains(string(raw), want) || !strings.Contains(string(raw), "Acme") {
			t.Errorf("file %.200q %v", raw, err)
		}
	}
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	bob := memberOf(t, c, theTenant(ctx, t, c, "acme"), "bob@example.test", "role_tenant_admin")
	_, err = bob.Costs(ctx, "2026-02")
	refusedWith(t, err, http.StatusForbidden, "")
	_, err = bob.CostsFile(ctx, "2026-02", true)
	refusedWith(t, err, http.StatusForbidden, "")
}
