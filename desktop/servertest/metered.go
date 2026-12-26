package servertest

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// StartMetered is StartDB for a server that also counts lab addresses, which have
// a price of their own. Nobody holds any, but Billed writes some down.
func StartMetered(t testing.TB) (*httptest.Server, *pgxpool.Pool) {
	t.Helper()
	out, kit := startKit(t, func(k *api.Kit) {
		showback.Measure(k, showback.Meter{Name: "lab-address", Title: "Lab addresses", Unit: "Address-Hours", Monthly: true, Category: "Networking", Permission: "publicip.view",
			Count: func(context.Context) ([]showback.Reading, error) { return nil, nil }})
	})
	return out, kit.DB
}

// Billed gives a tenant the virtual datacenter "Shop" (v1) with 48 hours of use and
// an address in the month before this one. That month is closed at 1.92 EUR, which
// is a price of 0.01 for a processor, and has no price for anything else.
func Billed(t testing.TB, db *pgxpool.Pool, tenant, cluster string) {
	t.Helper()
	const before = `date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month'`
	for _, sql := range []string{
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, primary_storage) VALUES ('v1', $1, $2, 'Shop', 'shop', 'vdc-acme-shop', 'ceph')`,
		`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage, interval_minutes)
			SELECT 'billed' || n, 'v1', 'Shop', $1, 'Acme', $2, 'vdc-acme-shop', ` + before + ` + n * interval '1 hour', 4, 8192, 102400, 2, 0, 0, '{"ceph": 102400}', 60 FROM generate_series(0, 47) n`,
		`INSERT INTO meter_hours (hour, meter, vdc_id, item, amount, counted_until, item_name, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name)
			SELECT ` + before + ` + n * interval '1 hour', 'lab-address', 'v1', 'a1', 1, ` + before + ` + (n + 1) * interval '1 hour', '192.0.2.7', 'Shop', $1, 'Acme', $2, 'vdc-acme-shop' FROM generate_series(0, 72) n`,
		`INSERT INTO cost_months (vdc_id, month, tenant_id, vdc_name, connection_id, pve_pool_name, currency, total, lines, closed_at)
			SELECT 'v1', to_char(` + before + `, 'YYYY-MM'), $1, 'Shop', $2, 'vdc-acme-shop', 'EUR', 1.92, jsonb_build_array(jsonb_build_object('day', to_char(` + before + `, 'YYYY-MM-DD'), 'kind', 'vcpu', 'unit', 'Core-Hours', 'quantity', 192, 'price', 0.01, 'cost', 1.92)), now()`,
	} {
		if _, err := db.Exec(t.Context(), sql, tenant, cluster); err != nil {
			t.Fatal(err)
		}
	}
}
