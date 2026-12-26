package showback

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// addresses is a meter for tests. held is what it finds, and err its next failure.
type addresses struct {
	held []Reading
	err  error
}

func (a *addresses) meter() Meter {
	return Meter{Name: "public-ip", Title: "Public addresses", Unit: "Address-Hours", Category: "Networking", Permission: "publicip.view",
		Count: func(context.Context) ([]Reading, error) { return a.held, a.err }}
}

// disks is a second one, with a price for a month.
func (a *addresses) disks() Meter {
	m := a.meter()
	m.Name, m.Title, m.Unit, m.Category, m.Permission, m.Monthly = "database-storage", "Storage of databases", "GiB-Hours", "Databases", "database.view", true
	return m
}

// minutes returns what was counted: minutes by hour, meter, vDC and item.
func minutes(t *testing.T, k *api.Kit) map[string]float64 {
	t.Helper()
	rows, err := k.DB.Query(t.Context(), `SELECT to_char(hour, 'DD HH24 ') || meter || ' ' || vdc_id || ' ' || item, amount * 60 FROM meter_hours`)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for rows.Next() {
		var key string
		var n float64
		if err := rows.Scan(&key, &n); err != nil {
			t.Fatal(err)
		}
		out[key] = round6(n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMeasure(t *testing.T) {
	k := stage(t)
	var ips, disks addresses
	Measure(k, ips.meter())
	Measure(k, disks.disks())
	clockAt := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC) }
	old := clockAt(1, 0, 0)
	pass := func(now time.Time, want map[string]float64) {
		t.Helper()
		if err := count(t.Context(), k, now); err != nil {
			t.Fatal(err)
		}
		if got := minutes(t, k); !maps.Equal(got, want) {
			t.Errorf("after %s: %v, want %v", now.Format("02 15:04"), got, want)
		}
	}

	// While nothing is held, nothing is written.
	pass(clockAt(18, 9, 0), map[string]float64{})
	if n := one[int](t, k, `SELECT count(*) FROM settings`); n != 0 {
		t.Errorf("%d settings were written", n)
	}

	ips.held = []Reading{{VDC: "v1", Item: "a", Name: "203.0.113.5", Quantity: 1, Since: old}, {VDC: "v3", Item: "b", Name: "203.0.113.6", Quantity: 2, Since: clockAt(18, 9, 43)},
		{VDC: "gone", Item: "c", Name: "203.0.113.7", Quantity: 1, Since: old}, {VDC: "v1", Item: "d", Quantity: 0, Since: old}, {VDC: "v1", Item: "e", Quantity: 1, Since: clockAt(18, 9, 46)}}
	want := map[string]float64{"18 09 public-ip v1 a": 5, "18 09 public-ip v3 b": 4}
	pass(clockAt(18, 9, 45), want)
	pass(clockAt(18, 9, 47), want) // it is not time yet
	want["18 09 public-ip v1 a"], want["18 09 public-ip v3 b"], want["18 09 public-ip v1 e"] = 10, 14, 4
	pass(clockAt(18, 9, 50), want)

	// Over the end of an hour.
	ips.held = ips.held[:1]
	want["18 09 public-ip v1 a"] = 15
	pass(clockAt(18, 9, 55), want)
	want["18 09 public-ip v1 a"], want["18 10 public-ip v1 a"] = 20, 1
	pass(clockAt(18, 10, 1), want)

	// One that cannot be read holds up no other. It makes a missed turn good, but
	// not more than one.
	disks.held = []Reading{{VDC: "v1", Item: "db", Name: "orders", Quantity: 1, Since: old}}
	ips.err = errors.New("the table is locked")
	want["18 10 database-storage v1 db"] = 5
	pass(clockAt(18, 10, 6), want)
	ips.err = nil
	want["18 10 database-storage v1 db"], want["18 10 public-ip v1 a"] = 10, 11
	pass(clockAt(18, 10, 11), want)
	disks.held = nil
	ips.err = errors.New("the table is locked")
	pass(clockAt(18, 10, 16), want)
	pass(clockAt(18, 10, 21), want)
	ips.err = nil
	want["18 10 public-ip v1 a"] = 21
	pass(clockAt(18, 10, 26), want)

	// A server that was off for a day, and a clock that was set back.
	want["19 10 public-ip v1 a"] = 10
	pass(clockAt(19, 10, 30), want)
	pass(clockAt(19, 10, 0), want)
	pass(clockAt(19, 10, 5), want) // all until half past is counted already
	pass(clockAt(19, 10, 28), want)
	want["19 10 public-ip v1 a"] = 15
	pass(clockAt(19, 10, 35), want)

	// Two servers at the same moment count once.
	want["19 10 public-ip v1 a"] = 20
	done := make(chan error)
	for range 2 {
		go func() { done <- count(t.Context(), k, clockAt(19, 10, 40)) }()
	}
	if err := errors.Join(<-done, <-done); err != nil {
		t.Fatal(err)
	}
	if got := minutes(t, k); !maps.Equal(got, want) {
		t.Errorf("after two at once: %v", got)
	}

	// The names are those of the last pass in an hour.
	apitest.Exec(t, k, `UPDATE vdcs SET name = 'Shop two' WHERE id = 'v1'`)
	want["19 10 public-ip v1 a"] = 25
	pass(clockAt(19, 10, 45), want)
	if got := one[string](t, k, `SELECT concat_ws('|', item_name, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name) FROM meter_hours WHERE item = 'a' ORDER BY hour DESC LIMIT 1`); got != "203.0.113.5|Shop two|acme|Acme|c1|vdc-acme-shop" {
		t.Errorf("the names are %s", got)
	}

	for what, change := range map[string]func(*Meter){
		"a name that is taken":        func(*Meter) {},
		"a name of the usage history": func(m *Meter) { m.Name = "storage" },
		"the name of the cards":       func(m *Meter) { m.Name = "card" },
		"a name with other signs":     func(m *Meter) { m.Name = "Public IP" },
		"no name":                     func(m *Meter) { m.Name = "" },
		"no title":                    func(m *Meter) { m.Name, m.Title = "x", "" },
		"a unit that is no hour":      func(m *Meter) { m.Name, m.Unit = "x", "Addresses" },
		"no category":                 func(m *Meter) { m.Name, m.Category = "x", "" },
		"nobody who may see it":       func(m *Meter) { m.Name, m.Permission = "x", "" },
		"nothing to count":            func(m *Meter) { m.Name, m.Count = "x", nil },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was taken", what)
				}
			}()
			m := ips.meter()
			change(&m)
			Measure(k, m)
		}()
	}
}

// A clock that is set back must not bill the same time again, however much was held
// in the hour before.
func TestClockSetBack(t *testing.T) {
	k := stage(t)
	var a addresses
	Measure(k, a.meter())
	ten := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	holds := func(items ...string) {
		a.held = nil
		for _, item := range items {
			quantity, name, _ := strings.Cut(item, " of ")
			a.held = append(a.held, Reading{VDC: "v1", Item: name, Quantity: float64(quantity[0] - '0')})
		}
	}
	// passes lets it count every five minutes, after one minute and until another.
	passes := func(from, to int) {
		t.Helper()
		for minute := from + 5; minute <= to; minute += 5 {
			if err := count(t.Context(), k, ten.Add(time.Duration(minute)*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
	}
	expect := func(what string, want map[string]float64) {
		t.Helper()
		if got := minutes(t, k); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	holds("4 of db")
	passes(0, 30)
	holds("1 of db") // it got smaller, and every minute counts
	passes(30, 60)
	want := map[string]float64{"18 10 public-ip v1 db": 150}
	expect("after an hour", want)
	holds("1 of db", "1 of new")
	if err := count(t.Context(), k, ten); err != nil {
		t.Fatal(err)
	}
	expect("the clock is set back", want)
	passes(0, 60)
	want["18 10 public-ip v1 new"] = 60 // it was not there the first time
	expect("the same hour again", want)
	passes(60, 90)
	want["18 11 public-ip v1 db"], want["18 11 public-ip v1 new"] = 30, 30
	expect("afterwards", want)
}

func TestPrices(t *testing.T) {
	k := stage(t)
	var a addresses
	free := a.meter()
	free.Name = "balancer"
	none := a.meter()
	none.Name = "database-vcpu"
	for _, m := range []Meter{a.meter(), a.disks(), free, none} {
		Measure(k, m)
	}
	const meters = "admin/showback/meters"
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "CHF"}`, 200)
	ask(t, k, "root", "PUT", meters, `{"meters": [{"name": "public-ip", "price": 0.004, "vdcPrices": [{"vdcId": "v1", "price": 0.003}]}, {"name": "database-storage", "price": 73}, {"name": "balancer", "price": 0}]}`, 200)

	type list struct {
		Currency string
		Meters   []struct {
			Name, Title, Unit string
			Monthly           bool
			Price             *float64
			VDCPrices         []struct {
				VDC   string `json:"vdcId"`
				Price float64
			}
		}
	}
	got := read[list](t, ask(t, k, "root", "GET", meters, "", 200))
	if m := got.Meters; got.Currency != "CHF" || len(m) != 4 || m[0].Name != "public-ip" || m[0].Unit != "Address-Hours" || m[0].Monthly || *m[0].Price != 0.004 || len(m[0].VDCPrices) != 1 || m[0].VDCPrices[0].Price != 0.003 ||
		m[1].Unit != "GiB-Months" || !m[1].Monthly || *m[1].Price != 73 || *m[2].Price != 0 || m[3].Price != nil || m[3].VDCPrices == nil {
		t.Errorf("the meters: %+v", got)
	}

	prices := func(vdc string, names ...string) string {
		t.Helper()
		p, currency, err := Prices(t.Context(), k.DB, vdc, names...)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(p, currency)
	}
	all := []string{"public-ip", "database-storage", "balancer", "database-vcpu", "nothing"}
	if got := prices("v1", all...); got != "map[]" {
		t.Errorf("before the tenant sees costs: %s", got)
	}
	show(t, k, "acme", "2027-01")
	if got := prices("v1", all...); got != "map[]" {
		t.Errorf("before the first month: %s", got)
	}
	show(t, k, "acme", "2026-12")
	for vdc, want := range map[string]string{
		"v1": "map[balancer:0 database-storage:0.1 public-ip:0.003]CHF",
		"v2": "map[balancer:0 database-storage:0.1 public-ip:0.004]CHF",
		"v3": "map[]", "v9": "map[]", "": "map[]", // not shown, not there, and none
	} {
		if got := prices(vdc, all...); got != want {
			t.Errorf("%s: %s, want %s", vdc, got, want)
		}
	}
	if got := prices("v1", "balancer"); got != "map[balancer:0]CHF" {
		t.Errorf("only one: %s", got)
	}

	// A meter that a request does not name keeps its prices, so an older app
	// deletes nothing.
	ask(t, k, "root", "PUT", meters, `{"meters": [{"name": "public-ip", "price": null, "vdcPrices": [{"vdcId": "v2", "price": 0.5}]}]}`, 200)
	if got := prices("v1", all...) + prices("v2", all...); got != "map[balancer:0 database-storage:0.1]CHFmap[balancer:0 database-storage:0.1 public-ip:0.5]CHF" {
		t.Errorf("after one was changed: %s", got)
	}
	apitest.Exec(t, k, `UPDATE tenant_cost_settings SET shown = false`)
	if got := prices("v1", all...); got != "map[]" {
		t.Errorf("after it was turned off: %s", got)
	}

	for _, body := range []string{
		`{"meters": [{"name": "nothing", "price": 1}]}`, `{"meters": [{"name": "public-ip", "price": -1}]}`, `{"meters": [{"name": "public-ip", "price": 1000001}]}`, `{"meters": [{"name": "public-ip", "price": "1"}]}`,
		`{"meters": [{"name": "public-ip", "price": 1}, {"name": "public-ip", "price": 2}]}`, `{"meters": [{"name": "public-ip", "vdcPrices": [{"vdcId": "", "price": 1}]}]}`, `{"meters": [{"name": "public-ip", "vdcPrices": [{"vdcId": "v1"}]}]}`,
		`{"meters": [{"name": "public-ip", "vdcPrices": [{"vdcId": "v1", "price": 1}, {"vdcId": "v1", "price": 2}]}]}`, `{"prices": []}`, `{}`, `[]`, `{`,
	} {
		ask(t, k, "root", "PUT", meters, body, 400)
	}
	member(t, k, "reader", "default", "admin.settings.view reports.view", "global", "")
	member(t, k, "clerk", "default", "admin.settings", "global", "")
	was := one[string](t, k, `SELECT string_agg(meter || vdc_id || price, ' ' ORDER BY meter, vdc_id) FROM meter_prices`)
	for user, status := range map[string]int{"": 401, "ann": 403, "reader": 403} {
		ask(t, k, user, "GET", meters, "", status)
		ask(t, k, user, "PUT", meters, `{"meters": [{"name": "public-ip", "price": 1}]}`, status)
	}
	if now := one[string](t, k, `SELECT string_agg(meter || vdc_id || price, ' ' ORDER BY meter, vdc_id) FROM meter_prices`); now != was {
		t.Errorf("a refused change was stored: %s, not %s", now, was)
	}
	ask(t, k, "clerk", "GET", meters, "", 200)
	ask(t, k, "clerk", "PUT", meters, `{"meters": [{"name": "public-ip", "price": 1}]}`, 200)
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'default' AND resource_type = 'meter_prices' AND status = 'success'`); n != 3 {
		t.Errorf("%d rows in the audit log", n)
	}
}

// usage writes samples every hour of a time, with an interval of an hour.
func usage(t *testing.T, k *api.Kit, vdc string, from, to time.Time, cpus, ram, storage, vms int, byStorage string) {
	t.Helper()
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_storage_by_storage, interval_minutes)
		SELECT gen_random_uuid()::text, v.id, v.name, v.tenant_id, t.name, v.connection_id, v.pve_pool_name, at, $4, $5, $6, $7, $8::jsonb, 60
		FROM vdcs v JOIN tenants t ON t.id = v.tenant_id, generate_series($2::timestamp, $3::timestamp - interval '1 hour', interval '1 hour') at WHERE v.id = $1`,
		vdc, from, to, cpus, ram, storage, vms, byStorage); err != nil {
		t.Fatal(err)
	}
}

// metered writes hours of a meter.
func metered(t *testing.T, k *api.Kit, meter, vdc, item string, from, to time.Time, amount float64) {
	t.Helper()
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO meter_hours (hour, meter, vdc_id, item, amount, item_name, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name)
		SELECT at, $1, v.id, $3, $6, 'name of ' || $3, v.name, v.tenant_id, t.name, v.connection_id, v.pve_pool_name
		FROM vdcs v JOIN tenants t ON t.id = v.tenant_id, generate_series($4::timestamp, $5::timestamp - interval '1 hour', interval '1 hour') at WHERE v.id = $2`,
		meter, vdc, item, from, to, amount); err != nil {
		t.Fatal(err)
	}
}

func TestMetersInTheReport(t *testing.T) {
	k := stage(t)
	var a addresses
	Measure(k, a.meter())
	Measure(k, a.disks())
	december := func(day int) time.Time { return time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC) }
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "EUR", "rates": {"vcpuHour": 0.01}}`, 200)
	usage(t, k, "v1", december(1), december(3), 2, 0, 0, 0, `{}`)
	const report, export = "admin/showback?month=2026-12", "admin/showback/export?month=2026-12"
	before := ask(t, k, "root", "GET", report, "", 200)
	if strings.Contains(before, "unit") || strings.Contains(before, "title") || !strings.Contains(before, `"cost":0.96`) {
		t.Errorf("without a meter: %s", before)
	}

	metered(t, k, "public-ip", "v1", "a", december(1), december(3), 1)
	metered(t, k, "public-ip", "v1", "b", december(1), december(2), 1)
	metered(t, k, "database-storage", "v1", "db", december(1), december(2), 73)
	metered(t, k, "public-ip", "v3", "c", december(1), december(2), 1) // without a usage history
	type list struct {
		Unpriced []string
		Total    float64
		Tenants  []struct {
			ID   string `json:"tenantId"`
			Cost float64
			VDCs []struct {
				ID    string `json:"vdcId"`
				Name  string `json:"vdcName"`
				Cost  float64
				Lines []struct {
					SKU            string
					Storage        *string `json:"storageId"`
					Title, Unit    string
					Quantity, Cost float64
				}
			}
		}
	}
	got := read[list](t, ask(t, k, "root", "GET", report, "", 200))
	if !slices.Equal(got.Unpriced, []string{"database-storage", "public-ip"}) || got.Total != 0.96 {
		t.Errorf("without prices: %+v", got)
	}
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.1, "vdcPrices": [{"vdcId": "v1", "price": 0.05}]}, {"name": "database-storage", "price": 0.5}]}`, 200)
	got = read[list](t, ask(t, k, "root", "GET", report, "", 200))
	// 72 hours at 0.05, 73 GiB for 24 of 730 hours at 0.5, and 96 hours at 0.01.
	want := `[{database-storage <nil> Storage of databases GiB-Months 2.4 1.2} {public-ip <nil> Public addresses Address-Hours 72 3.6} {vcpu <nil>   96 0.96}]`
	if len(got.Tenants) != 2 || len(got.Unpriced) != 0 || got.Total != 8.16 || got.Tenants[0].Cost != 5.76 || fmt.Sprint(got.Tenants[0].VDCs[0].Lines) != want || got.Tenants[1].Cost != 2.4 || got.Tenants[1].VDCs[0].Name != "Two" {
		t.Errorf("with prices: %+v", got)
	}

	table := func(format, by string) []map[string]string {
		t.Helper()
		answer := ask(t, k, "root", "GET", export+"&format="+format+by, "", 200)
		lines, err := csv.NewReader(strings.NewReader(answer)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		var out []map[string]string
		for _, line := range lines[1:] {
			row := map[string]string{}
			for i, name := range lines[0] {
				row[name] = line[i]
			}
			out = append(out, row)
		}
		return out
	}
	for _, r := range table("focus", "") {
		switch r["SkuId"] {
		case "vdc-public-ip":
			own, id := "0.1", "vdc-public-ip:list"
			if r["SubAccountId"] == "vdc/v1" {
				own, id = "0.05", "vdc-public-ip:vdc/v1"
			}
			if r["ServiceCategory"] != "Networking" || r["ServiceName"] != "Public addresses" || r["PricingUnit"] != "Address-Hours" || r["ContractedUnitPrice"] != own || r["ListUnitPrice"] != "0.1" ||
				r["SkuPriceId"] != id || r["x_ConnectionId"] != "c1" || r["x_ProxmoxPool"] == "" || r["BillingAccountName"] == "" {
				t.Errorf("an address in the FOCUS file: %v", r)
			}
		case "vdc-database-storage":
			if r["PricingUnit"] != "GiB-Months" || r["ConsumedQuantity"] != "2.4" || r["BilledCost"] != "1.2" || r["ServiceCategory"] != "Databases" {
				t.Errorf("a disk in the FOCUS file: %v", r)
			}
		case "vdc-vcpu":
		default:
			t.Errorf("unknown line %v", r)
		}
	}
	if got := table("focus", ""); len(got) != 6 { // two days of processors, three of addresses, one of disks
		t.Errorf("%d lines in the FOCUS file", len(got))
	}
	units := map[string]string{}
	for _, r := range table("csv", "") {
		units[r["resource"]] = r["unit"]
	}
	if !maps.Equal(units, map[string]string{"vcpu": "Core-Hours", "public-ip": "Address-Hours", "database-storage": "GiB-Months"}) {
		t.Errorf("the units are %v", units)
	}
}
