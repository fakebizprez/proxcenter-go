package showback

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestForecast(t *testing.T) {
	k := stage(t)
	show(t, k, "acme", "2026-11")
	var a addresses
	Measure(k, a.meter())
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1, "ramGibHour": 0.01, "storageGibMonth": 7.3}}`, 200)
	want := func(what string, total, perHour, hoursLeft float64, approximate ...string) {
		t.Helper()
		got := costsOf(t, k, "ann", "v1", "")
		f := got.Forecast
		if f == nil {
			t.Errorf("%s: there is no forecast: %+v", what, got)
		} else if math.Abs(f.Total-total) > 0.0051 || f.PerHour != perHour || f.HoursLeft != hoursLeft || !slices.Equal(f.Approximate, approximate) {
			t.Errorf("%s: %+v, want %v at %v for %v hours, %v", what, *f, total, perHour, hoursLeft, approximate)
		}
	}
	none := func(what string) {
		t.Helper()
		if f := costsOf(t, k, "ann", "v1", "").Forecast; f != nil {
			t.Errorf("%s: %+v", what, *f)
		}
	}

	none("nobody measured it yet")
	// 2 processors, 4 GiB and 10 GiB of disk cost 0.2 + 0.04 + 0.1 an hour. The month
	// has 744 hours, and 326.25 are left.
	usage(t, k, "v1", day(1), today, 2, 4096, 10240, 0, `{}`)
	want("a steady one", 0.34*(17*24+9)+0.34*326.25, 0.34, 326.25) // the last sample counts for one hour, until 9:00
	apitest.Exec(t, k, `UPDATE vdc_usage_history SET used_vcpus = 4 WHERE sampled_at = '2026-12-18 08:00'`)
	want("one that has just grown", 0.34*(17*24+8)+0.54+0.54*326.25, 0.54, 326.25)
	apitest.Exec(t, k, `UPDATE vdc_usage_history SET used_vcpus = 2, used_vms = 3`)
	want("one with a kind that has no price", 0.34*(17*24+9)+0.34*326.25, 0.34, 326.25, "noPrice")

	// Something small is not nothing, or a page would say that it is free.
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"storageGibMonth": 0.003}}`, 200)
	want("something that costs next to nothing", 10*0.003/730*(17*24+9+326.25), 0.000041, 326.25, "noPrice")
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1, "ramGibHour": 0.01, "storageGibMonth": 7.3}}`, 200)

	// A month that is over has none, and neither has one that nobody measures now.
	usage(t, k, "v1", day(1).AddDate(0, -1, 0), day(1), 2, 0, 0, 0, `{}`)
	if f := costsOf(t, k, "ann", "v1", "2026-11").Forecast; f != nil {
		t.Errorf("a month that is over: %+v", *f)
	}
	at(t, today.Add(75*time.Minute)) // 11:00, three intervals after the last sample
	want("just measured", 0.34*(17*24+9)+0.34*325, 0.34, 325, "noPrice")
	at(t, today.Add(76*time.Minute))
	none("not measured for more than three intervals")

	// The last hour of the month, and the first minutes of the next one.
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history`)
	usage(t, k, "v1", day(1), day(32), 2, 4096, 10240, 0, `{}`)
	at(t, day(31).Add(23*time.Hour+30*time.Minute))
	want("the last hour", 0.34*744, 0.34, 0.5)
	at(t, day(32).Add(6*time.Minute))
	if got := costsOf(t, k, "ann", "v1", ""); got.Month != "2027-01" || got.Forecast == nil || math.Abs(got.Forecast.Total-0.34*743.9) > 0.005 {
		t.Errorf("the first minutes of a month: %+v", got)
	}
}

func TestForecastOfCardsAndMeters(t *testing.T) {
	k := stage(t)
	show(t, k, "acme", "2026-11")
	var a addresses
	Measure(k, a.meter())
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1}}`, 200)
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.004}]}`, 200)
	cardSettings(t, k, cardPrices)
	passes := func(cards, addresses time.Time) {
		t.Helper()
		apitest.Exec(t, k, `DELETE FROM settings WHERE key IN ('gpu.billing.lastPass', 'costs.meters')`, `INSERT INTO settings (key, tenant_id, value) VALUES
			('gpu.billing.lastPass', 'default', '"`+cards.Format(time.RFC3339)+`"'), ('costs.meters', 'default', '{"public-ip": "`+addresses.Format(time.RFC3339)+`"}')`)
	}
	usage(t, k, "v1", day(1), today, 1, 0, 0, 0, `{}`)
	perHour := func() (float64, []string) {
		t.Helper()
		f := costsOf(t, k, "ann", "v1", "").Forecast
		if f == nil {
			return -1, nil
		}
		return f.PerHour, f.Approximate
	}
	if n, about := perHour(); n != 0.1 || about == nil || len(about) != 0 {
		t.Errorf("without a card, counters that never ran do not matter: %v %v", n, about)
	}
	// From 8 to 9, a guest ran for half an hour with a card, and two addresses were held.
	hour := today.Truncate(time.Hour).Add(-time.Hour)
	carded(t, k, "v1", "render", 104, "l4", hour, hour.Add(time.Hour), 1800, 1800)
	carded(t, k, "v1", "render", 104, "l4", hour.Add(time.Hour), hour.Add(2*time.Hour), 2700, 0) // the hour that runs is not full yet
	metered(t, k, "public-ip", "v1", "a", hour, hour.Add(time.Hour), 1)
	metered(t, k, "public-ip", "v1", "b", hour, hour.Add(2*time.Hour), 1)
	passes(today, today)
	if n, about := perHour(); n != 0.423 || !slices.Equal(about, []string{"cards"}) { // 0.1 + 0.25 + 0.065 + 0.008
		t.Errorf("with a card and addresses: %v %v", n, about)
	}
	for what, last := range map[string][2]time.Time{"cards": {today.Add(-61 * time.Minute), today}, "addresses": {today, today.Add(-61 * time.Minute)}} {
		if passes(last[0], last[1]); costsOf(t, k, "ann", "v1", "").Forecast != nil {
			t.Errorf("a forecast although nobody counts the %s", what)
		}
	}
	// A card that cannot be added up is left out of it, and said.
	passes(today, today)
	cardSettings(t, k, `{"currency": "USD", "prices": [{"modelKey": "l4", "runningHourly": 0.5}]}`)
	if n, about := perHour(); n != 0.108 || !slices.Equal(about, []string{"noPrice"}) {
		t.Errorf("a card in another currency: %v %v", n, about)
	}

	// Another vDC that was deleted costs nothing more.
	gone(t, k)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	if f := costsOf(t, k, "ann", "v0", "").Forecast; f == nil || f.Total != 0.48 || f.PerHour != 0 || len(f.Approximate) != 0 {
		t.Errorf("a deleted one: %+v", f)
	}
}
