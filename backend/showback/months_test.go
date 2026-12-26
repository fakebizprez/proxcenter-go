package showback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// hourlyPass lets the job do what it does once an hour, at a moment.
func hourlyPass(t *testing.T, k *api.Kit, now time.Time) {
	t.Helper()
	at(t, now)
	j := &job{kit: k, take: func(context.Context) (bool, error) { return true, nil }}
	if err := errors.Join(j.meters(t.Context(), now), j.others(t.Context(), now)); err != nil {
		t.Fatal(err)
	}
}

func closedMonths(t *testing.T, k *api.Kit) string {
	t.Helper()
	return one[string](t, k, `SELECT coalesce(string_agg(concat_ws(' ', vdc_id, month, tenant_id, vdc_name, currency, total), ', ' ORDER BY month, vdc_id), '') FROM cost_months`)
}

func TestMonthCloses(t *testing.T) {
	k := stage(t)
	var a addresses
	Measure(k, a.meter())
	november := day(1).AddDate(0, -1, 0)
	for _, vdc := range []string{"v1", "v2", "v3"} {
		usage(t, k, vdc, november.AddDate(0, -1, 0), day(32).Add(12*time.Hour), 1, 1024, 10240, 1, `{"ceph": 5120}`)
	}
	apitest.Exec(t, k, `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, interval_minutes) VALUES ('g', 'v0', 'Old', 'acme', 'Acme', 'c1', 'x', '2026-11-05 10:00', 10, 60)`)
	carded(t, k, "v1", "render", 104, "l4", november, november.Add(10*time.Hour), 3600, 0)
	cardSettings(t, k, cardPrices)
	metered(t, k, "public-ip", "v1", "a", november, november.Add(10*time.Hour), 1)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01, "storageGibMonth": 0.1}}`, 200)
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.1}]}`, 200)
	show(t, k, "acme", "2026-11")

	second := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for _, early := range []time.Time{second, time.Date(2026, 12, 3, 23, 59, 59, 0, time.UTC)} {
		if hourlyPass(t, k, early); closedMonths(t, k) != "" {
			t.Errorf("on %s: %s", early, closedMonths(t, k))
		}
	}
	at(t, second)
	open := costsOf(t, k, "ann", "v1", "2026-11")
	if open.Closed || amountOf(open.Total) != 14.19 { // 7.20 and 0.99 for the usage, 5 for the card, 1 for the address
		t.Errorf("before it closes: %+v", open)
	}
	if got := costsOf(t, k, "ann", "v1", ""); len(got.Months) != 1 || got.Months[0].Month != "2026-11" || got.Months[0].Closed || amountOf(got.Months[0].Total) != 14.19 || got.Months[0].Currency != "EUR" {
		t.Errorf("the list before: %+v", got.Months)
	}

	fourth := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	hourlyPass(t, k, fourth)
	const want = "v0 2026-11 acme Old EUR 0.1, v1 2026-11 acme Shop EUR 14.19, v2 2026-11 acme Lab EUR 8.19"
	if got := closedMonths(t, k); got != want {
		t.Errorf("on the fourth: %s", got)
	}

	// A new price changes the running month only.
	december := amountOf(costsOf(t, k, "ann", "v1", "").Total)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "CHF", "rates": {"vcpuHour": 0.02, "vmHour": 1}}`, 200)
	hourlyPass(t, k, fourth.Add(24*time.Hour))
	if got := closedMonths(t, k); got != want {
		t.Errorf("after a new price: %s", got)
	}
	got := costsOf(t, k, "ann", "v1", "2026-11")
	if !got.Closed || got.Currency != "EUR" || got.Until != "" {
		t.Errorf("the month that is closed: %+v", got)
	}
	got.Closed, got.Until, got.Months, open.Months = false, open.Until, nil, nil
	if !reflect.DeepEqual(got, open) {
		t.Errorf("it is not what it was\n%+v\n%+v", got, open)
	}
	if now := costsOf(t, k, "ann", "v1", ""); now.Currency != "CHF" || amountOf(now.Total) <= december || len(now.Months) != 1 || !now.Months[0].Closed || now.Months[0].Currency != "EUR" || amountOf(now.Months[0].Total) != 14.19 {
		t.Errorf("the running month: %+v", now)
	}
	if got := costsOf(t, k, "ann", "v0", "2026-11"); !got.Closed || amountOf(got.Total) != 0.1 {
		t.Errorf("one that was deleted: %+v", got)
	}
	member(t, k, "bookkeeper", "acme", "costs.view", "global", "")
	for _, l := range costsOf(t, k, "bookkeeper", "v1", "2026-11").Lines {
		if len(l.Items) != 0 {
			t.Errorf("names without the right for them: %+v", l.Items)
		}
	}

	// An earlier month closes at today's prices. One that fails holds up no other, and
	// is tried again.
	ask(t, k, "ann", "GET", "vdcs/v1/costs?month=2026-10", "", 404)
	show(t, k, "acme", "2026-10")
	apitest.Exec(t, k, `ALTER TABLE cost_months ADD CONSTRAINT broken CHECK (vdc_id <> 'v1' OR month <> '2026-10')`)
	hourlyPass(t, k, fourth.Add(25*time.Hour))
	if got := closedMonths(t, k); got != "v2 2026-10 acme Lab CHF 758.88, "+want { // 744 guests-hours and 14.88
		t.Errorf("an earlier month: %s", got)
	}
	apitest.Exec(t, k, `ALTER TABLE cost_months DROP CONSTRAINT broken`)
	hourlyPass(t, k, fourth.Add(26*time.Hour))
	if got := closedMonths(t, k); !strings.HasPrefix(got, "v1 2026-10 acme Shop CHF 758.88, v2 2026-10") {
		t.Errorf("after it was repaired: %s", got)
	}
	if got := costsOf(t, k, "ann", "v2", "").Months; len(got) != 2 || got[0].Month != "2026-11" || got[1].Month != "2026-10" {
		t.Errorf("the months: %+v", got)
	}
	show(t, k, "acme", "2026-11")
	if got := costsOf(t, k, "ann", "v2", "").Months; len(got) != 1 {
		t.Errorf("a month before the first one is listed: %+v", got)
	}
}

// What cannot be worked out rightly stays open.
func TestMonthStaysOpen(t *testing.T) {
	k := stage(t)
	usage(t, k, "v1", day(1).AddDate(0, -2, 0), day(1).Add(12*time.Hour), 1, 0, 0, 0, `{}`)
	show(t, k, "acme", "2026-10")
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	stays := func(what string) {
		t.Helper()
		if hourlyPass(t, k, now); closedMonths(t, k) != "" {
			t.Errorf("%s: %s", what, closedMonths(t, k))
		}
	}
	stays("without any price")
	// A price for something else does not help what the usage history counts.
	carded(t, k, "v1", "render", 104, "l4", day(1).AddDate(0, -1, 0), day(1).AddDate(0, -1, 1), 3600, 0)
	cardSettings(t, k, cardPrices)
	if got := costsOf(t, k, "ann", "v1", "2026-11"); amountOf(got.Total) != 12 || !slices.Equal(got.NoPrice, []string{"vcpu"}) {
		t.Errorf("with a price for cards only: %+v", got)
	}
	stays("with a price for cards only")
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"vdcRates": [{"vdcId": "v2", "vcpuHour": 0.01}], "rates": {"vmHour": 1}}`, 200)
	stays("with prices for another vDC, and for what this one does not hold")
	apitest.Exec(t, k, `DELETE FROM gpu_usage_hours`, `DELETE FROM settings WHERE key = 'gpu.billing'`)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	keep := func(key string, days int) {
		t.Helper()
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO settings (key, tenant_id, value) VALUES ($1, 'default', jsonb_build_object('retentionDays', $2::int)) ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`, key, days); err != nil {
			t.Fatal(err)
		}
	}
	keep("vdc.usageHistory", 34)
	stays("with a short usage history")
	keep("vdc.usageHistory", 33)
	if got := costsOf(t, k, "ann", "v1", "2026-11"); got.Closed || !got.Incomplete {
		t.Errorf("a month of which a day is gone: %+v", got)
	}
	keep("vdc.usageHistory", 400)
	keep("gpu.billing", 34)
	stays("with a short history of cards")
	keep("gpu.billing", 35) // November is whole, and October is not
	hourlyPass(t, k, now)
	if got := closedMonths(t, k); got != "v1 2026-11 acme Shop EUR 7.2" {
		t.Errorf("with 35 days: %s", got)
	}
	if got := costsOf(t, k, "ann", "v1", ""); got.Incomplete || len(got.Months) != 1 {
		t.Errorf("the running month: %+v", got)
	}
	// A tenant that sees no costs has no closed months.
	apitest.Exec(t, k, `DELETE FROM cost_months`, `UPDATE tenant_cost_settings SET shown = false`)
	keep("gpu.billing", 400)
	stays("while costs are not shown")
}

// Where nothing of the usage history was used, nothing of it needs a price.
func TestMonthOfCardsOrMetersCloses(t *testing.T) {
	k := stage(t)
	var a addresses
	Measure(k, a.meter())
	show(t, k, "acme", "2026-11")
	november := day(1).AddDate(0, -1, 0)
	carded(t, k, "v1", "render", 104, "l4", november, november.Add(10*time.Hour), 3600, 0)
	metered(t, k, "public-ip", "v2", "a", november, november.Add(10*time.Hour), 1)
	hourlyPass(t, k, today)
	if got := closedMonths(t, k); got != "" {
		t.Errorf("without prices: %s", got)
	}
	cardSettings(t, k, cardPrices)
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.1}]}`, 200)
	hourlyPass(t, k, today)
	if got := closedMonths(t, k); got != "v1 2026-11 acme Shop EUR 5, v2 2026-11 acme Lab EUR 1" {
		t.Errorf("with prices: %s", got)
	}
}

// A provider who is told that the history is too short keeps it for longer. What was
// deleted until then does not come back, so a month without it never closes.
func TestMonthWithoutItsBeginningStaysOpen(t *testing.T) {
	k := stage(t)
	var a addresses
	Measure(k, a.meter())
	november := day(1).AddDate(0, -1, 0)
	usage(t, k, "v1", november, day(5), 1, 0, 0, 0, `{}`)
	show(t, k, "acme", "2026-11")
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	keep := func(days int) {
		t.Helper()
		apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"retentionDays": %d}') ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`, days))
	}
	purge := func(table, column string, before time.Time, want int64) {
		t.Helper()
		if n, err := vdc.Purge(t.Context(), k.DB, table, column, before, 0); err != nil || n != want {
			t.Errorf("%d rows of %s were deleted, want %d (%v)", n, table, want, err)
		}
	}
	open := func(what string, now time.Time) {
		t.Helper()
		hourlyPass(t, k, now)
		if got := costsOf(t, k, "ann", "v1", "2026-11"); closedMonths(t, k) != "" || got.Closed || !got.Incomplete {
			t.Errorf("%s: closed %v, incomplete %v, and %q", what, got.Closed, got.Incomplete, closedMonths(t, k))
		}
	}
	keep(30)
	purge("vdc_usage_history", "sampled_at", today.AddDate(0, 0, -30), 17*24+10)
	open("kept for 30 days", today)
	keep(400)
	open("kept for longer afterwards", today)
	open("a day later", today.AddDate(0, 0, 1))
	// It can be deleted while the job works through many vDCs, so each one looks again.
	if err := closeMonth(t.Context(), k, "v1", "2026-11", today); err != nil || closedMonths(t, k) != "" {
		t.Errorf("deleted while the job worked: %v, and %s", err, closedMonths(t, k))
	}
	// Nothing is deleted with that, so the mark stays where it is.
	purge("vdc_usage_history", "sampled_at", today.AddDate(0, 0, -400), 0)
	if got := one[string](t, k, `SELECT string_agg(history || ' ' || to_char(until, 'YYYY-MM-DD HH24:MI'), ', ') FROM history_deleted`); got != "vdc_usage_history 2026-11-18 09:45" {
		t.Errorf("what was deleted: %s", got)
	}
	ask(t, k, "root", "POST", tenants+"/acme/months/2026-11/rework", "", 404)

	// The next month is whole again.
	usage(t, k, "v1", day(5), day(32), 1, 0, 0, 0, `{}`)
	hourlyPass(t, k, day(32).Add(4*24*time.Hour))
	if got := closedMonths(t, k); got != "v1 2026-12 acme Shop EUR 7.44" {
		t.Errorf("the month after it: %q", got)
	}

	// The hours of the cards and of the meters count in the same way.
	for table, column := range map[string]string{"gpu_usage_hours": "hour", "meter_hours": "hour"} {
		apitest.Exec(t, k, `DELETE FROM cost_months`, `DELETE FROM history_deleted`, `DELETE FROM gpu_usage_hours`, `DELETE FROM meter_hours`)
		usage(t, k, "v1", november, november.Add(time.Hour), 1, 0, 0, 0, `{}`)
		carded(t, k, "v2", "render", 104, "l4", november, november.Add(5*time.Hour), 3600, 0)
		metered(t, k, "public-ip", "v2", "a", november, november.Add(5*time.Hour), 1)
		purge(table, column, november.Add(3*time.Hour), 3)
		open("without all of "+table, today)
	}
}

// What a deleted vDC cost stays open to its tenant after its samples are deleted too,
// or when it never had any.
func TestMonthsOfADeletedVDC(t *testing.T) {
	k := stage(t)
	var a addresses
	Measure(k, a.meter())
	november := day(1).AddDate(0, -1, 0)
	usage(t, k, "v1", november, day(1), 1, 0, 0, 0, `{}`)
	metered(t, k, "public-ip", "v2", "a", november, day(1), 1)
	show(t, k, "acme", "2026-11")
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.1}]}`, 200)
	apitest.Exec(t, k, `DELETE FROM vdcs WHERE id IN ('v1', 'v2')`)
	member(t, k, "pool", "acme", "costs.view", "pool", "vdc-acme-shop")
	member(t, k, "cluster2", "acme", "costs.view", "connection", "c2")
	who := func(when string) {
		t.Helper()
		for user, status := range map[string][2]int{"ann": {200, 200}, "root": {200, 200}, "pool": {200, 403}, "cluster2": {403, 200}, "bob": {404, 404}, "": {401, 401}} {
			for i, vdc := range []string{"v1", "v2"} {
				for _, path := range []string{"/costs", "/costs/export"} {
					if ask(t, k, user, "GET", "vdcs/"+vdc+path+"?month=2026-11", "", status[i]); t.Failed() {
						t.Fatalf("%s: %q on %s", when, user, vdc)
					}
				}
			}
		}
	}
	who("before the month closes")
	hourlyPass(t, k, today)
	if got := closedMonths(t, k); got != "v1 2026-11 acme Shop EUR 7.2, v2 2026-11 acme Lab EUR 72" {
		t.Errorf("closed: %s", got)
	}
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history`, `DELETE FROM meter_hours`)
	who("after everything else was deleted")
	for vdc, want := range map[string]float64{"v1": 7.2, "v2": 72} {
		if got := costsOf(t, k, "ann", vdc, "2026-11"); !got.Closed || got.Incomplete || amountOf(got.Total) != want {
			t.Errorf("%s: %+v", vdc, got)
		}
		if got := costsOf(t, k, "ann", vdc, ""); len(got.Months) != 1 || amountOf(got.Months[0].Total) != want {
			t.Errorf("the months of %s: %+v", vdc, got.Months)
		}
	}
}

func TestRework(t *testing.T) {
	k := stage(t)
	november := day(1).AddDate(0, -1, 0)
	usage(t, k, "v1", november, day(1), 1, 1024, 0, 0, `{}`)
	usage(t, k, "v2", november, day(1), 2, 0, 0, 0, `{}`)
	usage(t, k, "v3", november, day(1), 3, 0, 0, 0, `{}`)
	show(t, k, "acme", "2026-11")
	show(t, k, "beta", "2026-11")
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	const path = tenants + "/acme/months/2026-11/rework"
	ask(t, k, "root", "POST", path, "", 404) // it is not closed
	hourlyPass(t, k, today)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "CHF", "rates": {"vcpuHour": 0.02, "ramGibHour": 0.001}}`, 200)

	was := closedMonths(t, k)
	member(t, k, "reader", "default", "admin.settings.view reports.view", "global", "")
	for user, status := range map[string]int{"": 401, "ann": 403, "reader": 403} {
		ask(t, k, user, "POST", path, "", status)
	}
	ask(t, k, "root", "POST", tenants+"/acme/months/2026-10/rework", "", 404)
	ask(t, k, "root", "POST", tenants+"/nobody/months/2026-11/rework", "", 404)
	ask(t, k, "root", "POST", tenants+"/acme/months/2026-13/rework", "", 400)
	if got := closedMonths(t, k); got != was {
		t.Errorf("a refused request changed it: %s", got)
	}

	type amount struct {
		Total    *float64
		Currency string
	}
	type changed struct {
		VDC           string `json:"vdcId"`
		Name          string `json:"vdcName"`
		Before, After amount
	}
	check := func(what string, got []changed) {
		t.Helper()
		if len(got) != 2 || got[0].Name != "Lab" || amountOf(got[0].Before.Total) != 14.4 || amountOf(got[0].After.Total) != 28.8 || got[0].Before.Currency != "EUR" || got[0].After.Currency != "CHF" ||
			got[1].VDC != "v1" || amountOf(got[1].Before.Total) != 7.2 || amountOf(got[1].After.Total) != 15.12 {
			t.Errorf("%s has %+v", what, got)
		}
	}
	member(t, k, "clerk", "default", "admin.settings", "global", "")
	check("the answer", read[struct{ VDCs []changed }](t, ask(t, k, "clerk", "POST", path, "", 200)).VDCs)
	var details struct{ VDCs []changed }
	if err := json.Unmarshal([]byte(one[string](t, k, `SELECT details FROM audit_logs WHERE tenant_id = 'default' AND resource_type = 'tenant_costs' AND action = 'rework' AND status = 'success'`)), &details); err != nil {
		t.Fatal(err)
	}
	check("the audit log", details.VDCs)
	const want = "v1 2026-11 acme Shop CHF 15.12, v2 2026-11 acme Lab CHF 28.8, v3 2026-11 beta Two EUR 21.6"
	if got := closedMonths(t, k); got != want {
		t.Errorf("afterwards: %s", got)
	}
	hourlyPass(t, k, today.Add(time.Hour))
	if got := costsOf(t, k, "ann", "v1", "2026-11"); closedMonths(t, k) != want || !got.Closed || len(got.NoPrice) != 0 || !slices.Contains(got.text(), "ram||||[]|GiB-Hours|720|0.001|0.72") {
		t.Errorf("an hour later: %+v", got)
	}

	// Without prices there is nothing to put in the place of what was finished.
	kept := one[string](t, k, `SELECT value::text FROM settings WHERE key = 'vdc.showback'`)
	carded(t, k, "v1", "render", 104, "l4", november, november.Add(time.Hour), 3600, 0)
	for what, prices := range map[string]string{"no prices": `{}`, "damaged settings": `{"rates": 5}`, "prices for v1 only": `{"vdcRates": [{"vdcId": "v1", "vcpuHour": 0.01}]}`, "prices for cards only": ``} {
		if prices == "" {
			cardSettings(t, k, cardPrices)
			prices = `{}`
		}
		apitest.Exec(t, k, `UPDATE settings SET value = '`+prices+`' WHERE key = 'vdc.showback'`)
		if answer := ask(t, k, "root", "POST", path, "", 409); !strings.Contains(answer, `"code":"NO_PRICES"`) || closedMonths(t, k) != want {
			t.Errorf("with %s: %s, and %s", what, answer, closedMonths(t, k))
		}
	}
	apitest.Exec(t, k, `UPDATE settings SET value = '`+kept+`' WHERE key = 'vdc.showback'`, `DELETE FROM settings WHERE key = 'gpu.billing'`, `DELETE FROM gpu_usage_hours`)

	// A history that is not whole any more would make it too small.
	refused := func(what string) {
		t.Helper()
		if answer := ask(t, k, "root", "POST", path, "", 409); !strings.Contains(answer, `"code":"HISTORY_NOT_WHOLE"`) || closedMonths(t, k) != want {
			t.Errorf("%s: %s, and %s", what, answer, closedMonths(t, k))
		}
	}
	apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('vdc.usageHistory', 'default', '{"retentionDays": 40}')`)
	refused("samples that are not kept so long")
	apitest.Exec(t, k, `DELETE FROM settings WHERE key = 'vdc.usageHistory'`, `DELETE FROM vdc_usage_history WHERE vdc_id = 'v2' AND sampled_at < '2026-11-02'`)
	refused("samples that were deleted before the setting changed")
}

func TestProblems(t *testing.T) {
	k := stage(t)
	set := func(key, value string) {
		t.Helper()
		apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('`+key+`', 'default', '`+value+`') ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`)
	}
	expect := func(want ...string) {
		t.Helper()
		var got []string
		for _, p := range read[struct {
			Problems []struct{ Code, Text string }
		}](t, ask(t, k, "root", "GET", tenants, "", 200)).Problems {
			if got = append(got, p.Code); p.Text == "" {
				t.Errorf("%s says nothing", p.Code)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("problems %v, want %v", got, want)
		}
	}
	expect("NO_PRICES")
	set("vdc.showback", `{"rates": {"vmHour": 0}}`)
	expect()
	set("vdc.usageHistory", `{"enabled": false}`)
	expect("NOT_MEASURED")
	set("vdc.usageHistory", `{"retentionDays": 34}`)
	expect("HISTORY_TOO_SHORT")
	set("vdc.usageHistory", `{}`)
	set("gpu.billing", `{"retentionDays": 34}`)
	expect("CARD_HISTORY_TOO_SHORT")
	set("gpu.billing", `{"currency": "USD"}`)
	expect() // no card has a price
	set("gpu.billing", `{"currency": "USD", "prices": [{"modelKey": "l4", "runningHourly": 0.5}]}`)
	expect("CARDS_IN_ANOTHER_CURRENCY")
	// Prices for cards and meters are none for processors, and no month can close.
	set("vdc.showback", `{"currency": "USD"}`)
	expect("NO_PRICES")
	apitest.Exec(t, k, `INSERT INTO meter_prices (meter, price, monthly, updated_at) VALUES ('public-ip', 1, false, now())`)
	expect("NO_PRICES")

	// The list says which months can be worked out again.
	apitest.Exec(t, k, `INSERT INTO cost_months (vdc_id, month, tenant_id, vdc_name, currency, lines, closed_at) VALUES ('v1', '2026-10', 'acme', 'x', 'EUR', '[]', now()), ('v2', '2026-10', 'acme', 'x', 'EUR', '[]', now()), ('v2', '2026-11', 'acme', 'x', 'EUR', '[]', now())`)
	for _, r := range read[struct {
		Tenants []struct {
			ID     string   `json:"tenantId"`
			Closed []string `json:"closedMonths"`
		}
	}](t, ask(t, k, "root", "GET", tenants, "", 200)).Tenants {
		if want := map[string][]string{"acme": {"2026-11", "2026-10"}, "beta": {}}[r.ID]; !slices.Equal(r.Closed, want) || r.Closed == nil {
			t.Errorf("%s has %v", r.ID, r.Closed)
		}
	}
}
