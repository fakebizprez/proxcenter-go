package gpu

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

func TestBillOfVDC(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO settings (key, tenant_id, value) VALUES ('gpu.billing', 'default', '{"currency": "USD", "retentionDays": 90, "prices": [{"modelKey": "l4", "runningHourly": 0.5173, "reservedHourly": 0.1319}, {"modelKey": "t4", "runningHourly": 0.3331, "reservedHourly": 0}]}')`)
	use := func(vdc, name string, vmid int, model string, day, hour, running, reserved int) {
		t.Helper()
		if _, err := k.DB.Exec(t.Context(), `INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds)
			VALUES (gen_random_uuid()::text, make_timestamp(2026, 12, $1, $2, 0, 0), 'c1', 'Cluster', 'pve1', $3::int, $4, $5::text || $3::int, $5::text, upper($5::text), nullif($6::text, ''), $6::text, 'acme', 'Acme', $7, $8)`, day, hour, vmid, name, model, vdc, running, reserved); err != nil {
			t.Fatal(err)
		}
	}
	for hour := range 7 {
		use("v1", "render", 100, "l4", 1, hour, 3600, 0)
		use("v1", "render", 100, "l4", 2, hour, 1234, 2300)
		use("v1", "train", 101, "l4", 2, hour, 777, 0)
		use("v1", "old", 102, "t4", 3, hour, 0, 3600)
		use("v1", "odd", 103, "a2", 3, hour, 3600, 0) // it has no price
		use("v2", "other", 104, "l4", 1, hour, 3600, 0)
		use("", "own", 105, "l4", 1, hour, 3600, 0)
	}
	use("v1", "render", 100, "l4", 31, 23, 3600, 0) // the month after it is another bill
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	got, err := BillOfVDC(t.Context(), k, "v1", from, from.AddDate(0, 1, 0))
	if err != nil {
		t.Fatal(err)
	}

	c := apitest.Call(t, k, "")
	c.R.URL.RawQuery = "month=2026-12"
	if err := showBill(c); err != nil {
		t.Fatal(err)
	}
	var bill struct {
		Data struct {
			Owners []struct {
				Key    string
				Guests []struct {
					VMID  int     `json:"vmid"`
					Hours float64 `json:"runningHours"`
					Cost  *float64
				} `json:"vms"`
				Lines []struct{ Cost *float64 }
			}
		}
	}
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &bill); err != nil {
		t.Fatal(err)
	}
	sum := 0.0
	for _, o := range bill.Data.Owners {
		if o.Key != "vdc:v1" {
			continue
		}
		for _, l := range o.Lines {
			sum += amount(l.Cost)
		}
		if len(o.Guests) != 4 || len(got.Guests) != 4 {
			t.Fatalf("%d guests here and %d there", len(got.Guests), len(o.Guests))
		}
		for _, g := range o.Guests {
			for _, mine := range got.Guests {
				if hours := 0.0; mine.VMID == g.VMID {
					for _, d := range mine.Days {
						hours += d.Running
					}
					if (mine.Cost == nil) != (g.Cost == nil) || amount(mine.Cost) != amount(g.Cost) || round(hours) != g.Hours {
						t.Errorf("guest %d: %v for %v hours here, and %v for %v there", g.VMID, amount(mine.Cost), hours, amount(g.Cost), g.Hours)
					}
				}
			}
		}
	}
	if got.Currency != "USD" || sum == 0 || loose.Round(got.Cost, 2) != loose.Round(sum, 2) {
		t.Errorf("%v %s here, and %v there", got.Cost, got.Currency, sum)
	}
	text := ""
	for _, g := range got.Guests {
		if g.VMID == 100 {
			text = fmt.Sprintf("%s %s %v %v %v", g.Guest, g.Name, g.Prices.Running, g.Prices.Stopped, g.Days)
		}
	}
	if want := "render L4 0.5173 0.1319 [{2026-12-01 7 0} {2026-12-02 2.399444 4.472222} {2026-12-31 1 0}]"; text != want {
		t.Errorf("%s\nwant %s", text, want)
	}
	if none, err := BillOfVDC(t.Context(), k, "v9", from, from.AddDate(0, 1, 0)); err != nil || none.Cost != 0 || len(none.Guests) != 0 {
		t.Errorf("one without cards: %+v %v", none, err)
	}

	// Whether the hours are counted at all.
	now := from.AddDate(0, 0, 17)
	for _, tc := range []struct {
		settings, last string
		counting       bool
	}{
		{`{}`, "", false},
		{`{}`, "2026-12-17T23:55:00.000Z", true},
		{`{}`, "2026-12-17T22:59:00.000Z", false},
		{`{"enabled": false}`, "2026-12-17T23:55:00.000Z", false},
		{`{"intervalMinutes": 60}`, "2026-12-17T22:30:00.000Z", true},
		{`{"intervalMinutes": 60, "retentionDays": 30}`, "2026-12-17T21:30:00.000Z", false},
	} {
		apitest.Exec(t, k, `DELETE FROM settings`, `INSERT INTO settings (key, tenant_id, value) VALUES ('gpu.billing', 'default', '`+tc.settings+`')`)
		if tc.last != "" {
			apitest.Exec(t, k, `INSERT INTO settings (key, tenant_id, value) VALUES ('gpu.billing.lastPass', 'default', '"`+tc.last+`"')`)
		}
		s, err := StateOf(t.Context(), k, now)
		if err != nil || s.Counting != tc.counting || s.Currency != "EUR" || s.Days != 400 && s.Days != 30 {
			t.Errorf("%s with the last pass at %q: %+v %v", tc.settings, tc.last, s, err)
		}
	}
}
