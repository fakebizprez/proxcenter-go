package showback

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// day is one of December 2026, the month that these tests happen in.
func day(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }

// seen is the answer to a tenant.
type seen struct {
	VDC        string   `json:"vdcId"`
	Name       string   `json:"vdcName"`
	Month      string   `json:"month"`
	Closed     bool     `json:"closed"`
	Incomplete bool     `json:"incomplete"`
	Until      string   `json:"measuredUntil"`
	Currency   string   `json:"currency"`
	Note       string   `json:"note"`
	Total      *float64 `json:"total"`
	NoPrice    []string `json:"noPrice"`
	Lines      []struct {
		Kind      string   `json:"kind"`
		Name      string   `json:"name"`
		State     string   `json:"state"`
		StorageID string   `json:"storageId"`
		Policies  []string `json:"policies"`
		Unit      string   `json:"unit"`
		Quantity  float64  `json:"quantity"`
		Price     *float64 `json:"price"`
		Cost      *float64 `json:"cost"`
		Items     []struct {
			Name     string   `json:"name"`
			VMID     int      `json:"vmid"`
			Quantity float64  `json:"quantity"`
			Cost     *float64 `json:"cost"`
		} `json:"items"`
	} `json:"lines"`
	Days []struct {
		Day   string             `json:"day"`
		Costs map[string]float64 `json:"costs"`
	} `json:"days"`
	Forecast *struct {
		Total       float64  `json:"total"`
		PerHour     float64  `json:"perHour"`
		HoursLeft   float64  `json:"hoursLeft"`
		Approximate []string `json:"approximate"`
	} `json:"forecast"`
	Months []struct {
		Month    string   `json:"month"`
		Total    *float64 `json:"total"`
		Currency string   `json:"currency"`
		Closed   bool     `json:"closed"`
	} `json:"months"`
	Budget *struct {
		Amount      float64  `json:"amount"`
		Currency    string   `json:"currency"`
		UsedPercent *float64 `json:"usedPercent"`
		Problem     string   `json:"problem"`
	} `json:"budget"`
}

// text writes lines so that a test can compare them. What is not there is a dash.
func (s seen) text() (out []string) {
	number := func(n *float64) string {
		if n == nil {
			return "-"
		}
		return fmt.Sprint(*n)
	}
	for _, l := range s.Lines {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%v|%s|%v|%s|%s", l.Kind, l.Name, l.State, l.StorageID, l.Policies, l.Unit, l.Quantity, number(l.Price), number(l.Cost)))
	}
	return out
}

func costsOf(t *testing.T, k *api.Kit, user, vdc, month string) seen {
	t.Helper()
	path := "vdcs/" + vdc + "/costs"
	if month != "" {
		path += "?month=" + month
	}
	return read[seen](t, ask(t, k, user, "GET", path, "", 200))
}

func amountOf(n *float64) float64 {
	if n == nil {
		return math.NaN()
	}
	return *n
}

// oddPrices are such that every rounding shows.
const oddPrices = `{"currency": "EUR", "providerName": "Hoster", "rates": {"vcpuHour": 0.0123, "ramGibHour": 0.00217, "storageGibMonth": 0.0973, "vmHour": 0.00131},
	"storageRates": [{"storageId": "nvme", "gibMonth": 0.3171}], "vdcRates": [{"vdcId": "v1", "vcpuHour": 0.01117, "ramGibHour": null, "storageGibMonth": 0.0871, "vmHour": null}]}`

func TestTotalIsTheProviders(t *testing.T) {
	k := stage(t)
	show(t, k, "acme", "2026-10")
	ask(t, k, "root", "PUT", "admin/showback/settings", oddPrices, 200)
	var a addresses
	Measure(k, a.meter())
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.00437, "vdcPrices": [{"vdcId": "v2", "price": 0.00391}]}]}`, 200)
	// v1 grows on the 7th, and v2 has a storage that holds more than its guests do.
	usage(t, k, "v1", day(1).AddDate(0, -1, 0), day(1), 5, 3333, 77777, 3, `{"ceph": 50000, "nvme": 20000}`)
	usage(t, k, "v1", day(1), day(7), 5, 3333, 77777, 3, `{"ceph": 50000, "nvme": 20000}`)
	usage(t, k, "v1", day(7), today, 11, 70001, 177777, 4, `{"ceph": 150000, "nvme": 20000}`)
	usage(t, k, "v2", day(3), today, 3, 1111, 1000, 1, `{"ceph": 900, "nvme": 54321}`)
	usage(t, k, "v3", day(1), today, 7, 7777, 7777, 7, `{}`)
	metered(t, k, "public-ip", "v1", "a", day(2), today.Truncate(time.Hour), 1)
	metered(t, k, "public-ip", "v2", "b", day(5), day(6), 0.7)
	type report struct {
		Tenants []struct {
			VDCs []struct {
				ID    string `json:"vdcId"`
				Cost  float64
				Lines []struct {
					SKU  string
					Cost float64
				}
			}
		}
	}
	for _, month := range []string{"2026-11", "2026-12"} {
		provider := map[string]float64{}
		of := map[string]float64{}
		for _, tenant := range read[report](t, ask(t, k, "root", "GET", "admin/showback?month="+month, "", 200)).Tenants {
			for _, v := range tenant.VDCs {
				provider[v.ID] = v.Cost
				for _, l := range v.Lines {
					of[v.ID+l.SKU] += l.Cost
				}
			}
		}
		for _, vdc := range []string{"v1", "v2"} {
			got := costsOf(t, k, "ann", vdc, month)
			if month == "2026-11" && vdc == "v2" {
				if got.Total != nil || len(got.Lines) != 0 || got.Until != "" {
					t.Errorf("a month without a sample is unknown: %+v", got)
				}
				continue
			}
			if amountOf(got.Total) != provider[vdc] || provider[vdc] == 0 {
				t.Errorf("%s in %s: the tenant sees %v, and the provider %v", vdc, month, amountOf(got.Total), provider[vdc])
			}
			lines, days := map[string]float64{}, 0.0
			for _, l := range got.Lines {
				lines[l.Kind] += *l.Cost
			}
			for _, d := range got.Days {
				for _, n := range d.Costs {
					days += n
				}
			}
			for kind, cost := range lines {
				if math.Abs(cost-of[vdc+kind]) > 0.011 {
					t.Errorf("%s in %s: %s costs %v here and %v there", vdc, month, kind, cost, of[vdc+kind])
				}
			}
			if len(lines) != 4 && month == "2026-11" || len(lines) != 5 && month == "2026-12" || math.Abs(days-provider[vdc]) > 0.005*float64(len(got.Days)*len(lines)) {
				t.Errorf("%s in %s: lines %v, and the days have %v", vdc, month, lines, days)
			}
		}
	}

	got := costsOf(t, k, "ann", "v1", "")
	if got.VDC != "v1" || got.Name != "Shop" || got.Month != "2026-12" || got.Closed || got.Incomplete || got.Until != "2026-12-18T08:00:00.000Z" || got.Currency != "EUR" || len(got.NoPrice) != 0 || len(got.Days) != 18 || got.Days[0].Day != "2026-12-01" {
		t.Errorf("the rest of the answer: %+v", got)
	}

	// Without a price for something, the total holds the rest, as in the report.
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	got = costsOf(t, k, "ann", "v1", "2026-11")
	if !slices.Equal(got.NoPrice, []string{"ram", "storage", "vm"}) || amountOf(got.Total) != 36 || got.Lines[1].Price != nil || got.Lines[1].Cost != nil || len(got.Days[0].Costs) != 1 {
		t.Errorf("without some prices: %+v", got)
	}
	ask(t, k, "root", "PUT", "admin/showback/settings", `{}`, 200)
	if got = costsOf(t, k, "ann", "v1", "2026-11"); got.Total != nil || got.Forecast != nil || len(got.NoPrice) != 4 || len(got.Lines) == 0 {
		t.Errorf("without any price: %+v", got)
	}
	// One that holds nothing costs nothing, which is known.
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history WHERE vdc_id = 'v2'`, `DELETE FROM meter_hours WHERE vdc_id = 'v2'`)
	usage(t, k, "v2", day(3), today, 0, 0, 0, 0, `{}`)
	if got = costsOf(t, k, "ann", "v2", ""); amountOf(got.Total) != 0 || len(got.Lines) != 0 {
		t.Errorf("an empty one: %+v", got)
	}

	for _, month := range []string{"2026-1", "2026-13", "x", "", "2026-12-01"} {
		ask(t, k, "ann", "GET", "vdcs/v1/costs?month="+month, "", 400)
	}
	ask(t, k, "ann", "GET", "vdcs/v1/costs?month=2027-01", "", 400) // it did not begin yet
}

func TestStorageByPolicy(t *testing.T) {
	k := stage(t)
	show(t, k, "acme", "2026-12")
	apitest.Exec(t, k,
		`INSERT INTO storage_policies (id, connection_id, name, storage_id) VALUES ('fast', 'c1', 'Fast', 'nvme'), ('slow', 'c1', 'Archive', 'ceph'), ('other', 'c1', 'Not ours', 'tank'), ('elsewhere', 'c2', 'Another cluster', 'nvme')`,
		`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('1', 'v1', 'fast'), ('2', 'v1', 'slow'), ('3', 'v3', 'other'), ('4', 'v2', 'elsewhere')`)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"storageGibMonth": 0.1}, "storageRates": [{"storageId": "nvme", "gibMonth": 0.4}]}`, 200)
	const gb = 1024
	// For 73 hours, which is a tenth of a month: 100 GiB on ceph, 50 on nvme, 20 on tank and 30 elsewhere.
	usage(t, k, "v1", day(1), day(1).Add(73*time.Hour), 0, 0, 200*gb, 0, fmt.Sprintf(`{"ceph": %d, "nvme": %d, "tank": %d}`, 100*gb, 50*gb, 20*gb))
	want := []string{
		"storage|||ceph|[Archive]|GiB-Months|10|0.1|1",
		"storage|||nvme|[Fast]|GiB-Months|5|0.4|2",
		"storage|||tank|[]|GiB-Months|2|0.1|0.2",
		"storage||||[]|GiB-Months|3|0.1|0.3",
	}
	got := costsOf(t, k, "ann", "v1", "")
	if !slices.Equal(got.text(), want) || amountOf(got.Total) != 3.5 {
		t.Errorf("by storage: %q, %v", got.text(), amountOf(got.Total))
	}

	// The storages can hold more than the guests do, such as disks without a guest.
	// The split makes no sum: the lines get smaller, and not the total larger.
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history`)
	usage(t, k, "v1", day(1), day(1).Add(73*time.Hour), 0, 0, 100*gb, 0, fmt.Sprintf(`{"ceph": %d, "nvme": %d, "tank": %d}`, 150*gb, 50*gb, 50*gb))
	want = []string{
		"storage|||ceph|[Archive]|GiB-Months|3.75|0.1|0.38",
		"storage|||nvme|[Fast]|GiB-Months|5|0.4|2",
		"storage|||tank|[]|GiB-Months|1.25|0.1|0.13",
	}
	if got := costsOf(t, k, "ann", "v1", ""); !slices.Equal(got.text(), want) || amountOf(got.Total) != 2.5 {
		t.Errorf("more than the guests hold: %q, %v", got.text(), amountOf(got.Total))
	}
	// On one day, that holds for each hour by itself.
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history`)
	usage(t, k, "v1", day(1), day(1).Add(12*time.Hour), 0, 0, 100*gb, 0, fmt.Sprintf(`{"ceph": %d}`, 150*gb))
	usage(t, k, "v1", day(1).Add(12*time.Hour), day(2), 0, 0, 100*gb, 0, fmt.Sprintf(`{"ceph": %d}`, 50*gb))
	want = []string{"storage|||ceph|[Archive]|GiB-Months|2.47|0.1|0.25", "storage||||[]|GiB-Months|0.82|0.1|0.08"} // three quarters and one
	if got := costsOf(t, k, "ann", "v1", ""); !slices.Equal(got.text(), want) {
		t.Errorf("more than the guests hold for half a day: %q", got.text())
	}
	apitest.Exec(t, k, `DELETE FROM vdc_usage_history`)
	usage(t, k, "v1", day(1), day(1).Add(73*time.Hour), 0, 0, 100*gb, 0, fmt.Sprintf(`{"ceph": %d, "nvme": %d, "tank": %d}`, 150*gb, 50*gb, 50*gb))
	// Without a price for each storage they have none, but are still apart.
	ask(t, k, "root", "PUT", "admin/showback/settings", `{}`, 200)
	if got := costsOf(t, k, "ann", "v1", "").text(); len(got) != 3 || got[0] != "storage|||ceph|[Archive]|GiB-Months|6|-|-" {
		t.Errorf("without prices: %q", got)
	}
}
