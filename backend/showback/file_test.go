package showback

import (
	"encoding/csv"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// fileOf reads the file with the costs of a vDC as a spreadsheet does.
func fileOf(t *testing.T, k *api.Kit, vdc, month string) (rows []map[string]string) {
	t.Helper()
	w := apitest.Ask(t, k, "ann", "GET", "/api/v1/vdcs/"+vdc+"/costs/export?month="+month, "")
	if h := w.Header(); w.Code != 200 || h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("Content-Disposition") != `attachment; filename="vdc-costs-`+month+`.csv"` || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %s", w.Code, h, w.Body)
	}
	lines, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines[1:] {
		row := map[string]string{}
		for i, name := range lines[0] {
			row[name] = line[i]
		}
		rows = append(rows, row)
	}
	return rows
}

func TestCostsFile(t *testing.T) {
	k := stage(t)
	show(t, k, "acme", "2026-11")
	var a addresses
	Measure(k, a.meter())
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01117, "ramGibHour": 0.00217, "storageGibMonth": 0.0871}, "storageRates": [{"storageId": "nvme", "gibMonth": 0.3171}]}`, 200)
	ask(t, k, "root", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.00437}]}`, 200)
	cardSettings(t, k, cardPrices)
	apitest.Exec(t, k, `UPDATE vdcs SET name = '=cmd|x!A1' WHERE id = 'v1'`, `INSERT INTO storage_policies (id, connection_id, name, storage_id) VALUES ('p', 'c1', '+Fast; "really"', 'nvme')`, `INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('p', 'v1', 'p')`)
	usage(t, k, "v1", day(1).AddDate(0, -1, 0), today, 5, 3333, 77777, 3, `{"ceph": 50000, "nvme": 20000}`)
	metered(t, k, "public-ip", "v1", "a", day(2), day(4), 0.7)
	for i, model := range []string{"l4", "t4", "l4"} {
		carded(t, k, "v1", "guest", 100+i, model, day(1), day(3), 1700, 1900)
	}

	check := func(month string) {
		t.Helper()
		total := amountOf(costsOf(t, k, "ann", "v1", month).Total)
		sum, seen := 0.0, map[string]bool{}
		for _, r := range fileOf(t, k, "v1", month) {
			key := r["day"] + " " + r["kind"] + " " + r["name"]
			if seen[key] || !strings.HasPrefix(r["day"], month) || r["vdc"] != "'=cmd|x!A1" || r["quantity"] == "" || r["unit"] == "" {
				t.Errorf("a line that is wrong or there twice: %v", r)
			}
			if seen[key] = true; r["cost_EUR"] != "" {
				cost, err := strconv.ParseFloat(r["cost_EUR"], 64)
				if err != nil || r["unit_price"] == "" {
					t.Errorf("%v: %v", r, err)
				}
				sum += cost
			} else if r["kind"] != "vm" {
				t.Errorf("a line without a cost: %v", r)
			}
		}
		if cents(sum) != total || math.IsNaN(total) {
			t.Errorf("the lines of %s make %v, and the total is %v", month, sum, total)
		}
	}
	check("2026-12")
	var names []string
	for _, r := range fileOf(t, k, "v1", "2026-12") {
		if r["day"] == "2026-12-02" {
			names = append(names, r["kind"]+"/"+r["name"])
		}
	}
	if got, want := strings.Join(names, " "), `vcpu/ ram/ storage/ceph storage/'+Fast; "really" storage/ card/NVIDIA L4, running card/NVIDIA L4, stopped card/NVIDIA T4, running card/NVIDIA T4, stopped vm/ public-ip/Public addresses`; got != want {
		t.Errorf("a day has\n%s, want\n%s", got, want)
	}

	// The file of a closed month is that of the month as it was closed.
	open := fileOf(t, k, "v1", "2026-11")
	hourlyPass(t, k, today)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "EUR", "rates": {"vcpuHour": 9}}`, 200)
	check("2026-11")
	if closed := fileOf(t, k, "v1", "2026-11"); len(closed) != len(open) || closed[0]["unit_price"] != open[0]["unit_price"] {
		t.Errorf("after it closed: %d lines, and %d before", len(closed), len(open))
	}

	member(t, k, "bookkeeper", "acme", "costs.view", "global", "")
	member(t, k, "guest", "acme", "costs.view vm.view", "vm", "c1:pve1:qemu:100")
	for user, status := range map[string]int{"": 401, "guest": 403, "bob": 404, "bookkeeper": 200, "root": 200} {
		ask(t, k, user, "GET", "vdcs/v1/costs/export", "", status)
	}
	ask(t, k, "ann", "GET", "vdcs/v1/costs/export?month=2026-13", "", 400)
	if got := ask(t, k, "ann", "GET", "vdcs/v1/costs/export?month=2026-10", "", 404); !strings.Contains(got, "COSTS_NOT_SHOWN") {
		t.Errorf("a month before the first one: %s", got)
	}
}
