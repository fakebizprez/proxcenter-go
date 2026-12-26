package showback

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// secrets are names and prices that a tenant must never see, each odd enough to be
// found.
var secrets = []string{
	"Hidden Hoster", "hidden-cluster", "hidden.example.test", "hidden-node", "vdc-hidden-pool", "Hidden Rival", "Hidden Lab",
	"hidden-admin", // who changed a price
	"0.771", "0.772", "0.773", "0.774", "0.775", "0.776", "0.777", "0.778", "0.779",
	"hidden-storage", "Hidden policy", "public-ip", "Hidden meter", "Hidden card", "hidden-guest",
}

// hide makes everything around the vDC v1 of acme odd. What v1 itself pays has other
// numbers.
func hide(t *testing.T) *api.Kit {
	t.Helper()
	k := stage(t)
	var a addresses
	Measure(k, a.meter()) // that v1 does not use
	hidden := a.disks()
	hidden.Title = "Hidden meter"
	Measure(k, hidden)
	member(t, k, "hidden-admin", "default", "admin.settings", "global", "")
	apitest.Exec(t, k,
		`UPDATE "Connection" SET name = 'hidden-cluster', "baseUrl" = 'https://hidden.example.test:8006'`,
		`UPDATE vdcs SET pve_pool_name = 'vdc-hidden-pool' WHERE id = 'v1'`, `INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v1', 'hidden-node')`,
		`UPDATE tenants SET name = 'Hidden Rival' WHERE id = 'beta'`, `UPDATE vdcs SET name = 'Hidden Lab' WHERE id IN ('v2', 'v3')`,
		`INSERT INTO storage_policies (id, connection_id, name, storage_id) VALUES ('p', 'c1', 'Hidden policy', 'hidden-storage')`, `INSERT INTO vdc_storage_policies (id, vdc_id, policy_id) VALUES ('p', 'v3', 'p')`)
	ask(t, k, "hidden-admin", "PUT", "admin/showback/settings", `{"currency": "EUR", "providerName": "Hidden Hoster", "rates": {"vcpuHour": 0.771, "ramGibHour": 0.772, "storageGibMonth": 0.773, "vmHour": 0.774},
		"storageRates": [{"storageId": "hidden-storage", "gibMonth": 0.775}], "vdcRates": [{"vdcId": "v1", "vcpuHour": 0.01, "storageGibMonth": 0.02}, {"vdcId": "v2", "vcpuHour": 0.776}, {"vdcId": "v3", "vcpuHour": 0.777}]}`, 200)
	ask(t, k, "hidden-admin", "PUT", "admin/showback/meters", `{"meters": [{"name": "public-ip", "price": 0.778}, {"name": "database-storage", "price": 0.779}]}`, 200)
	ask(t, k, "hidden-admin", "PUT", tenants+"/acme", `{"shown": true, "since": "2026-12", "note": "Without VAT."}`, 200)
	cardSettings(t, k, `{"currency": "EUR", "prices": [{"modelKey": "l4", "label": "Hidden card", "runningHourly": 0.5, "reservedHourly": 0.779}, {"modelKey": "t4", "label": "Hidden card", "runningHourly": 0.777}]}`)
	carded(t, k, "v1", "render", 104, "l4", day(1), day(2), 3600, 0)
	carded(t, k, "v3", "hidden-guest", 105, "t4", day(1), day(2), 3600, 0)
	usage(t, k, "v1", day(1), today, 2, 0, 20480, 0, `{"ceph": 10240}`)
	for _, vdc := range []string{"v2", "v3"} {
		usage(t, k, vdc, day(1), today, 2, 2048, 20480, 2, `{"hidden-storage": 10240}`)
		metered(t, k, "public-ip", vdc, "hidden-guest", day(1), day(2), 1)
	}
	return k
}

// leaks fails the test for each secret in what a tenant gets.
func leaks(t *testing.T, what, text string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(strings.ToLower(text), strings.ToLower(secret)) {
			t.Errorf("%s shows %q: %s", what, secret, text)
		}
	}
}

func TestNothingLeaks(t *testing.T) {
	k := hide(t)
	answer := ask(t, k, "ann", "GET", "vdcs/v1/costs", "", 200)
	leaks(t, "the answer", answer)
	for _, there := range []string{"Without VAT.", `"price":0.01`, `"price":0.02`, "ceph", "render", "NVIDIA L4"} {
		if !strings.Contains(answer, there) {
			t.Errorf("%q is not in the answer: %s", there, answer)
		}
	}
	leaks(t, "the file", ask(t, k, "ann", "GET", "vdcs/v1/costs/export", "", 200))
	letters, port := apitest.MailServer(t)
	mailAt(t, k, port)
	ask(t, k, "ann", "PUT", "vdcs/v1/costs/budget", `{"amount": 1}`, 200)
	hourlyPass(t, k, today)
	_, text := letterIn(t, letters)
	if leaks(t, "the letter", text); !strings.Contains(text, "Shop") {
		t.Errorf("the letter is not about the vDC: %s", text)
	}
	mailAt(t, k, 1)
	ask(t, k, "ann", "PUT", "vdcs/v1/costs/budget", `{"amount": 2}`, 200)
	hourlyPass(t, k, today)
	if answer = ask(t, k, "ann", "GET", "vdcs/v1/costs", "", 200); strings.Contains(answer, "127.0.0.1") || !strings.Contains(answer, "did not go out") {
		t.Errorf("the problem with the mail server: %s", answer)
	}
	leaks(t, "the answer with a problem", answer)
	// The provider sees no more on this page.
	if got := ask(t, k, "root", "GET", "vdcs/v1/costs", "", 200); got != answer {
		t.Errorf("the provider sees something else: %s", got)
	}
	// The report has them, so the names and prices are the right ones.
	report := ask(t, k, "root", "GET", "admin/showback/export?month=2026-12", "", 200)
	for _, there := range []string{"Hidden Hoster", "vdc-hidden-pool", "0.771", "Hidden Rival", "hidden-storage"} {
		if !strings.Contains(report, there) {
			t.Errorf("%q is not in the report of the provider", there)
		}
	}
}
