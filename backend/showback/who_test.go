package showback

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// gone adds the history of v0, which acme had on c1 before v1 and which was deleted.
func gone(t *testing.T, k *api.Kit) {
	t.Helper()
	apitest.Exec(t, k, `INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, interval_minutes)
		SELECT 'gone' || at, 'v0', 'Old', 'acme', 'Acme', 'c1', 'vdc-acme-old', at, 1, 60 FROM generate_series('2026-12-01'::timestamp, '2026-12-02 23:00', interval '1 hour') at`)
}

func TestWhoSeesCosts(t *testing.T) {
	k := stage(t)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.01}}`, 200)
	for _, vdc := range []string{"v1", "v2", "v3"} {
		usage(t, k, vdc, day(1), day(3), 1, 0, 0, 0, `{}`)
	}
	gone(t, k)

	for user, on := range map[string][4]string{
		"operator": {"acme", "role_tenant_operator", "global"}, "viewer": {"acme", "role_tenant_viewer", "global"},
		"bookkeeper": {"acme", "costs.view", "global"}, "nocosts": {"acme", "vm.view reports.view admin.settings.view", "global"},
		"cluster": {"acme", "costs.view", "connection", "c1"}, "cluster2": {"acme", "costs.view", "connection", "c2"},
		"pool": {"acme", "costs.view", "pool", "vdc-acme-shop"}, "oldpool": {"acme", "costs.view", "pool", "vdc-acme-old"}, "foreignpool": {"acme", "costs.view", "pool", "vdc-beta-two"},
		"guest": {"acme", "costs.view", "vm", "c1:pve1:qemu:100"}, "node": {"acme", "costs.view", "node", "c1:pve1"}, "tag": {"acme", "costs.view", "tag", "web"}, "storage": {"acme", "costs.view", "storage", "c1:ceph"},
		"whole": {"default", "admin.settings.view reports.view", "global"}, "half": {"default", "reports.view costs.view", "global"}, "otherhalf": {"default", "admin.settings.view costs.view", "global"},
		"local": {"default", "admin.settings.view reports.view costs.view", "connection", "c1"},
	} {
		member(t, k, user, on[0], on[1], on[2], on[3])
	}
	const yes, no, none, out = 200, 403, 404, 401
	want := map[string][5]int{ // v1 and v2 of acme, v3 of beta, v0 that was deleted, and one that never was
		"":            {out, out, out, out, out},
		"ann":         {yes, yes, none, yes, none},
		"operator":    {yes, yes, none, yes, none},
		"viewer":      {yes, yes, none, yes, none},
		"bookkeeper":  {yes, yes, none, yes, none},
		"nocosts":     {no, no, none, no, none},
		"cluster":     {yes, no, none, yes, none},
		"cluster2":    {no, yes, none, no, none},
		"pool":        {yes, no, none, no, none},
		"oldpool":     {no, no, none, yes, none},
		"foreignpool": {no, no, none, no, none},
		"guest":       {no, no, none, no, none},
		"node":        {no, no, none, no, none},
		"tag":         {no, no, none, no, none},
		"storage":     {no, no, none, no, none},
		"bob":         {none, none, yes, none, none},
		"root":        {yes, yes, yes, yes, none},
		"whole":       {yes, yes, yes, yes, none},
		"half":        {no, no, no, no, no},
		"otherhalf":   {no, no, no, no, no},
		"local":       {no, no, no, no, no},
	}
	provider := map[string]bool{"root": true, "whole": true, "half": true, "otherhalf": true, "local": true}
	refusal := func(answer string) bool { return strings.Contains(answer, `"code":"COSTS_NOT_SHOWN"`) }
	try := func(month string, shown bool) {
		t.Helper()
		for user, codes := range want {
			var unknown string
			for i, vdc := range []string{"v9", "v1", "v2", "v3", "v0"} {
				status := codes[(i+4)%5]
				if status == yes && !shown && !provider[user] {
					status = none
				}
				answer := ask(t, k, user, "GET", "vdcs/"+vdc+"/costs"+month, "", status)
				if i == 0 {
					unknown = answer
				}
				hidden := codes[(i+4)%5] == yes && !shown && !provider[user]
				if refusal(answer) != hidden {
					t.Errorf("%s on %s: %s", user, vdc, answer)
				}
				if status == none && !hidden && answer != unknown {
					t.Errorf("%s learns that %s exists: %s", user, vdc, answer)
				}
			}
		}
	}
	try("", false) // nobody turned it on
	show(t, k, "acme", "2026-12")
	show(t, k, "beta", "2026-11")
	try("", true)
	try("?month=2026-10", false) // a month before the first one
	apitest.Exec(t, k, `UPDATE tenant_cost_settings SET since = '2027-01'`)
	try("", false)
	apitest.Exec(t, k, `UPDATE tenant_cost_settings SET since = '2026-01', shown = false`)
	try("", false)

	// A deleted vDC shows what it cost. No other one gets into the answer.
	apitest.Exec(t, k, `UPDATE tenant_cost_settings SET shown = true`)
	if got := costsOf(t, k, "ann", "v0", ""); got.Name != "Old" || amountOf(got.Total) != 0.48 {
		t.Errorf("a deleted one: %+v", got)
	}
	// Whoever leaves the tenant sees nothing any more.
	apitest.Exec(t, k, `DELETE FROM user_tenants WHERE user_id = 'viewer'`)
	ask(t, k, "viewer", "GET", "vdcs/v1/costs", "", 500)
}
