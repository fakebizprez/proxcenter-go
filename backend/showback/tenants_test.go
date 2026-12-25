package showback

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestShown(t *testing.T) {
	k := stage(t)
	type row struct {
		ID        string `json:"tenantId"`
		Shown     bool
		Since     *string
		Note      string
		ChangedAt *string
		ChangedBy *string
	}
	list := func() map[string]row {
		t.Helper()
		out := map[string]row{}
		for _, r := range read[struct{ Tenants []row }](t, ask(t, k, "root", "GET", tenants, "", 200)).Tenants {
			out[r.ID] = r
		}
		return out
	}

	// Nobody sees costs until somebody says so. Only tenants that can have vDCs are there.
	if got := list(); len(got) != 2 || got["acme"].Shown || got["beta"].Shown || got["acme"].Since != nil || got["acme"].ChangedAt != nil {
		t.Errorf("at the start: %+v", got)
	}
	ask(t, k, "root", "PUT", tenants+"/acme", `{"shown": true, "since": "2026-10", "note": "  Without VAT.\nThe invoice counts. "}`, 200)
	got := list()
	if a := got["acme"]; !a.Shown || a.Since == nil || *a.Since != "2026-10" || a.Note != "Without VAT.\nThe invoice counts." || a.ChangedAt == nil || a.ChangedBy == nil || *a.ChangedBy != "root@example.test" {
		t.Errorf("after the change: %+v", a)
	}
	if got["beta"].Shown {
		t.Error("another tenant was changed too")
	}
	// The month stays while it is off, so that it can be turned on again.
	ask(t, k, "root", "PUT", tenants+"/acme", `{"shown": false, "since": "2026-10", "note": ""}`, 200)
	if a := list()["acme"]; a.Shown || a.Since == nil || a.Note != "" {
		t.Errorf("after turning it off: %+v", a)
	}
	ask(t, k, "root", "PUT", tenants+"/beta", `{"shown": false}`, 200)

	was := one[int](t, k, `SELECT count(*) FROM tenant_cost_settings`)
	for body, status := range map[string]int{
		`{"shown": true}`:                                       400,
		`{"shown": true, "since": null}`:                        400,
		`{"shown": true, "since": "2026-13"}`:                   400,
		`{"shown": true, "since": "2026-1"}`:                    400,
		`{"shown": true, "since": "2026-10-01"}`:                400,
		`{"shown": true, "since": 202610}`:                      400,
		`{"shown": "yes", "since": "2026-10"}`:                  400,
		`{"since": "2026-10"}`:                                  400,
		`{"shown": true, "since": "2026-10", "note": 5}`:        400,
		`{"shown": true, "since": "2026-10", "tenant": "beta"}`: 400,
		`[]`: 400,
		`{`:  400,
		`{"shown": true, "since": "2026-10", "note": "` + strings.Repeat("é", 501) + `"}`: 400,
	} {
		ask(t, k, "root", "PUT", tenants+"/beta", body, status)
	}
	const good = `{"shown": true, "since": "2026-10"}`
	ask(t, k, "root", "PUT", tenants+"/nobody", good, 404)
	ask(t, k, "root", "PUT", tenants+"/default", good, 400) // it has the report
	ask(t, k, "root", "PUT", tenants+"/whole", good, 400)   // it has whole clusters
	if now := one[int](t, k, `SELECT count(*) FROM tenant_cost_settings`); now != was || list()["beta"].Shown {
		t.Errorf("a refused change was stored: %d rows, not %d", now, was)
	}
	ask(t, k, "root", "PUT", tenants+"/beta", `{"shown": true, "since": "2026-10", "note": "`+strings.Repeat("é", 500)+`"}`, 200)

	// Who may not.
	member(t, k, "reader", "default", "admin.settings.view reports.view", "global", "")
	member(t, k, "local", "default", "admin.settings", "connection", "c1")
	for user, status := range map[string]int{"": 401, "ann": 403, "reader": 403, "local": 403} {
		ask(t, k, user, "GET", tenants, "", status)
		ask(t, k, user, "PUT", tenants+"/acme", good, status)
	}
	if list()["acme"].Shown {
		t.Error("somebody without the right turned it on")
	}
	member(t, k, "clerk", "default", "admin.settings", "global", "")
	ask(t, k, "clerk", "GET", tenants, "", 200)
	ask(t, k, "clerk", "PUT", tenants+"/acme", good, 200)

	// Each change is in the log of the provider, and a tenant that goes takes its row along.
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'default' AND resource_type = 'tenant_costs' AND resource_id = 'acme' AND status = 'success'`); n != 3 {
		t.Errorf("%d rows in the audit log", n)
	}
	apitest.Exec(t, k, `DELETE FROM vdcs WHERE tenant_id = 'beta'`, `DELETE FROM tenants WHERE id = 'beta'`)
	if n := one[int](t, k, `SELECT count(*) FROM tenant_cost_settings WHERE tenant_id = 'beta'`); n != 0 {
		t.Error("the choice for a deleted tenant stays")
	}
}
