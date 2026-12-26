package portal_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

const costs = "/portal/costs"

// thisMonth is the first moment of the running month.
func thisMonth() time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// showsCosts lets a tenant see its costs from a month on.
func showsCosts(s *portaltest.Stage, tenant string, since time.Time, note string) {
	s.Helper()
	s.Exec(fmt.Sprintf(`INSERT INTO tenant_cost_settings (tenant_id, shown, since, note, updated_at, updated_by) VALUES ('%s', true, '%s', '%s', now(), 'root')
		ON CONFLICT (tenant_id) DO UPDATE SET shown = true, since = excluded.since, note = excluded.note`, tenant, since.Format("2006-01"), note))
}

// prices sets what the provider asks for.
func prices(s *portaltest.Stage, settings string) {
	s.Helper()
	s.Exec(`DELETE FROM settings WHERE key = 'vdc.showback'`, `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('vdc.showback', 'default', '`+settings+`', now())`)
}

// held writes down what every virtual datacenter had, each hour from one time to
// another.
func held(s *portaltest.Stage, from, to time.Time) {
	s.Helper()
	s.Exec(fmt.Sprintf(`INSERT INTO vdc_usage_history (id, vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_storage_by_storage, interval_minutes)
		SELECT gen_random_uuid()::text, v.id, v.name, v.tenant_id, t.name, v.connection_id, v.pve_pool_name, at, 5, 4608, 45056, 3, '{"disks": 45056}', 60
		FROM vdcs v JOIN tenants t ON t.id = v.tenant_id, generate_series('%s'::timestamp, '%s'::timestamp, interval '1 hour') at`, from.Format(time.DateTime), to.Format(time.DateTime)))
}

// answered is what a route says to who sits at a browser.
func answered(s *portaltest.Stage, b *portaltest.Browser, path string, to any) {
	s.Helper()
	if page := b.Open(path).Is(200); json.Unmarshal([]byte(page.HTML), to) != nil {
		s.Fatalf("no answer: %s", page)
	}
}

func inMenu(p *portaltest.Page, entry string) bool { return slices.Contains(p.Menu(), entry) }

func TestCostsPage(t *testing.T) {
	s := portaltest.New(t)
	running := thisMonth()
	before := running.AddDate(0, -1, 0)
	// The hour that runs costs more with every second, so it stays out of it.
	last := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	if last.Before(running) {
		last = running
	}
	held(s, before, last)
	prices(s, `{"currency": "EUR", "rates": {"vcpuHour": 0.1, "ramGibHour": 0.02, "storageGibMonth": 0.5}}`)

	s.Run("while nobody shows them", func(s *portaltest.Stage) {
		for _, who := range []string{portaltest.Admin, portaltest.Viewer} {
			b := s.As(who)
			if page := b.Open("/portal").Is(200).Lacks("Costs", "could not be read"); inMenu(page, "Costs") {
				s.Errorf("%s has the costs in the menu", who)
			}
			b.Open(costs).Is(404).Has("The provider does not show these costs", "Ask the provider").Lacks("€")
			b.Open(costs+"/production/file").Is(404).Lacks("€", "vcpu")
		}
		b := s.As(portaltest.Admin)
		b.Open(costs + "/production/budget").Is(404)
		b.Post(costs+"/production/budget", "tenant", "acme", "amount", "150").Is(404).Has("Nothing was changed.")
		showsCosts(s, "acme", running.AddDate(0, 1, 0), "") // from the next month on
		if page := b.Open("/portal").Lacks("Costs"); inMenu(page, "Costs") {
			s.Error("the costs are in the menu before the month in which they begin")
		}
		if n := s.Count(`SELECT count(*) FROM vdc_budgets`); n != 0 {
			s.Errorf("there are %d budgets", n)
		}
	})

	showsCosts(s, "acme", before, "Without VAT.\nThe invoice counts.")
	viewer := s.As(portaltest.Viewer)
	type answer struct {
		Data struct {
			Total float64
			Lines []struct {
				Kind string
				Cost float64
			}
			Months []struct{ Total float64 }
		}
	}
	cost := func(n float64) string {
		text := fmt.Sprintf("%.2f", n)
		if at := len(text) - 6; at > 0 {
			text = text[:at] + "," + text[at:]
		}
		return "€" + text
	}

	s.Run("the running month", func(s *portaltest.Stage) {
		page := viewer.Open("/portal").Follow("Costs").Is(200).At(costs)
		var said answer
		answered(s, viewer, "/api/v1/vdcs/production/costs", &said)
		if said.Data.Total <= 0 || len(said.Data.Months) != 1 {
			s.Fatalf("the route says %+v", said)
		}
		page.Has("Costs in "+running.Format("January 2006"), "Production", "So far "+cost(said.Data.Total), "Expected", "Without VAT. The invoice counts.", "Processors", "€0.10", "core-hours", "Memory", "€0.02", "Storage", "disks", "GiB-months", "€0.50",
			before.Format("January 2006"), cost(said.Data.Months[0].Total), "Can still change", "There is no budget").
			Lacks("Staging "+cost(0), "secret", "Secret plans", "beta", "pve1", "zprod")
		for _, l := range said.Data.Lines {
			if l.Kind != "vm" {
				page.Has(cost(l.Cost))
			}
		}
		if !strings.Contains(page.HTML, `<svg class="graph"`) {
			s.Error("there is no graph of the days")
		}
		page.Withholds("Set a budget", "Change the budget")

		page = page.Follow(before.Format("January 2006")).Is(200).At(costs+"?month="+before.Format("2006-01")).Has("Costs in "+before.Format("January 2006"), cost(said.Data.Months[0].Total)).Lacks("Expected", "budget")
		page.Follow("Costs").At(costs)
		viewer.Open(costs + "?month=" + running.Format("2006-01")).At(costs)
		viewer.Open(costs + "?month=" + before.AddDate(0, -1, 0).Format("2006-01")).Is(404).Has("does not show these costs").Lacks("€")
		viewer.Open(costs + "?month=" + running.AddDate(0, 1, 0).Format("2006-01")).Is(400).Has("This month has not begun yet")
		viewer.Open(costs + "?month=nonsense").Is(400).Has("This is no month")
	})

	s.Run("on the first page", func(s *portaltest.Stage) {
		var said answer
		answered(s, viewer, "/api/v1/vdcs/production/costs", &said)
		viewer.Open("/portal").Has("Costs in "+running.Format("January"), cost(said.Data.Total)+" so far", "expected").Lacks("budget").Follow("See what it is for").At(costs)
	})

	s.Run("the file", func(s *portaltest.Stage) {
		// It is that of the route, and a link of the page leads to it.
		page := viewer.Open(costs)
		link := costs + "/production/file?month=" + running.Format("2006-01")
		if !strings.Contains(page.Offers("Save as a file").HTML, `href="`+link+`"`) {
			s.Errorf("no link to the file: %s", page.HTML)
		}
		ours, theirs := viewer.Open(link).Is(200), viewer.Open("/api/v1/vdcs/production/costs/export?month="+running.Format("2006-01")).Is(200)
		if ours.HTML != theirs.HTML || !strings.Contains(ours.HTML, "day,vdc,kind,") {
			s.Errorf("the file is %q, and that of the route %q", ours.HTML, theirs.HTML)
		}
		for name, want := range map[string]string{"Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="costs-Production-` + running.Format("2006-01") + `.csv"`, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"} {
			if got := ours.Header.Get(name); got != want {
				s.Errorf("the file has %s: %q", name, got)
			}
		}
		viewer.Open(costs + "/production/file?month=nonsense").Is(400).Has("This is no month")
		// The other virtual datacenter is open after that, as with every address that names one.
		viewer.Open(costs + "/staging/file?month=" + before.AddDate(0, -1, 0).Format("2006-01")).Is(404)
		viewer.Open(costs).Has("Staging")
		viewer.Open("/portal").Press("Open of Production")
	})

	s.Run("a budget", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(costs).Follow("Set a budget").Is(200).At(costs+"/production/budget").Has("Budget of Production", "80 percent", "Nothing is stopped").Lacks("You are not one of them.")
		for _, wrong := range []string{"", " ", "abc", "149,50", "1,500", "0", "0.001", "-5", "inf", "NaN", "1e13", "€150"} {
			answer := page.Press("Set the budget", "amount", wrong)
			if answer.Status != 400 && answer.Status != 422 {
				s.Errorf("%q: %s", wrong, answer)
			}
			fieldSays(s, answer, "amount", "Type an amount")
			if got := answer.Form("Set the budget").Get("amount"); got != wrong {
				s.Errorf("the form has %q in the place of %q", got, wrong)
			}
		}
		if n := s.Count(`SELECT count(*) FROM vdc_budgets`); n != 0 {
			s.Fatalf("there are %d budgets", n)
		}
		page = page.Press("Set the budget", "amount", " 1049.50 ").Is(200).At(costs).Has("The budget of Production is €1,049.50 a month.", "of €1,049.50", "percent of it")
		if n := s.Count(`SELECT count(*) FROM vdc_budgets WHERE vdc_id = 'production' AND amount = 1049.5 AND currency = 'EUR'`); n != 1 {
			s.Error("the budget is not that one")
		}
		viewer.Open(costs).Has("of €1,049.50").Withholds("Change the budget", "Take it away")
		viewer.Open("/portal").Has("of a budget of €1,049.50")

		page = page.Follow("Change the budget").At(costs + "/production/budget")
		if got := page.Form("Set the budget").Get("amount"); got != "1049.5" {
			s.Errorf("the form does not have the budget of now: %q", got)
		}
		// An empty field is a mistake. It takes nothing away.
		page.Press("Set the budget", "amount", "").Is(422)
		page.Press("Set the budget", "amount", "0.01").Has("The budget is used up", "A budget stops nothing")
		b.Open(costs + "/production/budget/off").At(costs + "/production/budget")
		if n := s.Count(`SELECT count(*) FROM vdc_budgets`); n != 1 {
			s.Errorf("there are %d budgets", n)
		}
		b.Open(costs).Press("Take it away").Is(200).At(costs).Has("Production has no budget any more.", "There is no budget")
		if n := s.Count(`SELECT count(*) FROM vdc_budgets`); n != 0 {
			s.Errorf("there are %d budgets", n)
		}
	})

	s.Run("who may what", func(s *portaltest.Stage) {
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			b := s.As(who)
			b.Open(costs+"/production/budget").Is(403).Has("Your role does not allow this", "(costs.manage)")
			b.Post(costs+"/production/budget", "tenant", "acme", "amount", "1").Is(403)
			b.Post(costs+"/production/budget/off", "tenant", "acme").Is(403)
		}
		one := s.As(portaltest.OneVDC)
		one.Open(costs).Is(200).Has("Production").Offers("Set a budget")
		one.Open(costs + "/staging/budget").Is(404)
		one.Post(costs+"/staging/budget", "tenant", "acme", "amount", "1").Is(404)
		one.Open(costs + "/staging/file").Is(404)
		// The letters go to those with the right in the whole tenant, and not to a guest.
		one.Open(costs + "/production/budget").Has("a letter goes to everybody in the tenant who may set the budget of every virtual datacenter. You are not one of them.")
		root := s.As(portaltest.Root)
		root.Open("/portal/tenants").Press("Enter of Acme GmbH")
		root.Open(costs + "/production/budget").Is(200).Has("You are not one of them.")
		one.Open(costs+"/production/budget").Press("Set the budget", "amount", "7777.77").Is(200)

		// The other tenant sees nothing of this one, and nothing of itself before somebody shows it.
		neighbor := s.As(portaltest.Neighbor)
		neighbor.Open(costs).Is(404)
		showsCosts(s, "beta", running, "")
		neighbor.Open(costs).Is(200).Has("Secret plans", "There is no budget").Lacks("Production", "7,777.77", "Without VAT", before.Format("January 2006"))
		for _, path := range []string{"/production/budget", "/production/file"} {
			neighbor.Open(costs + path).Is(404)
		}
		neighbor.Post(costs+"/production/budget", "tenant", "beta", "amount", "1").Is(404)
		neighbor.Post(costs+"/production/budget/off", "tenant", "beta").Is(404)

		// Costs are for who has the right, and for nothing else they may do.
		s.Exec(`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('books', 'Books', false, now(), now()), ('hands', 'Hands', false, now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('books', 'costs.view'), ('books', 'costs.manage'), ('hands', 'vm.view'), ('hands', 'vm.start')`)
		s.Person("books", "acme", "books")
		s.Person("hands", "acme", "hands")
		if page := s.As("hands").Open("/portal").Is(200).Lacks("Costs", "€"); inMenu(page, "Costs") {
			s.Error("somebody without the right has the costs in the menu")
		}
		s.As("hands").Open(costs).Is(403).Has("(costs.view)").Lacks("€")
		if n := s.Count(`SELECT count(*) FROM vdc_budgets WHERE vdc_id = 'production' AND amount = 7777.77`); n != 1 || s.Count(`SELECT count(*) FROM vdc_budgets`) != 1 {
			s.Error("somebody changed a budget who may not")
		}
		s.As(portaltest.Owner).Open(costs).At("/portal")
		s.As(portaltest.Provider).Open(costs).At("/portal")
	})
}
