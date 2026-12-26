package portal

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// costsSaid are answers of GET /api/v1/vdcs/{id}/costs, and what a person reads of
// them. A figure that is left out is unknown, and never shown as zero.
var costsSaid = []struct {
	name, month, answer string
	has, hasNot         []string
}{
	{name: "everything", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"Without VAT.\nThe invoice counts.","total":1083.97,"noPrice":["storage","vm"],
		"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":3342,"price":0.01,"cost":33.42},{"kind":"ram","unit":"GiB-Hours","quantity":6684.5,"price":0.00217,"cost":13.37},
			{"kind":"storage","storageId":"nvme","policies":["Fast","Safe"],"unit":"GiB-Months","quantity":57.23,"price":0.3,"cost":17.17},{"kind":"storage","storageId":"slow","unit":"GiB-Months","quantity":5},{"kind":"storage","unit":"GiB-Months","quantity":0.01,"price":0.1,"cost":0},
			{"kind":"card","name":"NVIDIA L4","state":"running","unit":"Card-Hours","quantity":40,"price":0.5,"cost":20,"items":[{"name":"render","vmid":104,"quantity":40,"cost":20}]},
			{"kind":"card","name":"NVIDIA L4","state":"stopped","unit":"Card-Hours","quantity":2,"price":0.1,"cost":0.2,"items":[{"name":"render","vmid":104,"quantity":2,"cost":0.2}]},
			{"kind":"vm","unit":"VM-Hours","quantity":1671},
			{"kind":"public-ip","name":"Public addresses","unit":"Address-Hours","quantity":1400,"price":0.7139,"cost":999.8,"items":[{"name":"203.0.113.10","quantity":700,"cost":499.9}]}],
		"days":[{"day":"2026-12-01","costs":{"vcpu":500,"public-ip":22.5}},{"day":"2026-12-03","costs":{"vcpu":33.42,"ram":13.37}}],
		"forecast":{"total":2133.9,"perHour":0.1531,"hoursLeft":686.25,"approximate":["cards","noPrice"]},
		"months":[{"month":"2026-11","total":139.02,"currency":"EUR","closed":true},{"month":"2026-10","currency":"CHF","closed":false},{"month":"2026-09","total":1,"currency":"CHF","closed":false,"incomplete":true}],
		"budget":{"amount":1500,"currency":"EUR","usedPercent":72,"problem":"The letter did not go out. It is tried again every hour."}`,
		has: []string{"Costs in December 2026", "So far €1,083.97", "Expected about €2,133.90", "What you hold now costs €0.1531 an hour, and 686 hours of the month are left.", "It is a rough figure, because a machine with a graphics card pays another price while it is off, and not everything has a price.",
			"Not in these sums: a part of the storage and the number of machines. No price is known for that.", "The provider says Without VAT. The invoice counts.", "3 December 2026, 09:45 UTC",
			"Processors 3,342 core-hours €0.01 €33.42", "Memory 6,684.5 GiB-hours €0.00217 €13.37", "Storage Fast, Safe 57.23 GiB-months €0.30 €17.17", "Storage slow 5 GiB-months not known not known", "Storage 0.01 GiB-months €0.10 under €0.01",
			"Graphics cards NVIDIA L4, while the machine runs 40 card-hours €0.50 €20.00", "Graphics cards NVIDIA L4, while the machine is off 2 card-hours €0.10 €0.20", "Machines 1,671 machine-hours not known not known", "Public addresses 1,400 address-hours €0.7139 €999.80",
			"Together €1,083.97", "render Machine 104 Graphics cards NVIDIA L4, while the machine runs 40 card-hours €20.00", "render Machine 104 Graphics cards NVIDIA L4, while the machine is off 2 card-hours €0.20", "203.0.113.10 Public addresses 700 address-hours €499.90", "there is no cost for each machine",
			"The highest bar is 1 December with €522.50.", "The faint bars are days to come.", "On a day without a bar nothing was counted, or nobody knows what it cost.",
			"November 2026 Final €139.02", "October 2026 Can still change not known", "September 2026 A part is missing CHF 1.00",
			"€1,083.97 of €1,500.00", "72 percent of it are used", "The letter did not go out. It is tried again every hour.", "The month will probably cost more than the budget"},
		hasNot: []string{"€0.00 ", "NaN"}},
	{name: "nothing has a price", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"","noPrice":["vcpu","ram"],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":10},{"kind":"ram","unit":"GiB-Hours","quantity":10}],"days":[{"day":"2026-12-03","costs":{}}],"months":[],"budget":{"amount":150,"currency":"EUR","problem":""}`,
		has:    []string{"So far not known", "Nothing that was used has a price yet", "Expected not known", "Processors 10 core-hours not known not known", "The budget is €150.00 a month.", "Nobody knows how much of it is used."},
		hasNot: []string{"€0", "The provider says", "<svg class=\"graph\"", "Together", "percent of it are used", "about", "Months before", "Budget for each month"}},
	{name: "nobody measures it", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-02T09:45:00.000Z","currency":"USD","note":"","total":12.5,"noPrice":[],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":10,"price":1.25,"cost":12.5}],"days":[{"day":"2026-12-02","costs":{"vcpu":12.5}}],"months":[]`,
		has: []string{"So far $12.50", "there is no cost for each machine", "Expected not known", "Not everything is being counted right now"}, hasNot: []string{"$0", "faint", "about", "Not in these sums"}},
	{name: "nothing was counted yet", answer: `"month":"2026-12","closed":false,"currency":"EUR","note":"","noPrice":[],"lines":[],"days":[],"months":[]`,
		has: []string{"So far not known", "Nothing was counted yet in this month", "Expected not known"}, hasNot: []string{"€0", "<table", "Together", "What it is for"}},
	{name: "the first minutes", answer: `"month":"2026-12","closed":false,"currency":"EUR","note":"","noPrice":[],"lines":[],"days":[],"forecast":{"total":74.4,"perHour":0.1,"hoursLeft":743.9,"approximate":[]},"months":[]`,
		has: []string{"So far not known", "Nothing was counted yet in this month", "Expected €74.40", "What you hold now costs €0.10 an hour, and 744 hours of the month are left."}, hasNot: []string{"€0.00", "about"}},
	{name: "nothing is held", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"","total":0,"noPrice":[],"lines":[],"days":[],"forecast":{"total":0,"perHour":0,"hoursLeft":700,"approximate":[]},"months":[]`,
		has: []string{"So far €0.00", "Expected €0.00", "Nothing that you hold now costs anything", "Nothing was held in this month."}, hasNot: []string{"not known", "<table"}},
	{name: "something small is held", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"","total":0.02,"noPrice":["ram"],"lines":[{"kind":"ram","unit":"GiB-Hours","quantity":57},{"kind":"storage","storageId":"slow","unit":"GiB-Months","quantity":0.6,"price":0.03,"cost":0.02}],"days":[{"day":"2026-12-01","costs":{"storage":0.01}},{"day":"2026-12-02","costs":{"storage":0.01}}],"forecast":{"total":0.05,"perHour":0.000041,"hoursLeft":686.25,"approximate":["noPrice"]},"months":[]`,
		has: []string{"So far €0.02", "Expected about €0.05", "What you hold now costs €0.000041 an hour, and 686 hours of the month are left.", "not everything has a price", "The highest bars are €0.01."}, hasNot: []string{"Nothing that you hold", "<title>4 December: €0.00", "or it costs nothing"}},
	{name: "what is held has no price", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"","total":5,"noPrice":["ram"],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":5,"price":1,"cost":5},{"kind":"ram","unit":"GiB-Hours","quantity":57}],"days":[{"day":"2026-12-02","costs":{"vcpu":5}}],"forecast":{"total":5,"perHour":0,"hoursLeft":686.25,"approximate":["noPrice"]},"months":[]`,
		has: []string{"So far €5.00", "Expected about €5.00", "No price is known for what you hold now, or it costs nothing.", "It is a rough figure, because not everything has a price.", "The highest bar is 2 December with €5.00."}, hasNot: []string{"Nothing that you hold", "€0.00", "expected</title>", "<title>4 December", "The faint bars"}},
	{name: "one hour is left", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-31T23:30:00.000Z","currency":"EUR","note":"","total":10,"noPrice":[],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":1,"price":10,"cost":10}],"days":[{"day":"2026-12-31","costs":{"vcpu":10}}],"incomplete":true,"forecast":{"total":10.05,"perHour":0.1,"hoursLeft":0.4,"approximate":["noPrice"]},"months":[]`,
		has: []string{"What you hold now costs €0.10 an hour, and the month is nearly over.", "It is a rough figure, because not everything has a price.", "Processors 1 core-hour €10.00", "A part of what was counted in this month was deleted"}, hasNot: []string{"the 0 hours", "faint"}},
	{name: "a budget in another currency", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"CHF","note":"","total":5,"noPrice":[],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":1,"price":5,"cost":5}],"days":[],"months":[],"budget":{"amount":150,"currency":"EUR","problem":"This budget is in EUR, and the prices are in CHF now. It rests until somebody sets it again."}`,
		has: []string{"The budget is €150.00 a month.", "This budget is in EUR, and the prices are in CHF now. It rests until somebody sets it again."}, hasNot: []string{"of €150", "percent of it", "CHF 5.00 of"}},
	{name: "a budget that is used up", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"","total":150,"noPrice":[],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":1,"price":150,"cost":150}],"days":[],"forecast":{"total":300,"perHour":1,"hoursLeft":150,"approximate":[]},"months":[],"budget":{"amount":150,"currency":"EUR","usedPercent":100,"problem":""}`,
		has: []string{"The budget is used up", "A budget stops nothing"}, hasNot: []string{"will probably cost more"}},
	{name: "lines that do not add up", answer: `"month":"2026-12","closed":false,"measuredUntil":"2026-12-03T09:45:00.000Z","currency":"EUR","note":"","total":0.67,"noPrice":[],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":1,"price":0.333,"cost":0.33},{"kind":"ram","unit":"GiB-Hours","quantity":1,"price":0.333,"cost":0.33}],"days":[],"months":[]`,
		has: []string{"The lines are rounded, so they can differ from their sum by some cents."}},
	{name: "a month that is closed", month: "2026-11", answer: `"month":"2026-11","closed":true,"currency":"EUR","note":"Without VAT.","total":139.02,"noPrice":["vm"],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":13902,"price":0.01,"cost":139.02},{"kind":"vm","unit":"VM-Hours","quantity":2}],"days":[{"day":"2026-11-30","costs":{"vcpu":139.02}}],"months":[{"month":"2026-11","total":139.02,"currency":"EUR","closed":true}]`,
		has: []string{"Costs in November 2026", "Cost €139.02", "Final", "does not change any more", "Not in this sum: the number of machines. No price was known for that.", "Without VAT."}, hasNot: []string{"Expected", "budget", "Budget", "So far", "faint", "Counted until", `href="/portal/costs?month=2026-11"`}},
	{name: "a month that is open", month: "2026-11", answer: `"month":"2026-11","closed":false,"incomplete":true,"measuredUntil":"2026-11-30T23:45:00.000Z","currency":"EUR","note":"","noPrice":["vcpu"],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":13902}],"days":[],"months":[]`,
		has: []string{"Cost not known", "Nothing that was used has a price yet", "A part is missing", "It is never closed", "A part of what was counted in this month was deleted"}, hasNot: []string{"€0", "Final", "Can still change"}},
	{name: "a month that waits for a price", month: "2026-11", answer: `"month":"2026-11","closed":false,"currency":"EUR","note":"","noPrice":["vcpu"],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":13902}],"days":[],"months":[]`,
		has: []string{"Cost not known", "Can still change", "It stays open until something of it has a price."}, hasNot: []string{"€0", "Final"}},
	{name: "the month that has just ended", month: "2026-11", answer: `"month":"2026-11","closed":false,"currency":"EUR","note":"","total":5,"noPrice":[],"lines":[{"kind":"vcpu","unit":"Core-Hours","quantity":5,"price":1,"cost":5}],"days":[],"months":[]`,
		has: []string{"Cost €5.00", "Can still change", "The provider can correct prices"}, hasNot: []string{"Final"}},
	{name: "an old month without anything", month: "2026-01", answer: `"month":"2026-01","closed":false,"currency":"EUR","note":"","noPrice":[],"lines":[],"days":[],"months":[]`,
		has: []string{"Cost not known", "Nothing was counted in this month"}, hasNot: []string{"€0", "yet", "Can still change", "State"}},
}

// text is what a page says, with one space where there is any.
func text(page string) string {
	_, page, _ = strings.Cut(page, "<main")
	page = regexp.MustCompile(`(?s)<title>.*?</title>`).ReplaceAllString(page, "")
	page = regexp.MustCompile(`</?(a|b|strong|time)\b[^>]*>`).ReplaceAllString(page, "")
	page = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, " ")
	return strings.Join(strings.Fields(page), " ")
}

// costsStage has routes that say what a test wants. costs is the answer about the
// virtual datacenter Shop, and budget takes what is sent for its budget.
func costsStage(t *testing.T, costs *string, budget func(body string) *api.Answered) *stage {
	t.Helper()
	s := newStage(t, real()...)
	s.portal.ask = func(_ context.Context, _ *http.Request, q api.Question) *api.Answered {
		path, _, _ := strings.Cut(q.Path, "?")
		says := map[string]string{
			"GET /api/auth/session":        `{"user":{"id":"ann","email":"ann@example.test","name":"Ann"}}`,
			"GET /api/v1/auth/me/tenants":  `{"data":[{"id":"acme","name":"Acme","operatingModel":"iaas","costsShown":true}],"currentTenantId":"acme"}`,
			"GET /api/v1/rbac/effective":   `{"data":{"permission_details":[{"name":"costs.view","scope_type":"global"},{"name":"costs.manage","scope_type":"global"}]}}`,
			"GET /api/v1/vdcs":             `{"data":[{"id":"v1","name":"Shop","connectionId":"c1","pvePoolName":"p1","enabled":true}]}`,
			"GET /api/v1/vdcs/v1/costs":    `{"data":{"vdcId":"v1","vdcName":"Shop",` + *costs + `}}`,
			"GET /api/v1/vms":              `{"data":{"vms":[]}}`,
			"GET /api/v1/tasks/running":    `{"data":[]}`,
			"GET /api/v1/backups/coverage": `{"data":{"guests":[],"errors":[]}}`,
		}[q.Method+" "+path]
		switch {
		case q.Method == "PUT" && path == "/api/v1/vdcs/v1/costs/budget":
			return budget(string(q.Body))
		case says == "":
			return &api.Answered{Status: 404, Header: http.Header{}, Body: []byte(`{"error":"Not found"}`)}
		}
		return &api.Answered{Status: 200, Header: http.Header{}, Body: []byte(says)}
	}
	return s
}

func TestCostsAreWorded(t *testing.T) {
	var answer string
	s := costsStage(t, &answer, nil)
	for _, tt := range costsSaid {
		answer = tt.answer
		address := "/portal/costs"
		if tt.month != "" {
			address += "?month=" + tt.month
		}
		w := s.visits(address, nil)
		html := w.Body.String()
		page := text(html)
		if w.Code != 200 {
			t.Errorf("%s: %d %s", tt.name, w.Code, page)
		}
		for _, want := range tt.has {
			if !strings.Contains(page, want) {
				t.Errorf("%s: %q is missing in %s", tt.name, want, page)
			}
		}
		for _, no := range tt.hasNot {
			if strings.Contains(page, no) || strings.HasPrefix(no, "<") && strings.Contains(html, no) || strings.HasPrefix(no, "href") && strings.Contains(html, no) {
				t.Errorf("%s: %q is in %s", tt.name, no, page)
			}
		}
	}
}

// TestHighestDays has a vDC that costs the same on every day. Which of them comes first
// must not depend on the order in which the kinds are added up.
func TestHighestDays(t *testing.T) {
	var days []string
	for day := 1; day <= 12; day++ {
		days = append(days, fmt.Sprintf(`{"day":"2026-12-%02d","costs":{"vcpu":7.2,"ram":4.61,"storage":3.07}}`, day))
	}
	answer := `"month":"2026-12","closed":false,"measuredUntil":"2026-12-13T00:00:00.000Z","currency":"EUR","note":"","total":178.56,"noPrice":[],"lines":[],"days":[` + strings.Join(days, ",") + `],"months":[]`
	s := costsStage(t, &answer, nil)
	for range 40 {
		if page := text(s.visits("/portal/costs", nil).Body.String()); !strings.Contains(page, "The highest bars are €14.88.") || strings.Contains(page, "The highest bar is") {
			t.Fatalf("one of many equal days is the highest: %s", page)
		}
	}
	answer = strings.Replace(answer, `"2026-12-07","costs":{"vcpu":7.2`, `"2026-12-07","costs":{"vcpu":7.21`, 1)
	if page := text(s.visits("/portal/costs", nil).Body.String()); !strings.Contains(page, "The highest bar is 7 December with €14.89.") {
		t.Errorf("the highest day is another one: %s", page)
	}
}

// TestCostsOnTheFirstPage has the same answers there.
func TestCostsOnTheFirstPage(t *testing.T) {
	var answer string
	s := costsStage(t, &answer, nil)
	for _, tt := range costsSaid {
		if tt.month != "" {
			continue
		}
		has := map[string][]string{
			"everything":              {"Costs in December", "€1,083.97 so far, about €2,133.90 expected, of a budget of €1,500.00", "Not in these sums: a part of the storage", "Without VAT.", "It is a rough figure, because a machine with a graphics card pays another price while it is off, and", "The month will probably cost more than the budget", "The faint bars are days to come."},
			"nothing has a price":     {"Nothing that was used has a price yet"},
			"nobody measures it":      {"$12.50 so far", "Not everything is being counted right now"},
			"nothing was counted yet": {"Nothing was counted yet in this month"},
			"the first minutes":       {"Nothing was counted yet in this month", "€74.40 expected"},
			"nothing is held":         {"€0.00 so far, €0.00 expected"},
			// The budget rests, so the sum is not measured against it.
			"a budget in another currency": {"CHF 5.00 so far", "This budget is in EUR"},
			"a budget that is used up":     {"€150.00 so far", "The budget is used up"},
		}[tt.name]
		answer = tt.answer
		w := s.visits("/portal", nil)
		page := text(w.Body.String())
		for _, want := range has {
			if !strings.Contains(page, want) {
				t.Errorf("%s: %q is missing in %s", tt.name, want, page)
			}
		}
		// The letter that did not go out is on the page of the costs.
		if strings.Count(w.Body.String(), `class="note`) > 1 {
			t.Errorf("%s: too many notes for the first page: %s", tt.name, page)
		}
		if tt.name != "nothing is held" && regexp.MustCompile(`[€$]0\b[^.]|[€$]0\.00\b`).MatchString(page) || strings.Contains(page, "of a budget of €150.00 ") && strings.Contains(tt.name, "another") {
			t.Errorf("%s: something is shown that nobody knows: %s", tt.name, page)
		}
	}
}

// TestBudgetIsNeverAZero sends what is no number, which the route takes for no budget
// at all, or cannot read.
func TestBudgetIsNeverAZero(t *testing.T) {
	answer := `"month":"2026-12","closed":false,"currency":"CHF","note":"","total":5,"noPrice":[],"lines":[],"days":[],"months":[],"budget":{"amount":150,"currency":"EUR","problem":"This budget is in EUR, and the prices are in CHF now. It rests until somebody sets it again."}`
	sent := 0
	s := costsStage(t, &answer, func(string) *api.Answered {
		sent++
		return &api.Answered{Status: 400, Header: http.Header{}, Body: []byte(`{"error":"amount must be a number from 0.01 up, or null for no budget"}`)}
	})
	for _, typed := range []string{"", "  ", "\u00a0"} {
		w := s.visits("/portal/costs/v1/budget", url.Values{"tenant": {"acme"}, "amount": {typed}})
		if w.Code != 422 || !strings.Contains(w.Body.String(), `id="amount-e">Type an amount`) || sent != 0 {
			t.Errorf("%q: %d, sent %d times: %s", typed, w.Code, sent, text(w.Body.String()))
		}
	}
	for _, typed := range []string{"NaN", "Inf", "-inf", "1e999"} {
		sent = 0
		w := s.visits("/portal/costs/v1/budget", url.Values{"tenant": {"acme"}, "amount": {typed}})
		if w.Code != 400 || !strings.Contains(w.Body.String(), `id="amount-e">Type an amount`) || sent != 1 {
			t.Errorf("%q: %d, sent %d times: %s", typed, w.Code, sent, text(w.Body.String()))
		}
	}
	// The old amount was in another currency, so nobody gets it in the field.
	w := s.visits("/portal/costs/v1/budget", nil)
	if page := w.Body.String(); strings.Contains(page, `value="150"`) || !strings.Contains(page, "Amount for each month, in CHF") || !strings.Contains(page, "This budget is in EUR") || !strings.Contains(text(page), "CHF 5.00 so far") {
		t.Errorf("the form is %s", text(page))
	}
}
