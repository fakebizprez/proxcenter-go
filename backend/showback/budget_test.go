package showback

import (
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// mailAt sets the mail server that alerts use.
func mailAt(t *testing.T, k *api.Kit, port int) {
	t.Helper()
	apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value) VALUES ('alert_messages', 'default', '{"email":{"enabled":false,"host":"127.0.0.1","port":%d,"security":"none","from":"px@example.test","to":["ops@example.test"]}}')
		ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`, port))
}

// letterIn waits for a letter, and returns to whom it went and what it says.
func letterIn(t *testing.T, letters <-chan string) (to []string, text string) {
	t.Helper()
	select {
	case letter := <-letters:
		for line := range strings.Lines(letter) {
			if rest, ok := strings.CutPrefix(line, "RCPT TO:<"); ok {
				name, _, _ := strings.Cut(rest, "@")
				to = append(to, name)
			}
			if rest, ok := strings.CutPrefix(line, "Subject: "); ok {
				subject, err := new(mime.WordDecoder).DecodeHeader(strings.TrimSpace(rest))
				if err != nil {
					t.Error(err)
				}
				text = subject + "\n"
			}
		}
		_, body, _ := strings.Cut(letter, "\r\n\r\n")
		plain, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		if err != nil {
			t.Error(err)
		}
		slices.Sort(to)
		return to, text + string(plain)
	case <-time.After(10 * time.Second):
		t.Error("there is no letter")
		return nil, ""
	}
}

// The figure never says more than there is. At 100 percent the budget is used up, and
// the letter goes out, and at 99.9 it is not and none does.
func TestUsedPercent(t *testing.T) {
	for _, tt := range []struct{ total, amount, want float64 }{
		{0, 150, 0}, {84, 150, 56}, {119.99, 150, 79}, {120, 150, 80}, {149.5, 150, 99}, {149.99, 150, 99}, {150, 150, 100}, {150.01, 150, 100}, {301, 150, 200}, {0.07, 0.1, 70}, {0.29, 0.29, 100}, {1.1, 1.1, 100},
	} {
		if got := percentOf(tt.total, tt.amount); got != tt.want {
			t.Errorf("%v of %v are %v percent, want %v", tt.total, tt.amount, got, tt.want)
		}
	}
}

func TestBudgetLetters(t *testing.T) {
	k := stage(t)
	letters, port := apitest.MailServer(t)
	quiet := func(what string) {
		t.Helper()
		select {
		case letter := <-letters:
			t.Errorf("%s: a letter went out: %s", what, letter)
		default:
		}
	}
	const path = "vdcs/v1/costs/budget"
	set := func(amount float64) {
		t.Helper()
		ask(t, k, "ann", "PUT", path, fmt.Sprintf(`{"amount": %v}`, amount), 200)
	}
	percent := func() float64 {
		t.Helper()
		b := costsOf(t, k, "ann", "v1", "").Budget
		if b == nil || b.UsedPercent == nil {
			return -1
		}
		return *b.UsedPercent
	}
	problem := func() string {
		t.Helper()
		b := costsOf(t, k, "ann", "v1", "").Budget
		if b == nil {
			return "none"
		}
		return b.Problem
	}
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1}}`, 200)
	ask(t, k, "ann", "PUT", path, `{"amount": 10}`, 404) // costs are not shown
	show(t, k, "acme", "2026-12")
	usage(t, k, "v1", day(1), day(1).Add(100*time.Hour), 1, 0, 0, 0, `{}`) // 10.00

	// Who gets a letter: enabled members with costs.manage for the whole tenant.
	member(t, k, "zoe", "acme", "costs.manage", "global", "")
	member(t, k, "vera", "acme", "role_tenant_viewer", "global", "")
	member(t, k, "paul", "acme", "costs.manage", "pool", "vdc-acme-shop")
	member(t, k, "gone", "acme", "role_tenant_admin", "global", "")
	member(t, k, "robot", "acme", "role_tenant_admin", "global", "")
	member(t, k, "nomail", "acme", "role_tenant_admin", "global", "")
	apitest.Exec(t, k, `UPDATE users SET enabled = false WHERE id = 'gone'`, `UPDATE users SET service_account = true WHERE id = 'robot'`, `UPDATE users SET email = 'nomail' WHERE id = 'nomail'`,
		`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('root', 'acme', now())`)

	mailAt(t, k, port)
	hour := today
	pass := func() {
		t.Helper()
		hourlyPass(t, k, hour)
		hour = hour.Add(time.Hour)
	}
	pass()
	quiet("without a budget")
	set(12.65) // 79 percent
	pass()
	quiet("at 79 percent")
	if n := percent(); n != 79 {
		t.Errorf("%v percent", n)
	}
	set(12.55) // 79.7
	pass()
	quiet("nearly at 80 percent")
	if n := percent(); n != 79 {
		t.Errorf("%v percent, and no letter went out about 80", n)
	}
	set(12.5)
	pass()
	to, text := letterIn(t, letters)
	if !slices.Equal(to, []string{"ann", "zoe"}) {
		t.Errorf("the letter went to %v", to)
	}
	for _, want := range []string{"80 percent of the budget for Shop", "10.00 EUR", "12.50 EUR", "December 2026"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is not in the letter: %s", want, text)
		}
	}
	pass()
	quiet("twice at 80 percent")
	usage(t, k, "v1", day(5).Add(4*time.Hour), day(6), 1, 0, 0, 0, `{}`) // 12.00
	pass()
	quiet("at 96 percent")
	usage(t, k, "v1", day(6), day(6).Add(5*time.Hour), 1, 0, 0, 0, `{}`) // 12.50
	pass()
	if _, text = letterIn(t, letters); !strings.Contains(text, "The budget for Shop is used up") || percent() != 100 {
		t.Errorf("at 100 percent: %s", text)
	}
	usage(t, k, "v1", day(7), day(9), 1, 0, 0, 0, `{}`)
	pass()
	quiet("over the budget")
	set(12.5) // the same again is no news
	pass()
	quiet("after the same budget was set again")
	set(12) // another one is, and it says the most only
	pass()
	if _, text = letterIn(t, letters); !strings.Contains(text, "used up") {
		t.Errorf("a new budget: %s", text)
	}
	quiet("a second letter for one budget")

	// While the mail server is off, it is tried again every hour.
	mailAt(t, k, 1)
	set(11)
	pass()
	if p := problem(); !strings.Contains(p, "tried again") || strings.Contains(p, "127.0.0.1") {
		t.Errorf("the mail server is off: %q", p)
	}
	mailAt(t, k, port)
	pass()
	letterIn(t, letters)
	if p := problem(); p != "" {
		t.Errorf("after it went out: %q", p)
	}
	apitest.Exec(t, k, `DELETE FROM settings WHERE key = 'alert_messages'`)
	set(10)
	pass()
	if p := problem(); !strings.Contains(p, "no mail server is set up") {
		t.Errorf("without a mail server: %q", p)
	}

	// Another currency. The budget rests until somebody sets it again.
	mailAt(t, k, port)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"currency": "CHF", "rates": {"vcpuHour": 0.1}}`, 200)
	pass()
	quiet("in another currency")
	if b := costsOf(t, k, "ann", "v1", "").Budget; b == nil || b.UsedPercent != nil || b.Currency != "EUR" || !strings.Contains(b.Problem, "CHF") {
		t.Errorf("in another currency: %+v", b)
	}
	set(10)
	pass()
	if _, text = letterIn(t, letters); !strings.Contains(text, "CHF") || strings.Contains(text, "EUR") {
		t.Errorf("after it was set again: %s", text)
	}

	// A new month starts from the beginning.
	hour = day(32).Add(20 * time.Hour)
	usage(t, k, "v1", day(32), hour, 5, 0, 0, 0, `{}`) // 10.00
	pass()
	if _, text = letterIn(t, letters); !strings.Contains(text, "January 2027") {
		t.Errorf("in the next month: %s", text)
	}
	// Costs that are hidden send nothing, and nobody is asked to look at them.
	set(9)
	apitest.Exec(t, k, `UPDATE tenant_cost_settings SET shown = false`)
	pass()
	quiet("while costs are not shown")
	apitest.Exec(t, k, `UPDATE tenant_cost_settings SET shown = true`, `UPDATE tenants SET enabled = false WHERE id = 'acme'`)
	pass()
	quiet("for a tenant that is off")
	apitest.Exec(t, k, `UPDATE tenants SET enabled = true WHERE id = 'acme'`, `DELETE FROM user_tenants WHERE user_id IN ('ann', 'zoe') AND tenant_id = 'acme'`)
	pass()
	quiet("without anybody to get it")
	if p := one[string](t, k, `SELECT problem FROM vdc_budgets`); !strings.Contains(p, "nobody") {
		t.Errorf("without anybody: %q", p)
	}
	// A letter goes to 50 people at most.
	for i := range 55 {
		member(t, k, fmt.Sprintf("m%d", i), "acme", "role_tenant_admin", "global", "")
	}
	pass()
	if to, _ = letterIn(t, letters); len(to) != 50 {
		t.Errorf("the letter went to %d people", len(to))
	}
}

// Somebody who left keeps the letter from nobody else.
func TestLetterPastAMailboxThatIsGone(t *testing.T) {
	k := stage(t)
	overBudget(t, k)
	member(t, k, "aaron", "acme", "costs.manage", "global", "") // before and after ann
	member(t, k, "zoe", "acme", "costs.manage", "global", "")
	letters, port := apitest.MailServer(t, "aaron@example.test", "zoe@example.test", "bob@example.test", "left@example.test")
	mailAt(t, k, port)
	state := func(vdc string) string {
		t.Helper()
		return one[string](t, k, `SELECT warned_level || problem FROM vdc_budgets WHERE vdc_id = $1`, vdc)
	}
	hourlyPass(t, k, today)
	for range 2 { // v1 and v2
		if to, _ := letterIn(t, letters); !slices.Equal(to, []string{"ann"}) {
			t.Errorf("the letter went to %v", to)
		}
	}
	if state("v1") != "100" || state("v2") != "100" {
		t.Errorf("after it went out: %q and %q", state("v1"), state("v2"))
	}
	// Nobody took the one about v3, so it is tried again.
	if got := state("v3"); !strings.HasPrefix(got, "0The letter did not go out") || strings.Contains(got, "@") {
		t.Errorf("when all are refused: %q", got)
	}
	hourlyPass(t, k, today.Add(time.Hour))
	if len(letters) != 0 {
		t.Error("ann gets the same letter again")
	}
	// A letter that the mail server refuses holds up no other: v1 comes first.
	apitest.Exec(t, k, `UPDATE vdc_budgets SET warned_level = 0, warned_month = ''`, `UPDATE users SET email = 'left@example.test' WHERE id = 'ann'`, `UPDATE users SET email = 'robert@example.test' WHERE id = 'bob'`)
	hourlyPass(t, k, today.Add(2*time.Hour))
	if to, _ := letterIn(t, letters); !slices.Equal(to, []string{"robert"}) || state("v3") != "100" || state("v1") == "100" {
		t.Errorf("after one that was refused: %v, %q, %q", to, state("v1"), state("v3"))
	}
}

// The last hours of a month come after its last pass, so the first day of the next one
// looks back.
func TestLetterAboutTheEndOfAMonth(t *testing.T) {
	k := stage(t)
	letters, port := apitest.MailServer(t)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1}}`, 200)
	show(t, k, "acme", "2026-12")
	show(t, k, "beta", "2027-01")
	january := day(32)
	for _, vdc := range []string{"v1", "v2", "v3"} {
		usage(t, k, vdc, day(1), january.Add(2*24*time.Hour), 1, 0, 0, 0, `{}`) // 74.40 in December
	}
	at(t, day(31).Add(23*time.Hour))
	ask(t, k, "ann", "PUT", "vdcs/v1/costs/budget", `{"amount": 74.39}`, 200)
	ask(t, k, "ann", "PUT", "vdcs/v2/costs/budget", `{"amount": 74.39}`, 200)
	state := func() string {
		t.Helper()
		return one[string](t, k, `SELECT string_agg(concat_ws(' ', vdc_id, warned_month, warned_level, problem), ', ' ORDER BY vdc_id) FROM vdc_budgets`)
	}
	mailAt(t, k, port)
	hourlyPass(t, k, day(31).Add(23*time.Hour+29*time.Minute))
	for range 2 {
		if _, text := letterIn(t, letters); !strings.Contains(text, "80 percent") {
			t.Errorf("before the end: %s", text)
		}
	}
	// Whoever sets another budget in January means January, and so does a tenant that
	// sees nothing of December.
	at(t, january.Add(10*time.Minute))
	ask(t, k, "ann", "PUT", "vdcs/v2/costs/budget", `{"amount": 70}`, 200)
	apitest.Exec(t, k, `INSERT INTO vdc_budgets (vdc_id, amount, currency, updated_at) VALUES ('v3', 70, 'EUR', '2026-12-05')`)
	mailAt(t, k, 1) // it is off for an hour
	hourlyPass(t, k, january.Add(29*time.Minute))
	if got := state(); !strings.HasPrefix(got, "v1 2026-12 80 The letter did not go out") || !strings.HasSuffix(got, "v2  0 , v3  0 ") {
		t.Errorf("while the mail server is off: %s", got)
	}
	mailAt(t, k, port)
	hourlyPass(t, k, january.Add(89*time.Minute))
	if to, text := letterIn(t, letters); !slices.Equal(to, []string{"ann"}) || !strings.Contains(text, "The budget for Shop is used up") || !strings.Contains(text, "74.40 EUR in December 2026") || strings.Contains(text, "so far") {
		t.Errorf("after the end: %v, %s", to, text)
	}
	if got := state(); got != "v1 2026-12 100 , v2  0 , v3  0 " {
		t.Errorf("afterwards: %s", got)
	}
	// A letter about January forgets December, so nothing comes twice.
	apitest.Exec(t, k, `UPDATE vdc_budgets SET amount = 0.2 WHERE vdc_id = 'v1'`)
	hourlyPass(t, k, january.Add(150*time.Minute))
	if _, text := letterIn(t, letters); !strings.Contains(text, "so far in January 2027") {
		t.Errorf("in January: %s", text)
	}
	hourlyPass(t, k, january.Add(211*time.Minute))
	if len(letters) != 0 {
		t.Errorf("another letter: %s", <-letters)
	}
	// After a day it is over.
	apitest.Exec(t, k, `UPDATE vdc_budgets SET amount = 70, warned_month = '2026-12', warned_level = 80`)
	hourlyPass(t, k, january.Add(25*time.Hour))
	if len(letters) != 0 {
		t.Errorf("a day later: %s", <-letters)
	}
}

func TestBudget(t *testing.T) {
	k := stage(t)
	ask(t, k, "root", "PUT", "admin/showback/settings", `{"rates": {"vcpuHour": 0.1}}`, 200)
	show(t, k, "acme", "2026-12")
	show(t, k, "beta", "2026-12")
	usage(t, k, "v1", day(1), day(1).Add(100*time.Hour), 1, 0, 0, 0, `{}`)
	gone(t, k)
	const path = "vdcs/v1/costs/budget"
	if b := costsOf(t, k, "ann", "v1", "").Budget; b != nil {
		t.Errorf("before it was set: %+v", b)
	}
	if got := ask(t, k, "ann", "PUT", path, `{"amount": 25.5}`, 200); got != `{"data":{"amount":25.5,"currency":"EUR","problem":""}}` {
		t.Errorf("the answer is %s", got)
	}
	if b := costsOf(t, k, "ann", "v1", "").Budget; b == nil || b.Amount != 25.5 || b.Currency != "EUR" || *b.UsedPercent != 39 || b.Problem != "" {
		t.Errorf("after it was set: %+v", b)
	}
	if b := costsOf(t, k, "ann", "v2", "").Budget; b != nil {
		t.Errorf("another vDC has it too: %+v", b)
	}
	// The least is a cent, because a letter shows no less.
	if got := ask(t, k, "ann", "PUT", path, `{"amount": 0.0149}`, 200); got != `{"data":{"amount":0.01,"currency":"EUR","problem":""}}` || costsOf(t, k, "ann", "v1", "").Budget.Amount != 0.01 {
		t.Errorf("a cent and a half is stored as %s", got)
	}
	ask(t, k, "ann", "PUT", path, `{"amount": 25.5}`, 200)
	for _, body := range []string{`{"amount": 0}`, `{"amount": -1}`, `{"amount": "5"}`, `{"amount": 1e13}`, `{"amount": 1e-320}`, `{"amount": 0.001}`, `{"amount": 0.0099}`, `{}`, `{"amount": 5, "currency": "USD"}`, `[]`, `{`} {
		ask(t, k, "ann", "PUT", path, body, 400)
	}

	member(t, k, "viewer", "acme", "role_tenant_viewer", "global", "")
	member(t, k, "cluster2", "acme", "costs.manage", "connection", "c2")
	member(t, k, "guest", "acme", "costs.manage", "vm", "c1:pve1:qemu:100")
	member(t, k, "pool", "acme", "costs.manage", "pool", "vdc-acme-shop")
	member(t, k, "clerk", "default", "admin.settings.view reports.view admin.settings costs.manage", "global", "")
	for user, status := range map[string]int{"": 401, "viewer": 403, "cluster2": 403, "guest": 403, "bob": 404, "root": 403, "clerk": 403, "pool": 200} {
		ask(t, k, user, "PUT", path, `{"amount": 30}`, status)
	}
	ask(t, k, "ann", "PUT", "vdcs/v0/costs/budget", `{"amount": 30}`, 404) // it was deleted
	ask(t, k, "ann", "PUT", "vdcs/v9/costs/budget", `{"amount": 30}`, 404)
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND resource_type = 'vdc_budget' AND resource_id = 'v1' AND status = 'success'`); n != 4 {
		t.Errorf("%d rows in the audit log of the tenant", n)
	}

	if got := ask(t, k, "ann", "PUT", path, `{"amount": null}`, 200); got != `{"data":null}` {
		t.Errorf("the answer without one is %s", got)
	}
	if n := one[int](t, k, `SELECT count(*) FROM vdc_budgets`); n != 0 || costsOf(t, k, "ann", "v1", "").Budget != nil {
		t.Error("it is still there")
	}
	ask(t, k, "ann", "PUT", path, `{"amount": 30}`, 200)
	apitest.Exec(t, k, `DELETE FROM vdcs WHERE id = 'v1'`)
	if n := one[int](t, k, `SELECT count(*) FROM vdc_budgets`); n != 0 {
		t.Error("the budget of a deleted vDC stays")
	}
	if got := costsOf(t, k, "ann", "v1", ""); got.Budget != nil || amountOf(got.Total) != 10 {
		t.Errorf("a deleted one: %+v", got)
	}
}
