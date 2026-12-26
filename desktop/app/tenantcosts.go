package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// This file is about what tenants see of their costs, on the page “Costs”. The
// provider decides it here, and can look at it as the tenant does.

// costViews lists the tenants, with what each sees.
func (a *App) costViews() {
	watched := ui.NewSignal[*client.CostView](nil)
	ui.DynamicOn(watched.Get, func(v *client.CostView) {
		if v != nil {
			a.asTenant(*v, func() { watched.Set(nil) })
			return
		}
		a.costChoices(func(v client.CostView) { watched.Set(&v) })
	})
}

func (a *App) costChoices(look func(client.CostView)) {
	type state struct {
		views    []client.CostView
		problems []client.CostProblem
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
		views, problems, err := c.CostViews(ctx)
		return []state{{views, problems}}, err
	})
	rows := ui.NewMemoFunc(func() []client.CostView {
		if all := l.list.Get(); len(all) > 0 {
			return all[0].views
		}
		return nil
	}, nil)
	id := func(v client.CostView) string { return v.Tenant }
	chosen, editing, reworking := ui.NewSignal(""), ui.NewSignal[*client.CostView](nil), ui.NewSignal[*client.CostView](nil)
	current := ui.NewMemoFunc(func() *client.CostView { return pick(rows.Get(), id, chosen.Get()) }, nil)
	with := func(f func(client.CostView)) func() {
		return func() {
			if v := current.Peek(); v != nil {
				f(*v)
			}
		}
	}
	none := func() bool { return current.Get() == nil }
	edit := func(v client.CostView) { editing.Set(&v) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change").Disabled(none).OnClick(with(edit))
		ui.Button("Look as the tenant").Disabled(none).OnClick(with(look))
		ui.Button("Work a month out again").Disabled(func() bool { v := current.Get(); return v == nil || len(v.Closed) == 0 }).OnClick(with(func(v client.CostView) { reworking.Set(&v) }))
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	settled(l, func(v state) {
		for _, p := range v.problems {
			ui.Text(p.Text).Style(warning, s.Padding(4, 12))
		}
		if len(v.views) == 0 {
			ui.Text("No tenant has virtual datacenters, so there is nothing to show.").Style(muted, s.Padding(8, 12))
		}
	})
	ui.Table(rows, id, []ui.TableColumn{{Title: "Tenant", MinWidth: 150}, {Title: "Sees its costs", Width: 170}, {Title: "Note under them", MinWidth: 220}, {Title: "Decided", MinWidth: 200}, {Title: "Closed months", Width: 130, Align: s.End}}, func(v client.CostView, col int) {
		sees, decided := "no", "–"
		if v.Shown {
			sees = "from " + monthName(v.Since)
		}
		if v.Changed != nil {
			decided = strings.TrimSuffix(clock(*v.Changed)+" by "+v.By, " by ")
		}
		ui.Text([...]string{v.Name, sees, strings.Join(strings.Fields(v.Note), " "), decided, itoa(len(v.Closed))}[col]).Style(single)
	}).Select(chosen).OnActivate(edit).RowLabel(func(v client.CostView) string { return v.Name }).Label("Tenants and their costs").Style(s.Grow(1))
	a.showing(editing, l.again)
	a.reworks(reworking, l.again)
}

// showing is the dialog that decides what a tenant sees.
func (a *App) showing(open *ui.Signal[*client.CostView], done func()) {
	ui.DialogFor(open, func(v *client.CostView, panel ui.Element) {
		panel.Label("What the tenant sees").Style(s.Width(480))
		on, since, note := ui.NewSignal(v.Shown), ui.NewSignal(cmp.Or(v.Since, thisMonth())), ui.NewSignal(v.Note)
		ui.Text("What “" + v.Name + "” sees").Style(title)
		ui.Checkbox(on, "It sees what its virtual datacenters cost")
		ui.Show(on.Get, func() {
			ui.Column().Style(s.Gap(12), wide).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Text("From")
					monthsUpTo(since, "2100-01")
				})
				ui.Text("It never sees the months before. The prices of now count for each month that is not closed. A month closes three days after its end, and later prices do not change it any more.").Style(muted)
			})
		})
		ui.Field("Note under the costs", func() {
			ui.TextArea(note).Placeholder("Without VAT. The invoice counts.").Style(s.Height(70), wide)
		}).Description("The tenant reads it. At most 500 characters.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Save").OnClick(func() {
				next := client.CostView{Tenant: v.Tenant, Shown: on.Peek(), Since: v.Since, Note: strings.TrimSpace(note.Peek())}
				said := "“" + v.Name + "” does not see its costs"
				if next.Shown {
					next.Since = since.Peek()
					said = "“" + v.Name + "” sees its costs from " + monthName(next.Since)
				}
				open.Set(nil)
				a.change(said, func(ctx context.Context, c *client.Client) error { return c.ShowCosts(ctx, next) }, done)
			})
		})
	})
}

// reworks is the dialog that works a closed month out again, and then says what
// became of each total.
func (a *App) reworks(open *ui.Signal[*client.CostView], done func()) {
	type result struct {
		tenant, month string
		all           []client.Reworked
	}
	made := ui.NewSignal[*result](nil)
	ui.DialogFor(open, func(v *client.CostView, panel ui.Element) {
		panel.Label("Work a month out again").Style(s.Width(480))
		month := ui.NewSignal(first(v.Closed))
		ui.Text("Work a month of “" + v.Name + "” out again").Style(title)
		choice("Month", month, func() (out []client.Named) {
			for _, m := range v.Closed {
				out = append(out, client.Named{ID: m, Name: monthName(m)})
			}
			return out
		})()
		ui.Text("The tenant has these costs already. They are replaced by what the same use costs at the prices of now, in each of its virtual datacenters. The totals of before stay only in the audit log.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.Button("Replace the costs").Disabled(func() bool { return month.Get() == "" }).OnClick(func() {
				r := &result{tenant: v.Name, month: month.Peek()}
				open.Set(nil)
				a.change(monthName(r.month)+" is worked out again", func(ctx context.Context, c *client.Client) (err error) {
					r.all, err = c.Rework(ctx, v.Tenant, r.month)
					return err
				}, func() {
					made.Set(r)
					done()
				})
			})
		})
	})
	ui.DialogFor(made, func(r *result, panel ui.Element) {
		panel.Label("The month is worked out again").Style(s.Width(480))
		ui.Text(monthName(r.month) + " of “" + r.tenant + "”").Style(title)
		ui.ScrollView().Style(s.MaxHeight(360), wide).Children(func() {
			for _, one := range r.all {
				ui.Column().Style(s.Gap(2), s.Padding(6, 0)).Children(func() {
					ui.Text(one.Name).Style(s.FontWeight(s.Bold))
					ui.Text("Before: " + one.Before.Words()).Selectable()
					ui.Text("Now: " + one.After.Words()).Selectable()
				})
			}
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { made.Set(nil) }) })
	})
}

// asTenant shows the costs of a tenant as it sees them itself.
func (a *App) asTenant(v client.CostView, back func()) {
	month, vdc := ui.NewSignal(thisMonth()), ui.NewSignal("")
	places := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
		there, err := c.VDCs(ctx)
		for _, d := range there {
			if d.Tenant == v.Tenant {
				out = append(out, client.Named{ID: d.ID, Name: d.Name})
			}
		}
		gone, err2 := c.PastVDCs(ctx)
		for _, d := range gone {
			if d.Tenant == v.Tenant {
				out = append(out, client.Named{ID: d.ID, Name: d.Name + ", deleted"})
			}
		}
		return out, errors.Join(err, err2)
	})
	ui.Watch(func() string {
		if all := places.list.Get(); vdc.Get() == "" && len(all) > 0 {
			return all[0].ID
		}
		return vdc.Get()
	}, func(now, _ string) { vdc.Set(now) })
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text("As “"+v.Name+"” sees it").Style(title, push, single)
		ui.Button("Save as a table").Disabled(func() bool { return vdc.Get() == "" }).OnClick(func() {
			id, m := vdc.Peek(), month.Peek()
			a.saveAs("costs-of-"+id+"-"+m+".csv", func(ctx context.Context, c *client.Client) ([]byte, error) { return c.StatementFile(ctx, id, m) })
		})
	})
	ui.Row().Style(bar).Children(func() {
		months(month)
		ui.Box().Style(push)
		ui.SelectNamed(vdc, func() (ids []string) {
			for _, n := range places.list.Get() {
				ids = append(ids, n.ID)
			}
			return ids
		}, func(id string) string {
			if n := pick(places.list.Get(), func(n client.Named) string { return n.ID }, id); n != nil {
				return n.Name
			}
			return ""
		}).Label("Datacenter").Style(s.Width(220))
	})
	ui.Show(func() bool { return !v.Shown || month.Get() < v.Since }, func() {
		ui.Text(func() string {
			if !v.Shown {
				return "The tenant sees none of this, because its costs are not shown to it."
			}
			return "The tenant does not see this month, because it sees its costs only from " + monthName(v.Since) + " on."
		}).Style(warning, s.Padding(4, 12))
	})
	places.shows("This tenant has no virtual datacenter.")
	ui.DynamicOn(func() [2]string { return [2]string{vdc.Get(), month.Get()} }, func(at [2]string) {
		if at[0] == "" {
			return
		}
		settled(load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Statement, error) {
			one, err := c.Statement(ctx, at[0], at[1])
			return []client.Statement{one}, err
		}), statement)
	})
}

// costKind names what a line of the costs is for, and what its quantity counts.
func costKind(l client.StatementLine) (name, unit string) {
	k, known := costKinds[l.Kind]
	switch {
	case l.Kind == "card":
		return "Graphics card " + l.Name + ", guest " + l.State, "hours of a card"
	case !known:
		return cmp.Or(l.Name, l.Kind), l.Unit
	case l.Storage != "":
		name := k[0] + " on " + l.Storage
		if len(l.Policies) > 0 {
			name = k[0] + " " + strings.Join(l.Policies, ", ") + " on " + l.Storage
		}
		return name, k[1]
	}
	return k[0], k[1]
}

// facts of a month, each in a line of its own.
func statementFacts(v client.Statement) (big string, facts []string) {
	running := v.Month == thisMonth()
	big = map[bool]string{true: "So far ", false: "Together "}[running] + v.Words()
	if v.Total == nil {
		big = "Nobody knows what it cost"
		if len(v.Lines) == 0 {
			big = "Nothing was measured"
		}
	}
	if f := v.Forecast; f != nil {
		text := "About " + money(f.Total, v.Currency) + " for the whole month, if nothing changes."
		if slices.Contains(f.Rough, "cards") {
			text += " It has graphics cards, and a guest that stops pays another price for them."
		}
		if slices.Contains(f.Rough, "noPrice") {
			text += " It is more, because something has no price."
		}
		facts = append(facts, text)
	}
	switch {
	case v.Closed:
		facts = append(facts, "The month is closed. Later prices do not change it.")
	case !running:
		facts = append(facts, "The month is not closed yet, so a new price changes it.")
	}
	if v.Until != nil {
		facts = append(facts, "Counted until "+clock(*v.Until)+".")
	}
	if b := v.Budget; b != nil {
		text := "The tenant set a budget of " + money(b.Amount, b.Currency) + " a month."
		if b.Used != nil {
			text += " " + plainNumber(*b.Used) + " % of it are used."
		}
		facts = append(facts, strings.TrimSpace(text+" "+b.Problem))
	}
	if v.Note != "" {
		facts = append(facts, "Your note: "+v.Note)
	}
	return big, facts
}

// statement shows what a virtual datacenter cost in a month.
func statement(v client.Statement) {
	text, facts := statementFacts(v)
	ui.Text(text).Style(big, s.Padding(4, 12))
	ui.Column().Style(s.Gap(2), s.Padding(0, 12, 6)).Children(func() {
		for _, f := range facts {
			ui.Text(f).Style(muted)
		}
		if v.Incomplete {
			ui.Text("A part of what was counted in this month is deleted, so it was more.").Style(warning)
		}
		var unpriced []string
		for _, k := range v.Unpriced {
			if i := slices.IndexFunc(v.Lines, func(l client.StatementLine) bool { return l.Kind == k }); i >= 0 {
				l := v.Lines[i]
				l.Storage = ""
				name, _ := costKind(l)
				unpriced = append(unpriced, strings.ToLower(name[:1])+name[1:])
			}
		}
		if len(unpriced) > 0 {
			ui.Text("These have no price, so they are missing in the sum: " + strings.Join(unpriced, ", ") + ".").Style(warning)
		}
	})
	var days []string
	var sums []float64
	for _, d := range v.Days {
		sum := 0.0
		for _, n := range d.Costs {
			sum += n
		}
		if at, err := time.Parse(time.DateOnly, d.Day); err == nil && len(d.Costs) > 0 {
			days, sums = append(days, at.Format("Jan 2")), append(sums, sum)
		}
	}
	if len(days) > 0 {
		ui.Box().Style(s.Padding(4, 12), wide).Children(func() {
			bars("Costs of each day", days, sums, func(n float64) string { return money(n, v.Currency) }, false)
		})
	}
	type line struct{ key, name, quantity, price, cost string }
	price := func(n *float64) string {
		if n == nil {
			return "none"
		}
		return plainNumber(*n)
	}
	var lines []line
	for i, l := range v.Lines {
		name, unit := costKind(l)
		lines = append(lines, line{itoa(i), name, oneDigit(l.Quantity) + " " + unit, price(l.Price), client.Amount{Total: l.Cost, Currency: v.Currency}.Words()})
		for j, one := range l.Items {
			lines = append(lines, line{itoa(i) + " " + itoa(j), "   " + one.Name, oneDigit(one.Quantity) + " " + unit, "", client.Amount{Total: one.Cost, Currency: v.Currency}.Words()})
		}
	}
	ui.Table(ui.NewSignalFunc(lines, nil), func(l line) string { return l.key }, []ui.TableColumn{{Title: "What", MinWidth: 220}, {Title: "How much", MinWidth: 200, Align: s.End}, {Title: "Price of one", Width: 110, Align: s.End}, {Title: "Cost", Width: 130, Align: s.End}}, func(l line, col int) {
		ui.Text([...]string{l.name, l.quantity, l.price, l.cost}[col]).Style(single)
	}).RowLabel(func(l line) string { return l.name }).Label("What it is for").Style(s.Grow(1))
	if len(v.Months) > 0 {
		var before []string
		for _, m := range v.Months {
			text := monthName(m.Month) + ": " + m.Words()
			if !m.Closed {
				text += " (not closed yet)"
			}
			before = append(before, text)
		}
		ui.Text("Months before: " + strings.Join(before, ", ")).Style(s.Padding(8, 12)).Selectable()
	}
}

// agreedPrice is what one virtual datacenter pays for one meter.
type agreedPrice struct {
	meter string
	client.OwnPrice
}

// meterPrices is the dialog for the prices of what the server counts beside the
// guests, such as public addresses.
func (a *App) meterPrices(open *ui.Signal[bool], done func()) {
	type state struct {
		client.Meters
		vdcs []client.Named
	}
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Prices of services").Style(s.Width(600))
		ui.Text("Prices of services").Style(title)
		shut := func() { open.Set(false) }
		settled(load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
			m, err := c.Meters(ctx)
			if err != nil {
				return nil, err
			}
			p, err := c.Prices(ctx)
			return []state{{m, p.VDCs}}, err
		}), func(v state) {
			if len(v.All) == 0 {
				ui.Text("This server has nothing yet that is counted beside the guests.").Style(muted)
				ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(shut) })
				return
			}
			usual, agreed := map[string]*ui.Signal[string]{}, ui.NewSignalFunc([]agreedPrice(nil), slices.Equal[[]agreedPrice])
			var fields []func()
			var all []agreedPrice
			for _, m := range v.All {
				text := ui.NewSignal(shownPrice(m.Price))
				usual[m.Name] = text
				unit := "For one hour of one"
				if m.Monthly {
					unit = "For one month of one"
				}
				fields = append(fields, func() {
					ui.Field(m.Title, func() { ui.TextInput(text) }).Description(unit + ", in " + m.Unit + ".")
				})
				for _, o := range m.Own {
					all = append(all, agreedPrice{m.Name, o})
				}
			}
			agreed.Set(all)
			ui.ScrollView().Style(wide, s.MaxHeight(440)).Children(func() {
				ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
					ui.Text("In " + v.Currency + ". What has no price is counted all the same, and shows without a cost. A price of 0 says that it is free. A new price counts for the whole of each month that is not closed yet.").Style(muted)
					heading("Usual prices")
					if len(fields)%2 > 0 {
						fields = append(fields, func() {})
					}
					for two := range slices.Chunk(fields, 2) {
						beside(two...)
					}
					heading("Datacenters with prices of their own")
					a.agreedPrices(v.All, v.vdcs, agreed)
				})
			})
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(shut)
				ui.PrimaryButton("Save").OnClick(func() {
					var next []client.Meter
					for _, m := range v.All {
						n, ok := price(usual[m.Name].Peek())
						if !ok {
							a.notify(wrongPrice)
							return
						}
						m.Price, m.Own = n, nil
						for _, p := range agreed.Peek() {
							if p.meter == m.Name {
								m.Own = append(m.Own, p.OwnPrice)
							}
						}
						next = append(next, m)
					}
					shut()
					a.change("The prices are saved", func(ctx context.Context, c *client.Client) error { return c.SetMeters(ctx, next) }, done)
				})
			})
		})
	})
}

// agreedPrices edits what single datacenters pay.
func (a *App) agreedPrices(meters []client.Meter, vdcs []client.Named, all *ui.Signal[[]agreedPrice]) {
	var whats []client.Named
	for _, m := range meters {
		whats = append(whats, client.Named{ID: m.Name, Name: m.Title})
	}
	called := func(all []client.Named, id string) string {
		if n := pick(all, func(n client.Named) string { return n.ID }, id); n != nil {
			return n.Name
		}
		return id // such as a datacenter that is deleted, whose last month still needs its price
	}
	entries(all, "Every datacenter has the usual prices.", func(p agreedPrice) string {
		return called(vdcs, p.VDC) + ": " + called(whats, p.meter) + " " + plainNumber(p.Price)
	})
	vdc, what, cost := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
	beside(choice("Datacenter", vdc, func() []client.Named { return vdcs }), choice("What", what, func() []client.Named { return whats }), entry("Its price", cost))
	ui.Row().Children(func() {
		ui.Button("Add price").Disabled(func() bool { return vdc.Get() == "" || what.Get() == "" }).OnClick(func() {
			n, ok := price(cost.Peek())
			if !ok || n == nil {
				a.notify(wrongPrice)
				return
			}
			next := agreedPrice{what.Peek(), client.OwnPrice{VDC: vdc.Peek(), Price: *n}}
			all.Set(append(slices.DeleteFunc(slices.Clone(all.Peek()), func(p agreedPrice) bool { return p.meter == next.meter && p.VDC == next.VDC }), next))
			what.Set("")
			cost.Set("")
		})
	})
}

// meterTitle names a meter for people, or as the server does when that is not known.
func meterTitle(ctx context.Context, c *client.Client, name string) string {
	m, err := c.Meters(ctx)
	if err != nil {
		return name
	}
	if one := pick(m.All, func(m client.Meter) string { return m.Name }, name); one != nil {
		return one.Title
	}
	return name
}
