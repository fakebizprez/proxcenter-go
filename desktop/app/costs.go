package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// kinds of costs, with the unit a price is for.
var costKinds = map[string][2]string{"vcpu": {"Processors", "hours of a processor"}, "ram": {"Memory", "hours of a GB"}, "storage": {"Storage", "months of a GB"}, "vm": {"Guests", "hours of a guest"}}

// costLine is a line of the table: a tenant, one of its datacenters, or a
// resource of that.
type costLine struct {
	key, name, what, quantity, cost string
	depth                           int
}

func (a *App) costs() {
	a.guarded("Costs", true, []string{"admin.settings.view"}, func(h client.Held) {
		ui.Row().Style(bar).Children(func() { ui.Text("Costs").Style(title) })
		if !h.Has("admin.settings") {
			a.costReport(false)
			return
		}
		tab := ui.NewSignal(0)
		ui.Tabs(tab, "All costs", "What tenants see").Style(s.Padding(0, 12))
		ui.TabPanels(tab, func() { a.costReport(true) }, a.costViews).Style(s.Grow(1), s.Align(s.Stretch))
	})
}

// costReport is what all virtual datacenters cost in a month, for the provider.
func (a *App) costReport(mayPrice bool) {
	month, pricing, metering, tenant := ui.NewSignal(thisMonth()), ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal("")
	again := func() {}
	ui.Row().Style(bar).Children(func() {
		ui.Box().Style(push)
		if mayPrice {
			ui.Button("Prices").OnClick(func() { pricing.Set(true) })
			ui.Button("Prices of services").OnClick(func() { metering.Set(true) }).Tooltip("For what no guest holds, such as public addresses.")
		}
		save := func(name string, focus bool) func() {
			return func() {
				m := month.Peek()
				a.saveAs(name+m+".csv", func(ctx context.Context, c *client.Client) ([]byte, error) { return c.CostsFile(ctx, m, focus) })
			}
		}
		ui.Button("Save as a table").OnClick(save("costs-", false))
		ui.Button("Save for a cost program").OnClick(save("costs-focus-", true)).Tooltip("In the FOCUS format of the FinOps Foundation, which programs for cloud costs read.")
	})
	ui.DynamicOn(month.Get, func(m string) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Costs, error) {
			v, err := c.Costs(ctx, m)
			for i, k := range v.Unpriced {
				if _, known := costKinds[k]; !known && mayPrice {
					v.Unpriced[i] = meterTitle(ctx, c, k)
				}
			}
			return []client.Costs{v}, err
		})
		again = l.again
		tenants := func() []client.Named {
			out := []client.Named{{Name: "Every tenant"}}
			if all := l.list.Get(); len(all) > 0 {
				for _, t := range all[0].Tenants {
					out = append(out, client.Named{ID: t.ID, Name: t.Name})
				}
			}
			return out
		}
		ui.Row().Style(bar).Children(func() {
			months(month)
			ui.Box().Style(push)
			ui.SelectNamed(tenant, func() (ids []string) {
				for _, t := range tenants() {
					ids = append(ids, t.ID)
				}
				return ids
			}, func(id string) string {
				if t := pick(tenants(), func(n client.Named) string { return n.ID }, id); t != nil {
					return t.Name
				}
				return id
			}).Label("Tenant").Style(s.Width(220))
		})
		settled(l, func(v client.Costs) { a.costsOf(v, tenant) })
	})
	a.pricing(pricing, func() { again() })
	a.meterPrices(metering, func() { again() })
}

func (a *App) costsOf(v client.Costs, tenant *ui.Signal[string]) {
	var unpriced []string
	for _, k := range v.Unpriced {
		unpriced = append(unpriced, strings.ToLower(cmp.Or(costKinds[k][0], k)))
	}
	if len(unpriced) > 0 {
		ui.Text("These have no price yet, so they are missing here: "+strings.Join(unpriced, ", ")+".").Style(warning, s.Padding(4, 12))
	}
	if len(v.Tenants) == 0 {
		ui.Text("Nothing was measured in this month. The server measures the use of virtual datacenters while it runs.").Style(muted, s.Padding(8, 12))
		return
	}
	ui.DynamicOn(tenant.Get, func(only string) {
		var lines []costLine
		var names []string
		var values []float64
		total := v.Total
		for _, t := range v.Tenants {
			if only != "" && t.ID != only {
				continue
			}
			if only != "" {
				total = t.Cost
			} else {
				names, values = append(names, t.Name), append(values, t.Cost)
			}
			lines = append(lines, costLine{key: t.ID, name: t.Name, cost: money(t.Cost, v.Currency)})
			for _, d := range t.VDCs {
				if only != "" {
					names, values = append(names, d.Name), append(values, d.Cost)
				}
				lines = append(lines, costLine{key: t.ID + d.ID, name: d.Name, cost: money(d.Cost, v.Currency), depth: 1})
				for _, k := range d.Lines {
					kind := costKinds[k.Kind]
					what := cmp.Or(kind[0], k.Title, k.Kind)
					if k.Storage != "" {
						what += " on " + k.Storage
					}
					lines = append(lines, costLine{t.ID + d.ID + k.Kind + k.Storage, "", what, oneDigit(k.Quantity) + " " + cmp.Or(kind[1], k.Unit), money(k.Cost, v.Currency), 2})
				}
			}
		}
		ui.Text("Together "+money(total, v.Currency)).Style(big, s.Padding(4, 12))
		if len(names) > 1 {
			ui.Box().Style(s.Padding(4, 12), wide).Children(func() {
				bars("Costs", names, values, func(n float64) string { return money(n, v.Currency) }, false)
			})
		}
		ui.Table(ui.NewSignalFunc(lines, nil), func(l costLine) string { return l.key }, []ui.TableColumn{{Title: "Tenant and datacenter", MinWidth: 220}, {Title: "What", MinWidth: 160}, {Title: "How much", MinWidth: 200, Align: s.End}, {Title: "Cost", Width: 140, Align: s.End}}, func(l costLine, col int) {
			text := ui.Text([...]string{l.name, l.what, l.quantity, l.cost}[col]).Style(single)
			switch {
			case l.depth == 0:
				text.Style(s.FontWeight(s.Bold))
			case col == 0:
				text.Style(s.Padding(0, 0, 0, 16))
			case l.depth == 2:
				text.Style(muted)
			}
		}).RowLabel(func(l costLine) string { return cmp.Or(l.name, l.what) }).Label("Costs by tenant").Style(s.Grow(1))
	})
}

const wrongPrice = "Prices are numbers from 0 up, or empty."

// pricing is the dialog for what a virtual datacenter costs.
func (a *App) pricing(open *ui.Signal[bool], done func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Prices").Style(s.Width(600))
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Prices, error) {
			p, err := c.Prices(ctx)
			return []client.Prices{p}, err
		})
		ui.Text("Prices").Style(title)
		settled(l, func(p client.Prices) {
			currency, provider := ui.NewSignal(p.Currency), ui.NewSignal(p.Provider)
			storages, own := ui.NewSignalFunc(p.Storages, nil), ui.NewSignalFunc(p.Own, nil)
			fields := func(r client.Rates) (row func(), read func() (client.Rates, bool), clear func()) {
				cpu, memory, disk, guest := ui.NewSignal(shownPrice(r.CPU)), ui.NewSignal(shownPrice(r.Memory)), ui.NewSignal(shownPrice(r.Storage)), ui.NewSignal(shownPrice(r.Guest))
				return func() {
						beside(entry("Processor hour", cpu), entry("GB memory hour", memory), entry("GB storage month", disk), entry("Guest hour", guest))
					}, func() (out client.Rates, ok bool) {
						ok = true
						for from, to := range map[*ui.Signal[string]]**float64{cpu: &out.CPU, memory: &out.Memory, disk: &out.Storage, guest: &out.Guest} {
							n, good := price(from.Peek())
							ok = ok && good
							*to = n
						}
						return out, ok
					}, func() {
						for _, f := range []*ui.Signal[string]{cpu, memory, disk, guest} {
							f.Set("")
						}
					}
			}
			rates := func(r client.Rates) string {
				var out []string
				for _, f := range []struct {
					name string
					v    *float64
				}{{"processor", r.CPU}, {"memory", r.Memory}, {"storage", r.Storage}, {"guest", r.Guest}} {
					if f.v != nil {
						out = append(out, f.name+" "+plainNumber(*f.v))
					}
				}
				return cmp.Or(strings.Join(out, ", "), "the usual prices")
			}
			usualRow, usual, _ := fields(p.Usual)
			ui.ScrollView().Style(wide, s.MaxHeight(440)).Children(func() {
				ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
					beside(choice("Currency", currency, func() []client.Named { return strung(client.Currencies) }), entry("Your name on the bill", provider))
					heading("Usual prices")
					usualRow()
					ui.Text("What guests hold counts, whether they run or not. An empty price leaves that kind out of the costs. A new price counts for the whole of each month that is not closed yet.").Style(muted)
					heading("Storages with a price of their own")
					entries(storages, "Every storage has the usual price.", func(r client.StorageRate) string {
						return r.Storage + ": " + plainNumber(r.Price) + " for a GB a month"
					})
					storage, cost := ui.NewSignal(""), ui.NewSignal("")
					ui.Row().Style(s.Gap(12), wide, s.Align(s.End)).Children(func() {
						ui.Column().Style(s.Grow(1), s.Basis(0)).Children(choice("Storage", storage, func() []client.Named { return strung(p.Known) }))
						ui.Column().Style(s.Grow(1), s.Basis(0)).Children(entry("Price of a GB, a month", cost))
						ui.Button("Add storage").Disabled(func() bool { return storage.Get() == "" }).OnClick(func() {
							n, ok := price(cost.Peek())
							if !ok || n == nil {
								a.notify(wrongPrice)
								return
							}
							name := storage.Peek()
							storages.Set(append(slices.DeleteFunc(slices.Clone(storages.Peek()), func(r client.StorageRate) bool { return r.Storage == name }), client.StorageRate{Storage: name, Price: *n}))
							storage.Set("")
							cost.Set("")
						})
					})
					heading("Datacenters with prices of their own")
					vdcName := func(id string) string {
						if v := pick(p.VDCs, func(n client.Named) string { return n.ID }, id); v != nil {
							return v.Name
						}
						return id
					}
					entries(own, "Every datacenter has the usual prices.", func(r client.OwnRates) string { return vdcName(r.VDC) + ": " + rates(r.Rates) })
					vdc := ui.NewSignal("")
					row, ownRates, clear := fields(client.Rates{})
					choice("Datacenter", vdc, func() []client.Named { return p.VDCs })()
					row()
					ui.Row().Children(func() {
						ui.Button("Add datacenter").Disabled(func() bool { return vdc.Get() == "" }).OnClick(func() {
							r, ok := ownRates()
							if !ok {
								a.notify(wrongPrice)
								return
							}
							id := vdc.Peek()
							own.Set(append(slices.DeleteFunc(slices.Clone(own.Peek()), func(o client.OwnRates) bool { return o.VDC == id }), client.OwnRates{VDC: id, Rates: r}))
							vdc.Set("")
							clear()
						})
					})
				})
			})
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Save").OnClick(func() {
					next, ok := p, false
					if next.Usual, ok = usual(); !ok {
						a.notify(wrongPrice)
						return
					}
					next.Currency, next.Provider, next.Storages, next.Own = currency.Peek(), strings.TrimSpace(provider.Peek()), storages.Peek(), own.Peek()
					open.Set(false)
					a.change("The prices are saved", func(ctx context.Context, c *client.Client) error { return c.SetPrices(ctx, next) }, done)
				})
			})
		})
	})
}
