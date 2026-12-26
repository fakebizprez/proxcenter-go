package app

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func (a *App) graphics() {
	a.guarded("Graphics cards", true, []string{"node.view", "vm.view"}, func(h client.Held) {
		ui.Row().Style(bar).Children(func() { ui.Text("Graphics cards").Style(title) })
		tab := ui.NewSignal(0)
		names, panels := []string{"In the nodes", "How busy"}, []func(){a.graphicsCards, func() { a.cardLoads(h.Has("admin.settings")) }}
		if h.Has("reports.view") {
			names, panels = append(names, "What they cost"), append(panels, func() { a.cardCosts(h.Has("admin.settings")) })
		}
		ui.Tabs(tab, names...).Style(s.Padding(0, 12))
		ui.TabPanels(tab, panels...).Style(s.Grow(1), s.Align(s.Stretch))
	})
}

func guestName(g client.CardGuest) string {
	if g.Hidden {
		return "a guest you may not see"
	}
	return cmp.Or(g.Name, "VM "+g.VMID)
}

func (a *App) graphicsCards() {
	unread := ui.NewSignal("")
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.GraphicsCard, error) {
		cards, silent, err := c.GraphicsCards(ctx)
		text := ""
		if len(silent) > 0 {
			text = "These clusters cannot be read: " + strings.Join(silent, ", ") + "."
		}
		a.post(func() { unread.Set(text) })
		return cards, err
	})
	key := func(d client.GraphicsCard) string { return d.Key }
	name := func(d client.GraphicsCard) string { return cmp.Or(d.Name, d.Vendor, d.Address) }
	chosen, giving, taking := ui.NewSignal(""), ui.NewSignal[*client.GraphicsCard](nil), ui.NewSignal[*client.GraphicsCard](nil)
	current := ui.NewMemoFunc(func() *client.GraphicsCard { return pick(l.list.Get(), key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Give it to a guest").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { giving.Set(current.Peek()) })
		ui.Button("Take it from a guest").Disabled(func() bool { d := current.Get(); return d == nil || len(d.Guests) == 0 }).OnClick(func() { taking.Set(current.Peek()) })
		ui.Text(unread).Style(warning, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No node has a graphics card.")
	ui.Table(l.list, key, []ui.TableColumn{{Title: "Card", MinWidth: 200}, {Title: "Node", Width: 100}, {Title: "Cluster", Width: 110}, {Title: "Address", Width: 120}, {Title: "Handed out", Width: 100}, {Title: "Guests", MinWidth: 200}}, func(d client.GraphicsCard, col int) {
		var guests []string
		for _, g := range d.Guests {
			guests = append(guests, guestName(g))
		}
		ui.Text([...]string{name(d), d.Node, d.ClusterName, d.Address, map[bool]string{true: "in parts", false: "whole"}[d.Split != nil], cmp.Or(strings.Join(guests, ", "), "none")}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Graphics cards").Style(s.Grow(1))

	ui.DialogFor(giving, func(d *client.GraphicsCard, panel ui.Element) {
		card := *d
		panel.Label("Give a card").Style(s.Width(440))
		guest, part := ui.NewSignal(""), ui.NewSignal("")
		takers := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
			all, err := c.CardTakers(ctx, card)
			for _, v := range all {
				out = append(out, client.Named{ID: v.VMID, Name: v.Name + " (" + v.VMID + "), " + v.Status})
			}
			return out, err
		})
		parts := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
			if card.Split == nil {
				return nil, nil
			}
			all, err := c.CardParts(ctx, card)
			for _, p := range all {
				if p.Free > 0 {
					out = append(out, client.Named{ID: p.Type, Name: fmt.Sprintf("%s, %.0f free", p.Name, p.Free)})
				}
			}
			return out, err
		})
		ui.Text("Give “" + name(card) + "” to a guest").Style(title)
		if card.Split == nil && len(card.Guests) > 0 {
			ui.Text("Another guest has it already. Only one of them can run at a time.").Style(warning)
		}
		if !card.Alone && card.Split == nil {
			ui.Text("It shares its connection with other devices of the node. They go to the guest too, or the guest does not start.").Style(warning)
		}
		choice("Guest on “"+card.Node+"”", guest, takers.list.Get)()
		if card.Split != nil {
			choice("Part of the card", part, parts.list.Get)()
		}
		ui.Text(func() string { return cmp.Or(takers.problem.Get(), parts.problem.Get()) }).Style(warning)
		ui.Text("A guest that runs gets it at its next start.").Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { giving.Set(nil) })
			ui.PrimaryButton("Give it").Disabled(func() bool { return guest.Get() == "" || card.Split != nil && part.Get() == "" }).OnClick(func() {
				to, piece := guest.Peek(), part.Peek()
				giving.Set(nil)
				a.change("The guest has the card", func(ctx context.Context, c *client.Client) error {
					_, err := c.GiveCard(ctx, card, to, piece)
					return err
				}, l.again)
			})
		})
	})
	ui.DialogFor(taking, func(d *client.GraphicsCard, panel ui.Element) {
		card := *d
		panel.Label("Take a card").Style(s.Width(440))
		var holders []client.Named
		for _, g := range card.Guests {
			if !g.Hidden {
				holders = append(holders, client.Named{ID: g.VMID + " " + g.Slot, Name: guestName(g) + ", " + g.Status})
			}
		}
		from := ui.NewSignal("")
		if len(holders) > 0 {
			from.Set(holders[0].ID)
		}
		ui.Text("Take “" + name(card) + "” from a guest").Style(title)
		choice("Guest", from, func() []client.Named { return holders })()
		ui.Text("Programs in the guest that need the card stop working. A guest that runs keeps it until it stops.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { taking.Set(nil) })
			ui.Button("Take it").Disabled(len(holders) == 0).OnClick(func() {
				at := slices.IndexFunc(card.Guests, func(g client.CardGuest) bool { return g.VMID+" "+g.Slot == from.Peek() })
				g := card.Guests[at]
				taking.Set(nil)
				a.change("“"+guestName(g)+"” no longer has the card", func(ctx context.Context, c *client.Client) error { _, err := c.TakeCard(ctx, card, g); return err }, l.again)
			})
		})
	})
}

// months are the buttons that go through the months.
func months(month *ui.Signal[string]) { monthsUpTo(month, thisMonth()) }

// monthsUpTo goes no further than a last month.
func monthsUpTo(month *ui.Signal[string], last string) {
	step := func(n int) func() {
		return func() {
			if at, err := time.Parse("2006-01", month.Peek()); err == nil {
				month.Set(at.AddDate(0, n, 0).Format("2006-01"))
			}
		}
	}
	ui.Button("Earlier").OnClick(step(-1))
	ui.Text(func() string { return monthName(month.Get()) }).Style(s.FontWeight(s.Bold), s.Width(130), s.TextAlign(s.Center), single)
	ui.Button("Later").Disabled(func() bool { return month.Get() >= last }).OnClick(step(1))
}

// monthName writes 2026-12 as people do.
func monthName(month string) string {
	at, _ := time.Parse("2006-01", month)
	return at.Format("January 2006")
}

func thisMonth() string { return time.Now().UTC().Format("2006-01") }

func oneDigit(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }

// howMuch writes a quantity with one digit, and a small one with as many as say
// something: an address for a day is 0.0329 months, and costs money.
func howMuch(v float64) string {
	digits := 1
	for n := math.Abs(v); n > 0 && n < 10; n *= 10 {
		digits++
	}
	text := strings.TrimRight(strconv.FormatFloat(v, 'f', digits, 64), "0")
	if strings.HasSuffix(text, ".") {
		text += "0"
	}
	return text
}

func money(v float64, currency string) string { return fmt.Sprintf("%.2f %s", v, currency) }

// used is a line of the bill for graphics cards.
type used struct{ key, owner, guest, card, running, reserved, cost string }

func (a *App) cardCosts(mayPrice bool) {
	month, pricing := ui.NewSignal(thisMonth()), ui.NewSignal(false)
	again := func() {}
	ui.Row().Style(bar).Children(func() {
		months(month)
		ui.Box().Style(push)
		if mayPrice {
			ui.Button("Prices").OnClick(func() { pricing.Set(true) })
		}
		ui.Button("Save as a table").OnClick(func() {
			m := month.Peek()
			a.saveAs("graphics-cards-"+m+".csv", func(ctx context.Context, c *client.Client) ([]byte, error) { return c.CardBillFile(ctx, m) })
		})
	})
	ui.DynamicOn(month.Get, func(m string) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.CardBill, error) {
			b, err := c.CardBill(ctx, m)
			return []client.CardBill{b}, err
		})
		again = l.again
		settled(l, func(b client.CardBill) {
			var rows []used
			for _, o := range b.Owners {
				owner := cmp.Or(strings.TrimPrefix(strings.TrimSuffix(o.Tenant+", "+o.VDC, ", "), ", "), "you, the provider")
				for _, g := range o.Guests {
					cost := "no price"
					if g.Cost != nil {
						cost = money(*g.Cost, b.Currency)
					}
					rows = append(rows, used{o.Key + g.Key, owner, fmt.Sprintf("%s (%d)", g.Guest, g.VMID), g.Name, oneDigit(g.Running), oneDigit(g.Reserved), cost})
				}
			}
			var unpriced []string
			for _, u := range b.Unpriced {
				unpriced = append(unpriced, u.Name)
			}
			if len(unpriced) > 0 {
				ui.Text("These cards have no price yet: "+strings.Join(unpriced, ", ")+".").Style(warning, s.Padding(4, 12))
			}
			if len(rows) == 0 {
				ui.Text("No guest had a graphics card in this month.").Style(muted, s.Padding(8, 12))
			} else {
				ui.Text("Together "+money(b.Total.Cost, b.Currency)).Style(big, s.Padding(4, 12))
			}
			ui.Table(ui.NewSignalFunc(rows, nil), func(u used) string { return u.key }, []ui.TableColumn{{Title: "Who pays", MinWidth: 170}, {Title: "Guest", MinWidth: 140}, {Title: "Card", MinWidth: 160}, {Title: "Hours running", Width: 120, Align: s.End}, {Title: "Hours stopped", Width: 120, Align: s.End}, {Title: "Cost", Width: 120, Align: s.End}}, func(u used, col int) {
				ui.Text([...]string{u.owner, u.guest, u.card, u.running, u.reserved, u.cost}[col]).Style(single)
			}).RowLabel(func(u used) string { return u.guest }).Label("Costs of graphics cards").Style(s.Grow(1))
		})
	})
	ui.Dialog(pricing, func(panel ui.Element) {
		panel.Label("Prices of graphics cards").Style(s.Width(560))
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.CardPrices, error) {
			p, err := c.CardPrices(ctx)
			return []client.CardPrices{p}, err
		})
		ui.Text("Prices of graphics cards").Style(title)
		settled(l, func(p client.CardPrices) {
			counting, currency, days := ui.NewSignal(p.Counting), ui.NewSignal(p.Currency), ui.NewSignal(itoa(p.Days))
			ui.Checkbox(counting, "Count the hours that guests have a card")
			beside(choice("Currency", currency, func() []client.Named { return strung(client.Currencies) }), entry("Keep the hours for days", days))
			type line struct {
				model             client.Named
				running, reserved *ui.Signal[string]
			}
			var lines []line
			for _, m := range p.Models {
				l := line{m, ui.NewSignal(""), ui.NewSignal("")}
				if v := pick(p.Prices, func(p client.CardPrice) string { return p.Model }, m.ID); v != nil {
					l.running.Set(plainNumber(v.Running))
					l.reserved.Set(plainNumber(v.Reserved))
				}
				lines = append(lines, l)
			}
			ui.ScrollView().Style(wide, s.MaxHeight(280)).Children(func() {
				for _, l := range lines {
					ui.Column().Style(s.Gap(6), wide, s.Padding(6, 0)).Children(func() {
						ui.Text(l.model.Name).Style(s.FontWeight(s.Bold), single)
						beside(entry("An hour while its guest runs", l.running), entry("An hour while it is stopped", l.reserved))
					})
				}
			})
			if len(lines) == 0 {
				ui.Text("No node has a graphics card to put a price on.").Style(muted)
			}
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { pricing.Set(false) })
				ui.PrimaryButton("Save").OnClick(func() {
					next := p
					keep, ok := whole(days.Peek())
					if !ok || keep == nil {
						a.notify("The number of days must be a whole number.")
						return
					}
					next.Counting, next.Currency, next.Days = counting.Peek(), currency.Peek(), *keep
					// Prices of models that are gone stay, because old hours need them.
					next.Prices = slices.DeleteFunc(slices.Clone(p.Prices), func(v client.CardPrice) bool {
						return slices.ContainsFunc(lines, func(l line) bool { return l.model.ID == v.Model })
					})
					for _, l := range lines {
						running, ok1 := price(l.running.Peek())
						reserved, ok2 := price(l.reserved.Peek())
						if !ok1 || !ok2 {
							a.notify("Prices are numbers from 0 up, or empty.")
							return
						}
						if running == nil && reserved == nil {
							continue
						}
						v := client.CardPrice{Model: l.model.ID, Name: l.model.Name}
						if running != nil {
							v.Running = *running
						}
						if reserved != nil {
							v.Reserved = *reserved
						}
						next.Prices = append(next.Prices, v)
					}
					pricing.Set(false)
					a.change("The prices are saved", func(ctx context.Context, c *client.Client) error { return c.SetCardPrices(ctx, next) }, func() { again() })
				})
			})
		})
	})
}

// price reads an optional price. ok is false for anything but a number from 0
// up.
func price(text string) (v *float64, ok bool) {
	if text = strings.TrimSpace(text); text == "" {
		return nil, true
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(text, ",", "."), 64)
	if err != nil || !(n >= 0 && n <= 1e6) {
		return nil, false
	}
	return &n, true
}

func shownPrice(v *float64) string {
	if v == nil {
		return ""
	}
	return plainNumber(*v)
}
