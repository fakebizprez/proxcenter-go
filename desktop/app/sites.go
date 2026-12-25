package app

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// sites is the page of the places where nodes stand, with the numbers that the
// use of energy, its price and its CO2 are worked out from.
func (a *App) sites() {
	a.guarded("Sites", true, []string{"admin.settings"}, func(client.Held) {
		editing := ui.NewSignal[*client.Site](nil)
		ui.DynamicOn(editing.Get, func(v *client.Site) {
			if v != nil {
				a.site(*v, func() { editing.Set(nil) })
				return
			}
			a.siteList(editing.Set)
		})
	})
}

func (a *App) siteList(edit func(*client.Site)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Site, error) { return c.Sites(ctx) })
	id := func(v client.Site) string { return v.ID }
	chosen, placing, q := ui.NewSignal(""), ui.NewSignal[*client.Site](nil), questions()
	current := ui.NewMemoFunc(func() *client.Site { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Sites").Style(title)
		ui.Text("Where your nodes stand, and what energy costs there.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a site").OnClick(func() {
			next := client.Site{Currency: "EUR", Grid: "europe_avg", CO2: 0.276, PUE: 1.4, Price: 0.18, PerCore: 10, PerGB: 0.375, PerNode: 50}
			if all := l.list.Peek(); len(all) > 0 {
				next.Currency = all[0].Currency
			}
			edit(&next)
		})
		ui.Button("Change").Disabled(none).OnClick(func() { edit(current.Peek()) })
		ui.Button("What stands there").Disabled(none).OnClick(func() { placing.Set(current.Peek()) })
		ui.Button("Delete").Disabled(func() bool { v := current.Get(); return v == nil || v.Clusters+v.Nodes > 0 || v.Usual }).OnClick(func() {
			v := *current.Peek()
			q.ask("Delete the site “"+v.Name+"”?", "Its numbers are gone. Nothing stands there.", func() {
				a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteSite(ctx, v) }, l.again)
			})
		})
	})
	l.shows("No sites.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Site", MinWidth: 140}, {Title: "Place", MinWidth: 140}, {Title: "What stands there", MinWidth: 190}, {Title: "Price of a kWh", Width: 120, Align: s.End}, {Title: "CO₂ of a kWh", Width: 110, Align: s.End}, {Title: "PUE", Width: 60, Align: s.End}}, func(v client.Site, col int) {
		var there []string
		if v.Clusters > 0 {
			there = append(there, plural(v.Clusters, "cluster"))
		}
		if v.Nodes > 0 {
			there = append(there, plural(v.Nodes, "node"))
		}
		if v.Usual {
			there = append(there, "all that has no other site")
		}
		ui.Text([...]string{v.Name, strings.Trim(v.Place+", "+v.Country, ", "), cmp.Or(strings.Join(there, ", "), "nothing"), plainNumber(v.Price) + " " + v.Currency, plainNumber(v.CO2) + " kg", plainNumber(v.PUE)}[col]).Style(single)
	}).Select(chosen).OnActivate(func(v client.Site) { edit(&v) }).RowLabel(func(v client.Site) string { return v.Name }).Label("Sites").Style(s.Grow(1))
	ui.DialogFor(placing, func(v *client.Site, panel ui.Element) { a.standing(*v, panel, func() { placing.Set(nil) }, l.again) })
}

// plural is a count with its word.
func plural(n int, word string) string {
	if n != 1 {
		word += "s"
	}
	return itoa(n) + " " + word
}

func (a *App) site(v client.Site, back func()) {
	name, place, country, comment, currency, grid, usual := ui.NewSignal(v.Name), ui.NewSignal(v.Place), ui.NewSignal(v.Country), ui.NewSignal(v.Comment), ui.NewSignal(v.Currency), ui.NewSignal(cmp.Or(v.Grid, "custom")), ui.NewSignal(v.Usual)
	price, co2, pue, core, gb, node := ui.NewSignal(plainNumber(v.Price)), ui.NewSignal(plainNumber(v.CO2)), ui.NewSignal(plainNumber(v.PUE)), ui.NewSignal(plainNumber(v.PerCore)), ui.NewSignal(plainNumber(v.PerGB)), ui.NewSignal(plainNumber(v.PerNode))
	ui.Watch(grid.Get, func(now, _ string) {
		if g := pick(client.Grids, func(g client.Grid) string { return g.ID }, now); g != nil {
			co2.Set(plainNumber(g.CO2))
		}
	})
	what := "Change “" + v.Name + "”"
	if v.ID == "" {
		what = "Add a site"
	}
	sheet(what, back, func() {
		next := v
		next.Name, next.Place, next.Country, next.Comment = strings.TrimSpace(name.Peek()), strings.TrimSpace(place.Peek()), strings.TrimSpace(country.Peek()), strings.TrimSpace(comment.Peek())
		next.Currency, next.Usual, next.Grid = currency.Peek(), usual.Peek(), "custom"
		if next.Name == "" {
			a.notify("Give the site a name.")
			return
		}
		for _, f := range []struct {
			from  *ui.Signal[string]
			to    *float64
			least float64
			what  string
		}{{price, &next.Price, 0, "The price"}, {co2, &next.CO2, 0, "The CO₂"}, {pue, &next.PUE, 1, "The PUE"}, {core, &next.PerCore, 0, "The power of a core"}, {gb, &next.PerGB, 0, "The power of a GB"}, {node, &next.PerNode, 0, "The power of a node"}} {
			n, err := strconv.ParseFloat(strings.TrimSpace(f.from.Peek()), 64)
			if err != nil || n < f.least {
				a.notify(f.what + " must be a number from " + plainNumber(f.least) + " up.")
				return
			}
			*f.to = n
		}
		if g := pick(client.Grids, func(g client.Grid) string { return g.ID }, grid.Peek()); g != nil && g.CO2 == next.CO2 {
			next.Grid = g.ID
		}
		a.change("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveSite(ctx, next) }, back)
	}, func() {
		entry("Name", name)()
		beside(entry("Place", place), entry("Country", country))
		heading("Energy")
		beside(entry("Price of a kWh", price), choice("Currency", currency, func() []client.Named { return strung(client.Currencies) }))
		beside(choice("Power from", grid, func() (out []client.Named) {
			for _, g := range client.Grids {
				out = append(out, client.Named{ID: g.ID, Name: g.Name})
			}
			return append(out, client.Named{ID: "custom", Name: "Your own number"})
		}), entry("Kilograms of CO₂ for a kWh", co2))
		ui.Field("PUE", func() { ui.TextInput(pue) }).Description("All the power of the site divided by that of its servers. 1.4 is usual, 1.1 is very good.")
		heading("What the servers take, in watts")
		beside(entry("A busy core", core), entry("A GB of memory", gb), entry("A node besides", node))
		ui.Text("Proxmox does not measure power, so the numbers for guests are worked out from these.").Style(muted)
		entry("Comment", comment)()
		if v.Usual {
			ui.Text("This is the usual site. It counts for every node that has no other. To change that, make another one the usual.").Style(muted)
		} else {
			ui.Checkbox(usual, "The usual site, for every node that has no other")
		}
	})
}

func (a *App) standing(v client.Site, panel ui.Element, shut, done func()) {
	panel.Label("What stands there").Style(s.Width(420))
	ui.Text("What stands at “" + v.Name + "”").Style(title)
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.AtSite, error) {
		all, err := c.StandsAt(ctx, v)
		return []client.AtSite{all}, err
	})
	settled(l, func(there client.AtSite) {
		var nodes []string
		for _, n := range there.Nodes {
			nodes = append(nodes, n.Cluster+"|"+n.Node)
		}
		whole, some := ui.NewSignalFunc(there.Clusters, slices.Equal[[]string]), ui.NewSignalFunc(nodes, slices.Equal[[]string])
		ui.Text("A cluster stands there with all its nodes, unless you choose single nodes.").Style(muted)
		ui.ScrollView().Style(s.Height(260), wide).Children(func() {
			inv := a.inventory.Peek()
			if inv == nil {
				return
			}
			for _, k := range inv.Clusters {
				ticked(whole, k.ID, k.Name)
				ui.Show(func() bool { return !slices.Contains(whole.Get(), k.ID) }, func() {
					ui.Column().Style(s.Padding(0, 0, 0, 24)).Children(func() {
						for _, n := range k.Nodes {
							ticked(some, k.ID+"|"+n.Name, n.Name)
						}
					})
				})
			}
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(shut)
			ui.PrimaryButton("Save").OnClick(func() {
				next := client.AtSite{Clusters: whole.Peek()}
				for _, k := range some.Peek() {
					if cluster, node, _ := strings.Cut(k, "|"); !slices.Contains(next.Clusters, cluster) {
						next.Nodes = append(next.Nodes, client.SiteNode{Cluster: cluster, Node: node})
					}
				}
				a.change("Saved what stands at “"+v.Name+"”", func(ctx context.Context, c *client.Client) error { return c.PutAt(ctx, v, next) }, func() { shut(); done() })
			})
		})
	})
}

// measuring is the dialog for how the use of virtual datacenters is measured.
func (a *App) measuring(open *ui.Signal[bool]) {
	type state struct {
		client.Measuring
		client.Measured
	}
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Measuring").Style(s.Width(440))
		ui.Text("Measuring the use").Style(title)
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
			m, d, err := c.Measuring(ctx)
			return []state{{m, d}}, err
		})
		settled(l, func(v state) {
			on, minutes, days := ui.NewSignal(v.On), ui.NewSignal(itoa(v.Minutes)), ui.NewSignal(itoa(v.Days))
			said := "Nothing is measured yet."
			if v.Last != nil {
				said = plural(v.Count, "measurement") + ", the last on " + clock(*v.Last) + "."
			}
			if v.On && !v.Active {
				said += " No server measures at this moment."
			}
			ui.Text(said).Style(muted)
			ui.Checkbox(on, "Measure what virtual datacenters use")
			beside(entry("Every so many minutes", minutes), entry("Keep the numbers for days", days))
			ui.Text("Costs come from these numbers. Older ones are deleted for good.").Style(muted)
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Save").OnClick(func() {
					every, ok1 := whole(minutes.Peek())
					keep, ok2 := whole(days.Peek())
					if !ok1 || !ok2 || every == nil || keep == nil || *every < 1 || *every > 1440 || *keep < 1 || *keep > 3650 {
						a.notify("Measure every 1 to 1440 minutes, and keep the numbers for 1 to 3650 days.")
						return
					}
					next := client.Measuring{On: on.Peek(), Minutes: *every, Days: *keep}
					a.change("Saved how the use is measured", func(ctx context.Context, c *client.Client) error { return c.SetMeasuring(ctx, next) }, func() { open.Set(false) })
				})
			})
		})
	})
}

// pastVDCs lists the deleted datacenters whose use is still known.
func (a *App) pastVDCs(open func(client.VDC), back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Past, error) { return c.PastVDCs(ctx) })
	id := func(v client.Past) string { return v.ID }
	chosen := ui.NewSignal("")
	show := func(v client.Past) {
		open(client.VDC{ID: v.ID, Name: v.Name, Slug: "deleted", TenantName: v.TenantName})
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text("Deleted datacenters").Style(title)
		ui.Text("Their use stays known as long as the numbers are kept.").Style(muted, push)
		ui.Button("Show the use").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() {
			if v := pick(l.list.Peek(), id, chosen.Peek()); v != nil {
				show(*v)
			}
		})
	})
	l.shows("There are none.")
	day := func(t time.Time) string { return t.Local().Format("2006-01-02") }
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 160}, {Title: "Tenant", MinWidth: 160}, {Title: "Measured from", Width: 130}, {Title: "To", Width: 130}, {Title: "Measurements", Width: 110, Align: s.End}}, func(v client.Past, col int) {
		ui.Text([...]string{v.Name, v.TenantName, day(v.First), day(v.Last), itoa(v.Count)}[col]).Style(single)
	}).Select(chosen).OnActivate(show).RowLabel(func(v client.Past) string { return v.Name }).Label("Deleted datacenters").Style(s.Grow(1))
}
