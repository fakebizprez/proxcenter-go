package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	timeKeys    = []string{"24h", "7d", "30d", "1y"}
	timeNames   = []string{"Day", "Week", "Month", "Year"}
	timeLengths = []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour, 365 * 24 * time.Hour}
)

// levels is the page about availability.
func (a *App) levels() {
	a.guarded("Service levels", false, []string{"connection.view"}, func(h client.Held) {
		tab, period := ui.NewSignal(0), ui.NewSignal(2)
		ui.Row().Style(bar).Children(func() {
			ui.Text("Service levels").Style(title, push)
			ui.Segmented(period, timeNames...).Label("Period").Style(s.Width(280))
		})
		names := []string{"Clusters and nodes", "Policies", "Planned work"}
		panels := []func(){func() { a.uptimes(period) }, func() { a.levelPolicies(h, period) }, func() { a.plannedWork(h) }}
		if t := ui.Untrack(a.user.Get).Tenant; h.Has("admin.settings") && (t == "" || t == client.Provider) {
			names, panels = append(names, "Settings"), append(panels, a.levelSettings)
		}
		ui.Tabs(tab, names...).Style(s.Padding(0, 12))
		ui.TabPanels(tab, panels...).Style(s.Grow(1), s.Align(s.Stretch))
	})
}

// upShare writes a share of time in percent, with as many digits as matter near
// 100.
func upShare(p *float64) string {
	switch {
	case p == nil:
		return "–"
	case *p >= 99.9995:
		return "100 %"
	case *p >= 99:
		return fmt.Sprintf("%.3f %%", min(*p, 99.999))
	}
	return fmt.Sprintf("%.1f %%", *p)
}

// long writes a number of seconds.
func long(seconds int64) string {
	sign := ""
	if seconds < 0 {
		sign, seconds = "-", -seconds
	}
	switch minutes := (seconds + 30) / 60; {
	case seconds == 0:
		return "none"
	case minutes < 1:
		return sign + "under 1 min"
	case minutes < 60:
		return fmt.Sprintf("%s%d min", sign, minutes)
	case minutes < 48*60:
		return fmt.Sprintf("%s%d h %d min", sign, minutes/60, minutes%60)
	default:
		return fmt.Sprintf("%s%d days %d h", sign, minutes/60/24, minutes/60%24)
	}
}

// strip draws when something was up. from is where it begins.
func strip(m client.Measured, length time.Duration) {
	ui.Box().Style(s.Height(16), wide).Label(m.Name + ": " + upShare(m.Availability)).Draw(func(p *ui.Painter, r ui.Rect) {
		t := p.Theme()
		start := time.Now().Add(-length)
		at := func(when time.Time) float32 {
			return r.X + r.W*float32(max(0, min(1, float64(when.Sub(start))/float64(length))))
		}
		if m.Up+m.Down+m.Maintenance+m.Unmeasured == 0 {
			p.Fill(r, t.Border.Alpha(0.5), 2)
			return
		}
		p.Fill(r, t.Success.Alpha(0.75), 2)
		for _, one := range m.Spans {
			color := t.Border
			switch one.State {
			case "down":
				color = t.Danger
			case "maintenance":
				color = t.Accent.Alpha(0.5)
			}
			x := at(one.From)
			p.Fill(ui.Rect{X: x, Y: r.Y, W: max(at(one.To)-x, 1.5), H: r.H}, color, 0)
		}
	})
}

type uptimeRow struct {
	cluster string
	client.Measured
}

func (a *App) uptimes(period *ui.Signal[int]) {
	ui.DynamicOn(period.Get, func(which int) {
		l := load(a, time.Minute, func(ctx context.Context, c *client.Client) (out []uptimeRow, err error) {
			all, err := c.Uptimes(ctx, timeKeys[which])
			for _, v := range all {
				if v.Cluster != nil {
					one := *v.Cluster
					one.Name = v.Name
					out = append(out, uptimeRow{v.Name, one})
				}
				for _, n := range v.Nodes {
					out = append(out, uptimeRow{v.Name, n})
				}
			}
			return out, err
		})
		l.shows("No clusters.")
		ui.Table(l.list, func(r uptimeRow) string { return r.Cluster + " " + r.Kind + " " + r.ID }, []ui.TableColumn{{Title: "Name", MinWidth: 140}, {Title: "Now", Width: 100}, {Title: "Up", Width: 85, Align: s.End}, {Title: "Down", Width: 110, Align: s.End}, {Title: "Outages", Width: 75, Align: s.End}, {Title: "Measured", Width: 85, Align: s.End}, {Title: "Over the time", MinWidth: 240}}, func(r uptimeRow, col int) {
			if col == 6 {
				strip(r.Measured, timeLengths[which])
				return
			}
			name := r.Name
			if r.Kind == "node" {
				name = "    " + r.Name
			}
			text := ui.Text([...]string{name, r.Now, upShare(r.Availability), long(r.Down), itoa(r.Outages), upShare(r.Coverage)}[col]).Style(single)
			if r.Kind == "cluster" && col == 0 {
				text.Style(s.FontWeight(s.Bold))
			}
			if col == 1 && r.Now == "down" {
				text.Style(warning)
			}
		}).RowLabel(func(r uptimeRow) string { return r.Name }).Label("Availability").Style(s.Grow(1))
		legend()
	})
}

func legend() {
	ui.Text("Green is up, red is down, blue is planned work or maintenance, and grey was not measured. A cluster is down while it has no majority.").Style(muted, s.Padding(8, 12))
}

func (a *App) levelPolicies(h client.Held, period *ui.Signal[int]) {
	opened := ui.NewSignal("")
	var which client.Level
	ui.DynamicOn(func() string { return opened.Get() + "/" + itoa(period.Get()) }, func(string) {
		if ui.Untrack(opened.Get) != "" {
			a.levelGuests(which, ui.Untrack(period.Get), func() { opened.Set("") })
			return
		}
		a.levelList(h, ui.Untrack(period.Get), func(l client.Level) { which = l; opened.Set(l.ID) })
	})
}

func (a *App) levelList(h client.Held, period int, open func(client.Level)) {
	target := 99.9
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) (all []client.Level, err error) {
		all, target, err = c.Levels(ctx, timeKeys[period])
		return all, err
	})
	id := func(v client.Level) string { return v.ID }
	chosen, editing, gone := ui.NewSignal(""), ui.NewSignal[*client.Level](nil), losses()
	current := ui.NewMemoFunc(func() *client.Level { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none, may := func() bool { return current.Get() == nil }, h.Has("alerts.manage")
	ui.Row().Style(bar).Children(func() {
		ui.Text("What your guests should reach, and whether they do.").Style(muted, push, single)
		ui.Button("Its guests").Disabled(none).OnClick(func() { open(*current.Peek()) })
		if may {
			ui.Button("New policy").OnClick(func() { editing.Set(&client.Level{Target: target, Enabled: true}) })
			ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
			ui.Button("Delete").Disabled(none).OnClick(func() {
				v := *current.Peek()
				gone.Set(&loss{name: v.Name, what: "Delete “" + v.Name + "”?", label: "Delete it", lost: "The policy goes with its planned work. What was measured stays.", do: func() {
					a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteLevel(ctx, v.ID) }, l.again)
				}})
			})
		}
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No policies.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Policy", MinWidth: 150}, {Title: "Target", Width: 85, Align: s.End}, {Title: "Reached", Width: 85, Align: s.End}, {Title: "Down", Width: 110, Align: s.End}, {Title: "Still allowed", Width: 120, Align: s.End}, {Title: "Guests", Width: 70, Align: s.End}, {Title: "Below target", Width: 100, Align: s.End}, {Title: "Measured", Width: 85, Align: s.End}}, func(v client.Level, col int) {
		f := v.Figures
		name := v.Name
		if !v.Enabled {
			name += " (off)"
		}
		left := long(f.Budget.Left)
		if f.Budget.Left < 0 {
			left = "over by " + long(-f.Budget.Left)
		}
		text := ui.Text([...]string{name, strconv.FormatFloat(v.Target, 'f', -1, 64) + " %", upShare(f.Availability), long(f.Down), left, itoa(f.Guests), itoa(f.Below), upShare(f.Coverage)}[col]).Style(single)
		if (col == 2 || col == 4) && f.Budget.Left < 0 {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.Level) string { return v.Name }).Label("Policies").Style(s.Grow(1))
	a.levelForm(editing, l.again)
}

func (a *App) levelGuests(v client.Level, period int, back func()) {
	names := map[string]string{}
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) (all []client.Measured, err error) {
		all, names, err = c.LevelGuests(ctx, v.ID, timeKeys[period])
		return all, err
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(v.Name).Style(s.FontWeight(s.Bold))
		ui.Text("should be up "+strconv.FormatFloat(v.Target, 'f', -1, 64)+" % of the time").Style(muted, push)
	})
	l.shows("No guest is in this policy, or you may not see them.")
	ui.Table(l.list, func(m client.Measured) string { return m.Cluster + " " + m.ID }, []ui.TableColumn{{Title: "Guest", MinWidth: 160}, {Title: "Cluster", Width: 110}, {Title: "Now", Width: 80}, {Title: "Up", Width: 85, Align: s.End}, {Title: "Down", Width: 105, Align: s.End}, {Title: "Outages", Width: 70, Align: s.End}, {Title: "Over the time", MinWidth: 220}}, func(m client.Measured, col int) {
		if col == 6 {
			strip(m, timeLengths[period])
			return
		}
		now := m.Now
		if now == "gone" {
			now = "deleted"
		}
		text := ui.Text([...]string{cmp.Or(m.Name, "?") + " (" + m.ID + ")", names[m.Cluster], now, upShare(m.Availability), long(m.Down), itoa(m.Outages)}[col]).Style(single)
		if col == 3 && m.Availability != nil && *m.Availability < v.Target {
			text.Style(warning)
		}
	}).RowLabel(func(m client.Measured) string { return m.Name }).Label("Guests of the policy").Style(s.Grow(1))
	legend()
}

// typedList splits a list that somebody typed.
func typedList(text string) (out []string) {
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

func guestKey(cluster string, vmid int) string { return cluster + "/" + itoa(vmid) }

// allGuests lists the guests of every cluster for a choice, without templates.
func (a *App) allGuests() (out []client.Named) {
	if inv := a.inventory.Get(); inv != nil {
		for _, c := range inv.Clusters {
			for _, n := range c.Nodes {
				for _, g := range n.Guests {
					if !g.Template {
						out = append(out, client.Named{ID: guestKey(c.ID, g.VMID), Name: fmt.Sprintf("%s (%d) in %s", g.Name, g.VMID, c.Name)})
					}
				}
			}
		}
	}
	return out
}

func splitKey(key string) client.PolicyGuest {
	cluster, id, _ := strings.Cut(key, "/")
	n, _ := strconv.Atoi(id)
	return client.PolicyGuest{Cluster: cluster, VMID: n}
}

func (a *App) levelForm(opened *ui.Signal[*client.Level], done func()) {
	ui.DialogFor(opened, func(v *client.Level, panel ui.Element) {
		panel.Label("Policy").Style(s.Width(520))
		heading := "Change “" + v.Name + "”"
		if v.ID == "" {
			heading = "New policy"
		}
		name, target, tags, pools, on := ui.NewSignal(v.Name), ui.NewSignal(strconv.FormatFloat(v.Target, 'f', -1, 64)), ui.NewSignal(strings.Join(v.Tags, ", ")), ui.NewSignal(strings.Join(v.Pools, ", ")), ui.NewSignal(v.Enabled)
		var keys []string
		for _, g := range v.Guests {
			keys = append(keys, guestKey(g.Cluster, g.VMID))
		}
		guests, more := ui.NewSignalFunc(keys, nil), ui.NewSignal("")
		wanted := func() (out client.Level, problem string) {
			out = *v
			aim, err := strconv.ParseFloat(strings.TrimSpace(strings.ReplaceAll(target.Get(), ",", ".")), 64)
			out.Name, out.Target, out.Tags, out.Pools, out.Enabled, out.Guests = strings.TrimSpace(name.Get()), aim, typedList(tags.Get()), typedList(pools.Get()), on.Get(), nil
			for _, key := range guests.Get() {
				out.Guests = append(out.Guests, splitKey(key))
			}
			switch {
			case out.Name == "":
				problem = "Give the policy a name."
			case err != nil || aim < 90 || aim > 99.999:
				problem = "The target is a share from 90 to 99.999 percent."
			case len(out.Guests)+len(out.Tags)+len(out.Pools) == 0:
				problem = "Choose guests, tags or pools."
			}
			return out, problem
		}
		ui.Text(heading).Style(title)
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
			ui.Field("Target in percent", func() { ui.TextInput(target) }).Description(func() string {
				if out, _ := wanted(); out.Target >= 90 && out.Target < 100 {
					return "Allows " + long(int64((100-out.Target)/100*30*24*3600)) + " down in 30 days."
				}
				return ""
			})
		})
		beside(entry("Guests with these tags", tags), entry("Guests in these pools", pools))
		choice("Add a guest", more, func() []client.Named {
			return slices.DeleteFunc(a.allGuests(), func(n client.Named) bool { return slices.Contains(guests.Get(), n.ID) })
		})()
		ui.Watch(more.Get, func(key, _ string) {
			if key != "" {
				guests.Set(append(slices.Clone(guests.Peek()), key))
				more.Set("")
			}
		})
		ui.ScrollView().Style(s.MaxHeight(180), wide).Children(func() {
			ui.For(guests, func(k string) string { return k }, func(key string) {
				label := key
				if n := pick(ui.Untrack(a.allGuests), func(n client.Named) string { return n.ID }, key); n != nil {
					label = n.Name
				}
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Text(label).Style(push, single)
					ui.Button("Take out").OnClick(func() {
						guests.Set(slices.DeleteFunc(slices.Clone(guests.Peek()), func(k string) bool { return k == key }))
					})
				})
			})
		})
		ui.Checkbox(on, "The policy is in use")
		ui.Text(func() string { _, problem := wanted(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := wanted(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.Level { out, _ := wanted(); return out })
				opened.Set(nil)
				a.change("“"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveLevel(ctx, out) }, done)
			})
		})
	})
}

func (a *App) plannedWork(h client.Held) {
	policies := ui.NewSignalFunc([]client.Named(nil), nil)
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Planned, error) {
		all, _, err := c.Levels(ctx, "24h")
		if err != nil {
			return nil, err
		}
		var names []client.Named
		for _, v := range all {
			names = append(names, client.Named{ID: v.ID, Name: v.Name})
		}
		a.post(func() { policies.Set(names) })
		return c.Planned(ctx)
	})
	id := func(p client.Planned) string { return p.ID }
	chosen, adding, q := ui.NewSignal(""), ui.NewSignal(false), questions()
	current := ui.NewMemoFunc(func() *client.Planned { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	named := func(all []client.Named, id string) string {
		if n := pick(all, func(n client.Named) string { return n.ID }, id); n != nil {
			return n.Name
		}
		return id
	}
	of := func(p client.Planned) string {
		switch p.Scope {
		case "policy":
			return "the policy “" + named(policies.Get(), p.Level) + "”"
		case "node":
			return p.Node + " and its guests, in " + named(a.clusters(), p.Cluster)
		case "guest":
			return named(a.allGuests(), guestKey(p.Cluster, p.VMID))
		}
		return "all of " + named(a.clusters(), p.Cluster)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Time in which something may be down without counting.").Style(muted, push, single)
		if h.Has("alerts.manage") {
			ui.Button("New planned work").OnClick(func() { adding.Set(true) })
			ui.Button("Delete").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
				p := *current.Peek()
				q.ask("Delete this planned work?", "The time counts again, also when it is over.", func() {
					a.change("The planned work is deleted", func(ctx context.Context, c *client.Client) error { return c.Unplan(ctx, p.ID) }, l.again)
				})
			})
		}
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No planned work.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "For", MinWidth: 230}, {Title: "From", Width: 140}, {Title: "To", Width: 140}, {Title: "Why", MinWidth: 180}, {Title: "By", MinWidth: 140}}, func(p client.Planned, col int) {
		if col == 0 {
			ui.Text(func() string { return of(p) }).Style(single)
			return
		}
		ui.Text([...]string{"", clock(p.Starts), clock(p.Ends), p.Reason, p.By}[col]).Style(single)
	}).Select(chosen).RowLabel(func(p client.Planned) string { return p.Reason }).Label("Planned work").Style(s.Grow(1))
	a.planning(adding, policies, l.again)
}

var scopes = []string{"connection", "node", "guest", "policy"}

func (a *App) planning(opened *ui.Signal[bool], policies *ui.Signal[[]client.Named], done func()) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Planned work").Style(s.Width(520))
		scope, cluster, node, guest, policy, why := ui.NewSignal(0), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		start := time.Now().Truncate(time.Minute)
		from, to := ui.NewSignal(start), ui.NewSignal(start.Add(2*time.Hour))
		if all := ui.Untrack(a.clusters); len(all) == 1 {
			cluster.Set(all[0].ID)
		}
		ui.Watch(cluster.Get, func(_, _ string) { node.Set("") })
		wanted := func() (p client.Planned, problem string) {
			p = client.Planned{Scope: scopes[scope.Get()], Cluster: cluster.Get(), Node: node.Get(), Level: policy.Get(), Starts: from.Get(), Ends: to.Get(), Reason: strings.TrimSpace(why.Get())}
			switch {
			case p.Scope == "guest" && guest.Get() == "", p.Scope == "policy" && p.Level == "", p.Scope == "node" && p.Node == "", p.Scope == "connection" && p.Cluster == "":
				problem = "Choose what the work is on."
			case !p.Ends.After(p.Starts):
				problem = "The end is after the start."
			case p.Ends.Sub(p.Starts) > 31*24*time.Hour:
				problem = "Planned work lasts 31 days at most."
			case p.Reason == "":
				problem = "Say why."
			}
			if p.Scope == "guest" {
				g := splitKey(guest.Get())
				p.Cluster, p.VMID = g.Cluster, g.VMID
			}
			return p, problem
		}
		ui.Text("New planned work").Style(title)
		ui.Segmented(scope, "A cluster", "A node", "A guest", "A policy").Label("Work on")
		ui.DynamicOn(scope.Get, func(which int) {
			switch scopes[which] {
			case "guest":
				choice("Guest", guest, a.allGuests)()
			case "policy":
				choice("Policy", policy, policies.Get)()
			case "node":
				beside(choice("Cluster", cluster, a.clusters), choice("Node", node, func() (out []client.Named) {
					if inv := a.inventory.Get(); inv != nil {
						for _, c := range inv.Clusters {
							for _, n := range c.Nodes {
								if c.ID == cluster.Get() {
									out = append(out, client.Named{ID: n.Name, Name: n.Name})
								}
							}
						}
					}
					return out
				}))
			default:
				choice("Cluster", cluster, a.clusters)()
			}
		})
		moment := func(label string, at *ui.Signal[time.Time]) {
			beside(func() { ui.Field(label, func() { ui.DateInput(at) }) }, func() { ui.Field(label+" at", func() { ui.TimeInput(at) }) })
		}
		moment("From", from)
		moment("To", to)
		entry("Why", why)()
		ui.Text(func() string { _, problem := wanted(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(false) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := wanted(); return problem != "" }).OnClick(func() {
				p := ui.Untrack(func() client.Planned { p, _ := wanted(); return p })
				opened.Set(false)
				a.change("The planned work is saved", func(ctx context.Context, c *client.Client) error { return c.Plan(ctx, p) }, done)
			})
		})
	})
}

func (a *App) levelSettings() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.LevelSettings, error) {
		v, err := c.LevelSettings(ctx)
		return []client.LevelSettings{v}, err
	})
	form(l, func(v client.LevelSettings) {
		days, target := ui.NewSignal(itoa(v.Days)), ui.NewSignal(strconv.FormatFloat(v.Target, 'f', -1, 64))
		ui.Field("Keep what was measured for days", func() { ui.TextInput(days) }).Description("From 30 days to five years, which is 1825. What is older is deleted.")
		ui.Field("Target of new policies in percent", func() { ui.TextInput(target) })
		wanted := func() (out client.LevelSettings, ok bool) {
			n, err1 := strconv.Atoi(strings.TrimSpace(days.Get()))
			aim, err2 := strconv.ParseFloat(strings.TrimSpace(target.Get()), 64)
			return client.LevelSettings{Days: n, Target: aim}, err1 == nil && err2 == nil && n >= 30 && n <= 1825 && aim >= 90 && aim <= 99.999
		}
		ui.PrimaryButton("Save").Disabled(func() bool { _, ok := wanted(); return !ok }).OnClick(func() {
			out := ui.Untrack(func() client.LevelSettings { out, _ := wanted(); return out })
			a.change("The settings are saved", func(ctx context.Context, c *client.Client) error { return c.SetLevelSettings(ctx, out) }, l.again)
		})
	})
}
