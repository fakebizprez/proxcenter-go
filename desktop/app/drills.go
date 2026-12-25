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

var drillStates = map[string]string{"queued": "waits", "running": "runs now", "done": "proven", "failed": "failed", "interrupted": "interrupted", "stopped": "stopped"}

func (a *App) drills() {
	a.guarded("Restore drills", true, []string{"backup.view"}, func(client.Held) {
		tab := ui.NewSignal(0)
		ui.Row().Style(bar).Children(func() {
			ui.Text("Restore drills").Style(title)
			ui.Text("A backup is proven when a machine made from it has started. It has no network, and is deleted afterwards.").Style(muted, push, single)
		})
		ui.Tabs(tab, "Proven backups", "Drills", "Plans").Style(s.Padding(0, 12))
		ui.DynamicOn(tab.Get, func(at int) { []func(){a.provenGuests, a.drillList, a.drillPlans}[at]() })
	})
}

// provenGuests shows which guests have a proven backup.
func (a *App) provenGuests() {
	silent, search := ui.NewSignal(""), ui.NewSignal("")
	l := load(a, 15*time.Second, func(ctx context.Context, c *client.Client) ([]client.Proven, error) {
		all, away, err := c.Proofs(ctx)
		a.post(func() { silent.Set(strings.Join(away, ", ")) })
		return all, err
	})
	key := func(g client.Proven) string { return g.Cluster + "/" + itoa(g.VMID) }
	chosen, trying := ui.NewSignal(""), ui.NewSignal[*client.Proven](nil)
	shown := ui.NewMemoFunc(func() []client.Proven {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(g client.Proven) bool { return !has(search.Get(), itoa(g.VMID), g.Name, g.ClusterName) })
	}, nil)
	current := ui.NewMemoFunc(func() *client.Proven { return pick(shown.Get(), key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			n := 0
			for _, g := range l.list.Get() {
				if g.At != nil {
					n++
				}
			}
			return itoa(n) + " of " + itoa(len(l.list.Get())) + " guests have a proven backup"
		}).Style(muted, push)
		ui.SearchField(search).Label("Search guests").Style(s.Width(200))
		ui.PrimaryButton("Try its backup").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { trying.Set(current.Peek()) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return silent.Get() != "" }, func() {
		ui.Text(func() string { return "These clusters do not answer: " + silent.Get() }).Style(warning, s.Padding(4, 12))
	})
	l.shows("There are no guests.")
	ui.Table(shown, key, []ui.TableColumn{{Title: "Guest", MinWidth: 150}, {Title: "Cluster", Width: 110}, {Title: "Proven", Width: 110}, {Title: "Backup from", Width: 140}, {Title: "Last drill", Width: 100}, {Title: "Why", MinWidth: 220}}, func(g client.Proven, col int) {
		name, last, why := labelled(g.VMID, g.Name), "–", ""
		if g.Gone {
			name += " (deleted)"
		}
		if g.Last != nil {
			last, why = drillStates[g.Last.Status], reason(g.Last.Error)
		}
		text := ui.Text([...]string{name, g.ClusterName, ago(g.At), dated(g.Backup), last, why}[col]).Style(single)
		if col == 2 && g.At == nil {
			text.Style(muted)
		}
		if col == 4 && last == drillStates["failed"] {
			text.Style(warning, s.FontWeight(s.Bold))
		}
	}).Select(chosen).RowLabel(func(g client.Proven) string { return g.Name }).Label("Guests and their proven backups").Style(s.Grow(1))
	ui.DialogFor(trying, func(g *client.Proven, panel ui.Element) {
		panel.Label("Try a backup").Style(s.Width(520), s.MaxWidth(520))
		at := client.DrillPlace{Cluster: g.Cluster}
		if g.Last != nil {
			at = client.DrillPlace{Cluster: g.Cluster, Storage: g.Last.Storage, Node: g.Last.Node, Target: g.Last.Target}
		}
		where := a.drillPlace(at)
		ui.Text("Try the newest backup of “" + g.Name + "”").Style(title)
		where.fields(false)
		ui.Text("It is restored under a new number. The guest itself is not touched.").Style(muted)
		ui.Text(func() string { _, problem := where.place(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { trying.Set(nil) })
			ui.PrimaryButton("Try it").Disabled(func() bool { _, problem := where.place(); return problem != "" }).OnClick(func() {
				at := ui.Untrack(func() client.DrillPlace { at, _ := where.place(); return at })
				vmid, name := g.VMID, g.Name
				trying.Set(nil)
				a.change("The drill of “"+name+"” starts", func(ctx context.Context, c *client.Client) error { return c.StartDrill(ctx, at, vmid) }, l.again)
			})
		})
	})
}

// placing is the part of a form that says where a drill happens.
type placing struct {
	a                                             *App
	stores                                        *loaded[client.Storage]
	cluster, storage, node, target, first, settle *ui.Signal[string]
}

func (a *App) drillPlace(v client.DrillPlace) *placing {
	return &placing{a, a.stores(), ui.NewSignal(v.Cluster), ui.NewSignal(v.Storage), ui.NewSignal(v.Node), ui.NewSignal(v.Target), ui.NewSignal(itoa(cmp.Or(v.First, 95000))), ui.NewSignal(itoa(cmp.Or(v.Settle, 90)))}
}

// fields adds the fields. The cluster can only be chosen for a plan.
func (p *placing) fields(cluster bool) {
	if cluster {
		names := ui.Untrack(p.a.clusterNames)
		ui.Field("Cluster", func() { ui.SelectNamed(p.cluster, idsOf(names, p.cluster.Peek()), nameIn(names, "", "")).Style(wide) })
	}
	beside(
		picks("Node", "", p.node, func() []string { return p.a.nodesIn(p.cluster.Get()) }),
		picks("Storage with the backups", "", p.storage, func() []string { return holding(p.stores.list.Get(), p.cluster.Get(), p.node.Get(), "backup") }),
	)
	beside(
		picks("Storage for its disks", "", p.target, func() []string {
			return holding(p.stores.list.Get(), p.cluster.Get(), p.node.Get(), client.Disks, client.Roots)
		}),
		func() {
			ui.Field("Seconds it must run", func() { ui.TextInput(p.settle) }).Description("Less if its guest agent answers.")
		},
	)
	ui.Field("First number of the temporary machines", func() { ui.TextInput(p.first) })
	ui.Show(func() bool { return p.stores.problem.Get() != "" }, func() { ui.Text(p.stores.problem).Style(warning) })
}

func (p *placing) place() (v client.DrillPlace, problem string) {
	v = client.DrillPlace{Cluster: p.cluster.Get(), Storage: p.storage.Get(), Node: p.node.Get(), Target: p.target.Get()}
	settle, err1 := strconv.Atoi(strings.TrimSpace(p.settle.Get()))
	first, err2 := strconv.Atoi(strings.TrimSpace(p.first.Get()))
	v.Settle, v.First = settle, first
	switch {
	case v.Node == "" || v.Storage == "" || v.Target == "":
		return v, "Choose a node and two storages."
	case err1 != nil || settle < 10 || settle > 3600 || err2 != nil || first < 100:
		return v, "The seconds must be a whole number from 10 to 3600, and the first number one from 100 up."
	}
	return v, ""
}

func (a *App) drillList() {
	l := load(a, 5*time.Second, func(ctx context.Context, c *client.Client) ([]client.Drill, error) { return c.Drills(ctx) })
	id := func(d client.Drill) string { return d.ID }
	chosen, looking := ui.NewSignal(""), ui.NewSignal[*client.Drill](nil)
	current := ui.NewMemoFunc(func() *client.Drill { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	with := func(f func(client.Drill)) func() {
		return func() {
			if d := current.Peek(); d != nil {
				f(*d)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Box().Style(push)
		ui.Button("Show its screen").Disabled(func() bool { d := current.Get(); return d == nil || !d.Picture }).OnClick(with(func(d client.Drill) { looking.Set(&d) }))
		ui.Button("Stop it").Disabled(func() bool { d := current.Get(); return d == nil || d.Status != "queued" && d.Status != "running" }).OnClick(with(func(d client.Drill) {
			a.change("The drill is stopped, and its machine is deleted", func(ctx context.Context, c *client.Client) error { return c.StopDrill(ctx, d.ID) }, l.again)
		}))
		ui.Button("Delete what it left").Disabled(func() bool { d := current.Get(); return d == nil || d.Left == nil }).OnClick(with(func(d client.Drill) {
			a.change("The temporary machine is deleted", func(ctx context.Context, c *client.Client) error { return c.CleanDrill(ctx, d.ID) }, l.again)
		}))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No backup was tried yet.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Guest", MinWidth: 130}, {Title: "Asked for", Width: 140}, {Title: "Backup from", Width: 140}, {Title: "Node", Width: 80}, {Title: "Machine", Width: 75, Align: s.End}, {Title: "Result", Width: 90}, {Title: "Why", MinWidth: 220}}, func(d client.Drill, col int) {
		machine := "–"
		if d.Machine != nil {
			machine = itoa(*d.Machine)
		}
		text := ui.Text([...]string{labelled(d.VMID, d.Name), dated(&d.Created), dated(d.BackupAt), d.Node, machine, drillStates[d.Status], drillWords(d)}[col]).Style(single)
		if col == 5 && d.Status == "failed" || col == 6 && d.Left != nil {
			text.Style(warning)
		}
	}).Select(chosen).RowLabel(func(d client.Drill) string { return labelled(d.VMID, d.Name) }).Label("Drills").Style(s.Grow(1))
	ui.Show(func() bool { return current.Get() != nil }, func() {
		ui.Text(func() string {
			if d := current.Get(); d != nil {
				return strings.Join(append([]string{drillWords(*d)}, d.Missing...), "\n")
			}
			return ""
		}).Style(muted, s.Padding(8, 12))
	})
	ui.DialogFor(looking, func(d *client.Drill, panel ui.Element) {
		panel.Label("The screen of the drill").Style(s.Width(820), s.MaxWidth(820))
		ui.Text("The screen of “" + d.Name + "” in the drill").Style(title)
		shot := load(a, 0, func(ctx context.Context, c *client.Client) ([]ui.ImageSource, error) {
			raw, err := c.DrillPicture(ctx, d.ID)
			if err != nil {
				return nil, err
			}
			img, err := ui.DecodeImage(raw)
			return []ui.ImageSource{img}, err
		})
		settled(shot, func(img ui.ImageSource) {
			ui.Image(func() ui.ImageSource { return img }).Style(s.Width(780), s.Height(480)).Label("Screen of the machine")
		})
		ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { looking.Set(nil) }) })
	})
}

// drillWords says how a drill ended.
func drillWords(d client.Drill) string {
	out := []string{reason(d.Error), proofs[reason(d.Proof)], reason(d.Note)}
	if d.Left != nil {
		out = append(out, "Its machine is still there: "+*d.Left)
	}
	return strings.Join(slices.DeleteFunc(out, func(t string) bool { return t == "" }), " ")
}

func (a *App) drillPlans() {
	l := load(a, 30*time.Second, func(ctx context.Context, c *client.Client) ([]client.DrillPlan, error) { return c.DrillPlans(ctx) })
	id := func(p client.DrillPlan) string { return p.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.DrillPlan](nil), questions()
	current := ui.NewMemoFunc(func() *client.DrillPlan { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	with := func(f func(client.DrillPlan)) func() {
		return func() {
			if p := current.Peek(); p != nil {
				f(*p)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Box().Style(push)
		ui.Button("New plan").OnClick(func() {
			editing.Set(&client.DrillPlan{Enabled: true, AtOnce: 3, Schedule: client.Timetable{At: "03:30"}})
		})
		ui.Button("Change").Disabled(none).OnClick(with(func(p client.DrillPlan) { editing.Set(&p) }))
		ui.Button("Run now").Disabled(none).OnClick(with(func(p client.DrillPlan) {
			a.change("The drills of “"+p.Name+"” start", func(ctx context.Context, c *client.Client) error { return c.RunDrillPlan(ctx, p.ID) }, l.again)
		}))
		ui.Button("Delete").Disabled(none).OnClick(with(func(p client.DrillPlan) {
			q.ask("Delete the plan “"+p.Name+"”?", "Its drills do not start by themselves any more. The results so far stay.", func() {
				a.change("The plan is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteDrillPlan(ctx, p.ID) }, l.again)
			})
		}))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("There is no plan. With one, backups are tried by themselves.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Plan", MinWidth: 110}, {Title: "Cluster", Width: 90}, {Title: "Backups on", Width: 95}, {Title: "Guests", Width: 165}, {Title: "When", Width: 140}, {Title: "Next", Width: 140}, {Title: "Problem", MinWidth: 140}}, func(p client.DrillPlan, col int) {
		who, next := "all with a backup", dated(p.Next)
		if p.Guests != nil {
			who = itoa(len(p.Guests)) + " chosen"
		}
		if p.AtOnce > 0 {
			who += ", " + itoa(p.AtOnce) + " a time"
		}
		if !p.Enabled {
			next = "off"
		}
		text := ui.Text([...]string{p.Name, p.ClusterName, p.Storage, who, inWords(p.Schedule), next, reason(p.Problem)}[col]).Style(single)
		if col == 6 {
			text.Style(warning)
		}
	}).Select(chosen).RowLabel(func(p client.DrillPlan) string { return p.Name }).Label("Plans of drills").Style(s.Grow(1))
	a.drillPlanning(editing, l.again)
}

// drillPlanning is the dialog that makes or changes a plan.
func (a *App) drillPlanning(opened *ui.Signal[*client.DrillPlan], done func()) {
	ui.DialogFor(opened, func(p *client.DrillPlan, panel ui.Element) {
		heading := "Change the plan"
		if p.ID == "" {
			heading = "New plan of drills"
		}
		panel.Label(heading).Style(s.Width(560), s.MaxWidth(560))
		ui.Text(heading).Style(title)
		at := p.DrillPlace
		if names := ui.Untrack(a.clusterNames); at.Cluster == "" && len(names) > 0 {
			at.Cluster = names[0].ID
		}
		where, often := a.drillPlace(at), newRhythm(p.Schedule)
		name, some, few, on := ui.NewSignal(p.Name), ui.NewSignal(0), ui.NewSignal(itoa(p.AtOnce)), ui.NewSignal(p.Enabled)
		if p.Guests != nil {
			some.Set(1)
		}
		guests := ui.NewSignalFunc([]string{}, slices.Equal[[]string])
		labels := func(cluster string) []string {
			out := ui.Untrack(func() []string { return a.guestLabels(cluster) })
			for _, n := range p.Guests {
				if cluster == p.Cluster && !slices.ContainsFunc(out, func(l string) bool { return number(l) == n }) {
					out = append(out, itoa(n))
				}
			}
			return out
		}
		guests.Set(slices.DeleteFunc(labels(p.Cluster), func(l string) bool { return !slices.Contains(p.Guests, number(l)) }))
		plan := func() (out client.DrillPlan, problem string) {
			out = client.DrillPlan{ID: p.ID, Name: strings.TrimSpace(name.Get()), Enabled: on.Get()}
			if out.DrillPlace, problem = where.place(); problem != "" {
				return out, problem
			}
			if out.Schedule, problem = often.schedule(); problem != "" {
				return out, problem
			}
			n, ok := whole(few.Get())
			if !ok || n != nil && *n < 0 {
				return out, "How many guests each time must be a whole number."
			}
			if n != nil {
				out.AtOnce = *n
			}
			if some.Get() == 1 {
				if out.Guests = numbersOf(guests.Get()); len(out.Guests) == 0 {
					return out, "Choose guests, or all of them."
				}
			}
			if out.Name == "" {
				return out, "Give the plan a name."
			}
			return out, ""
		}
		scrolled(func() {
			ui.Field("Name", func() { ui.TextInput(name).Focus() })
			where.fields(true)
			ui.Segmented(some, "All guests with a backup", "Chosen guests").Label("Which guests")
			ui.DynamicOn(func() string { return itoa(some.Get()) + where.cluster.Get() }, func(string) {
				if some.Peek() == 1 {
					ui.Field("Guests", func() {
						ui.MultiSelect(guests, labels(where.cluster.Peek())).Placeholder("Choose").Style(wide, s.MaxWidth(520))
					})
				}
			})
			ui.Field("Guests each time", func() { ui.TextInput(few) }).Description("Those that were proven longest ago come first. 0 tries all of them.")
			often.fields()
			ui.Checkbox(on, "The plan is on")
		})
		ui.Text(func() string { _, problem := plan(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := plan(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.DrillPlan { out, _ := plan(); return out })
				opened.Set(nil)
				a.change("The plan “"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveDrillPlan(ctx, out) }, done)
			})
		})
	})
}
