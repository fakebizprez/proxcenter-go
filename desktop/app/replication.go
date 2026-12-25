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

// copiedGuest is a guest with its plan.
type copiedGuest struct {
	client.Copied
	plan client.ReplicationPlan
}

func (g copiedGuest) key() string { return g.plan.ID + "/" + itoa(g.VMID) }

var copyStates = map[string]string{"queued": "waits", "backup": "is backed up", "restore": "is restored", "done": "good", "failed": "failed", "interrupted": "interrupted"}

func (a *App) replication() {
	l := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.ReplicationPlan, error) {
		return c.Replication(ctx)
	})
	chosen, guest := ui.NewSignal(""), ui.NewSignal("")
	editing, removing, history := ui.NewSignal[*client.ReplicationPlan](nil), ui.NewSignal[*client.ReplicationPlan](nil), ui.NewSignal[*client.ReplicationPlan](nil)
	id := func(p client.ReplicationPlan) string { return p.ID }
	current := ui.NewMemoFunc(func() *client.ReplicationPlan { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	rows := ui.NewMemoFunc(func() (out []copiedGuest) {
		for _, p := range l.list.Get() {
			for _, g := range p.Guests {
				if chosen.Get() == "" || chosen.Get() == p.ID {
					out = append(out, copiedGuest{g, p})
				}
			}
		}
		return out
	}, nil)
	one := ui.NewMemoFunc(func() *copiedGuest { return pick(rows.Get(), copiedGuest.key, guest.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	with := func(f func(client.ReplicationPlan)) func() {
		return func() {
			if p := current.Peek(); p != nil {
				f(*p)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Replication").Style(title)
		ui.Text("Copies of guests on another cluster. They are off until a recovery plan starts them.").Style(muted, push, single)
		ui.Button("New plan").OnClick(func() {
			editing.Set(&client.ReplicationPlan{Enabled: true, First: 90000, Keep: 1, Limit: 120, Schedule: client.Timetable{Every: 60}})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change").Disabled(none).OnClick(with(func(p client.ReplicationPlan) { editing.Set(&p) }))
		ui.Button("Copy all now").Disabled(none).OnClick(with(func(p client.ReplicationPlan) {
			a.change("The copies of “"+p.Name+"” start", func(ctx context.Context, c *client.Client) error { return c.CopyNow(ctx, p.ID, 0) }, l.again)
		}))
		ui.Button("Earlier copies").Disabled(none).OnClick(with(func(p client.ReplicationPlan) { history.Set(&p) }))
		ui.Button("Delete").Disabled(none).OnClick(with(func(p client.ReplicationPlan) { removing.Set(&p) }))
	})
	l.shows("Nothing is replicated yet.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Plan", MinWidth: 140}, {Title: "From", Width: 110}, {Title: "To", Width: 170}, {Title: "When", Width: 150}, {Title: "Next", Width: 130}, {Title: "Copies", MinWidth: 130}}, func(p client.ReplicationPlan, col int) {
		next := dated(p.Next)
		if !p.Enabled {
			next = "off"
		}
		ui.Text([...]string{p.Name, p.SourceName, p.Node + " (" + p.TargetName + ")", inWords(p.Schedule), next, howGood(p)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(p client.ReplicationPlan) string { return p.Name }).Label("Plans").Style(s.Height(220))
	ui.For(func() (out []string) {
		if p := current.Get(); p != nil {
			return p.Left
		}
		return nil
	}, func(v string) string { return v }, func(v string) {
		ui.Text("Not deleted yet: "+v).Style(warning, s.Padding(2, 12))
	})

	ui.Row().Style(bar).Children(func() {
		ui.Text("Guests").Style(s.FontWeight(s.Bold), push)
		ui.Button("Copy it now").Disabled(func() bool { g := one.Get(); return g == nil || g.State != client.Copying }).OnClick(func() {
			if g := one.Peek(); g != nil {
				v := *g
				a.change("The copy of “"+v.Name+"” starts", func(ctx context.Context, c *client.Client) error { return c.CopyNow(ctx, v.plan.ID, v.VMID) }, l.again)
			}
		})
		ui.Button("Copy it again from here").Disabled(func() bool { g := one.Get(); return g == nil || g.State != client.Moved }).OnClick(func() {
			if g := one.Peek(); g != nil {
				v := *g
				a.change("“"+v.Name+"” is copied again. The machine that took over stays", func(ctx context.Context, c *client.Client) error { return c.CopyAgain(ctx, v.plan.ID, v.VMID) }, l.again)
			}
		})
	})
	ui.Table(rows, copiedGuest.key, []ui.TableColumn{{Title: "Guest", MinWidth: 140}, {Title: "Plan", MinWidth: 100}, {Title: "Copy", Width: 130}, {Title: "Last good copy", Width: 130}, {Title: "Allowed", Width: 90}, {Title: "Last try", Width: 110}, {Title: "Why", MinWidth: 170}}, func(g copiedGuest, col int) {
		copy, at, last, why := "none", "never", "–", ""
		late := g.State == client.Copying
		if g.Copy != nil {
			copy, at, late = itoa(g.Copy.Machine)+" on "+g.Copy.Node, ago(&g.Copy.Taken), g.Copy.Late && late
		}
		if g.Last != nil {
			last, why = cmp.Or(copyStates[g.Last.Status], g.Last.Status), reason(g.Last.Error)
		}
		switch g.State {
		case client.Moved:
			last, why = "took over", "Its copy runs in its place now."
		case client.Leaving:
			last, why = "is deleted", ""
		}
		text := ui.Text([...]string{labelled(g.VMID, g.Name), g.plan.Name, copy, at, since(float64(g.plan.Limit) * 60), last, why}[col]).Style(single)
		if col == 3 && late || col == 5 && g.Last != nil && (g.Last.Status == "failed" || g.Last.Status == "interrupted") && g.State == client.Copying {
			text.Style(warning, s.FontWeight(s.Bold))
		}
	}).Select(guest).RowLabel(func(g copiedGuest) string { return g.Name }).Label("Guests that are copied").Style(s.Grow(1))
	ui.Show(func() bool { return one.Get() != nil }, func() {
		ui.Text(func() string {
			g := one.Get()
			if g == nil {
				return ""
			}
			var out []string
			if g.Last != nil && g.Last.Error != nil {
				out = append(out, *g.Last.Error)
			}
			if g.Copy != nil {
				out = append(out, g.Copy.Missing...)
			}
			return strings.Join(out, "\n")
		}).Style(muted, s.Padding(8, 12))
	})
	a.replicating(editing, l.again)
	a.unreplicating(removing, l.again)
	a.copyHistory(history)
}

// howGood sums up the copies of a plan.
func howGood(p client.ReplicationPlan) string {
	good, all := 0, 0
	for _, g := range p.Guests {
		if g.State != client.Copying {
			continue
		}
		if all++; g.Copy != nil && !g.Copy.Late {
			good++
		}
	}
	switch {
	case p.Leaving:
		return "are deleted"
	case all == 0:
		return "none is copied now"
	case good == all:
		return "all new enough"
	}
	return itoa(all-good) + " of " + itoa(all) + " too old"
}

// replicating is the dialog that makes or changes a plan.
func (a *App) replicating(opened *ui.Signal[*client.ReplicationPlan], done func()) {
	ui.DialogFor(opened, func(p *client.ReplicationPlan, panel ui.Element) {
		fresh := p.ID == ""
		heading := "Change the plan"
		if fresh {
			heading = "New replication plan"
		}
		panel.Label(heading).Style(s.Width(640), s.MaxWidth(640))
		ui.Text(heading).Style(title)
		clusters := ui.Untrack(a.clusterNames)
		if fresh && len(clusters) < 2 {
			ui.Text("Replication needs two clusters. Connect the second one first.").Style(warning)
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(nil) }) })
			return
		}
		from, to := p.Source, p.Target
		if fresh {
			from, to = clusters[0].ID, clusters[1].ID
		}
		source, target, name, node := ui.NewSignal(from), ui.NewSignal(to), ui.NewSignal(p.Name), ui.NewSignal(p.Node)
		saves, disks, fetch := ui.NewSignal(p.SourceStorage), ui.NewSignal(p.Storage), ui.NewSignal(p.FetchStorage)
		limit, keep, begin, on, drop := ui.NewSignal(itoa(p.Limit)), ui.NewSignal(itoa(p.Keep)), ui.NewSignal(itoa(p.First)), ui.NewSignal(p.Enabled), ui.NewSignal(false)
		guests := ui.NewSignalFunc([]string{}, slices.Equal[[]string])
		var had []string
		for _, g := range p.Guests {
			if g.State != client.Leaving {
				had = append(had, labelled(g.VMID, g.Name))
			}
		}
		guests.Set(had)
		often := newRhythm(p.Schedule)
		gone := func() bool {
			now := numbersOf(guests.Get())
			return slices.ContainsFunc(numbersOf(had), func(n int) bool { return !slices.Contains(now, n) })
		}
		stores := a.stores()

		plan := func() (out client.ReplicationPlan, problem string) {
			out = client.ReplicationPlan{ID: p.ID, Name: strings.TrimSpace(name.Get()), Source: source.Get(), SourceStorage: saves.Get(), Target: target.Get(), Node: node.Get(), Storage: disks.Get(), FetchStorage: fetch.Get(), Enabled: on.Get()}
			if out.Schedule, problem = often.schedule(); problem != "" {
				return out, problem
			}
			for _, n := range []struct {
				text *ui.Signal[string]
				to   *int
			}{{limit, &out.Limit}, {keep, &out.Keep}, {begin, &out.First}} {
				v, err := strconv.Atoi(strings.TrimSpace(n.text.Get()))
				if err != nil || v < 1 {
					return out, "The age, the number of backups and the first number must be whole numbers."
				}
				*n.to = v
			}
			switch {
			case out.Name == "":
				return out, "Give the plan a name."
			case out.Source == out.Target:
				return out, "Choose two different clusters."
			case out.SourceStorage == "" || out.FetchStorage == "" || out.Storage == "" || out.Node == "":
				return out, "Choose the node and the three storages."
			}
			return out, ""
		}

		scrolled(func() {
			ui.Field("Name", func() { ui.TextInput(name).Focus() })
			beside(func() {
				ui.Field("From cluster", func() {
					ui.SelectNamed(source, idsOf(clusters, from), nameIn(clusters, p.Source, p.SourceName)).Disabled(!fresh).Style(wide)
				})
			}, func() {
				ui.Field("To cluster", func() {
					ui.SelectNamed(target, idsOf(clusters, to), nameIn(clusters, p.Target, p.TargetName)).Disabled(!fresh).Style(wide)
				})
			})
			ui.DynamicOn(source.Get, func(cluster string) {
				options := func() []string {
					out := ui.Untrack(func() []string { return a.guestLabels(cluster) })
					for _, h := range had { // one that is gone, or has another name now
						if at := slices.IndexFunc(out, func(l string) bool { return number(l) == number(h) }); at < 0 {
							out = append(out, h)
						} else {
							out[at] = h
						}
					}
					return out
				}()
				ui.Field("Guests", func() { ui.MultiSelect(guests, options).Placeholder("Choose").Style(wide, s.MaxWidth(600)) })
			})
			ui.Show(gone, func() { ui.Checkbox(drop, "Delete the copies of the guests I took out") })
			beside(
				picks("Storage for the backups", "Both clusters must reach the same place.", saves, func() []string { return holding(stores.list.Get(), source.Get(), "", "backup") }),
				picks("The same storage on the target", "It may have another name there.", fetch, func() []string { return holding(stores.list.Get(), target.Get(), node.Get(), "backup") }),
			)
			beside(
				picks("Node on the target", "", node, func() []string { return a.nodesIn(target.Get()) }),
				picks("Storage for the disks", "", disks, func() []string {
					return holding(stores.list.Get(), target.Get(), node.Get(), client.Disks, client.Roots)
				}),
			)
			ui.Show(func() bool { return stores.problem.Get() != "" }, func() { ui.Text(stores.problem).Style(warning) })
			often.fields()
			beside(
				func() {
					ui.Field("Oldest good copy, in minutes", func() { ui.TextInput(limit) }).Description("An alert opens when a copy is older.")
				},
				func() {
					ui.Field("Backups that stay", func() { ui.TextInput(keep) }).Description("For each guest.")
				},
				func() {
					ui.Field("First number of the copies", func() { ui.TextInput(begin) }).Description("They get free ones from there.")
				},
			)
			ui.Checkbox(on, "The plan is on")
			ui.Text("Each copy is a whole backup and a whole restore. The storage of the disks holds two copies of a guest for a moment.").Style(muted)
		})
		ui.Text(func() string { _, problem := plan(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := plan(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.ReplicationPlan { out, _ := plan(); return out })
				vmids, away := numbersOf(guests.Peek()), drop.Peek()
				opened.Set(nil)
				a.change("The plan “"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveReplication(ctx, out, vmids, away) }, done)
			})
		})
	})
}

// idsOf lists the ids of a choice, with one that may be hidden from this user.
func idsOf(all []client.Named, also string) (ids []string) {
	for _, n := range all {
		ids = append(ids, n.ID)
	}
	if also != "" && !slices.Contains(ids, also) {
		ids = append(ids, also)
	}
	return ids
}

func nameIn(all []client.Named, also, called string) func(string) string {
	return func(id string) string {
		if n := pick(all, func(n client.Named) string { return n.ID }, id); n != nil {
			return n.Name
		}
		if id == also {
			return called
		}
		return id
	}
}

// unreplicating is the dialog that deletes a plan.
func (a *App) unreplicating(opened *ui.Signal[*client.ReplicationPlan], done func()) {
	ui.DialogFor(opened, func(p *client.ReplicationPlan, panel ui.Element) {
		panel.Label("Delete the plan").Style(s.Width(460))
		typed, copies := ui.NewSignal(""), ui.NewSignal(false)
		ui.Text("Delete the plan “" + p.Name + "”?").Style(title)
		ui.Text("Its guests are not copied any more. Without the box below, the copies and their backups stay, and nobody looks after them.")
		ui.Checkbox(copies, "Delete the copies and their backups too")
		ui.Show(copies.Get, func() {
			ui.Text("The machines on " + p.TargetName + " that carry the mark of this plan are deleted with their disks. This cannot be undone. The guests on " + p.SourceName + " and machines that took over stay.").Style(warning)
		})
		ui.Field("Type its name to go on", func() { ui.TextInput(typed).Focus() }).Description(p.Name)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.Button("Delete it").Disabled(func() bool { return typed.Get() != p.Name }).OnClick(func() {
				too, id := copies.Peek(), p.ID
				opened.Set(nil)
				a.change("The plan “"+p.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteReplication(ctx, id, too) }, done)
			})
		})
	})
}

func (a *App) copyHistory(opened *ui.Signal[*client.ReplicationPlan]) {
	ui.DialogFor(opened, func(p *client.ReplicationPlan, panel ui.Element) {
		panel.Label("Earlier copies").Style(s.Width(760), s.MaxWidth(760))
		names := map[int]string{}
		for _, g := range p.Guests {
			names[g.VMID] = g.Name
		}
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.CopyRun, error) { return c.CopyRuns(ctx, p.ID) })
		ui.Text("Earlier copies of “" + p.Name + "”").Style(title)
		l.shows("There are none.")
		ui.Table(l.list, func(r client.CopyRun) string { return r.ID }, []ui.TableColumn{{Title: "Guest", Width: 140}, {Title: "Asked for", Width: 130}, {Title: "Took", Width: 80}, {Title: "Size", Width: 80, Align: s.End}, {Title: "Result", Width: 95}, {Title: "Why", MinWidth: 160}}, func(r client.CopyRun, col int) {
			took, big := "–", "–"
			if r.Started != nil && r.Finished != nil {
				took = r.Finished.Sub(*r.Started).Round(time.Second).String()
			}
			if r.Size != nil {
				big = size(float64(*r.Size))
			}
			ui.Text([...]string{labelled(r.VMID, names[r.VMID]), dated(&r.Created), took, big, cmp.Or(copyStates[r.Status], r.Status), reason(r.Error)}[col]).Style(single)
		}).Label("Earlier copies").Style(s.Height(420))
		ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(nil) }) })
	})
}
