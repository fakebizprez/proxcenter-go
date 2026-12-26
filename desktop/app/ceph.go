package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// cephs shows the Ceph of one cluster at a time.
func (a *App) cephs() { a.byCluster("Ceph", a.ceph) }

// byCluster is a page about one cluster at a time. The clusters may come after
// the page has opened.
func (a *App) byCluster(name string, view func(cluster string)) {
	ids := func() (out []string) {
		if inv := a.inventory.Get(); inv != nil {
			for _, c := range inv.Clusters {
				out = append(out, c.ID)
			}
		}
		return out
	}
	label := func(id string) string {
		name, same := a.clusterName(id), 0
		for _, c := range a.clusters() {
			if c.Name == name {
				same++
			}
		}
		if same > 1 {
			name += " (" + id + ")"
		}
		return name
	}
	chosen := ui.NewSignal(a.cluster)
	a.cluster = ""
	ui.WatchFunc(ids, func(now, _ []string) {
		if !slices.Contains(now, chosen.Peek()) {
			chosen.Set(first(now))
		}
	}, slices.Equal[[]string])
	ui.Row().Style(bar).Children(func() {
		ui.Text(name).Style(title, push)
		ui.SelectNamed(chosen, ids, label).Label("Cluster").Style(s.Width(240))
	})
	ui.DynamicOn(chosen.Get, func(id string) {
		if id != "" {
			view(id)
			return
		}
		ui.Text(func() string {
			if a.inventory.Get() == nil {
				return "Reading…"
			}
			return "There is no cluster."
		}).Style(muted, s.Padding(8, 12))
	})
}

// cephView is what the views of one Ceph share.
type cephView struct {
	*App
	cluster string
	state   *ui.Memo[*client.Ceph]
	again   func()
	task    *ui.Signal[taskRef]
	gone    *ui.Signal[*loss]
	ask     *question
}

func (a *App) ceph(cluster string) {
	l := load(a, 15*time.Second, func(ctx context.Context, c *client.Client) ([]client.Ceph, error) {
		v, err := c.Ceph(ctx, cluster)
		if v == nil {
			return nil, err
		}
		return []client.Ceph{*v}, nil
	})
	state := ui.NewMemoFunc(func() *client.Ceph {
		if v := l.list.Get(); len(v) > 0 {
			return &v[0]
		}
		return nil
	}, nil)
	v := &cephView{a, cluster, state, l.again, ui.NewSignal(taskRef{}), losses(), questions()}
	a.taskDialog(v.task)
	ui.Watch(v.task.Get, func(now, _ taskRef) {
		if now.id == "" { // it was closed
			l.again()
		}
	})
	l.shows("This cluster has no Ceph yet. Install its packages on at least three nodes, and then start it on one of them.")
	there := func() bool { return state.Get() != nil }
	ui.Show(func() bool { return !there() && !l.first.Get() && l.problem.Get() == "" }, func() { v.places(false) })
	ui.Show(there, func() {
		number := func(label string, value func(*client.Ceph) string) {
			ui.Column().Style(tile).Children(func() {
				ui.Text(func() string {
					if v := state.Get(); v != nil {
						return value(v)
					}
					return "–"
				}).Style(big).Label(label)
				ui.Text(label).Style(muted)
			})
		}
		ui.Row().Style(cards).Children(func() {
			number("Health", func(v *client.Ceph) string { return healthWord(v.Health.Status) })
			number("Used", func(v *client.Ceph) string {
				if v.Capacity.Total == 0 {
					return "–"
				}
				return fmt.Sprintf("%.0f %%", v.Capacity.Used/v.Capacity.Total*100)
			})
			number("Disks up", func(v *client.Ceph) string { return fmt.Sprintf("%d of %d", v.OSDs.Up, v.OSDs.All) })
			number("Monitors", func(v *client.Ceph) string { return fmt.Sprintf("%d of %d", v.Monitors.Quorum, v.Monitors.All) })
		})
		ui.Text(func() string {
			v := state.Get()
			switch {
			case v == nil:
				return ""
			case v.OSDs.All == 0:
				return "Next: add a disk on each node. Then make a pool."
			}
			return size(v.Capacity.Total-v.Capacity.Used) + " of " + size(v.Capacity.Total) + " free. Reading " + size(v.Work.Read) + "/s, writing " + size(v.Work.Written) + "/s."
		}).Style(muted, s.Padding(0, 12))
		tab := ui.NewSignal(0)
		ui.Tabs(tab, "Problems", "Disks", "Pools", "Services", "Filesystems", "Nodes", "Load").Style(s.Padding(0, 12))
		ui.TabPanels(tab, v.problems, v.osds, v.pools, v.services, v.files, func() { v.places(true) }, func() { v.cephLoad(cluster) }).Style(s.Grow(1), s.Align(s.Stretch))
	})
}

// run starts something that Proxmox does as a task, and shows how it goes.
func (v *cephView) run(label, node string, f func(context.Context, *client.Client) (task, node string, err error), taken ...func()) {
	c := v.client
	var task, at string
	v.work(func(ctx context.Context) (err error) { task, at, err = f(ctx, c); return err }, func(err error) {
		if err == nil { // a form stays open until the server took it
			for _, f := range taken {
				f()
			}
		}
		switch {
		case client.SignedOut(err):
			v.leave(sessionOver)
		case err != nil:
			v.notify(err.Error())
		case task == "":
			v.notify("It goes on, and takes a while: " + label)
			v.again()
		default:
			v.task.Set(taskRef{v.cluster, cmp.Or(at, node), task, label})
		}
	})
}

// judged draws what Ceph says about an action on a service. It goes on when
// Ceph agrees, or when the user insists, which only some actions allow.
func (v *cephView) judged(node, service, action string, insist bool) (view func(), blocked, forced func() bool) {
	var l *loaded[client.Opinion]
	sure := ui.NewSignal(false)
	view = func() {
		l = just(v.App, 0, func(ctx context.Context, c *client.Client) (client.Opinion, error) {
			return c.AskCeph(ctx, v.cluster, node, service, action)
		})
		l.failed()
		ui.Dynamic(func() {
			o := l.now()
			switch {
			case l.first.Get():
				ui.Text("Asking Ceph…").Style(muted)
				return
			case o.Fine():
				ui.Text(strings.TrimSpace("Ceph agrees. " + o.Text)).Style(muted)
				return
			case o.Safe != nil:
				ui.Text("Ceph says that this is not safe. " + o.Text).Style(warning)
			case l.problem.Get() == "":
				ui.Text(o.Text).Style(warning)
			}
			if insist {
				ui.Checkbox(sure, "Do it all the same")
			}
		})
	}
	return view, func() bool { return l == nil || l.first.Get() || !l.now().Fine() && !sure.Get() }, func() bool { return sure.Peek() }
}

func healthWord(status string) string {
	switch status {
	case "HEALTH_OK":
		return "Good"
	case "HEALTH_WARN":
		return "Warning"
	case "HEALTH_ERR":
		return "Error"
	}
	return "Unknown"
}

func (v *cephView) problems() {
	a, cluster, q := v.App, v.cluster, v.ask
	flags := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.CephFlags(ctx, cluster) })
	kept := func() bool { return slices.Contains(flags.list.Get(), "noout") }
	ui.Row().Style(bar).Children(func() {
		unread := func() bool { return flags.first.Get() || flags.problem.Get() != "" }
		ui.Text(func() string {
			if unread() {
				return flags.problem.Get()
			}
			if set := flags.list.Get(); len(set) > 0 {
				return "Flags set: " + strings.Join(set, ", ")
			}
			return "No flags are set."
		}).Style(muted, push)
		more := ui.NewSignal(false)
		ui.Button("All flags").Disabled(unread).OnClick(func() { more.Set(true) })
		ui.Dialog(more, func(panel ui.Element) { v.flags(panel, flags, func() { more.Set(false) }) })
		ui.Button(func() string {
			if kept() {
				return "Copy data again"
			}
			return "Do not copy data"
		}).Disabled(unread).OnClick(func() {
			on := !ui.Untrack(kept)
			title, text, done := "Stop copying data when a disk is gone?", "This sets the flag noout. Use it for short work on a node, and take it away afterwards. Until then a broken disk leaves fewer copies.", "Ceph waits for disks that are gone"
			if !on {
				title, text, done = "Copy data again when a disk is gone?", "This takes the flag noout away. Ceph starts to copy the data of disks that are still gone.", "Ceph copies data again"
			}
			q.ask(title, text, func() {
				a.change(done, func(ctx context.Context, c *client.Client) error { return c.SetCephFlag(ctx, cluster, "noout", on) }, flags.again)
			})
		})
	})
	list := ui.NewMemoFunc(func() []client.Problem {
		if c := v.state.Get(); c != nil {
			return c.Health.Checks
		}
		return nil
	}, nil)
	ui.Show(func() bool { return len(list.Get()) == 0 }, func() { ui.Text("Ceph has no complaints.").Style(muted, s.Padding(8, 12)) })
	ui.Table(list, func(p client.Problem) string { return p.Name }, []ui.TableColumn{{Title: "Severity", Width: 90}, {Title: "Problem", MinWidth: 360}, {Title: "Name in Ceph", Width: 200}}, func(p client.Problem, col int) {
		ui.Text([...]string{healthWord(p.Severity), p.Text, p.Name}[col]).Style(single)
	}).RowLabel(func(p client.Problem) string { return p.Name }).Label("Problems").Style(s.Grow(1))
}

// flagWords are the flags of Ceph that Proxmox sets.
var flagWords = []client.Named{
	{ID: "noout", Name: "Disks that are gone stay part of Ceph, so no data is copied"},
	{ID: "norebalance", Name: "Data is not spread anew"},
	{ID: "nobackfill", Name: "No data is copied to fill disks"},
	{ID: "norecover", Name: "Lost copies are not made again"},
	{ID: "noin", Name: "New disks take no data"},
	{ID: "noup", Name: "Disks that come back are ignored"},
	{ID: "nodown", Name: "Disks that do not answer are not reported"},
	{ID: "noscrub", Name: "No checks of data"},
	{ID: "nodeep-scrub", Name: "No thorough checks of data"},
	{ID: "notieragent", Name: "Caches are not emptied"},
	{ID: "pause", Name: "All reading and writing stops, for every guest"},
}

func (v *cephView) flags(panel ui.Element, set *loaded[string], shut func()) {
	panel.Label("Flags").Style(s.Width(520))
	ui.Text("Flags of Ceph").Style(title)
	ui.Text("Each keeps Ceph from doing something. Take them away when your work is done.").Style(muted)
	was := map[string]*ui.Signal[bool]{}
	for _, f := range flagWords {
		was[f.ID] = ui.NewSignal(slices.Contains(set.list.Peek(), f.ID))
		ui.Checkbox(was[f.ID], f.Name+" ("+f.ID+")")
	}
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Save").OnClick(func() {
			now := map[string]bool{}
			for _, f := range flagWords {
				if on := was[f.ID].Peek(); on != slices.Contains(set.list.Peek(), f.ID) {
					now[f.ID] = on
				}
			}
			save := func() {
				shut()
				v.change("The flags are saved", func(ctx context.Context, c *client.Client) error {
					for flag, on := range now {
						if err := c.SetCephFlag(ctx, v.cluster, flag, on); err != nil {
							return err
						}
					}
					return nil
				}, func() { set.again(); v.again() })
			}
			if now["pause"] {
				v.ask.ask("Stop all reading and writing?", "Every guest with a disk on Ceph stands still until the flag pause is taken away.", save)
				return
			}
			save()
		})
	})
}

func (v *cephView) osds() {
	list := ui.NewMemoFunc(func() []client.OSD {
		if v := v.state.Get(); v != nil {
			return v.OSDs.List
		}
		return nil
	}, nil)
	id := func(o client.OSD) int { return o.ID }
	chosen, adding := ui.NewSignal(-1), ui.NewSignal(false)
	current := ui.NewMemoFunc(func() *client.OSD { return pick(list.Get(), id, chosen.Get()) }, nil)
	not := func(ok func(*client.OSD) bool) func() bool {
		return func() bool { o := current.Get(); return o == nil || !ok(o) }
	}
	do := func(done string, f func(context.Context, *client.Client, client.OSD) error) func() {
		return func() {
			osd := *current.Peek()
			v.change(fmt.Sprintf(done, osd.Name), func(ctx context.Context, c *client.Client) error { return f(ctx, c, osd) }, v.again)
		}
	}
	// weigh shows what Ceph says first.
	weigh := func(title, text, label, done string, f func(ctx context.Context, c *client.Client, o client.OSD, force bool) error) func() {
		return func() {
			osd := *current.Peek()
			says, blocked, forced := v.judged(osd.Node, osd.Name, "stop", true)
			v.gone.Set(&loss{what: fmt.Sprintf(title, osd.Name), lost: text, label: label, mild: true, more: says, blocked: blocked, do: func() {
				force := forced()
				v.change(fmt.Sprintf(done, osd.Name), func(ctx context.Context, c *client.Client) error { return f(ctx, c, osd, force) }, v.again)
			}})
		}
	}
	osd := func(action string) func(context.Context, *client.Client, client.OSD) error {
		return func(ctx context.Context, c *client.Client, o client.OSD) error {
			return c.ActOnOSD(ctx, v.cluster, o, action, false)
		}
	}
	run := func(action string) func(context.Context, *client.Client, client.OSD, bool) error {
		return func(ctx context.Context, c *client.Client, o client.OSD, force bool) error {
			return c.RunCephService(ctx, v.cluster, o.Node, o.Name, action, force)
		}
	}
	up, down := not(func(o *client.OSD) bool { return o.Up }), not(func(o *client.OSD) bool { return !o.Up })
	ui.Row().Style(bar, s.Wrap(true)).Children(func() {
		ui.Button("Add a disk").OnClick(func() { adding.Set(true) })
		ui.Button("Take out").Disabled(not(func(o *client.OSD) bool { return o.In })).OnClick(weigh("Take %s out?", "Ceph moves its data to other disks, which can take long.", "Take it out", "%s is out", func(ctx context.Context, c *client.Client, o client.OSD, force bool) error {
			return c.ActOnOSD(ctx, v.cluster, o, "out", force)
		}))
		ui.Button("Take in").Disabled(not(func(o *client.OSD) bool { return !o.In })).OnClick(do("%s is in", osd("in")))
		ui.Button("Start").Disabled(down).OnClick(do("%s starts", func(ctx context.Context, c *client.Client, o client.OSD) error { return run("start")(ctx, c, o, false) }))
		ui.Button("Stop").Disabled(up).OnClick(weigh("Stop %s?", "Its data has one copy less until it runs again.", "Stop it", "%s stops", run("stop")))
		ui.Button("Restart").Disabled(up).OnClick(weigh("Restart %s?", "It is away for a moment.", "Restart it", "%s restarts", run("restart")))
		ui.Button("Check its data").Disabled(up).OnClick(do("%s checks its data", osd("deep-scrub")))
		ui.Button("Destroy").Disabled(not(func(o *client.OSD) bool { return !o.Up && !o.In })).OnClick(func() {
			osd, wipe := *current.Peek(), ui.NewSignal(true)
			says, blocked, _ := v.judged(osd.Node, osd.Name, "destroy", false)
			v.gone.Set(&loss{name: osd.Name, what: "Destroy " + osd.Name + " on " + osd.Node + "?", lost: "The data on this disk is lost.", label: "Destroy it", blocked: blocked, more: func() {
				says()
				ui.Checkbox(wipe, "Clear the disk too, so that it can be used again")
			}, do: func() {
				v.run("Destroy "+osd.Name, osd.Node, func(ctx context.Context, c *client.Client) (string, string, error) {
					task, err := c.DestroyOSD(ctx, v.cluster, osd, wipe.Peek())
					return task, osd.Node, err
				})
			}})
		})
	})
	ui.Table(list, id, []ui.TableColumn{{Title: "Disk", MinWidth: 90}, {Title: "Node", MinWidth: 110}, {Title: "Kind", Width: 80}, {Title: "Runs", Width: 60}, {Title: "In use", Width: 70}, {Title: "Used", Width: 180, Align: s.End}, {Title: "Delay", Width: 80, Align: s.End}}, func(o client.OSD, col int) {
		text := ui.Text([...]string{o.Name, o.Node, o.Class, yesNo[o.Up], yesNo[o.In], size(o.Used) + " of " + size(o.Used+o.Free), fmt.Sprintf("%.0f ms", o.Commit)}[col]).Style(single)
		if col == 3 && !o.Up {
			text.Style(warning)
		}
	}).Select(chosen).RowLabel(func(o client.OSD) string { return o.Name }).Label("Disks").Style(s.Grow(1))
	ui.Dialog(adding, func(panel ui.Element) { v.addDisk(panel, func() { adding.Set(false) }) })
}

func (v *cephView) pools() {
	list := ui.NewMemoFunc(func() []client.Pool {
		if v := v.state.Get(); v != nil {
			return v.Pools.List
		}
		return nil
	}, nil)
	name := func(p client.Pool) string { return p.Name }
	chosen, edited := ui.NewSignal(""), ui.NewSignal[*client.Pool](nil)
	current := ui.NewMemoFunc(func() *client.Pool { return pick(list.Get(), name, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	change := func(p client.Pool) { edited.Set(&p) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a pool").OnClick(func() { edited.Set(&client.Pool{Use: "rbd", Keeps: 3, Needs: 2, Scale: "on"}) })
		ui.Button("Change").Disabled(none).OnClick(func() { change(*current.Peek()) })
		ui.Button("Destroy").Disabled(none).OnClick(func() {
			p, storages := *current.Peek(), ui.NewSignal(true)
			v.gone.Set(&loss{name: p.Name, what: "Destroy the pool “" + p.Name + "”?", label: "Destroy it",
				lost: size(p.Used) + " of data are lost. ProxCenter refuses while a guest of this cluster has a disk on it. Guests of other clusters that use this Ceph are not seen.",
				more: func() { ui.Checkbox(storages, "Take the storages on it away too") },
				do: func() {
					v.run("Destroy the pool "+p.Name, "", func(ctx context.Context, c *client.Client) (string, string, error) {
						return c.DeletePool(ctx, v.cluster, p.Name, storages.Peek())
					})
				}})
		})
	})
	ui.Table(list, name, []ui.TableColumn{{Title: "Pool", MinWidth: 140}, {Title: "For", Width: 80}, {Title: "Copies", Width: 130}, {Title: "Placement groups", Width: 130, Align: s.End}, {Title: "Rule", MinWidth: 120}, {Title: "Used", Width: 100, Align: s.End}, {Title: "Free", Width: 100, Align: s.End}}, func(p client.Pool, col int) {
		ui.Text([...]string{p.Name, p.Use, fmt.Sprintf("%.0f, at least %.0f", p.Keeps, p.Needs), fmt.Sprintf("%.0f", p.PGs), p.Rule, size(p.Used), size(p.Free)}[col]).Style(single)
	}).Select(chosen).OnActivate(change).RowLabel(name).Label("Pools").Style(s.Grow(1))
	ui.DialogFor(edited, func(p *client.Pool, panel ui.Element) { v.pool(panel, *p, func() { edited.Set(nil) }) })
}
