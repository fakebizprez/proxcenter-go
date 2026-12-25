package app

import (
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

// byCluster is a page about one cluster at a time. It waits for the inventory.
func (a *App) byCluster(name string, view func(cluster string)) {
	ui.DynamicOn(func() bool { return a.inventory.Get() != nil }, func(known bool) {
		if known {
			a.oneCluster(name, view)
			return
		}
		ui.Row().Style(bar).Children(func() { ui.Text(name).Style(title) })
		ui.Text("Reading…").Style(muted, s.Padding(8, 12))
	})
}

func (a *App) oneCluster(name string, view func(cluster string)) {
	places, labels := map[string]string{}, []string{}
	if inv := a.inventory.Peek(); inv != nil {
		for _, c := range inv.Clusters {
			label := c.Name
			if _, taken := places[label]; taken {
				label += " (" + c.ID + ")"
			}
			places[label] = c.ID
			labels = append(labels, label)
		}
	}
	chosen := ui.NewSignal(first(labels))
	ui.Row().Style(bar).Children(func() {
		ui.Text(name).Style(title, push)
		ui.Select(chosen, labels).Label("Cluster").Style(s.Width(240))
	})
	if len(labels) == 0 {
		ui.Text("There is no cluster.").Style(muted, s.Padding(8, 12))
		return
	}
	ui.DynamicOn(chosen.Get, func(label string) { view(places[label]) })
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
	l.shows("This cluster has no Ceph.")
	there := func() bool { return state.Get() != nil }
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
			if v == nil {
				return ""
			}
			return size(v.Capacity.Total-v.Capacity.Used) + " of " + size(v.Capacity.Total) + " free. Reading " + size(v.Work.Read) + "/s, writing " + size(v.Work.Written) + "/s."
		}).Style(muted, s.Padding(0, 12))
		tab := ui.NewSignal(0)
		ui.Tabs(tab, "Problems", "Disks", "Pools", "Load").Style(s.Padding(0, 12))
		ui.TabPanels(tab, func() { a.cephProblems(cluster, state) }, func() { a.osds(cluster, state, l.again) }, func() { cephPools(state) }, func() { a.cephLoad(cluster) }).Style(s.Grow(1), s.Align(s.Stretch))
	})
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

func (a *App) cephProblems(cluster string, state *ui.Memo[*client.Ceph]) {
	flags := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.CephFlags(ctx, cluster) })
	kept := func() bool { return slices.Contains(flags.list.Get(), "noout") }
	q := questions()
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			if set := flags.list.Get(); len(set) > 0 {
				return "Flags set: " + strings.Join(set, ", ")
			}
			return "No flags are set."
		}).Style(muted, push)
		ui.Button(func() string {
			if kept() {
				return "Copy data again"
			}
			return "Do not copy data"
		}).OnClick(func() {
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
		if v := state.Get(); v != nil {
			return v.Health.Checks
		}
		return nil
	}, nil)
	ui.Show(func() bool { return len(list.Get()) == 0 }, func() { ui.Text("Ceph has no complaints.").Style(muted, s.Padding(8, 12)) })
	ui.Table(list, func(p client.Problem) string { return p.Name }, []ui.TableColumn{{Title: "Severity", Width: 90}, {Title: "Problem", MinWidth: 360}, {Title: "Name in Ceph", Width: 200}}, func(p client.Problem, col int) {
		ui.Text([...]string{healthWord(p.Severity), p.Text, p.Name}[col]).Style(single)
	}).RowLabel(func(p client.Problem) string { return p.Name }).Label("Problems").Style(s.Grow(1))
}

func (a *App) osds(cluster string, state *ui.Memo[*client.Ceph], again func()) {
	list := ui.NewMemoFunc(func() []client.OSD {
		if v := state.Get(); v != nil {
			return v.OSDs.List
		}
		return nil
	}, nil)
	q := questions()
	id := func(o client.OSD) int { return o.ID }
	chosen := ui.NewSignal(-1)
	current := ui.NewMemoFunc(func() *client.OSD { return pick(list.Get(), id, chosen.Get()) }, nil)
	not := func(ok func(*client.OSD) bool) func() bool {
		return func() bool { o := current.Get(); return o == nil || !ok(o) }
	}
	// ask puts the question first when there is one.
	act := func(title, text, done string, f func(context.Context, *client.Client, client.OSD) error) func() {
		return func() {
			o := current.Peek()
			if o == nil {
				return
			}
			osd := *o
			do := func() {
				a.change(fmt.Sprintf(done, osd.Name), func(ctx context.Context, c *client.Client) error { return f(ctx, c, osd) }, again)
			}
			if title == "" {
				do()
				return
			}
			q.ask(fmt.Sprintf(title, osd.Name), text, do)
		}
	}
	osd := func(action string) func(context.Context, *client.Client, client.OSD) error {
		return func(ctx context.Context, c *client.Client, o client.OSD) error {
			return c.ActOnOSD(ctx, cluster, o, action)
		}
	}
	run := func(action string) func(context.Context, *client.Client, client.OSD) error {
		return func(ctx context.Context, c *client.Client, o client.OSD) error {
			return c.RunOSD(ctx, cluster, o, action)
		}
	}
	const refused = " ProxCenter asks Ceph first, and stops if data would become unreachable."
	ui.Row().Style(bar).Children(func() {
		ui.Button("Take out").Disabled(not(func(o *client.OSD) bool { return o.In })).OnClick(act("Take %s out?", "Ceph moves its data to other disks, which can take long."+refused, "%s is out", osd("out")))
		ui.Button("Take in").Disabled(not(func(o *client.OSD) bool { return !o.In })).OnClick(act("", "", "%s is in", osd("in")))
		ui.Button("Start").Disabled(not(func(o *client.OSD) bool { return !o.Up })).OnClick(act("", "", "%s starts", run("start")))
		ui.Button("Stop").Disabled(not(func(o *client.OSD) bool { return o.Up })).OnClick(act("Stop %s?", "Its data has one copy less until it runs again."+refused, "%s stops", run("stop")))
		ui.Button("Restart").Disabled(not(func(o *client.OSD) bool { return o.Up })).OnClick(act("Restart %s?", "It is away for a moment."+refused, "%s restarts", run("restart")))
		ui.Button("Check its data").Disabled(not(func(o *client.OSD) bool { return o.Up })).OnClick(act("", "", "%s checks its data", osd("deep-scrub")))
	})
	ui.Table(list, id, []ui.TableColumn{{Title: "Disk", MinWidth: 90}, {Title: "Node", MinWidth: 110}, {Title: "Kind", Width: 80}, {Title: "Runs", Width: 60}, {Title: "In use", Width: 70}, {Title: "Used", Width: 180, Align: s.End}, {Title: "Delay", Width: 80, Align: s.End}}, func(o client.OSD, col int) {
		yes := map[bool]string{true: "yes", false: "no"}
		text := ui.Text([...]string{o.Name, o.Node, o.Class, yes[o.Up], yes[o.In], size(o.Used) + " of " + size(o.Used+o.Free), fmt.Sprintf("%.0f ms", o.Commit)}[col]).Style(single)
		if col == 3 && !o.Up {
			text.Style(warning)
		}
	}).Select(chosen).RowLabel(func(o client.OSD) string { return o.Name }).Label("Disks").Style(s.Grow(1))
}

func cephPools(state *ui.Memo[*client.Ceph]) {
	list := ui.NewMemoFunc(func() []client.Pool {
		if v := state.Get(); v != nil {
			return v.Pools.List
		}
		return nil
	}, nil)
	ui.Table(list, func(p client.Pool) string { return p.Name }, []ui.TableColumn{{Title: "Pool", MinWidth: 140}, {Title: "For", Width: 80}, {Title: "Copies", Width: 150}, {Title: "Placement groups", Width: 130, Align: s.End}, {Title: "Used", Width: 110, Align: s.End}, {Title: "Free", Width: 110, Align: s.End}}, func(p client.Pool, col int) {
		ui.Text([...]string{p.Name, p.Use, fmt.Sprintf("%.0f, at least %.0f", p.Keeps, p.Needs), fmt.Sprintf("%.0f", p.PGs), size(p.Used), size(p.Free)}[col]).Style(single)
	}).RowLabel(func(p client.Pool) string { return p.Name }).Label("Pools").Style(s.Grow(1))
}
