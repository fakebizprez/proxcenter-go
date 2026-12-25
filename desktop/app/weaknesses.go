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

func (a *App) weaknesses() {
	a.guarded("Weaknesses", false, []string{"node.view"}, func(h client.Held) {
		var one client.CheckedNode
		opened := ui.NewSignal("")
		ui.DynamicOn(opened.Get, func(node string) {
			if node != "" {
				a.weaknessesOf(one, func() { opened.Set("") })
				return
			}
			a.checkedNodes(h, func(n client.CheckedNode) { one = n; opened.Set(n.ClusterID + "/" + n.Node) })
		})
	})
}

func (a *App) checkedNodes(h client.Held, open func(client.CheckedNode)) {
	state := ui.NewSignalFunc(client.Checked{On: true}, nil)
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.CheckedNode, error) {
		v, err := c.Weaknesses(ctx)
		if err == nil {
			a.post(func() { state.Set(v) })
		}
		return v.Nodes, err
	})
	id := func(n client.CheckedNode) string { return n.ClusterID + "/" + n.Node }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.CheckedNode { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Weaknesses").Style(title, push)
		ui.Show(func() bool { return state.Get().CanConfigure }, func() {
			ui.Button(func() string {
				if state.Get().On {
					return "Switch off"
				}
				return "Switch on"
			}).OnClick(func() {
				if !state.Peek().On {
					a.change("The daily check is on", func(ctx context.Context, c *client.Client) error { return c.SwitchWeaknesses(ctx, true) }, l.again)
					return
				}
				q.ask("Switch the daily check off?", "Debian's list is not downloaded any more, and nobody can check by hand. What was found stays.", func() {
					a.change("The daily check is off", func(ctx context.Context, c *client.Client) error { return c.SwitchWeaknesses(ctx, false) }, l.again)
				})
			})
		})
		if h.Has("node.manage") {
			ui.Button("Check now").Disabled(func() bool { v := state.Get(); return !v.On || v.Checking || len(a.clusters()) == 0 }).OnClick(func() {
				clusters := ui.Untrack(a.clusters)
				if n := current.Peek(); n != nil {
					clusters = []client.Named{{ID: n.ClusterID}}
				}
				a.change("The check has begun", func(ctx context.Context, c *client.Client) error {
					for _, one := range clusters {
						if err := c.CheckWeaknesses(ctx, one.ID); err != nil {
							return err
						}
					}
					return nil
				}, l.again)
			})
		}
		ui.Button("Show").Label("Show its weaknesses").Disabled(none).OnClick(func() { open(*current.Peek()) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Text(func() string {
		switch v := state.Get(); {
		case !v.On:
			return "The daily check is off."
		case v.Checking:
			return "The nodes are being checked. This takes some minutes."
		case v.Problem != "":
			return "The last check failed: " + v.Problem
		}
		return "Once a day the packages of each node are compared with Debian's list of known weaknesses."
	}).Style(muted, s.Padding(0, 12, 8))
	l.shows("No node was checked yet.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Node", Width: 110}, {Title: "Cluster", Width: 110}, {Title: "Fix available", Width: 110, Align: s.End}, {Title: "No fix yet", Width: 80, Align: s.End}, {Title: "Packages", Width: 90, Align: s.End}, {Title: "Checked", Width: 130}, {Title: "Problem", MinWidth: 220}}, func(n client.CheckedNode, col int) {
		text := ui.Text([...]string{n.Node, n.Cluster, itoa(n.Fixable), itoa(n.Unfixed), itoa(n.Packages), clock(n.At), n.Problem}[col]).Style(single)
		if col == 2 && n.Fixable > 0 || col == 6 {
			text.Style(warning)
		}
		if col == 6 && n.Problem != "" {
			text.Tooltip(n.Problem)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(n client.CheckedNode) string { return n.Node }).Label("Checked nodes").Style(s.Grow(1))
}

func (a *App) weaknessesOf(n client.CheckedNode, back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Weakness, error) {
		return c.WeaknessesOf(ctx, n.ClusterID, n.Node)
	})
	fixable, search, chosen := ui.NewSignal(true), ui.NewSignal(""), ui.NewSignal("")
	shown := ui.NewMemoFunc(func() []client.Weakness {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(w client.Weakness) bool {
			return fixable.Get() && w.Fixed == "" || !has(search.Get(), w.ID, w.Source, w.Description, strings.Join(w.Packages, " "))
		})
	}, nil)
	id := func(w client.Weakness) string { return w.ID + " " + w.Source }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(n.Node).Style(title, push)
		ui.Checkbox(fixable, "Only with a fix")
		ui.SearchField(search).Label("Search weaknesses").Style(s.Width(200))
	})
	ui.Text(counted(n.Unjudged, "package was built", "packages were built")+" by Proxmox, and Debian's list does not judge them. Install fixes on the page Updates.").Style(muted, s.Padding(0, 12, 8))
	l.shows("Nothing is known.")
	ui.Show(func() bool { return len(l.list.Get()) > 0 && len(shown.Get()) == 0 }, func() { ui.Text("Nothing fits.").Style(muted, s.Padding(8, 12)) })
	ui.Table(shown, id, []ui.TableColumn{{Title: "Weakness", Width: 135}, {Title: "Package", Width: 130}, {Title: "Installed", Width: 150}, {Title: "Fixed in", Width: 150}, {Title: "Urgency", Width: 75}, {Title: "What it is", MinWidth: 230}}, func(w client.Weakness, col int) {
		ui.Text([...]string{w.ID, w.Source, w.Installed, cmp.Or(w.Fixed, "no fix yet"), cmp.Or(w.Urgency, "–"), w.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(w client.Weakness) string { return w.ID + " in " + w.Source }).Label("Weaknesses of the node").Style(s.Grow(1))
	ui.DynamicOn(chosen.Get, func(key string) {
		w := pick(ui.Untrack(l.list.Get), id, key)
		if w == nil {
			return
		}
		ui.Column().Style(s.Padding(12), s.Gap(4)).Children(func() {
			ui.Text(cmp.Or(w.Description, "Debian gives no description.")).Selectable()
			text := "Packages: " + strings.Join(w.Packages, ", ")
			if w.Note != "" {
				text += ". Debian says: " + w.Note
			}
			ui.Text(text).Style(muted).Selectable()
		})
	})
}
