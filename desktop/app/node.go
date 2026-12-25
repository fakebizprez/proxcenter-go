package app

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// node shows one node. h is how it was when it was opened.
func (a *App) node(h host, back func()) {
	now := ui.NewMemoFunc(func() *host { return pick(hostsOf(a.inventory.Get()), host.key, h.key()) }, nil)
	down := func() bool { n := now.Get(); return n == nil || n.Status != "online" }
	stopping := ui.NewSignal("") // reboot or shutdown
	emptying := ui.NewSignal(false)
	q := questions()
	rest := load(a, 0, func(ctx context.Context, c *client.Client) ([]bool, error) {
		on, err := c.Resting(ctx, h.cluster, h.Name)
		return []bool{on}, err
	})
	resting := func() bool { v := rest.list.Get(); return len(v) > 0 && v[0] }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(h.Name).Style(title)
		ui.Text(func() string {
			n := now.Get()
			switch {
			case n == nil:
				return "is gone"
			case resting():
				return "in maintenance"
			}
			return strings.TrimSuffix(n.Status+", "+n.Version, ", ")
		}).Style(muted, push, single)
		ui.Button("Shell").Disabled(down).OnClick(func() { a.openShell(h) })
		ui.Button(func() string {
			if resting() {
				return "End maintenance"
			}
			return "Maintenance"
		}).Disabled(func() bool { return len(rest.list.Get()) == 0 }).OnClick(func() {
			on := !ui.Untrack(resting)
			title, text, done := "Put “"+h.Name+"” into maintenance?", "High availability moves its guests to other nodes. Other guests stay on it.", "“"+h.Name+"” goes into maintenance"
			if !on {
				title, text, done = "End the maintenance of “"+h.Name+"”?", "High availability may move guests back to it.", "The maintenance of “"+h.Name+"” ends"
			}
			q.ask(title, text, func() {
				a.change(done, func(ctx context.Context, c *client.Client) error { return c.Rest(ctx, h.cluster, h.Name, on) }, rest.again)
			})
		})
		ui.Button("Empty it").Disabled(down).OnClick(func() { emptying.Set(true) })
		ui.Button("Restart").Disabled(down).OnClick(func() { stopping.Set("reboot") })
		ui.Button("Shut down").Disabled(down).OnClick(func() { stopping.Set("shutdown") })
	})
	a.stopping(h, stopping)
	a.emptying(h, emptying)
	tab := ui.NewSignal(0)
	ui.Tabs(tab, "Updates", "Load", "Network", "Disks", "Log").Style(s.Padding(0, 12))
	ui.TabPanels(tab, func() { a.updates(h) }, func() { a.curves(func() client.Ref { return client.Ref{Cluster: h.cluster, Node: h.Name} }) }, func() { a.cards(h) }, func() { a.disks(h) }, func() { a.log(h) }).Style(s.Grow(1), s.Align(s.Stretch))
}

// stopping is the dialog that restarts a node or shuts it down. Its name must be
// typed.
func (a *App) stopping(h host, command *ui.Signal[string]) {
	ui.DialogFor(command, func(how string, panel ui.Element) {
		panel.Label("Stop the node").Style(s.Width(420))
		title_, text, label, done := "Restart “"+h.Name+"”?", "It is away for some minutes.", "Restart it", "“"+h.Name+"” restarts"
		if how == "shutdown" {
			title_, text, label, done = "Shut “"+h.Name+"” down?", "ProxCenter cannot turn it on again.", "Shut it down", "“"+h.Name+"” shuts down"
		}
		current, running := h, 0
		if n := pick(hostsOf(a.inventory.Peek()), host.key, h.key()); n != nil {
			current = *n
		}
		for _, g := range current.Guests {
			if g.Status == "running" {
				running++
			}
		}
		name := ui.NewSignal("")
		ui.Text(title_).Style(title)
		ui.Text(fmt.Sprintf("%s Guests running on it now: %d. They stop with it.", text, running))
		ui.Field("Type its name to go on", func() { ui.TextInput(name).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { command.Set("") })
			ui.Button(label).Disabled(func() bool { return name.Get() != h.Name }).OnClick(func() {
				command.Set("")
				a.change(done, func(ctx context.Context, c *client.Client) error { return c.PowerNode(ctx, h.cluster, h.Name, how) }, func() { a.refresh(true) })
			})
		})
	})
}

func (a *App) updates(h host) {
	note := ui.NewSignal("")
	c := ui.Current()
	l := load(a, 0, func(ctx context.Context, on *client.Client) ([]client.Package, error) {
		all, warning, err := on.Updates(ctx, h.cluster, h.Name)
		c.Post(func() { note.Set(warning) })
		return all, err
	})
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			if n := len(l.list.Get()); n > 0 {
				return fmt.Sprintf("Updates waiting: %d. The page Updates installs them, one node after another.", n)
			}
			return ""
		}).Style(push)
		ui.Button("Look for updates").OnClick(func() {
			a.notify("“" + h.Name + "” looks for updates")
			a.change("“"+h.Name+"” has looked for updates", func(ctx context.Context, c *client.Client) error { return c.LookForUpdates(ctx, h.cluster, h.Name) }, l.again)
		})
	})
	ui.Show(func() bool { return note.Get() != "" }, func() { ui.Text(note).Style(warning, s.Padding(8, 12)) })
	l.shows("No updates are waiting.")
	ui.Table(l.list, func(p client.Package) string { return p.Name }, []ui.TableColumn{{Title: "Package", MinWidth: 160}, {Title: "Now", Width: 160}, {Title: "New", Width: 160}, {Title: "What it is", MinWidth: 240}}, func(p client.Package, col int) {
		ui.Text([...]string{p.Name, p.Now, p.New, p.Title}[col]).Style(single)
	}).RowLabel(func(p client.Package) string { return p.Name }).Label("Updates").Style(s.Grow(1))
}

func (a *App) cards(h host) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Card, error) {
		return c.Cards(ctx, h.cluster, h.Name)
	})
	ui.Row().Style(bar).Children(func() { ui.Button("Refresh").OnClick(l.again) })
	l.shows("No network interfaces.")
	ui.Table(l.list, func(v client.Card) string { return v.Name }, []ui.TableColumn{{Title: "Name", MinWidth: 110}, {Title: "Kind", Width: 90}, {Title: "Up", Width: 50}, {Title: "Address", MinWidth: 180}, {Title: "Gateway", Width: 130}, {Title: "Made of", MinWidth: 130}, {Title: "Comment", MinWidth: 130}}, func(v client.Card, col int) {
		up := "no"
		if v.Up() {
			up = "yes"
		}
		addresses := strings.Trim(v.Address+", "+v.Address6, ", ")
		ui.Text([...]string{v.Name, v.Type, up, addresses, v.Gateway, cmp.Or(v.Ports, v.Members), strings.TrimSpace(v.Comment)}[col]).Style(single)
	}).RowLabel(func(v client.Card) string { return v.Name }).Label("Network").Style(s.Grow(1))
}

func (a *App) disks(h host) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Disk, error) {
		return c.DisksOf(ctx, h.cluster, h.Name)
	})
	ui.Row().Style(bar).Children(func() { ui.Button("Refresh").OnClick(l.again) })
	l.shows("No disks, or the token of this cluster may not see them.")
	ui.Table(l.list, func(v client.Disk) string { return v.Path }, []ui.TableColumn{{Title: "Disk", MinWidth: 120}, {Title: "Model", MinWidth: 170}, {Title: "Kind", Width: 70}, {Title: "Size", Width: 90, Align: s.End}, {Title: "Health", Width: 90}, {Title: "Life left", Width: 80, Align: s.End}, {Title: "Used for", Width: 120}, {Title: "Serial", MinWidth: 130}}, func(v client.Disk, col int) {
		text := ui.Text([...]string{v.Path, v.Model, v.Type, size(v.Size), v.Health, v.Left(), v.Used, v.Serial}[col]).Style(single)
		if col == 4 && v.Health != "" && v.Health != "PASSED" && v.Health != "OK" && v.Health != "UNKNOWN" {
			text.Style(warning)
		}
	}).RowLabel(func(v client.Disk) string { return v.Path }).Label("Disks").Style(s.Grow(1))
}

// line is a line of a log with its place, because a line can come twice.
type line struct {
	at   int
	text string
}

func (a *App) log(h host) {
	back, service, typed := ui.NewSignal(0), ui.NewSignal(""), ui.NewSignal("")
	spans := []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}
	ui.Row().Style(bar).Children(func() {
		ui.Segmented(back, "Last hour", "Last day", "Last week")
		ui.Box().Style(push)
		ui.TextInput(typed).Placeholder("Service, such as pveproxy").OnSubmit(func() { service.Set(strings.TrimSpace(typed.Peek())) }).Label("Service").Style(s.Width(220))
	})
	type choice struct {
		back    int
		service string
	}
	ui.DynamicOn(func() choice { return choice{back.Get(), service.Get()} }, func(v choice) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) (out []line, err error) {
			all, err := c.Log(ctx, h.cluster, h.Name, v.service, spans[v.back])
			for i, text := range all {
				out = append(out, line{len(all) - i, text})
			}
			return out, err
		})
		l.shows("Nothing was logged.")
		ui.List(l.list, func(v line) int { return v.at }, func(v line, _ ui.ListRow) {
			ui.Text(v.text).Style(s.FontSize(12), s.Padding(2, 12))
		}).Label("Log").Style(s.Grow(1))
	})
}
