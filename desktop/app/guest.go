package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// tasksEvery is how often a list of tasks is read while it shows.
const tasksEvery = 5 * time.Second

// guest shows one guest. r is how it was when it was opened.
func (a *App) guest(r Row) {
	// The guest as it is now. It may have moved to another node.
	now := ui.NewMemoFunc(func() *Row { return pick(guestsOf(a.inventory.Get()), Row.key, r.key()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(func() { a.opened.Set([2]string{}) })
		ui.Text(r.Name).Style(title)
		ui.Text(func() string {
			g := now.Get()
			if g == nil {
				return "is gone"
			}
			return fmt.Sprintf("%s %d on %s, %s", kinds[g.Kind], g.VMID, g.Node, g.Status)
		}).Style(muted, push, single)
		ui.Button("Screen").Disabled(func() bool { g := now.Get(); return g == nil || g.Status != "running" }).OnClick(func() { a.openScreen(r) })
	})
	tab := ui.NewSignal(0)
	ui.Tabs(tab, "Configuration", "Snapshots", "Tasks").Style(s.Padding(0, 12))
	// Work in the background asks where it is, so it is no signal.
	var place atomic.Pointer[client.Ref]
	ui.Effect(func() {
		at := r.ref()
		if g := now.Get(); g != nil {
			at = g.ref()
		}
		place.Store(&at)
	})
	ref := func() client.Ref { return *place.Load() }
	ui.TabPanels(tab, func() { a.config(ref) }, func() { a.snapshots(r, ref) }, func() { a.guestTasks(ref) }).Style(s.Grow(1), s.Align(s.Stretch))
}

type setting struct{ name, value string }

func (a *App) config(ref func() client.Ref) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []setting, err error) {
		all, err := c.Config(ctx, ref())
		for name, v := range all {
			if name != "digest" {
				out = append(out, setting{name, fmt.Sprint(v)})
			}
		}
		slices.SortFunc(out, func(a, b setting) int { return strings.Compare(a.name, b.name) })
		return out, err
	})
	l.shows("No configuration.")
	ui.Table(l.list, func(v setting) string { return v.name }, []ui.TableColumn{{Title: "Setting", Width: 160}, {Title: "Value", MinWidth: 300}}, func(v setting, col int) {
		ui.Text([...]string{v.name, v.value}[col]).Style(single)
	}).RowLabel(func(v setting) string { return v.name }).Label("Configuration").Style(s.Grow(1))
}

func (a *App) snapshots(r Row, ref func() client.Ref) {
	l := load(a, tasksEvery, func(ctx context.Context, c *client.Client) ([]client.Snapshot, error) { return c.Snapshots(ctx, ref()) })
	q := questions()
	chosen, taking := ui.NewSignal(""), ui.NewSignal(false)
	name := func(v client.Snapshot) string { return v.Name }
	current := ui.NewMemoFunc(func() *client.Snapshot { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Take a snapshot").OnClick(func() { taking.Set(true) })
		ui.Button("Roll back").Disabled(none).OnClick(func() {
			if one := current.Peek(); one != nil {
				name := one.Name
				q.ask("Roll “"+r.Name+"” back to “"+name+"”?", "Everything that changed since "+when(one.Taken)+" is lost.", func() {
					a.change("The rollback has started", func(ctx context.Context, c *client.Client) error { return c.RollBack(ctx, ref(), name) }, l.again)
				})
			}
		})
		ui.Button("Delete").Disabled(none).OnClick(func() {
			if one := current.Peek(); one != nil {
				name := one.Name
				q.ask("Delete the snapshot “"+name+"”?", "“"+r.Name+"” keeps running as it is. You can no longer go back to this snapshot.", func() {
					a.change("The deletion has started", func(ctx context.Context, c *client.Client) error { return c.DeleteSnapshot(ctx, ref(), name) }, l.again)
				})
			}
		})
	})
	l.shows("No snapshots.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Name", MinWidth: 140}, {Title: "Taken", Width: 150}, {Title: "Memory", Width: 80}, {Title: "Description", MinWidth: 200}}, func(v client.Snapshot, col int) {
		memory := "no"
		if v.Memory {
			memory = "yes"
		}
		ui.Text([...]string{v.Name, when(v.Taken), memory, strings.TrimSpace(v.Description)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Snapshots").Style(s.Grow(1))

	ui.Dialog(taking, func(panel ui.Element) {
		panel.Label("Take a snapshot").Style(s.Width(380))
		name, description, memory := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
		take := func() {
			if name.Peek() == "" {
				return
			}
			taking.Set(false)
			name, description, memory := name.Peek(), description.Peek(), memory.Peek()
			a.change("The snapshot has started", func(ctx context.Context, c *client.Client) error {
				return c.TakeSnapshot(ctx, ref(), name, description, memory)
			}, l.again)
		}
		ui.Text("Take a snapshot").Style(title)
		ui.Field("Name", func() { ui.TextInput(name).OnSubmit(take).Focus() }).Description("Letters, numbers, dashes and underscores.")
		ui.Field("Description", func() { ui.TextInput(description).OnSubmit(take) })
		if r.Kind == "qemu" {
			ui.Checkbox(memory, "Keep the memory too, if it is running")
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { taking.Set(false) })
			ui.PrimaryButton("Take it").Disabled(func() bool { return name.Get() == "" }).OnClick(take)
		})
	})
}

func (a *App) guestTasks(ref func() client.Ref) {
	l := load(a, tasksEvery, func(ctx context.Context, c *client.Client) ([]client.GuestTask, error) {
		return c.GuestTasks(ctx, ref())
	})
	l.shows("No tasks.")
	opened := ui.NewSignal(taskRef{})
	ui.Table(l.list, func(t client.GuestTask) string { return t.ID }, []ui.TableColumn{{Title: "Started", Width: 150}, {Title: "Task", Width: 130}, {Title: "Result", MinWidth: 160}, {Title: "Took", Width: 90}, {Title: "User", Width: 170}}, func(t client.GuestTask, col int) {
		result := t.Text
		if result == "" {
			result = t.Status
		}
		ui.Text([...]string{when(t.Start), t.Type, result, t.Duration, t.User}[col]).Style(single)
	}).OnActivate(func(t client.GuestTask) { opened.Set(taskRef{ref().Cluster, t.Node, t.ID, t.Type}) }).RowLabel(func(t client.GuestTask) string { return t.Type }).Label("Tasks").Style(s.Grow(1))
	a.taskDialog(opened)
}
