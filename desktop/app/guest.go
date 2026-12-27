package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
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
	copying, moving, deleting := ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(false)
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
		ui.Button("Copy").Disabled(func() bool { return now.Get() == nil }).OnClick(func() { copying.Set(true) })
		ui.Button("Move").Disabled(func() bool { g := now.Get(); return g == nil || g.Template }).OnClick(func() { moving.Set(true) })
		ui.Button("Delete").Disabled(func() bool { g := now.Get(); return g == nil || g.Status != "stopped" }).OnClick(func() { deleting.Set(true) })
	})
	tab := ui.NewSignal(0)
	ui.Tabs(tab, "Configuration", "Load", "Snapshots", "Backups", "Firewall", "Walls", "Tasks", "Notes").Style(s.Padding(0, 12))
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
	a.copying(r, copying, ref)
	a.moving(r, moving, ref)
	a.deleting(r, deleting, ref)
	ui.TabPanels(tab, func() { a.config(r, ref) }, func() { a.curves(ref) }, func() { a.snapshots(r, ref) }, func() { a.guestBackups(ref) }, func() {
		a.wall(func() client.Wall { at := ref(); return client.Wall{Cluster: at.Cluster, Guest: &at} })
	}, func() { a.guestWalls(r.Name, ref) }, func() { a.guestTasks(ref) }, func() { a.notes(ref) }).Style(s.Grow(1), s.Align(s.Stretch))
}

type setting struct{ name, value string }

// config shows the settings of a guest and changes the usual ones.
func (a *App) config(r Row, ref func() client.Ref) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []setting, err error) {
		all, err := c.Config(ctx, ref())
		for name, v := range all {
			text, isText := v.(string)
			if !isText {
				raw, _ := json.Marshal(v)
				text = string(raw)
			}
			out = append(out, setting{name, text})
		}
		slices.SortFunc(out, func(a, b setting) int { return strings.Compare(a.name, b.name) })
		return out, err
	})
	name := func(v setting) string { return v.name }
	shown := ui.NewMemoFunc(func() []setting {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v setting) bool { return v.name == "digest" })
	}, nil)
	changing := ui.NewSignal(false)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change").Disabled(func() bool { return len(shown.Get()) == 0 }).OnClick(func() { changing.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No configuration.")
	ui.Table(shown, name, []ui.TableColumn{{Title: "Setting", Width: 160}, {Title: "Value", MinWidth: 300}}, func(v setting, col int) {
		ui.Text([...]string{v.name, v.value}[col]).Style(single)
	}).RowLabel(name).Label("Configuration").Style(s.Grow(1))

	ui.Dialog(changing, func(panel ui.Element) {
		panel.Label("Change the configuration").Style(s.Width(380))
		now := func(name, otherwise string) string {
			if v := pick(l.list.Peek(), func(v setting) string { return v.name }, name); v != nil {
				return v.value
			}
			return otherwise
		}
		called, sockets := "name", now("sockets", "1")
		if r.Kind == "lxc" {
			called = "hostname"
		}
		fields := []*field{
			{key: called, label: "Name", was: now(called, "")}, {key: "cores", label: "Processors", was: now("cores", "1")},
			{key: "memory", label: "Memory in MB", was: now("memory", "512")}, {key: "onboot", label: "", was: now("onboot", "0")},
			{key: "tags", label: "Tags, with a space between them", was: strings.Join(tags(client.Guest{Tags: now("tags", "")}), " ")},
		}
		if sockets != "1" {
			fields[1].label = "Processors in each of " + sockets + " sockets"
		}
		if r.Kind == "lxc" && now("cores", "") == "" {
			fields[1].was = "" // it may use all of its node
		}
		for _, f := range fields {
			f.text = ui.NewSignal(f.was)
		}
		start := ui.NewSignal(fields[3].was == "1")
		changed := func() (out map[string]any, err error) {
			out = map[string]any{}
			for _, f := range fields[:3] {
				text := strings.TrimSpace(f.text.Get())
				if text == f.was {
					continue
				}
				if out[f.key] = text; f.key == called {
					continue
				}
				n, err := strconv.Atoi(text)
				if err != nil || n < 1 {
					return nil, errors.New(f.label + " must be a whole number")
				}
				out[f.key] = n
			}
			if had, wanted := fields[4].was, strings.Join(tags(client.Guest{Tags: fields[4].text.Get()}), " "); wanted != had {
				// The server keeps the tags that somebody else has added since.
				out["tags"], out["baseTags"] = strings.ReplaceAll(wanted, " ", ";"), strings.ReplaceAll(had, " ", ";")
			}
			if on := map[bool]string{true: "1", false: "0"}[start.Get()]; on != fields[3].was {
				out["onboot"] = on
			}
			return out, nil
		}
		save := func() {
			settings := ui.Untrack(func() map[string]any { v, _ := changed(); return v })
			if len(settings) == 0 {
				return
			}
			changing.Set(false)
			a.change(r.Name+" is changed", func(ctx context.Context, c *client.Client) error { return c.Change(ctx, ref(), settings) }, l.again)
		}
		ui.Text("Change “" + r.Name + "”").Style(title)
		for _, f := range append(slices.Clone(fields[:3]), fields[4]) {
			ui.Field(f.label, func() { ui.TextInput(f.text).OnSubmit(save) })
		}
		ui.Checkbox(start, "Start it together with its node")
		ui.Text(func() string {
			if _, err := changed(); err != nil {
				return err.Error()
			}
			return "A guest that runs may need a restart before it uses this."
		}).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { changing.Set(false) })
			ui.PrimaryButton("Save").Disabled(func() bool { v, err := changed(); return err != nil || len(v) == 0 }).OnClick(save)
		})
	})
}

// field is a setting in the dialog.
type field struct {
	key, label, was string
	text            *ui.Signal[string]
}

// nodesBeside returns the other nodes of a guest's cluster that are up.
func nodesBeside(inv *client.Inventory, at client.Ref) (out []string) {
	if inv == nil {
		return nil
	}
	for _, c := range inv.Clusters {
		for _, n := range c.Nodes {
			if c.ID == at.Cluster && n.Name != at.Node && n.Status == "online" {
				out = append(out, n.Name)
			}
		}
	}
	return out
}

// moving is the dialog that moves a guest to another node.
func (a *App) moving(r Row, open *ui.Signal[bool], ref func() client.Ref) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Move to another node").Style(s.Width(380))
		to := ui.NewSignal("")
		ui.Text("Move “" + r.Name + "”").Style(title)
		text := "It keeps running if it runs now. Disks on the node itself are copied, which can take long."
		if r.Kind == "lxc" {
			text = "It restarts on the other node if it runs now."
		}
		ui.Text(text).Style(muted)
		nodes := nodesBeside(a.inventory.Peek(), ref())
		if len(nodes) == 0 {
			ui.Text("No other node of its cluster is up.").Style(warning)
		}
		ui.RadioGroup(func() {
			for _, name := range nodes {
				ui.Radio(to, name, name)
			}
		}).Label("Node")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Move it").Disabled(func() bool { return to.Get() == "" }).OnClick(func() {
				node := to.Peek()
				open.Set(false)
				a.change("The move to "+node+" has started", func(ctx context.Context, c *client.Client) error { return c.Move(ctx, ref(), node) }, func() { a.refresh(false) })
			})
		})
	})
}

// deleting is the dialog that deletes a guest. Its name must be typed.
func (a *App) deleting(r Row, open *ui.Signal[bool], ref func() client.Ref) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Delete the guest").Style(s.Width(400))
		name := ui.NewSignal("")
		ui.Text("Delete “" + r.Name + "”?").Style(title)
		ui.Text("The guest and all its disks are destroyed. Backups stay, but its place in backup jobs is lost. This cannot be undone.")
		ui.Field("Type its name to go on", func() { ui.TextInput(name).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.Button("Delete it").Disabled(func() bool { return name.Get() != r.Name }).OnClick(func() {
				open.Set(false)
				notice := ""
				a.change("“"+r.Name+"” is being deleted", func(ctx context.Context, c *client.Client) (err error) {
					notice, err = c.Delete(ctx, ref())
					return err
				}, func() {
					if notice != "" {
						a.warn(notice)
					}
					a.opened.Set([2]string{})
					a.refresh(false)
				})
			})
		})
	})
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

func (a *App) guestBackups(ref func() client.Ref) {
	inside := ui.NewSignal[*client.Backup](nil)
	ui.DynamicOn(inside.Get, func(b *client.Backup) {
		if b != nil {
			a.inBackup(*b, ref, func() { inside.Set(nil) })
		} else {
			a.backupsOf(ref, func(b client.Backup) { inside.Set(&b) })
		}
	})
}

func (a *App) backupsOf(ref func() client.Ref, open func(client.Backup)) {
	missing, asking, chosen := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal("")
	id := func(b client.Backup) string { return b.Server + "/" + b.ID }
	c := ui.Current()
	l := load(a, time.Minute, func(ctx context.Context, on *client.Client) ([]client.Backup, error) {
		all, late, err := on.Backups(ctx, ref())
		c.Post(func() { missing.Set(strings.Join(late, ", ")) })
		return all, err
	})
	// Only a Backup Server gives single files.
	files := func() *client.Backup {
		if b := pick(l.list.Get(), id, chosen.Get()); b != nil && b.Server != "" {
			return b
		}
		return nil
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back up now").OnClick(func() { asking.Set(true) })
		ui.Button("Files").Label("Files of the backup").Disabled(func() bool { return files() == nil }).OnClick(func() { open(*files()) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return missing.Get() != "" }, func() {
		ui.Text(func() string { return "Not everything could be read: " + missing.Get() }).Style(warning, s.Padding(8, 12))
	})
	l.shows("No backups.")
	yes := map[bool]string{true: "yes", false: "no"}
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Made", Width: 150}, {Title: "Place", MinWidth: 180}, {Title: "Size", Width: 100, Align: s.End}, {Title: "Checked", Width: 80}, {Title: "Protected", Width: 90}, {Title: "Note", MinWidth: 150}}, func(b client.Backup, col int) {
		ui.Text([...]string{when(int64(b.Time)), b.Place(), size(b.Size), yes[b.Verified], yes[b.Protected], strings.TrimSpace(b.Comment)}[col]).Style(single)
	}).Select(chosen).OnActivate(func(b client.Backup) {
		if b.Server != "" {
			open(b)
		}
	}).RowLabel(func(b client.Backup) string { return when(int64(b.Time)) }).Label("Backups").Style(s.Grow(1))

	ui.Dialog(asking, func(panel ui.Element) {
		panel.Label("Back up now").Style(s.Width(380))
		to := ui.NewSignal("")
		places := load(a, 0, func(ctx context.Context, on *client.Client) ([]client.Storage, error) {
			all, _, err := on.Storages(ctx)
			return slices.DeleteFunc(all, func(v client.Storage) bool { return !v.TakesBackups(ref()) }), err
		})
		ui.Text("Back up now").Style(title)
		ui.Text("The guest keeps running. Choose where the backup goes.").Style(muted)
		places.shows("No storage takes backups of this guest.")
		ui.RadioGroup(func() {
			names := func() string {
				var out []string
				for _, v := range places.list.Get() {
					out = append(out, v.Name)
				}
				return strings.Join(out, "\n") // which no name has
			}
			ui.DynamicOn(names, func(all string) {
				for _, name := range strings.Fields(all) {
					ui.Radio(to, name, name)
				}
			})
		}).Label("Storage")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { asking.Set(false) })
			ui.PrimaryButton("Start").Disabled(func() bool { return to.Get() == "" }).OnClick(func() {
				storage := to.Peek()
				asking.Set(false)
				a.change("The backup has started", func(ctx context.Context, c *client.Client) error { return c.BackUp(ctx, ref(), storage) }, nil)
			})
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
