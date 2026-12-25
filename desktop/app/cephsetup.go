package app

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// sshWords say whether packages and disks of a node can be handled from here.
var sshWords = map[string]string{
	"ok": "", "missing-rule": "The SSH account may not run pveceph there. Give it the sudo rules for Ceph.",
	"ssh-disabled": "SSH is off for this cluster. Switch it on under Connections.", "unreachable": "SSH does not work there. Perhaps its host key is not confirmed yet, see Server.",
}

// addDisk is the form that makes an OSD.
func (v *cephView) addDisk(panel ui.Element, shut func()) {
	panel.Label("Add a disk").Style(s.Width(520))
	var nodes []string
	if c := v.state.Peek(); c != nil {
		nodes = c.Nodes
	}
	node, typed := ui.NewSignal(first(nodes)), ui.NewSignal("")
	drive, database, log := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
	databaseSize, logSize, class, encrypted, more := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(false)
	last := func(path string) string { return path[strings.LastIndex(path, "/")+1:] }
	ui.Text("Add a disk to Ceph").Style(title)
	choice("Node", node, func() []client.Named { return strung(nodes) })()
	var l *loaded[client.Drives]
	ui.DynamicOn(node.Get, func(on string) {
		if on == "" {
			return
		}
		l = just(v.App, 0, func(ctx context.Context, c *client.Client) (client.Drives, error) {
			return c.CephDrives(ctx, v.cluster, on)
		})
		found := l
		l.failed()
		some := func(all []client.Drive, none string) (out []client.Named) {
			if none != "" {
				out = append(out, client.Named{Name: none})
			}
			for _, d := range all {
				if d.Path != drive.Get() || none == "" {
					out = append(out, client.Named{ID: d.Path, Name: strings.TrimSuffix(d.Path+", "+size(d.Size)+", "+d.Model, ", ")})
				}
			}
			return out
		}
		ui.Watch(func() string {
			for _, d := range found.now().Free {
				return d.Path
			}
			return ""
		}, func(path, _ string) { drive.Set(path); database.Set(""); log.Set("") })
		choice("Disk", drive, func() []client.Named { return some(found.now().Free, "") })()
		ui.Text(func() string {
			switch d := found.now(); {
			case found.first.Get():
				return "Looking for free disks…"
			case d.SSH != "ok" && found.problem.Get() == "":
				return sshWords[d.SSH]
			case len(d.Free) == 0 && found.problem.Get() == "":
				return "This node has no free disk. One with old partitions must be cleared first, in the disks of the node."
			}
			return ""
		}).Style(muted)
		ui.Collapsible("More", more, func() {
			ui.Column().Style(s.Gap(12), wide).Children(func() {
				beside(choice("Its database on", database, func() []client.Named { return some(found.now().Journal, "the same disk") }), entry("Size in GB", databaseSize))
				beside(choice("Its log on", log, func() []client.Named { return some(found.now().Journal, "with the database") }), entry("Size of the log in GB", logSize))
				ui.Field("Kind of disk", func() { ui.TextInput(class).Placeholder("found by Ceph, such as ssd") })
				ui.Checkbox(encrypted, "Encrypt it")
			})
		})
	})
	ui.Text("Everything on the disk is lost.").Style(warning)
	ui.Field("Type the name of the disk to go on", func() { ui.TextInput(typed) }).Description(func() string { return last(drive.Get()) })
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Add it").Disabled(func() bool {
			return drive.Get() == "" || typed.Get() != last(drive.Get()) || l == nil || l.now().SSH != "ok"
		}).OnClick(func() {
			a, okA := whole(databaseSize.Peek())
			b, okB := whole(logSize.Peek())
			if !okA || !okB {
				v.notify("Sizes must be whole numbers, or empty.")
				return
			}
			next, on := client.NewOSD{Drive: drive.Peek(), Database: database.Peek(), Log: log.Peek(), Class: strings.TrimSpace(class.Peek()), Encrypted: encrypted.Peek()}, node.Peek()
			if next.Database != "" {
				next.DBSize = a
			}
			if next.Log != "" {
				next.LogSize = b
			}
			v.run("Add "+next.Drive+" of "+on, on, func(ctx context.Context, c *client.Client) (string, string, error) {
				task, err := c.AddOSD(ctx, v.cluster, on, next)
				return task, on, err
			}, shut)
		})
	})
}

// copies reads how many copies there are, and how many are needed.
func (v *cephView) copies(keeps, needs string, go_ func(keeps, needs int)) {
	a, errA := strconv.Atoi(strings.TrimSpace(keeps))
	b, errB := strconv.Atoi(strings.TrimSpace(needs))
	switch {
	case errA != nil || errB != nil || a < 1 || a > 7 || b < 1 || b > a:
		v.notify("Copies must be a whole number from 1 to 7, and those needed not more than that.")
	case b == 1:
		v.ask.ask("Write with a single copy?", "Guests then go on writing when only one copy is left. If its disk breaks before Ceph made another one, data is lost.", func() { go_(a, b) })
	default:
		go_(a, b)
	}
}

func (v *cephView) pool(panel ui.Element, p client.Pool, shut func()) {
	there := p.Name != ""
	panel.Label("Pool").Style(s.Width(520))
	name, use, rule, scale := ui.NewSignal(p.Name), ui.NewSignal(p.Use), ui.NewSignal(p.Rule), ui.NewSignal(p.Scale)
	keeps, needs, share, room := ui.NewSignal(plainNumber(p.Keeps)), ui.NewSignal(plainNumber(p.Needs)), ui.NewSignal(""), ui.NewSignal("")
	storage := ui.NewSignal(true)
	if !slices.Contains([]string{"on", "warn", "off"}, p.Scale) { // an old Ceph does not say
		scale.Set("on")
	}
	if there {
		ui.Text("Change the pool “" + p.Name + "”").Style(title)
	} else {
		ui.Text("Add a pool").Style(title)
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, choice("For", use, func() []client.Named {
			return []client.Named{{ID: "rbd", Name: "Disks of guests"}, {ID: "cephfs", Name: "Files"}, {ID: "rgw", Name: "Objects"}}
		}))
	}
	beside(entry("Copies", keeps), entry("Copies needed to write", needs))
	ui.Text("Three copies, of which two are needed, survive the loss of a node.").Style(muted)
	beside(choice("Rule for places", rule, func() []client.Named {
		out := []client.Named{{Name: "the usual one"}}
		if c := v.state.Get(); c != nil {
			for _, r := range c.Rules {
				out = append(out, client.Named{ID: r.Name, Name: r.Name})
			}
		}
		return out
	}), choice("Number of placement groups", scale, func() []client.Named {
		return []client.Named{{ID: "on", Name: "set by Ceph"}, {ID: "warn", Name: "only advised by Ceph"}, {ID: "off", Name: "left alone"}}
	}))
	empty := "not set"
	if there {
		empty = "stays as it is"
	}
	beside(func() { ui.Field("Share it will take, 0 to 1", func() { ui.TextInput(share).Placeholder(empty) }) }, func() { ui.Field("Or its size in GB", func() { ui.TextInput(room).Placeholder(empty) }) })
	if !there {
		ui.Checkbox(storage, "Add it as a storage of the cluster")
	}
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Save").OnClick(func() {
			next := client.PoolPlan{Name: strings.TrimSpace(name.Peek()), Use: use.Peek(), Rule: rule.Peek(), Scale: scale.Peek(), Storage: storage.Peek()}
			if text := strings.TrimSpace(share.Peek()); text != "" {
				n, err := strconv.ParseFloat(strings.Replace(text, ",", ".", 1), 64)
				if err != nil {
					v.notify("The share must be a number from 0 to 1.")
					return
				}
				next.Share = &n
			}
			var ok bool
			if next.Size, ok = whole(room.Peek()); !ok || next.Name == "" {
				v.notify("Give the pool a name. Its size must be a whole number, or empty.")
				return
			}
			v.copies(keeps.Peek(), needs.Peek(), func(a, b int) {
				next.Keeps, next.Needs = a, b
				v.run("Save the pool "+next.Name, "", func(ctx context.Context, c *client.Client) (string, string, error) {
					return c.SavePool(ctx, v.cluster, next, there)
				}, shut)
			})
		})
	})
}

var serviceWords = map[string]string{"mon": "monitor", "mgr": "manager", "mds": "metadata server"}

func (v *cephView) services() {
	list := ui.NewMemoFunc(func() []client.CephService {
		if c := v.state.Get(); c != nil {
			return c.Services()
		}
		return nil
	}, nil)
	id := client.CephService.ID
	chosen, adding := ui.NewSignal(""), ui.NewSignal(false)
	current := ui.NewMemoFunc(func() *client.CephService { return pick(list.Get(), id, chosen.Get()) }, nil)
	called := func(one client.CephService) string { return "the " + serviceWords[one.Kind] + " " + one.Name }
	act := func(action, done string) {
		one := *current.Peek()
		v.change(done, func(ctx context.Context, c *client.Client) error {
			return c.RunCephService(ctx, v.cluster, one.Node, one.ID(), action, false)
		}, v.again)
	}
	stop := func(action, word string) func() {
		return func() {
			one := *current.Peek()
			says, blocked, _ := v.judged(one.Node, one.ID(), "stop", true)
			v.gone.Set(&loss{what: word + " " + called(one) + "?", lost: map[string]string{
				"mon": "Ceph needs more than half of its monitors to work.", "mgr": "Another manager takes over, if there is one.", "mds": "Another metadata server takes over, if one waits. Otherwise the filesystem stands still.",
			}[one.Kind], label: word + " it", mild: true, more: says, blocked: blocked, do: func() { act(action, one.ID()+": "+strings.ToLower(word)+" is asked for") }})
		}
	}
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a service").OnClick(func() { adding.Set(true) })
		ui.Button("Start").Disabled(none).OnClick(func() { act("start", current.Peek().ID()+" starts") })
		ui.Button("Stop").Disabled(none).OnClick(stop("stop", "Stop"))
		ui.Button("Restart").Disabled(none).OnClick(stop("restart", "Restart"))
		ui.Button("Destroy").Disabled(none).OnClick(func() {
			one := *current.Peek()
			says, blocked, forced := v.judged(one.Node, one.ID(), "destroy", one.Kind != "mon")
			v.gone.Set(&loss{name: one.Name, what: "Destroy " + called(one) + "?", label: "Destroy it", lost: "It goes from " + one.Node + ". No data of guests is lost. A new one can be made.", more: says, blocked: blocked, do: func() {
				force := forced()
				v.run("Destroy "+one.ID(), one.Node, func(ctx context.Context, c *client.Client) (string, string, error) {
					task, err := c.RemoveCephService(ctx, v.cluster, one, force)
					return task, one.Node, err
				})
			}})
		})
	})
	ui.Table(list, id, []ui.TableColumn{{Title: "Service", MinWidth: 140}, {Title: "Name", MinWidth: 120}, {Title: "Node", MinWidth: 120}, {Title: "State", Width: 130}, {Title: "Version", Width: 110}}, func(one client.CephService, col int) {
		ui.Text([...]string{upper(serviceWords[one.Kind]), one.Name, one.Node, one.State, one.Version}[col]).Style(single)
	}).Select(chosen).RowLabel(id).Label("Services").Style(s.Grow(1))
	ui.Dialog(adding, func(panel ui.Element) { v.addService(panel, func() { adding.Set(false) }) })
}

func (v *cephView) addService(panel ui.Element, shut func()) {
	panel.Label("Add a service").Style(s.Width(440))
	kinds, kind := []string{"mon", "mgr", "mds"}, ui.NewSignal(0)
	var nodes []string
	if c := v.state.Peek(); c != nil {
		nodes = c.Nodes
	}
	node, address, name := ui.NewSignal(first(nodes)), ui.NewSignal(""), ui.NewSignal("")
	ui.Text("Add a service").Style(title)
	ui.Segmented(kind, "Monitor", "Manager", "Metadata server")
	ui.Text(func() string {
		return [...]string{"Three or five monitors are usual, each on its own node. An even number helps nothing.", "One manager works, and others wait to take over. Two or three are usual.", "A filesystem needs one. A second one waits to take over."}[kind.Get()]
	}).Style(muted)
	choice("Node", node, func() []client.Named { return strung(nodes) })()
	ui.DynamicOn(kind.Get, func(k int) {
		switch kinds[k] {
		case "mon":
			ui.Field("Address", func() { ui.TextInput(address).Placeholder("found by Proxmox") })
		case "mds":
			ui.Field("Name", func() { ui.TextInput(name).Placeholder("the name of the node") })
		}
	})
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Add it").Disabled(func() bool { return node.Get() == "" }).OnClick(func() {
			k, on := kinds[kind.Peek()], node.Peek()
			detail := strings.TrimSpace(map[string]*ui.Signal[string]{"mon": address, "mds": name, "mgr": ui.NewSignal("")}[k].Peek())
			v.run("Add a "+serviceWords[k]+" on "+on, on, func(ctx context.Context, c *client.Client) (string, string, error) {
				task, err := c.AddCephService(ctx, v.cluster, on, k, detail)
				return task, on, err
			}, shut)
		})
	})
}

func (v *cephView) files() {
	l := load(v.App, 0, func(ctx context.Context, c *client.Client) ([]client.FileSystem, error) {
		return c.FileSystems(ctx, v.cluster)
	})
	ui.Watch(v.task.Get, func(now, _ taskRef) {
		if now.id == "" {
			l.again()
		}
	})
	name := func(f client.FileSystem) string { return f.Name }
	chosen, adding := ui.NewSignal(""), ui.NewSignal(false)
	current := ui.NewMemoFunc(func() *client.FileSystem { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a filesystem").OnClick(func() { adding.Set(true) })
		ui.Button("Destroy").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			f, pools, storages := *current.Peek(), ui.NewSignal(true), ui.NewSignal(true)
			text := "Every file in it is lost. No storage may still use it, and its metadata servers must be stopped."
			if len(f.Storages) > 0 {
				text = "Every file in it is lost, with the backups, discs and templates on the storage " + strings.Join(f.Storages, ", ") + ". That storage must be switched off first, and the metadata servers stopped."
			}
			v.gone.Set(&loss{name: f.Name, what: "Destroy the filesystem “" + f.Name + "”?", lost: text, label: "Destroy it", more: func() {
				ui.Checkbox(pools, "Destroy its pools too: "+strings.Join(append([]string{f.Metadata}, f.Data...), ", "))
				ui.Checkbox(storages, "Take the storages on it away too")
			}, do: func() {
				v.run("Destroy the filesystem "+f.Name, "", func(ctx context.Context, c *client.Client) (string, string, error) {
					return c.DeleteFileSystem(ctx, v.cluster, f.Name, pools.Peek(), storages.Peek())
				})
			}})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No filesystem. One holds files such as backups, discs and templates, for all nodes at once.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Filesystem", MinWidth: 140}, {Title: "Pool of files", MinWidth: 160}, {Title: "Pool of names", MinWidth: 160}, {Title: "Storages", MinWidth: 140}}, func(f client.FileSystem, col int) {
		ui.Text([...]string{f.Name, strings.Join(f.Data, ", "), f.Metadata, strings.Join(f.Storages, ", ")}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Filesystems").Style(s.Grow(1))
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a filesystem").Style(s.Width(420))
		called, storage := ui.NewSignal("cephfs"), ui.NewSignal(true)
		ui.Text("Add a filesystem").Style(title)
		ui.Text("Ceph makes two pools for it.").Style(muted)
		ui.Field("Name", func() { ui.TextInput(called).Focus() })
		ui.Checkbox(storage, "Add it as a storage of the cluster")
		ui.Show(func() bool { c := v.state.Get(); return c != nil && len(c.FileServers.List) == 0 }, func() {
			ui.Text("It needs a metadata server. Add one under Services first.").Style(warning)
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add it").Disabled(func() bool { return strings.TrimSpace(called.Get()) == "" }).OnClick(func() {
				name, add := strings.TrimSpace(called.Peek()), storage.Peek()
				v.run("Add the filesystem "+name, "", func(ctx context.Context, c *client.Client) (string, string, error) {
					return c.AddFileSystem(ctx, v.cluster, name, add)
				}, func() { adding.Set(false) })
			})
		})
	})
}

// places lists the nodes with what they lack for Ceph. running is true when the
// cluster has a Ceph already.
func (v *cephView) places(running bool) {
	type look struct {
		client.CephPlaces
		still []string
	}
	l := just(v.App, 0, func(ctx context.Context, c *client.Client) (out look, err error) {
		if out.CephPlaces, err = c.CephPlaces(ctx, v.cluster); err == nil && running {
			out.still, err = c.StillNodes(ctx, v.cluster)
		}
		return out, err
	})
	type place struct {
		client.CephNode
		still bool
	}
	list := ui.NewMemoFunc(func() (out []place) {
		for _, n := range l.now().Nodes {
			out = append(out, place{n, slices.Contains(l.now().still, n.Name)})
		}
		return out
	}, nil)
	name := func(n place) string { return n.Name }
	chosen, installing, watched, starting := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
	current := ui.NewMemoFunc(func() *place { return pick(list.Get(), name, chosen.Get()) }, nil)
	not := func(ok func(*place) bool) func() bool {
		return func() bool { n := current.Get(); return n == nil || !n.Online || !ok(n) }
	}
	still := func() bool { n := current.Get(); return n != nil && n.still }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Install packages").Disabled(not(func(n *place) bool { return n.Ceph == "absent" && n.SSH == "ok" })).OnClick(func() { installing.Set(chosen.Peek()) })
		ui.Button("Last installation").Disabled(not(func(n *place) bool { return n.SSH == "ok" })).OnClick(func() { watched.Set(chosen.Peek()) })
		if !running {
			ui.PrimaryButton("Start Ceph here").Disabled(not(func(n *place) bool { return n.Ceph == "installed" })).OnClick(func() { starting.Set(chosen.Peek()) })
		} else {
			ui.Button(func() string {
				if still() {
					return "Copy its data again"
				}
				return "Do not copy its data"
			}).Disabled(not(func(n *place) bool { return n.SSH == "ok" })).OnClick(func() {
				node, on := chosen.Peek(), !ui.Untrack(still)
				title, text, done := "Work on "+node+"?", "While it is away, Ceph does not copy the data of its disks to other nodes. Ceph refuses this if data would become unreachable. Take it back when the node is there again.", "Ceph waits for "+node
				if !on {
					title, text, done = "Is the work on "+node+" done?", "Ceph copies the data of its disks again when they are gone. This is refused until all of them run.", "Ceph copies the data of "+node+" again"
				}
				v.ask.ask(title, text, func() {
					v.change(done, func(ctx context.Context, c *client.Client) error {
						return c.KeepStill(ctx, v.cluster, node, on, false)
					}, l.again)
				})
			})
		}
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.Table(list, name, []ui.TableColumn{{Title: "Node", MinWidth: 110}, {Title: "Ceph", MinWidth: 170}, {Title: "Proxmox", Width: 90}, {Title: "Networks", MinWidth: 200}, {Title: "What is missing", MinWidth: 220}}, func(n place, col int) {
		var nets []string
		for _, w := range n.Networks {
			nets = append(nets, w.Network)
		}
		state := map[string]string{"absent": "no packages", "installed": "packages are there", "initialized": "takes part"}[n.Ceph]
		if !n.Online {
			state = "the node is down"
		}
		if n.still {
			state += ", its data stays"
		}
		ui.Text([...]string{n.Name, state, n.Version, strings.Join(nets, ", "), sshWords[n.SSH]}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Nodes").Style(s.Grow(1))
	ui.DialogFor(installing, func(node string, panel ui.Element) {
		v.install(panel, node, ui.Untrack(l.now).CephPlaces, func(started bool) {
			installing.Set("")
			if started {
				watched.Set(node)
			}
		})
	})
	ui.DialogFor(watched, func(node string, panel ui.Element) {
		v.installation(panel, node, func() { watched.Set(""); l.again() })
	})
	ui.DialogFor(starting, func(node string, panel ui.Element) {
		if n := pick(list.Peek(), name, node); n != nil {
			v.start(panel, n.CephNode, func() { starting.Set("") })
		}
	})
}

func (v *cephView) install(panel ui.Element, node string, p client.CephPlaces, shut func(started bool)) {
	panel.Label("Install Ceph").Style(s.Width(460))
	sources, source, release := []string{"no-subscription", "enterprise", "manual"}, ui.NewSignal(0), ui.NewSignal(first(p.Releases))
	if n := pick(p.Nodes, func(n client.CephNode) string { return n.Name }, node); n != nil && n.Repository == "enterprise" {
		source.Set(1)
	}
	ui.Text("Install Ceph on " + node).Style(title)
	choice("Release", release, func() []client.Named { return strung(p.Releases) })()
	ui.Text("Take the same release on every node.").Style(muted)
	ui.Text("Where the packages come from")
	ui.Segmented(source, "Without subscription", "Enterprise", "Set up by hand")
	ui.Text("This installs packages with apt and takes some minutes. It changes no data.").Style(muted)
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(func() { shut(false) })
		ui.PrimaryButton("Install").Disabled(func() bool { return release.Get() == "" }).OnClick(func() {
			what, from := release.Peek(), sources[source.Peek()]
			v.change("The installation runs", func(ctx context.Context, c *client.Client) error {
				return c.InstallCeph(ctx, v.cluster, node, what, from)
			}, func() { shut(true) })
		})
	})
}

func (v *cephView) installation(panel ui.Element, node string, shut func()) {
	panel.Label("Installation").Style(s.Width(720), s.MaxWidth(720))
	type step struct{ state, log string }
	l := just(v.App, 3*time.Second, func(ctx context.Context, c *client.Client) (out step, err error) {
		out.state, out.log, err = c.CephInstallation(ctx, v.cluster, node)
		return out, err
	})
	ui.Text("Installation on " + node).Style(title)
	ui.Text(func() string {
		return map[string]string{"RUNNING": "It runs. You can close this window.", "COMPLETED": "It is done.", "FAILED": "It failed.", "UNKNOWN": "Nothing was installed from here."}[l.now().state]
	}).Style(muted)
	l.failed()
	ui.ScrollView().Style(s.Height(320), wide, s.Background(s.Palette.Surface), s.Radius(6), s.Padding(8)).Children(func() {
		ui.Text(func() string { return l.now().log }).Style(s.FontSize(12), s.Font("Menlo")).Selectable()
	})
	ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(shut) })
}

// start is the form that makes a Ceph.
func (v *cephView) start(panel ui.Element, n client.CephNode, shut func()) {
	panel.Label("Start Ceph").Style(s.Width(480))
	nets := make([]client.Named, 0, len(n.Networks))
	for _, w := range n.Networks {
		nets = append(nets, client.Named{ID: w.Network, Name: w.Network + " on " + w.Card})
	}
	network, second, keeps, needs := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("3"), ui.NewSignal("2")
	if len(nets) > 0 {
		network.Set(nets[0].ID)
	}
	ui.Text("Start Ceph on " + n.Name).Style(title)
	choice("Network for guests and nodes", network, func() []client.Named { return nets })()
	choice("Network for copies between disks", second, func() []client.Named {
		return append([]client.Named{{Name: "the same one"}}, nets...)
	})()
	ui.Text("Both are hard to change later. Copies need a fast network, 10 Gbit/s or more.").Style(muted)
	beside(entry("Copies", keeps), entry("Copies needed to write", needs))
	ui.Text("Pools made later start with these numbers. This makes the first monitor on this node.").Style(muted)
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(shut)
		ui.PrimaryButton("Start").Disabled(func() bool { return network.Get() == "" }).OnClick(func() {
			v.copies(keeps.Peek(), needs.Peek(), func(a, b int) {
				one, two := network.Peek(), second.Peek()
				v.run("Start Ceph on "+n.Name, n.Name, func(ctx context.Context, c *client.Client) (string, string, error) {
					task, err := c.StartCeph(ctx, v.cluster, n.Name, one, two, a, b)
					return task, n.Name, err
				}, shut)
			})
		})
	})
}
