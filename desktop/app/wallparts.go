package app

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var logLevels = append([]client.Named{{Name: "no"}, {ID: "nolog", Name: "no, whatever is usual"}}, strung([]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"})...)

// wallSettings is the form for the switches few people change. save gets those
// that are other than before, or nothing.
func (a *App) wallSettings(panel ui.Element, w client.Wall, was client.WallOptions, save func(map[string]any)) {
	panel.Label("Settings of the firewall").Style(s.Width(520))
	ui.Text("Settings of the firewall").Style(title)
	levels := map[string]*ui.Signal[string]{}
	level := func(label, name string) func() {
		levels[name] = ui.NewSignal(cmp.Or(string(was[name]), "nolog"))
		return choice(label, levels[name], func() []client.Named {
			return append([]client.Named{{ID: "nolog", Name: "nothing"}}, logLevels[2:]...)
		})
	}
	ui.Text("What no rule names can be written to the log.").Style(muted)
	beside(level("Coming in", "log_level_in"), level("Going out", "log_level_out"))
	switches := map[string]*ui.Signal[string]{}
	flag := func(name, label string) func() {
		switches[name] = ui.NewSignal(string(was[name]))
		return choice(label, switches[name], func() []client.Named {
			all := []client.Named{{ID: "1", Name: "yes"}, {ID: "0", Name: "no"}}
			if was[name] == "" { // it cannot be unset from here
				all = append([]client.Named{{Name: "as usual"}}, all...)
			}
			return all
		})
	}
	switch {
	case w.Guest != nil:
		beside(flag("macfilter", "Only its own MAC address"), flag("ipfilter", "Only its own IP addresses"))
		beside(flag("dhcp", "May use DHCP"), flag("ndp", "May use NDP"), flag("radv", "May send router advertisements"))
		ui.Text("With “only its own IP addresses”, the guest can use those of the address sets ipfilter-net0, ipfilter-net1 and so on.").Style(muted)
	case w.Node != "":
		beside(flag("nosmurfs", "Drop smurf packets"), flag("tcpflags", "Drop odd TCP flags"), flag("ndp", "Allow NDP"))
	}
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(func() { save(nil) })
		ui.PrimaryButton("Save").OnClick(func() {
			out := map[string]any{}
			for name, v := range levels {
				if v.Peek() != cmp.Or(string(was[name]), "nolog") {
					out[name] = v.Peek()
				}
			}
			for name, v := range switches {
				if now := v.Peek(); now != string(was[name]) {
					out[name] = map[string]int{"1": 1, "0": 0}[now]
				}
			}
			save(out)
		})
	})
}

// packets shows the log of a firewall.
func (a *App) packets(panel ui.Element, at func() client.Wall, shut func()) {
	panel.Label("Log of the firewall").Style(s.Width(980), s.MaxWidth(980), s.Height(600))
	spans, span := []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}, ui.NewSignal(1)
	search := ui.NewSignal("")
	var since atomic.Int64
	since.Store(int64(spans[1]))
	type read struct {
		all  []client.Packet
		gaps []string
	}
	l := just(a, 10*time.Second, func(ctx context.Context, c *client.Client) (v read, err error) {
		v.all, v.gaps, err = c.Packets(ctx, at(), time.Duration(since.Load()))
		return v, err
	})
	ui.Watch(span.Get, func(now, _ int) { since.Store(int64(spans[now])); l.again() })
	ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
		ui.Text("Log of the firewall").Style(title, push)
		ui.Segmented(span, "10 minutes", "1 hour", "6 hours", "1 day")
		ui.SearchField(search).Label("Search the log").Style(s.Width(200))
	})
	port := func(address string, p *int) string {
		if p == nil {
			return address
		}
		return address + " port " + itoa(*p)
	}
	list := ui.NewMemoFunc(func() (out []client.Packet) {
		for _, p := range l.now().all {
			if has(search.Get(), p.Raw, p.Node, p.Group, p.Action) {
				out = append(out, p)
			}
		}
		return out
	}, nil)
	l.failed()
	ui.Show(func() bool { return len(list.Get()) == 0 && l.problem.Get() == "" }, func() {
		ui.Text(func() string {
			if l.first.Get() {
				return "Reading…"
			}
			return "Nothing was written. Only rules with a log level, and the settings of the firewall, write to it."
		}).Style(muted)
	})
	ui.Table(list, func(p client.Packet) string { return p.ID }, []ui.TableColumn{{Title: "Time", Width: 150}, {Title: "Node", Width: 80}, {Title: "Guest", Width: 60}, {Title: "Way", Width: 45}, {Title: "Done", Width: 80}, {Title: "From", MinWidth: 170}, {Title: "To", MinWidth: 170}, {Title: "What", Width: 60}, {Title: "Decided by", MinWidth: 110}}, func(p client.Packet, col int) {
		guest, by := "", "a rule"
		if p.VMID != nil && *p.VMID > 0 {
			guest = itoa(*p.VMID)
		}
		switch {
		case p.Policy:
			by = "no rule named it"
		case p.Group != "":
			by = "the group " + p.Group
		}
		ui.Text([...]string{p.Time().Format("2006-01-02 15:04:05"), p.Node, guest, p.Way, strings.ToLower(p.Action), port(p.Source, p.FromPort), port(p.Dest, p.ToPort), p.Proto, by}[col]).Style(single)
	}).RowLabel(func(p client.Packet) string { return p.Raw }).Label("Log").Style(s.Grow(1), wide)
	ui.Text(func() string { return strings.Join(l.now().gaps, " ") }).Style(muted)
	ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(shut) })
}

// newNamed asks for a name and a comment.
func (a *App) newNamed(open *ui.Signal[bool], what, hint string, add func(ctx context.Context, c *client.Client, name, comment string) error, done func(name string)) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label(what).Style(s.Width(420))
		name, comment := ui.NewSignal(""), ui.NewSignal("")
		ui.Text(what).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() }).Description(hint)
		entry("Comment", comment)()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Add it").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" }).OnClick(func() {
				n, text := strings.TrimSpace(name.Peek()), strings.TrimSpace(comment.Peek())
				a.change("“"+n+"” is added", func(ctx context.Context, c *client.Client) error { return add(ctx, c, n, text) }, func() { open.Set(false); done(n) })
			})
		})
	})
}

func (a *App) groups(cluster string) {
	type look struct {
		all      []client.Group
		users    map[string][]client.GroupUser
		complete bool
	}
	l := just(a, 0, func(ctx context.Context, c *client.Client) (v look, err error) {
		if v.all, err = c.Groups(ctx, cluster); err == nil {
			v.users, v.complete, err = c.GroupUsers(ctx, cluster)
		}
		return v, err
	})
	type row struct {
		client.Group
		used string
	}
	list := ui.NewMemoFunc(func() (out []row) {
		v := l.now()
		for _, g := range v.all {
			var by []string
			for _, u := range v.users[g.Name] {
				by = append(by, u.Name)
			}
			used := strings.Join(by, ", ")
			if !v.complete {
				used = strings.TrimPrefix(used+", perhaps more", ", ")
			}
			out = append(out, row{g, cmp.Or(used, "no guest")})
		}
		return out
	}, nil)
	name := func(g row) string { return g.Name }
	chosen, adding, gone := ui.NewSignal(""), ui.NewSignal(false), losses()
	ui.Row().Style(bar).Children(func() {
		ui.Button("New group").OnClick(func() { adding.Set(true) })
		ui.Button("Delete the group").Disabled(func() bool { return pick(list.Get(), name, chosen.Get()) == nil }).OnClick(func() {
			g := *pick(list.Peek(), name, chosen.Peek())
			gone.Set(&loss{name: g.Name, what: "Delete the group “" + g.Name + "”?", label: "Delete it",
				lost: "Its " + itoa(len(g.Rules)) + " rules go with it. It is used by: " + g.used + ". Take it out of their rules first, because a rule that names no group is an error.",
				do: func() {
					a.change("“"+g.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteGroup(ctx, cluster, g.Group) }, l.again)
				}})
		})
		ui.Text("Rules that several firewalls share.").Style(muted, push)
		ui.Button("Refresh").Label("Refresh groups").OnClick(l.again)
	})
	a.newNamed(adding, "New group", "Letters, digits, dash and underscore.", func(ctx context.Context, c *client.Client, name, comment string) error {
		return c.AddGroup(ctx, cluster, name, comment)
	}, func(name string) { l.again(); chosen.Set(name) })
	l.failed()
	ui.Table(list, name, []ui.TableColumn{{Title: "Group", MinWidth: 140}, {Title: "Rules", Width: 60, Align: s.End}, {Title: "Used by", MinWidth: 200}, {Title: "Comment", MinWidth: 160}}, func(g row, col int) {
		ui.Text([...]string{g.Name, itoa(len(g.Rules)), g.used, g.Comment}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Groups").Style(s.Height(200))
	ui.DynamicOn(chosen.Get, func(group string) {
		if group == "" {
			ui.Text("Choose a group to see its rules.").Style(muted, s.Padding(8, 12))
			return
		}
		a.rulesOf(func() client.Wall { return client.Wall{Cluster: cluster, Group: group} }, l.again)
	})
}

func (a *App) addressSets(cluster string) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.IPSet, error) { return c.IPSets(ctx, cluster) })
	name := func(v client.IPSet) string { return v.Name }
	chosen, entry_, adding, more, gone := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(false), losses()
	current := ui.NewMemoFunc(func() *client.IPSet { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	list := ui.NewMemoFunc(func() []client.IPEntry {
		if v := current.Get(); v != nil {
			return v.Entries
		}
		return nil
	}, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("New set").OnClick(func() { adding.Set(true) })
		ui.Button("Delete the set").Disabled(none).OnClick(func() {
			v := *current.Peek()
			gone.Set(&loss{name: v.Name, what: "Delete the set “" + v.Name + "”?", label: "Delete it", lost: "Its " + itoa(len(v.Entries)) + " addresses go with it. Rules that name +" + v.Name + " are then an error, so change them first.", do: func() {
				a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteIPSet(ctx, cluster, v) }, l.again)
			}})
		})
		ui.Text("A rule names a set as +name. The set “blacklist” is always dropped.").Style(muted, push, single)
		ui.Button("Refresh").OnClick(l.again)
	})
	a.newNamed(adding, "New set", "Letters, digits, dash and underscore.", func(ctx context.Context, c *client.Client, name, comment string) error {
		return c.AddIPSet(ctx, cluster, name, comment)
	}, func(name string) { l.again(); chosen.Set(name) })
	l.shows("No sets.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Set", MinWidth: 160}, {Title: "Addresses", Width: 90, Align: s.End}, {Title: "Comment", MinWidth: 220}}, func(v client.IPSet, col int) {
		ui.Text([...]string{v.Name, itoa(len(v.Entries)), v.Comment}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Sets").Style(s.Height(200))
	cidr := func(e client.IPEntry) string { return e.CIDR }
	q := questions()
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add an address").Disabled(none).OnClick(func() { more.Set(true) })
		ui.Button("Take out").Disabled(func() bool { return none() || pick(list.Get(), cidr, entry_.Get()) == nil }).OnClick(func() {
			set, one := chosen.Peek(), entry_.Peek()
			q.ask("Take "+one+" out of “"+set+"”?", "Rules with this set no longer hold for it.", func() {
				a.change(one+" is taken out", func(ctx context.Context, c *client.Client) error { return c.DeleteIPEntry(ctx, cluster, set, one) }, l.again)
			})
		})
	})
	ui.Table(list, cidr, []ui.TableColumn{{Title: "Address", MinWidth: 200}, {Title: "Belongs to it", Width: 110}, {Title: "Comment", MinWidth: 220}}, func(e client.IPEntry, col int) {
		ui.Text([...]string{e.CIDR, yesNo[e.Not != "1"], e.Comment}[col]).Style(single)
	}).Select(entry_).RowLabel(cidr).Label("Addresses").Style(s.Grow(1))
	ui.Dialog(more, func(panel ui.Element) {
		panel.Label("Add an address").Style(s.Width(420))
		address, comment, not := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false)
		ui.Text("Add an address").Style(title)
		ui.Field("Address", func() { ui.TextInput(address).Focus() }).Description("An address, a network such as 10.0.0.0/24, or an alias.")
		entry("Comment", comment)()
		ui.Checkbox(not, "Leave it out of a larger network in this set")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { more.Set(false) })
			ui.PrimaryButton("Add it").Disabled(func() bool { return strings.TrimSpace(address.Get()) == "" }).OnClick(func() {
				set, e := chosen.Peek(), client.IPEntry{CIDR: strings.TrimSpace(address.Peek()), Comment: strings.TrimSpace(comment.Peek())}
				if not.Peek() {
					e.Not = "1"
				}
				a.change(e.CIDR+" is added", func(ctx context.Context, c *client.Client) error { return c.AddIPEntry(ctx, cluster, set, e) }, func() { more.Set(false); l.again() })
			})
		})
	})
}

func (a *App) aliases(cluster string) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Alias, error) { return c.Aliases(ctx, cluster) })
	name := func(v client.Alias) string { return v.Name }
	chosen, edited, gone := ui.NewSignal(""), ui.NewSignal[*client.Alias](nil), losses()
	current := ui.NewMemoFunc(func() *client.Alias { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	change := func(v client.Alias) { edited.Set(&v) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New alias").OnClick(func() { edited.Set(&client.Alias{}) })
		ui.Button("Change").Disabled(none).OnClick(func() { change(*current.Peek()) })
		ui.Button("Delete").Disabled(none).OnClick(func() {
			v := *current.Peek()
			gone.Set(&loss{name: v.Name, what: "Delete the alias “" + v.Name + "”?", lost: "Rules and sets that name it are then an error, so change them first.", label: "Delete it", do: func() {
				a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteAlias(ctx, cluster, v.Name) }, l.again)
			}})
		})
		ui.Text("A name for an address or a network, which rules can use.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No aliases.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Alias", MinWidth: 160}, {Title: "Address", MinWidth: 180}, {Title: "Comment", MinWidth: 220}}, func(v client.Alias, col int) {
		ui.Text([...]string{v.Name, v.CIDR, v.Comment}[col]).Style(single)
	}).Select(chosen).OnActivate(change).RowLabel(name).Label("Aliases").Style(s.Grow(1))
	ui.DialogFor(edited, func(v *client.Alias, panel ui.Element) {
		panel.Label("Alias").Style(s.Width(420))
		called, address, comment, there := ui.NewSignal(v.Name), ui.NewSignal(v.CIDR), ui.NewSignal(v.Comment), v.Name != ""
		if there {
			ui.Text("Change “" + v.Name + "”").Style(title)
		} else {
			ui.Text("New alias").Style(title)
			ui.Field("Name", func() { ui.TextInput(called).Focus() })
		}
		ui.Field("Address or network", func() { ui.TextInput(address).Placeholder("10.0.0.0/24") })
		entry("Comment", comment)()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { edited.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(called.Get()) == "" || strings.TrimSpace(address.Get()) == "" }).OnClick(func() {
				next := client.Alias{Name: strings.TrimSpace(called.Peek()), CIDR: strings.TrimSpace(address.Peek()), Comment: strings.TrimSpace(comment.Peek())}
				a.change("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveAlias(ctx, cluster, next, there) }, func() { edited.Set(nil); l.again() })
			})
		})
	})
}

// filtered lists the guests of a cluster and whether a firewall filters them.
func (a *App) filtered(cluster string) {
	type look struct {
		all  []client.Filtered
		busy bool
	}
	var fresh atomic.Bool
	l := just(a, 0, func(ctx context.Context, c *client.Client) (v look, err error) {
		v.all, v.busy, err = c.FilteredGuests(ctx, cluster, fresh.Swap(false))
		for v.busy && len(v.all) == 0 && err == nil { // it reads every guest at first
			select {
			case <-ctx.Done():
				return v, ctx.Err()
			case <-time.After(time.Second):
			}
			v.all, v.busy, err = c.FilteredGuests(ctx, cluster, false)
		}
		return v, err
	})
	again := func() { fresh.Store(true); l.again() }
	id := func(f client.Filtered) string { return f.Kind + "/" + f.VMID }
	open, chosen, q := ui.NewSignal(false), ui.NewSignal(""), questions()
	list := ui.NewMemoFunc(func() []client.Filtered {
		all := slices.Clone(l.now().all)
		if open.Get() {
			all = slices.DeleteFunc(all, func(f client.Filtered) bool { return f.All != nil && *f.All })
		}
		return all
	}, nil)
	current := ui.NewMemoFunc(func() *client.Filtered { return pick(list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Turn on").Disabled(func() bool { f := current.Get(); return f == nil || f.All != nil && *f.All }).OnClick(func() {
			f := *current.Peek()
			ref := f.Ref(cluster)
			q.ask("Turn the firewall of “"+f.Name+"” on?", "This covers all its network cards. What no rule accepts is cut off at once, so check its rules first.", func() {
				a.change("The firewall of “"+f.Name+"” is on", func(ctx context.Context, c *client.Client) error {
					return c.SetWall(ctx, client.Wall{Cluster: cluster, Guest: &ref}, map[string]any{"enable": 1})
				}, again)
			})
		})
		ui.Checkbox(open, "Only those without")
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(again)
	})
	l.failed()
	ui.Show(l.first.Get, func() { ui.Text("Looking at every guest…").Style(muted, s.Padding(8, 12)) })
	word := func(b *bool) string {
		if b == nil {
			return "unknown"
		}
		return map[bool]string{true: "on", false: "off"}[*b]
	}
	ui.Table(list, id, []ui.TableColumn{{Title: "Guest", MinWidth: 160}, {Title: "Number", Width: 80}, {Title: "Node", MinWidth: 100}, {Title: "State", Width: 90}, {Title: "Firewall", Width: 90}, {Title: "On its cards", Width: 100}, {Title: "Filtered", Width: 90}}, func(f client.Filtered, col int) {
		text := ui.Text([...]string{f.Name, f.VMID, f.Node, f.Status, word(f.Options), word(f.Cards), word(f.All)}[col]).Style(single)
		if col == 6 && f.All != nil && !*f.All {
			text.Style(warning)
		}
	}).Select(chosen).RowLabel(func(f client.Filtered) string { return f.Name }).Label("Guests").Style(s.Grow(1))
}
