package app

import (
	"context"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// preparing is the page with what makes migrations go well: software on the
// nodes, networks and limits.
func (a *App) preparing() {
	a.guarded("Preparation", false, []string{mayMigrate}, func(h client.Held) {
		ui.Row().Style(bar).Children(func() {
			ui.Text("Preparation").Style(title)
			ui.Text("What makes migrations go well").Style(muted)
		})
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Connection, error) { return c.Connections(ctx) })
		l.shows("There is no connection yet.")
		ui.DynamicOn(func() int { return len(l.list.Get()) }, func(n int) {
			if n == 0 {
				return
			}
			all, tab := l.list.Peek(), ui.NewSignal(0)
			ui.Tabs(tab, "Nodes", "Networks", "Limits").Style(s.Padding(0, 12))
			ui.TabPanels(tab, func() { a.readiness(all, h.Has("node.manage")) }, func() { a.networkMaps(all) }, func() { a.limits(all, h.Has("connection.manage")) }).Style(s.Grow(1), s.Align(s.Stretch))
		})
	})
}

// part is something a node must have.
type part struct {
	name string
	has  bool
}

// readiness shows what a node has for migrations, and installs what is missing.
func (a *App) readiness(all []client.Connection, may bool) {
	places, labels := a.nodesUp()
	if len(labels) == 0 {
		ui.Text("No node is up.").Style(muted, s.Padding(8, 12))
		return
	}
	place, again := ui.NewSignal(labels[0]), func() {}
	i := a.installs(may, func() { again() })
	ui.Row().Style(bar).Children(func() {
		ui.Text("Node").Style(muted)
		ui.Select(place, labels).Label("Node").Style(s.Width(260))
		ui.Box().Style(push)
		ui.Button("Look again").OnClick(func() { again() })
	})
	pool := pick(all, func(v client.Connection) string { return v.Kind + v.Way }, client.XCPng+"xapi")
	type found struct {
		tools      client.NodeTools
		warm, xen  client.WarmNode
		why, whyXe string // why the node did not say it is ready
	}
	ui.DynamicOn(place.Get, func(label string) {
		at := client.Way{Target: places[label][0], Node: places[label][1]}
		l := just(a, 0, func(ctx context.Context, c *client.Client) (f found, err error) {
			if f.tools, err = c.NodeTools(ctx, at, 0, ""); err != nil {
				return f, err
			}
			if !f.tools.SSH {
				return f, nil
			}
			if f.warm, err = c.WarmNode(ctx, at, "", "", 0); err != nil {
				f.why, err = err.Error(), nil
			}
			if pool != nil {
				from := at
				from.Source = pool.ID
				if f.xen, err = c.WarmNode(ctx, from, "", "", 0); err != nil {
					f.whyXe, err = err.Error(), nil
				}
			}
			return f, nil
		})
		again = l.again
		ui.ScrollView().Style(s.Grow(1), s.Padding(4, 12, 24), s.Gap(8), s.Align(s.Stretch)).Children(func() {
			i.state()
			settled(l, func(f found) {
				n := need{at: at, newest: true, converts: true}
				show := func(name, about string, parts []part, hints []hint) {
					ui.Text(name).Style(section)
					ui.Text(about).Style(muted)
					for _, p := range parts {
						mark, state := marks[fine], ""
						if !p.has {
							mark, state = marks[stop], ", missing"
						}
						ui.Text(mark + "  " + p.name + state)
					}
					hinting(slices.DeleteFunc(hints, func(h hint) bool { return h.level == fine }))
				}
				if !f.tools.SSH {
					hinting(toolHints(f.tools, n, i))
					return
				}
				warm := n
				warm.way, warm.converts = client.Warm, false
				parts := func(names []string, w client.WarmNode) (out []part) {
					for _, name := range names {
						out = append(out, part{named(toolNames, name), !slices.Contains(w.Missing, name)})
					}
					return out
				}
				if f.why != "" {
					show("Warm migrations from VMware", f.why, nil, nil)
				} else {
					show("Warm migrations from VMware", "The machine runs while it is copied.", parts([]string{"nbdkit", "nbd-client", "vddk-plugin", "vddk-lib"}, f.warm), warmHints(f.warm, warm, i))
				}
				switch {
				case pool == nil:
				case f.whyXe != "":
					show("Warm migrations from XCP-ng", f.whyXe, nil, nil)
				default:
					show("Warm migrations from XCP-ng", "The pool must also offer NBD on one of its networks.", parts([]string{"nbdkit", "nbdkit-nbd-plugin", "nbd-client", "nbdinfo", "nbd-module"}, f.xen), warmHints(f.xen, warm, i))
				}
				version := "virt-v2v"
				if v := f.tools.About; v != nil && v.Version != "" {
					version += " " + v.Version
				}
				t := f.tools
				show("Conversions", "Give a guest the drivers of Proxmox. Machines of Hyper-V, Nutanix and vCenter need this.", []part{
					{version, t.Converter}, {"pv", t.Pipe}, {"nbdkit", t.NBDKit}, {"nbdcopy", t.NBDCopy}, {"the UEFI firmware", t.Firmware}, {"the helper for Windows", t.Guest}, {"the reader of compressed Windows disks", t.NTFS}, {"the drivers for Windows", t.Drivers},
				}, toolHints(t, n, i))
			})
		})
	})
}

// networkMaps changes where the networks of a VMware source go in a cluster.
func (a *App) networkMaps(all []client.Connection) {
	var sources, clusters []client.Named
	for _, v := range all {
		switch v.Kind {
		case client.VMware:
			sources = append(sources, client.Named{ID: v.ID, Name: v.Name})
		case "pve":
			clusters = append(clusters, client.Named{ID: v.ID, Name: v.Name})
		}
	}
	if len(sources) == 0 || len(clusters) == 0 {
		ui.Text("Networks are kept for each VMware and each cluster. Connect both first.").Style(muted, s.Padding(8, 12))
		return
	}
	source, target := ui.NewSignal(sources[0].ID), ui.NewSignal(clusters[0].ID)
	ui.Column().Style(s.Padding(8, 12, 0), s.Gap(8), s.Align(s.Stretch)).Children(func() {
		ui.Text("Forms for a migration begin with these.").Style(muted)
		beside(choice("From", source, func() []client.Named { return sources }), choice("To", target, func() []client.Named { return clusters }))
	})
	type row struct{ name, bridge, vlan *ui.Signal[string] }
	places, labels := a.nodesUp()
	ui.DynamicOn(func() [2]string { return [2]string{source.Get(), target.Get()} }, func(at [2]string) {
		l := just(a, 0, func(ctx context.Context, c *client.Client) ([]client.NetworkMap, error) {
			return c.NetworkMaps(ctx, at[0], at[1])
		})
		bridges := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) {
			for _, label := range labels {
				if places[label][0] == at[1] {
					return c.Bridges(ctx, at[1], places[label][1])
				}
			}
			return nil, nil
		})
		ui.ScrollView().Style(s.Grow(1), s.Padding(4, 12, 24), s.Gap(8), s.Align(s.Stretch)).Children(func() {
			settled(l, func(maps []client.NetworkMap) {
				rows := ui.NewSignalFunc([]*row(nil), nil)
				add := func(m client.NetworkMap) {
					tag := ""
					if m.VLAN != 0 {
						tag = itoa(m.VLAN)
					}
					rows.Set(append(slices.Clone(rows.Peek()), &row{ui.NewSignal(m.Source), ui.NewSignal(m.Bridge), ui.NewSignal(tag)}))
				}
				for _, m := range maps {
					add(m)
				}
				wanted := func() (out []client.NetworkMap, problem string) {
					for _, r := range rows.Get() {
						tag, ok := tagOf(r.vlan.Get())
						name, bridge := strings.TrimSpace(r.name.Get()), r.bridge.Get()
						switch {
						case name == "" || bridge == "":
							problem = "Each line needs a network of VMware and one of the cluster."
						case !ok:
							problem = "A VLAN is a number from 1 to 4094."
						case slices.ContainsFunc(out, func(m client.NetworkMap) bool { return m.Source == name }):
							problem = "“" + name + "” is there twice."
						}
						out = append(out, client.NetworkMap{Source: name, Bridge: bridge, VLAN: tag})
					}
					return out, problem
				}
				ui.Dynamic(func() {
					all := rows.Get()
					if len(all) == 0 {
						ui.Text("Nothing is kept for these two.").Style(muted)
					}
					for i, r := range all {
						n := itoa(i + 1)
						ui.Row().Style(s.Gap(12), s.Align(s.End), wide).Children(func() {
							ui.Column().Style(s.Grow(1), s.Basis(0)).Children(entry("Network of VMware "+n, r.name))
							ui.Column().Style(s.Grow(1), s.Basis(0)).Children(choice("Network of the cluster "+n, r.bridge, func() (out []client.Named) {
								for _, b := range bridges.list.Get() {
									out = append(out, client.Named{ID: b, Name: b})
								}
								return out
							}))
							ui.Column().Style(s.Width(90)).Children(func() { ui.Field("VLAN "+n, func() { ui.TextInput(r.vlan).Placeholder("none") }) })
							ui.Button("Remove").Label("Remove line " + n).OnClick(func() {
								rows.Set(slices.DeleteFunc(slices.Clone(rows.Peek()), func(o *row) bool { return o == r }))
							})
						})
					}
				})
				ui.Text(func() string { _, problem := wanted(); return problem }).Style(muted)
				ui.Row().Style(s.Gap(8)).Children(func() {
					ui.Button("Add a line").OnClick(func() { add(client.NetworkMap{Bridge: first(bridges.list.Peek())}) })
					ui.PrimaryButton("Save").Disabled(func() bool { _, problem := wanted(); return problem != "" }).OnClick(func() {
						these := ui.Untrack(func() []client.NetworkMap { m, _ := wanted(); return m })
						a.change("The networks are kept", func(ctx context.Context, c *client.Client) error { return c.SetNetworkMaps(ctx, at[0], at[1], these) }, l.again)
					})
				})
			})
		})
	})
}

// limits shows how much migrations may do at once, for each connection.
func (a *App) limits(all []client.Connection, may bool) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Settings, err error) {
		for _, v := range all {
			if v.Kind == "pve" || v.Kind == client.VMware || v.Kind == client.XCPng && v.Way == "xapi" {
				one, err := c.Settings(ctx, v.ID)
				if err != nil {
					return nil, err
				}
				out = append(out, one)
			}
		}
		return out, nil
	})
	chosen, opened := ui.NewSignal(""), ui.NewSignal("")
	key := func(v client.Settings) string { return v.ID }
	ui.Row().Style(bar).Children(func() {
		ui.Text("How much migrations may do at once, and how often a warm one copies changes.").Style(muted, push)
		ui.Button("Change").Disabled(func() bool { return !may || pick(l.list.Get(), key, chosen.Get()) == nil }).OnClick(func() { opened.Set(chosen.Peek()) })
	})
	l.shows("No cluster, VMware or XCP-ng pool is connected.")
	usual := func(n *int, unit string) string {
		if n == nil {
			return "as usual"
		}
		return itoa(*n) + unit
	}
	ui.Table(l.list, key, []ui.TableColumn{{Title: "Connection", MinWidth: 140}, {Title: "Kind", Width: 130}, {Title: "Machines at once", MinWidth: 210}, {Title: "Changes are copied every", Width: 170}, {Title: "Fastest", Width: 130}}, func(v client.Settings, col int) {
		at, every, fastest := "–", "–", "–"
		if v.Kind == "pve" {
			at = usual(v.AtOnce, "") + ", per node " + usual(v.AtOnceNode, "")
		} else {
			every, fastest = usual(nil, ""), usual(v.Rate, " MB/s")
			if v.Interval != nil {
				every = lasting(*v.Interval)
			}
			if v.Kind == client.VMware {
				at = "per host " + usual(v.AtOnceHost, "")
			}
		}
		ui.Text([...]string{v.Name, platform(v.Connection), at, every, fastest}[col]).Style(single)
	}).Select(chosen).OnActivate(func(v client.Settings) {
		if may {
			opened.Set(v.ID)
		}
	}).RowLabel(func(v client.Settings) string { return v.Name }).Label("Limits").Style(s.Grow(1))
	ui.DialogFor(opened, func(id string, panel ui.Element) {
		panel.Label("Change the limits").Style(s.Width(480))
		if v := pick(l.list.Peek(), key, id); v != nil {
			a.limitForm(*v, func() { opened.Set("") }, l.again)
		}
	})
}

// limitForm changes the limits of a connection. An empty field is as usual.
func (a *App) limitForm(v client.Settings, end, done func()) {
	type field struct {
		name, label string
		was         *int
		text        *ui.Signal[string]
		times       int // minutes are sent as seconds
		least, most int
	}
	of := func(name, label string, was *int, times, least, most int) *field {
		text := ""
		if was != nil {
			text = itoa(*was / times)
		}
		return &field{name, label, was, ui.NewSignal(text), times, least, most}
	}
	var fields []*field
	compares := ui.NewSignal(v.Compares == nil || *v.Compares)
	if v.Kind == "pve" {
		fields = []*field{of("migrationMaxParallel", "Machines at once", v.AtOnce, 1, 1, mostTogether), of("migrationMaxPerNode", "Machines at once to each node", v.AtOnceNode, 1, 1, mostTogether), of("warmZeroRateLimitMBps", "MB a second while a new disk is emptied, 0 for any speed", v.ZeroRate, 1, 0, 100_000)}
	} else {
		if v.Kind == client.VMware {
			fields = append(fields, of("migrationMaxPerSourceHost", "Machines at once from each host", v.AtOnceHost, 1, 1, mostTogether))
		}
		fields = append(fields, of("migrationSyncIntervalSec", "Minutes between two copies of changes", v.Interval, 60, 1, 1440), of("migrationCopyRateLimitPerHostMBps", "MB a second from each host, 0 for any speed", v.Rate, 1, 0, 100_000))
	}
	wanted := func() (out map[string]any, problem string) {
		out = map[string]any{}
		for _, f := range fields {
			n, ok := whole(f.text.Get())
			switch {
			case !ok || n != nil && (*n < f.least || *n > f.most):
				problem = "“" + f.label + "” is a whole number from " + itoa(f.least) + " to " + itoa(f.most) + ", or empty."
			case n == nil && f.was != nil:
				out[f.name] = nil
			case n != nil && (f.was == nil || *f.was/f.times != *n):
				out[f.name] = *n * f.times
			}
		}
		if v.Kind == "pve" && compares.Get() != (v.Compares == nil || *v.Compares) {
			out["integrityCheckEnabled"] = compares.Get()
		}
		return out, problem
	}
	ui.Text("Limits of “" + v.Name + "”").Style(title)
	ui.Text("An empty field is as usual.").Style(muted)
	for _, f := range fields {
		ui.Field(f.label, func() { ui.TextInput(f.text).Placeholder("as usual") })
	}
	if v.Kind == "pve" {
		ui.Checkbox(compares, "Compare samples of each copy with the source")
	}
	ui.Text(func() string { _, problem := wanted(); return problem }).Style(muted)
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(end)
		ui.PrimaryButton("Save").Disabled(func() bool { out, problem := wanted(); return problem != "" || len(out) == 0 }).OnClick(func() {
			these := ui.Untrack(func() map[string]any { m, _ := wanted(); return m })
			end()
			a.change("The limits are changed", func(ctx context.Context, c *client.Client) error {
				return c.ChangeConnection(ctx, v.Connection, client.Changed{Limits: these})
			}, done)
		})
	})
}
