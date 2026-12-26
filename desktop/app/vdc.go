package app

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// saveAs reads a file from the server and asks the user where to put it.
func (a *App) saveAs(name string, read func(context.Context, *client.Client) ([]byte, error)) {
	c, put, saved := a.client, a.host.SaveFile, false
	a.work(func(ctx context.Context) error {
		raw, err := read(ctx, c)
		if err == nil {
			saved, err = put(name, raw)
		}
		return err
	}, func(err error) {
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
		case err != nil:
			a.notify(err.Error())
		case saved:
			a.notify("“" + name + "” is saved")
		}
	})
}

// gigabytes writes a limit in MB for a field in GB.
func gigabytes(mb *int) string {
	if mb == nil {
		return ""
	}
	return strconv.FormatFloat(float64(*mb)/1024, 'f', -1, 64)
}

// megabytes reads such a field. ok is false for anything but a number.
func megabytes(text string) (mb *int, ok bool) {
	if text = strings.TrimSpace(text); text == "" {
		return nil, true
	}
	v, err := strconv.ParseFloat(strings.ReplaceAll(text, ",", "."), 64)
	if err != nil || v < 0 || v > 1<<40 {
		return nil, false
	}
	n := int(math.Round(v * 1024))
	return &n, true
}

func fromMB(v float64) string { return size(v * (1 << 20)) }

func plainNumber(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// ofLimit writes what is used of a limit.
func ofLimit(used float64, limit *int, show func(float64) string) string {
	if limit == nil {
		return show(used)
	}
	return show(used) + " of " + show(float64(*limit))
}

// heading starts a part of a long form.
func heading(text string) { ui.Text(text).Style(s.FontWeight(s.Bold), s.Padding(8, 0, 0, 0)) }

// entries shows a list the user is filling in, where each entry can go.
func entries[T any](all *ui.Signal[[]T], none string, name func(T) string) {
	ui.Dynamic(func() {
		list := all.Get()
		if len(list) == 0 {
			ui.Text(none).Style(muted)
		}
		for i, v := range list {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
				ui.Text(name(v)).Style(push, single)
				ui.Button("Take away").Label("Take away " + name(v)).OnClick(func() { all.Set(slices.Delete(slices.Clone(all.Peek()), i, i+1)) })
			})
		}
	})
}

// strung makes names for a choice out of plain texts.
func strung(all []string) (out []client.Named) {
	for _, v := range all {
		out = append(out, client.Named{ID: v, Name: v})
	}
	return out
}

func (a *App) clusterName(id string) string {
	if inv := a.inventory.Get(); inv != nil {
		for _, c := range inv.Clusters {
			if c.ID == id {
				return c.Name
			}
		}
	}
	return id
}

func (a *App) vdcs() {
	a.guarded("Virtual datacenters", true, []string{"admin.settings.vdcs", "admin.settings.view", "admin.settings"}, func(client.Held) {
		var which client.VDC
		showing := ui.NewSignal("") // details, form, or the list
		show := func(what string) func(client.VDC) {
			return func(v client.VDC) {
				which = v
				showing.Set(what)
			}
		}
		back := func() { showing.Set("") }
		ui.DynamicOn(showing.Get, func(what string) {
			switch what {
			case "details":
				a.vdc(which, back)
			case "form":
				a.vdcForm(which, back)
			case "past":
				a.pastVDCs(show("was"), back)
			case "was":
				ui.Row().Style(bar).Children(func() {
					ui.Button("Back").OnClick(func() { showing.Set("past") })
					ui.Text(which.Name).Style(title)
					ui.Text("was for "+which.TenantName+" and is deleted").Style(muted, push)
				})
				a.vdcUse(which)
			default:
				a.vdcList(show("details"), show("form"), func() { showing.Set("past") })
			}
		})
	})
}

func (a *App) vdcList(open, edit func(client.VDC), past func()) {
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.VDC, error) { return c.VDCs(ctx) })
	id := func(v client.VDC) string { return v.ID }
	chosen, gone, ruling, measuring := ui.NewSignal(""), losses(), ui.NewSignal(false), ui.NewSignal(false)
	a.measuring(measuring)
	current := ui.NewMemoFunc(func() *client.VDC { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	with := func(f func(client.VDC)) func() {
		return func() {
			if v := current.Peek(); v != nil {
				f(*v)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Virtual datacenters").Style(title)
		ui.Box().Style(push)
		ui.Button("New datacenter").OnClick(func() {
			edit(client.VDC{Enabled: true, Edge: "tenant", Processors: client.Processors{Mode: "unrestricted", Advanced: true}})
		})
		ui.Button("Deleted ones").OnClick(past)
		ui.Button("Measuring").OnClick(func() { measuring.Set(true) })
		ui.Button("Rules for moves").OnClick(func() { ruling.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(none).OnClick(with(open))
		ui.Button("Change").Disabled(none).OnClick(with(edit))
		ui.Button("Count its use now").Disabled(none).OnClick(with(func(v client.VDC) {
			a.change("The use of “"+v.Name+"” is counted", func(ctx context.Context, c *client.Client) error { return c.Count(ctx, v) }, l.again)
		}))
		ui.Button("Delete").Disabled(none).OnClick(with(func(v client.VDC) {
			gone.Set(&loss{name: v.Name, what: "Delete “" + v.Name + "”?", label: "Delete it",
				lost: "Its networks, their addresses, its limits and the roles given for it are gone, and its access to Backup Servers ends. Backups that are there stay. The server refuses while it has guests.",
				do: func() {
					var warnings []string
					a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) (err error) {
						warnings, err = c.DeleteVDC(ctx, v)
						return err
					}, func() {
						for _, w := range warnings {
							a.notify(w)
						}
						l.again()
					})
				}})
		}))
	})
	l.shows("No virtual datacenters.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Tenant", MinWidth: 110}, {Title: "Cluster", Width: 100}, {Title: "Open", Width: 60}, {Title: "Guests", Width: 90, Align: s.End}, {Title: "Processors", Width: 100, Align: s.End}, {Title: "Memory", Width: 130, Align: s.End}, {Title: "Storage", Width: 130, Align: s.End}}, func(v client.VDC, col int) {
		var used client.Used
		var most client.Limits
		if v.Used != nil {
			used = *v.Used
		}
		if v.Limits != nil {
			most = *v.Limits
		}
		cluster := func() string { return a.clusterName(v.Cluster) }
		if col == 2 {
			ui.Text(cluster).Style(single)
			return
		}
		ui.Text([...]string{v.Name, v.TenantName, "", yesNo[v.Enabled], ofLimit(used.Guests, most.Guests, plainNumber), ofLimit(used.CPUs, most.CPUs, plainNumber), ofLimit(used.Memory, most.Memory, fromMB), ofLimit(used.Storage, most.Storage, fromMB)}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.VDC) string { return v.Name }).Label("Virtual datacenters").Style(s.Grow(1))
	ui.Dialog(ruling, func(panel ui.Element) {
		panel.Label("Rules for moves").Style(s.Width(420))
		ui.Text("Rules for moves").Style(title)
		ui.Text("They hold for guests that move from one virtual datacenter of a tenant to another.").Style(muted)
		rules := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.MoveRules, error) {
			r, err := c.MoveRules(ctx)
			return []client.MoveRules{r}, err
		})
		settled(rules, func(r client.MoveRules) {
			members, most, speed := ui.NewSignal(r.Members), ui.NewSignal(itoa(r.AtOnce)), ui.NewSignal(itoa(r.Bandwidth))
			ui.Checkbox(members, "Members may move their guests themselves")
			beside(entry("Moves at once in a tenant", most), entry("Most MB a second", speed))
			ui.Text("With 0, the limit of the cluster holds.").Style(muted)
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { ruling.Set(false) })
				ui.PrimaryButton("Save").OnClick(func() {
					n, ok1 := whole(most.Peek())
					mb, ok2 := whole(speed.Peek())
					if !ok1 || !ok2 || n == nil || mb == nil {
						a.notify("Fill in both numbers.")
						return
					}
					ruling.Set(false)
					next := client.MoveRules{Members: members.Peek(), AtOnce: *n, Bandwidth: *mb}
					a.change("The rules are saved", func(ctx context.Context, c *client.Client) error { return c.SetMoveRules(ctx, next) }, nil)
				})
			})
		})
	})
}

// vdcForm makes a virtual datacenter, or changes the one with the id.
func (a *App) vdcForm(v client.VDC, back func()) {
	isNew := v.ID == ""
	tenant, cluster, name, slug, description, enabled := ui.NewSignal(v.Tenant), ui.NewSignal(v.Cluster), ui.NewSignal(v.Name), ui.NewSignal(v.Slug), ui.NewSignal(v.Description), ui.NewSignal(v.Enabled)
	save := ui.NewSignalFunc[func()](nil, nil) // set once the cluster has said what it has
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(cmp.Or(v.Name, "New virtual datacenter")).Style(title, push, single)
		ui.PrimaryButton("Save").Disabled(func() bool { return save.Get() == nil }).OnClick(func() { save.Peek()() })
	})
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(680)).Children(func() {
			if isNew {
				customers := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
					all, err := c.Tenants(ctx)
					for _, t := range all {
						if t.Kind == client.Datacenters {
							out = append(out, client.Named{ID: t.ID, Name: t.Name})
						}
					}
					return out, err
				})
				places := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
					all, err := c.Places(ctx, "pve")
					for _, p := range all {
						if p.Pool {
							out = append(out, client.Named{ID: p.ID, Name: p.Name})
						}
					}
					return out, err
				})
				beside(choice("Tenant", tenant, customers.list.Get), choice("Cluster", cluster, places.list.Get))
				ui.Text(func() string {
					switch problem := cmp.Or(customers.problem.Get(), places.problem.Get()); {
					case problem != "":
						return problem
					case !customers.first.Get() && len(customers.list.Get()) == 0:
						return "First make a tenant that gets virtual datacenters."
					}
					return "A tenant has one datacenter on a cluster. Neither can be changed later."
				}).Style(muted)
			} else {
				ui.Text(func() string { return "For " + v.TenantName + ", on " + a.clusterName(v.Cluster) + "." }).Style(muted)
			}
			if isNew {
				beside(entry("Name", name), func() {
					ui.Field("Short name", func() { ui.TextInput(slug) }).Description("Part of names in Proxmox.")
				})
			} else {
				entry("Name", name)()
				ui.Checkbox(enabled, "Open for its tenant")
			}
			entry("Description", description)()
			ui.DynamicOn(cluster.Get, func(on string) {
				save.Set(nil)
				if on == "" {
					ui.Text("Choose a cluster to see what it has.").Style(muted)
					return
				}
				ground := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Ground, error) {
					g, err := c.GroundOf(ctx, on, v.ID)
					return []client.Ground{g}, err
				})
				settled(ground, func(g client.Ground) {
					fill := a.vdcParts(v, g)
					save.Set(func() {
						next, problem := v, ""
						next.Tenant, next.Cluster, next.Name, next.Slug, next.Description, next.Enabled = tenant.Peek(), on, strings.TrimSpace(name.Peek()), strings.TrimSpace(slug.Peek()), strings.TrimSpace(description.Peek()), enabled.Peek()
						if next.Name == "" || isNew && (next.Tenant == "" || next.Slug == "") {
							problem = "Choose a tenant, and fill in the name and the short name."
						} else {
							problem = fill(&next)
						}
						if problem != "" {
							a.notify(problem)
							return
						}
						a.change("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveVDC(ctx, next) }, back)
					})
				})
			})
		})
	})
}

// vdcParts are the fields for what a datacenter gets of its cluster. fill
// writes them down, or says what is wrong.
func (a *App) vdcParts(v client.VDC, g client.Ground) (fill func(*client.VDC) (problem string)) {
	isNew := v.ID == ""
	nodes, storage := ui.NewSignalFunc(slices.Clone(v.Nodes), slices.Equal[[]string]), ui.NewSignal(v.Storage)
	most := client.Limits{}
	if v.Limits != nil {
		most = *v.Limits
	}
	cpus, memory, disk, guests := ui.NewSignal(shownNumber(most.CPUs)), ui.NewSignal(gigabytes(most.Memory)), ui.NewSignal(gigabytes(most.Storage)), ui.NewSignal(shownNumber(most.Guests))
	snapshots, backups, networks := ui.NewSignal(shownNumber(most.Snapshots)), ui.NewSignal(shownNumber(most.Backups)), ui.NewSignal(shownNumber(most.Networks))
	zone, own, platform, blank := ui.NewSignal(v.EVPN), ui.NewSignal(true), ui.NewSignal(v.Edge == "platform"), ui.NewSignal(v.Blank)
	bridges, vlans := ui.NewSignalFunc(v.Bridges, nil), ui.NewSignalFunc(v.VLANs, nil)
	policies, libraries := ui.NewSignalFunc(v.Policies, nil), ui.NewSignalFunc(v.Libraries, nil)
	modes := []string{"unrestricted", "custom", "selected"}
	mode, models, usual, advanced := ui.NewSignal(max(slices.Index(modes, v.Processors.Mode), 0)), ui.NewSignal(strings.Join(v.Processors.Allowed, ", ")), ui.NewSignal(v.Processors.Default), ui.NewSignal(v.Processors.Advanced)

	heading("Where its guests live")
	ui.Field("Nodes for its guests", func() {
		ui.MultiSelect(nodes, g.Nodes).Placeholder("Choose nodes").Style(wide, s.MaxWidth(680))
	})
	choice("Storage for disks", storage, func() []client.Named { return strung(g.Storages) })()
	ui.Text("Only storages that all nodes share are listed.").Style(muted)

	heading("Limits")
	ui.Text("An empty field is no limit.").Style(muted)
	beside(entry("Processors", cpus), entry("Memory in GB", memory), entry("Storage in GB", disk), entry("Guests", guests))
	beside(entry("Snapshots", snapshots), entry("Backups", backups), entry("Networks", networks))

	heading("Speed of disks")
	entries(policies, "No storage policy. Disks run as fast as the storage allows.", func(p client.PolicyShare) string {
		label := p.Name
		if found := pick(g.Policies, func(q client.Policy) string { return q.ID }, p.ID); found != nil {
			label = found.Name + " on " + found.Storage
		}
		if p.Quota != nil {
			label += ", up to " + gigabytes(p.Quota) + " GB"
		}
		return label
	})
	policy, quota := ui.NewSignal(""), ui.NewSignal("")
	adding := func(label string, off func() bool, do func(), fields ...func()) {
		ui.Row().Style(s.Gap(12), wide, s.Align(s.End)).Children(func() {
			for _, f := range fields {
				ui.Column().Style(s.Grow(1), s.Basis(0)).Children(f)
			}
			ui.Button(label).Disabled(off).OnClick(do)
		})
	}
	adding("Add policy", func() bool { return policy.Get() == "" }, func() {
		mb, ok := megabytes(quota.Peek())
		if !ok || mb != nil && *mb == 0 {
			a.notify("Fill in how many GB the policy may cover, or nothing.")
			return
		}
		name := policy.Peek()
		policies.Set(append(slices.DeleteFunc(slices.Clone(policies.Peek()), func(p client.PolicyShare) bool { return p.ID == name }), client.PolicyShare{ID: name, Quota: mb}))
		policy.Set("")
		quota.Set("")
	}, choice("Storage policy", policy, func() (out []client.Named) {
		for _, p := range g.Policies {
			out = append(out, client.Named{ID: p.ID, Name: p.Name + " on " + p.Storage})
		}
		return out
	}), entry("Up to GB", quota))

	heading("Networks")
	if isNew && len(g.Zones) > 0 {
		ui.Checkbox(own, "A private network zone of its own on this cluster")
	}
	if len(g.Zones) > 0 {
		choice("Shared zone over several clusters", zone, func() []client.Named { return append([]client.Named{{Name: "None"}}, g.Zones...) })()
	}
	ui.Checkbox(platform, "You run the router of its networks, so each must have its addresses")
	entries(bridges, "It uses none of your networks.", func(b client.SharedBridge) string {
		return strings.TrimSuffix(b.Bridge+", “"+b.Label+"”", ", “”")
	})
	bridge, label := ui.NewSignal(""), ui.NewSignal("")
	adding("Add network", func() bool { return bridge.Get() == "" }, func() {
		b := client.SharedBridge{Bridge: bridge.Peek(), Label: strings.TrimSpace(label.Peek())}
		bridges.Set(append(slices.DeleteFunc(slices.Clone(bridges.Peek()), func(o client.SharedBridge) bool { return o.Bridge == b.Bridge }), b))
		bridge.Set("")
		label.Set("")
	}, choice("One of your networks", bridge, func() []client.Named { return strung(g.Bridges) }), entry("Name for the tenant", label))
	entries(vlans, "It cannot make VLANs.", func(p client.VLANs) string { return fmt.Sprintf("VLAN %d to %d on %s", p.First, p.Last, p.Bridge) })
	trunk, from, to := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
	adding("Add VLANs", func() bool { return trunk.Get() == "" }, func() {
		low, ok1 := whole(from.Peek())
		high, ok2 := whole(to.Peek())
		if !ok1 || !ok2 || low == nil || high == nil || *low < 1 || *high > 4094 || *low > *high {
			a.notify("Fill in the first and the last VLAN, from 1 to 4094.")
			return
		}
		vlans.Set(append(slices.Clone(vlans.Peek()), client.VLANs{Bridge: trunk.Peek(), First: *low, Last: *high}))
		from.Set("")
		to.Set("")
	}, choice("Bridge for VLANs", trunk, func() []client.Named { return strung(g.Trunks) }), entry("First VLAN", from), entry("Last VLAN", to))

	heading("Discs")
	ui.Checkbox(blank, "Its members may make empty machines and install them from a disc")
	entries(libraries, "It has no library of discs.", func(l client.Library) string {
		if l.Uploads {
			return l.Storage + ", with uploads"
		}
		return l.Storage
	})
	library, uploads := ui.NewSignal(""), ui.NewSignal(false)
	adding("Add library", func() bool { return library.Get() == "" }, func() {
		l := client.Library{Storage: library.Peek(), Uploads: uploads.Peek()}
		libraries.Set(append(slices.DeleteFunc(slices.Clone(libraries.Peek()), func(o client.Library) bool { return o.Storage == l.Storage }), l))
		library.Set("")
	}, choice("Storage with discs", library, func() []client.Named { return strung(g.Discs) }), func() { ui.Checkbox(uploads, "Members may add discs").Style(s.Padding(0, 0, 6, 0)) })

	heading("Processors")
	ui.Segmented(mode, "Every model", "Own models of the cluster", "Only some")
	ui.Show(func() bool { return mode.Get() == 2 }, func() {
		ui.Field("Models", func() { ui.TextInput(models).Placeholder("x86-64-v3, host") }).Description("With commas between them.")
	})
	ui.Field("Model of new machines", func() { ui.TextInput(usual).Placeholder("the first that is allowed") })
	ui.Checkbox(advanced, "Members may change advanced processor settings")

	return func(next *client.VDC) string {
		next.Nodes, next.Storage, next.EVPN, next.Shared, next.Blank = nodes.Peek(), storage.Peek(), zone.Peek(), isNew && !own.Peek(), blank.Peek()
		if len(next.Nodes) == 0 || next.Storage == "" {
			return "Choose the nodes and a storage for disks."
		}
		if next.Shared && next.EVPN == "" {
			return "Choose a shared zone, or give it a zone of its own."
		}
		limits, ok := client.Limits{}, true
		for _, f := range []struct {
			text string
			to   **int
			read func(string) (*int, bool)
		}{{cpus.Peek(), &limits.CPUs, whole}, {memory.Peek(), &limits.Memory, megabytes}, {disk.Peek(), &limits.Storage, megabytes}, {guests.Peek(), &limits.Guests, whole}, {snapshots.Peek(), &limits.Snapshots, whole}, {backups.Peek(), &limits.Backups, whole}, {networks.Peek(), &limits.Networks, whole}} {
			n, good := f.read(f.text)
			ok = ok && good && (n == nil || *n >= 0)
			*f.to = n
		}
		if !ok {
			return "Limits are numbers from 0 up, or empty."
		}
		next.Limits, next.Edge = &limits, "tenant"
		if platform.Peek() {
			next.Edge = "platform"
		}
		next.Bridges, next.VLANs, next.Policies, next.Libraries = bridges.Peek(), vlans.Peek(), policies.Peek(), libraries.Peek()
		next.Processors = client.Processors{Mode: modes[mode.Peek()], Allowed: commas(models.Peek()), Default: strings.TrimSpace(usual.Peek()), Advanced: advanced.Peek()}
		return ""
	}
}

// vdc shows one virtual datacenter.
func (a *App) vdc(v client.VDC, back func()) {
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(v.Name).Style(title)
		ui.Text(func() string { return "for " + v.TenantName + ", on " + a.clusterName(v.Cluster) }).Style(muted, push, single)
	})
	tab := ui.NewSignal(0)
	ui.Tabs(tab, "Use", "Its networks", "Its guests", "Its walls", "Its backups", "Its graphics cards").Style(s.Padding(0, 12))
	ui.TabPanels(tab, func() { a.vdcUse(v) }, func() { a.vdcNetworks(v) }, func() { a.vdcGuests(v) }, func() { a.vdcWalls(v) }, func() { a.vdcBackups(v) }, func() { a.vdcCards(v) }).Style(s.Grow(1), s.Align(s.Stretch))
}

var spans = []struct {
	label, every, layout string
	days                 int
}{{"2 days", "hour", "Mon 15:04", 2}, {"30 days", "day", "Jan 2", 30}, {"A year", "month", "Jan 2006", 365}}

var counters = []struct {
	label, id string
	show      func(float64) string
	binary    bool
}{{"Processors", client.CountCPUs, plainNumber, false}, {"Memory", client.CountMemory, fromMB, true}, {"Storage", client.CountStorage, fromMB, true}, {"Guests", client.CountGuests, plainNumber, false}}

func (a *App) vdcUse(v client.VDC) {
	span, counter := ui.NewSignal(1), ui.NewSignal(0)
	since := func() time.Time { return time.Now().AddDate(0, 0, -spans[span.Peek()].days) }
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(16)).Children(func() {
			used, most := client.Used{}, client.Limits{}
			if v.Used != nil {
				used = *v.Used
			}
			if v.Limits != nil {
				most = *v.Limits
			}
			type figure struct {
				label string
				used  float64
				limit *int
				show  func(float64) string
			}
			rows := [][]figure{
				{{"Processors", used.CPUs, most.CPUs, plainNumber}, {"Memory", used.Memory, most.Memory, fromMB}, {"Storage", used.Storage, most.Storage, fromMB}},
				{{"Guests", used.Guests, most.Guests, plainNumber}, {"Snapshots", used.Snapshots, most.Snapshots, plainNumber}, {"Backups", used.Backups, most.Backups, plainNumber}},
			}
			if v.Used == nil && v.Limits == nil { // it was never counted, or is deleted
				rows = nil
			}
			for _, row := range rows {
				ui.Row().Style(s.Gap(12), wide, s.Align(s.Stretch)).Children(func() {
					for _, f := range row {
						ui.Column().Style(tile, s.Gap(6)).Children(func() {
							ui.Text(f.label).Style(muted)
							ui.Text(ofLimit(f.used, f.limit, f.show)).Style(single)
							if f.limit == nil {
								ui.Text("no limit").Style(muted)
								return
							}
							share := 1.0
							if *f.limit > 0 {
								share = min(1, f.used/float64(*f.limit))
							}
							ui.Meter(share, 0, 1, nil).Label(f.label).Style(wide)
						})
					}
				})
			}
			if v.Used != nil && v.Used.Counted != nil {
				ui.Text("Counted " + clock(*v.Used.Counted) + ".").Style(muted)
			}
			ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
				ui.Segmented(counter, counters[0].label, counters[1].label, counters[2].label, counters[3].label)
				ui.Segmented(span, spans[0].label, spans[1].label, spans[2].label)
				ui.Box().Style(push)
				ui.Button("Save as a table").OnClick(func() {
					from, every := since(), spans[span.Peek()].every
					a.saveAs("use-"+v.Slug+".csv", func(ctx context.Context, c *client.Client) ([]byte, error) { return c.UsageFile(ctx, v, from, every) })
				})
			})
			ui.DynamicOn(span.Get, func(at int) {
				from := since()
				l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Period, error) {
					return c.Usage(ctx, v, from, spans[at].every)
				})
				l.shows("Nothing was measured in this time. The server measures while it runs.")
				ui.Dynamic(func() {
					if all := l.list.Get(); len(all) > 0 {
						f := counters[counter.Get()]
						var labels []string
						var values []float64
						for _, p := range all {
							labels = append(labels, p.Start.Local().Format(spans[at].layout))
							values = append(values, p.Counters[f.id].Max)
						}
						bars(f.label+" over time", labels, values, f.show, f.binary)
					}
				})
			})
		})
	})
}

// bars draws one bar for each value. Where there are many, only some labels
// show. binary is for sizes.
func bars(name string, labels []string, values []float64, show func(float64) string, binary bool) {
	unique := make([]string, len(labels))
	for i := range labels {
		unique[i] = itoa(i)
	}
	x := chart.NewBand(unique...).Padding(0.25, 0.1)
	_, hi := chart.Extent(values...)
	unit := 1.0 // sizes get round ticks in the unit they show in
	for binary && hi >= 1024*unit {
		unit *= 1024
	}
	y := chart.NewLinear(0, max(hi/unit, 4)).Nice(4)
	left, bottom := y.Ticks(4), x.Ticks()
	for i := range left {
		left[i].Label = show(left[i].Value * unit)
	}
	var some []chart.Tick
	for i, step := 0, (len(labels)+7)/8; i < len(bottom); i += step {
		bottom[i].Label = labels[i]
		some = append(some, bottom[i])
	}
	chart.Plot(chart.Axes{Left: left, Bottom: some, Gap: 6}, func(area ui.Element) {
		area.Draw(func(p *ui.Painter, r ui.Rect) {
			for _, tick := range left {
				at := chart.Y(r, tick.At)
				p.Line(r.X, at, r.X+r.W, at, 1, p.Theme().Border)
			}
		})
		for i, v := range values {
			chart.Rect(x.Band(i), y.Span(0, v/unit)).Style(s.Radius(2), s.Background(s.Palette.Accent)).Tooltip(labels[i] + ": " + show(v))
		}
	}).Label(name).Style(s.Height(220), wide)
}

var networkKinds = map[string]string{"vxlan": "private", "vlan": "VLAN", "evpn": "shared zone"}

func (a *App) vdcNetworks(v client.VDC) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.VNetwork, error) { return c.VNetworks(ctx, v) })
	id := func(n client.VNetwork) string { return n.ID }
	chosen, adding, editing, looking, gone := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal[*client.VNetwork](nil), ui.NewSignal[*client.VNetwork](nil), losses()
	current := ui.NewMemoFunc(func() *client.VNetwork { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New network").OnClick(func() { adding.Set(true) })
		ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
		ui.Button("Its addresses").Disabled(func() bool { n := current.Get(); return n == nil || n.Subnet == nil }).OnClick(func() { looking.Set(current.Peek()) })
		ui.Button("Delete").Disabled(none).OnClick(func() {
			if n := current.Peek(); n != nil {
				network := *n
				gone.Set(&loss{name: network.Name, what: "Delete the network “" + network.Name + "”?", label: "Delete it", lost: "Its addresses go with it. The server refuses while a guest uses it.", do: func() {
					a.change("The network “"+network.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteVNetwork(ctx, v, network) }, l.again)
				}})
			}
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No networks.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 120}, {Title: "Kind", Width: 125}, {Title: "Number", Width: 80, Align: s.End}, {Title: "Addresses", Width: 140}, {Title: "Gateway", Width: 120}, {Title: "In use", Width: 100, Align: s.End}, {Title: "Firewall", Width: 80}, {Title: "Description", MinWidth: 100}}, func(n client.VNetwork, col int) {
		cidr, gateway, use := "–", "–", "–"
		if n.Subnet != nil {
			cidr, gateway, use = n.Subnet.CIDR, cmp.Or(n.Subnet.Gateway, "–"), fmt.Sprintf("%d of %d", n.Use.Used, n.Use.Usable)
		}
		kind := cmp.Or(networkKinds[n.Type], n.Type)
		if n.Type == "vlan" {
			kind += " on " + n.Bridge
		}
		ui.Text([...]string{n.Name, kind, itoa(n.Tag), cidr, gateway, use, map[bool]string{true: "on", false: "off"}[n.Firewall], n.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(n client.VNetwork) string { return n.Name }).Label("Networks of the datacenter").Style(s.Grow(1))
	a.vdcNetworking(v, adding, l.again)

	ui.DialogFor(editing, func(n *client.VNetwork, panel ui.Element) {
		panel.Label("Network").Style(s.Width(440))
		network := *n
		description, firewall, servers := ui.NewSignal(n.Description), ui.NewSignal(n.Firewall), ui.NewSignal("")
		ui.Text("Change “" + n.Name + "”").Style(title)
		ui.Text("The kind, the number and the addresses stay as they were made.").Style(muted)
		entry("Description", description)()
		if n.Subnet != nil {
			servers.Set(strings.Join(n.Subnet.Servers, ", "))
			entry("Name servers", servers)()
		}
		ui.Checkbox(firewall, "Proxmox filters its traffic")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").OnClick(func() {
				network.Description, network.Firewall = strings.TrimSpace(description.Peek()), firewall.Peek()
				if n.Subnet != nil {
					subnet := *n.Subnet
					subnet.Servers = commas(servers.Peek())
					network.Subnet = &subnet
				}
				editing.Set(nil)
				a.change("The network “"+network.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.ChangeVNetwork(ctx, v, network) }, l.again)
			})
		})
	})

	ui.DialogFor(looking, func(n *client.VNetwork, panel ui.Element) {
		network := *n
		panel.Label("Addresses").Style(s.Width(640), s.Height(440))
		ui.Text("Addresses on “" + n.Name + "”").Style(title)
		ui.Text(fmt.Sprintf("%d of %d are given out in %s.", n.Use.Used, n.Use.Usable, n.Subnet.CIDR)).Style(muted)
		given := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Address, error) {
			return c.Addresses(ctx, v, network)
		})
		given.shows("No guest has an address here.")
		ui.Table(given.list, func(d client.Address) string { return d.ID }, []ui.TableColumn{{Title: "Address", Width: 120}, {Title: "Guest", MinWidth: 160}, {Title: "Card", Width: 150}, {Title: "Since", Width: 140}}, func(d client.Address, col int) {
			guest := cmp.Or(d.Host, "–")
			if d.Guest != nil {
				guest = d.Guest.Name
			}
			if d.VMID != nil {
				guest += " (" + itoa(*d.VMID) + ")"
			}
			ui.Text([...]string{d.IP, guest, d.MAC, clock(d.Since)}[col]).Style(single)
		}).RowLabel(func(d client.Address) string { return d.IP }).Label("Addresses").Style(s.Grow(1))
		ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { looking.Set(nil) }) })
	})
}

// vdcNetworking is the dialog that makes a network in a datacenter.
func (a *App) vdcNetworking(v client.VDC, open *ui.Signal[bool], done func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("New network").Style(s.Width(480))
		kinds, labels := []string{}, []string{}
		for _, k := range []struct {
			id, label string
			has       bool
		}{{"vxlan", "Private", v.Zone != ""}, {"evpn", "Over several clusters", v.EVPN != ""}, {"vlan", "VLAN", len(v.VLANs) > 0}} {
			if k.has {
				kinds, labels = append(kinds, k.id), append(labels, k.label)
			}
		}
		if len(kinds) == 0 {
			ui.Text("This datacenter has no zone and no VLANs, so it cannot have networks.")
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { open.Set(false) }) })
			return
		}
		kind, name, description, tag, bridge := ui.NewSignal(0), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		cidr, gateway, servers, firewall := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(true)
		isVLAN := func() bool { return kinds[kind.Get()] == "vlan" }
		ui.Text("New network").Style(title)
		ui.Segmented(kind, labels...)
		ui.Field("Name", func() { ui.TextInput(name).Focus() }).Description("Up to 20 small letters, digits and dashes.")
		entry("Description", description)()
		ui.Show(isVLAN, func() {
			choice("Bridge", bridge, func() (out []client.Named) {
				for _, p := range v.VLANs {
					out = append(out, client.Named{ID: p.Bridge, Name: fmt.Sprintf("%s, %d to %d", p.Bridge, p.First, p.Last)})
				}
				return slices.CompactFunc(out, func(a, b client.Named) bool { return a.ID == b.ID })
			})()
		})
		ui.Field("Number", func() { ui.TextInput(tag).Placeholder("the server chooses") })
		beside(func() { ui.Field("Addresses", func() { ui.TextInput(cidr).Placeholder("10.0.0.0/24") }) }, func() { ui.Field("Gateway", func() { ui.TextInput(gateway).Placeholder("10.0.0.1") }) })
		ui.Text("With addresses, each guest gets one. Without them, the tenant looks after them.").Style(muted)
		ui.Field("Name servers", func() { ui.TextInput(servers).Placeholder("9.9.9.9, 1.1.1.1") })
		ui.Checkbox(firewall, "Proxmox filters its traffic")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Make it").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" }).OnClick(func() {
				number, ok := whole(tag.Peek())
				if !ok {
					a.notify("The number must be a whole number, or empty.")
					return
				}
				n := client.NewNetwork{Name: strings.TrimSpace(name.Peek()), Description: strings.TrimSpace(description.Peek()), Type: kinds[kind.Peek()], Bridge: bridge.Peek(), Tag: number,
					CIDR: strings.TrimSpace(cidr.Peek()), Gateway: strings.TrimSpace(gateway.Peek()), Servers: commas(servers.Peek()), Firewall: firewall.Peek()}
				open.Set(false)
				a.change("The network “"+n.Name+"” is made", func(ctx context.Context, c *client.Client) error { return c.AddVNetwork(ctx, v, n) }, done)
			})
		})
	})
}

func (a *App) vdcGuests(v client.VDC) {
	all := ui.NewMemoFunc(func() []Row {
		return slices.DeleteFunc(guestsOf(a.inventory.Get()), func(r Row) bool { return r.Cluster != v.Cluster || r.Pool != v.Pool })
	}, nil)
	chosen, moving := ui.NewSignal([2]string{}), ui.NewSignal[*Row](nil)
	current := ui.NewMemoFunc(func() *Row { return pick(all.Get(), Row.key, chosen.Get()) }, nil)
	moves := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.Relocation, error) {
		all, err := c.Relocations(ctx)
		return slices.DeleteFunc(all, func(m client.Relocation) bool { return m.From.ID != v.ID && m.To.ID != v.ID }), err
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Move to another datacenter").Disabled(func() bool { r := current.Get(); return r == nil || r.Kind != "qemu" }).OnClick(func() { moving.Set(current.Peek()) })
		ui.Text(func() string {
			if r := current.Get(); r != nil && r.Kind != "qemu" {
				return "Containers cannot move to another datacenter."
			}
			return ""
		}).Style(muted, push)
		ui.Button("Refresh").OnClick(func() {
			a.refresh(true)
			moves.again()
		})
	})
	ui.Show(func() bool { return len(all.Get()) == 0 }, func() { ui.Text("No guests.").Style(muted, s.Padding(8, 12)) })
	ui.Table(all, Row.key, []ui.TableColumn{{Title: "Name", MinWidth: 160}, {Title: "Id", Width: 70, Align: s.End}, {Title: "Status", Width: 100}, {Title: "Node", Width: 110}, {Title: "Processors", Width: 100, Align: s.End}, {Title: "Memory", Width: 100, Align: s.End}, {Title: "Disk", Width: 100, Align: s.End}}, func(r Row, col int) {
		ui.Text([...]string{r.Name, itoa(r.VMID), r.Status, r.Node, plainNumber(r.MaxCPU), size(r.MaxMemory), size(r.MaxDisk)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(r Row) string { return r.Name }).Label("Guests of the datacenter").Style(s.Grow(1))
	ui.Show(func() bool { return len(moves.list.Get()) > 0 }, func() {
		ui.Column().Style(s.Height(200), wide).Children(func() {
			ui.Text("Moves between datacenters").Style(s.FontWeight(s.Bold), s.Padding(8, 12))
			ui.Table(moves.list, func(m client.Relocation) string { return m.ID }, []ui.TableColumn{{Title: "Guest", MinWidth: 120}, {Title: "From", MinWidth: 110}, {Title: "To", MinWidth: 110}, {Title: "State", Width: 100}, {Title: "Started", Width: 140}, {Title: "Problem", MinWidth: 160}}, func(m client.Relocation, col int) {
				ui.Text([...]string{m.Guest, m.From.Name, m.To.Name, m.Status, clock(m.Started), m.Error}[col]).Style(single)
			}).RowLabel(func(m client.Relocation) string { return m.Guest }).Label("Moves between datacenters").Style(s.Grow(1))
		})
	})
	ui.DialogFor(moving, func(r *Row, panel ui.Element) {
		panel.Label("Move to another datacenter").Style(s.Width(480))
		a.relocating(*r, func() { moving.Set(nil) }, moves.again)
	})
}

// relocating asks where a guest goes, and what its storages and networks become
// there.
func (a *App) relocating(r Row, leave, done func()) {
	to := ui.NewSignal("")
	ui.Text("Move “" + r.Name + "”").Style(title)
	ui.DynamicOn(to.Get, func(target string) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Route, error) {
			v, err := c.RouteOf(ctx, r.ref(), target)
			return []client.Route{v}, err
		})
		closing := func() { ui.Button("Cancel").OnClick(leave) }
		ui.Show(func() bool { return len(l.list.Get()) == 0 }, func() { ui.Row().Style(buttons).Children(closing) })
		settled(l, func(v client.Route) {
			var targets []client.Named
			for _, t := range v.Targets {
				targets = append(targets, client.Named{ID: t.ID, Name: t.Name})
			}
			for _, b := range v.Blockers {
				ui.Text(b.String()).Style(warning)
			}
			if v.Target == nil {
				ui.Row().Style(buttons).Children(closing)
				return
			}
			here := ui.NewSignal(v.Target.ID)
			ui.Watch(here.Get, func(now, _ string) {
				if now != v.Target.ID {
					to.Set(now)
				}
			})
			choice("To", here, func() []client.Named { return targets })()
			storages, bridges := map[string]*ui.Signal[string]{}, map[string]*ui.Signal[string]{}
			var places, networks []client.Named
			for _, p := range v.Target.Storages {
				places = append(places, client.Named{ID: p.Name, Name: p.Name})
			}
			for _, n := range v.Target.Networks {
				networks = append(networks, client.Named{ID: n.Bridge, Name: cmp.Or(n.Label, n.Bridge)})
			}
			for _, p := range v.Guest.Storages {
				storages[p.Name] = ui.NewSignal(v.Target.Usual.Storages[p.Name])
				choice("Disks on “"+p.Name+"” go to", storages[p.Name], func() []client.Named { return places })()
			}
			for _, n := range v.Guest.Networks {
				bridges[n.Bridge] = ui.NewSignal(v.Target.Usual.Bridges[n.Bridge])
				choice("Cards on “"+n.Bridge+"” go to", bridges[n.Bridge], func() []client.Named { return networks })()
			}
			online := ui.NewSignal(v.Guest.Running)
			if v.Guest.Running {
				ui.Checkbox(online, "Keep it running while it moves")
			}
			ui.Text("Its disks are copied to the other cluster. Then it is deleted here. It may need new addresses there.").Style(muted)
			chosen := func(all map[string]*ui.Signal[string]) (map[string]string, bool) {
				out, full := map[string]string{}, true
				for from, to := range all {
					out[from] = to.Get()
					full = full && out[from] != ""
				}
				return out, full
			}
			ui.Row().Style(buttons).Children(func() {
				closing()
				ui.PrimaryButton("Move it").Disabled(func() bool {
					_, ok1 := chosen(storages)
					_, ok2 := chosen(bridges)
					return !ok1 || !ok2 || slices.ContainsFunc(v.Blockers, func(b client.Blocker) bool { return !strings.HasSuffix(b.Code, "_NOT_MAPPED") })
				}).OnClick(func() {
					disks, cards := map[string]string{}, map[string]string{}
					ui.Untrack(func() bool { disks, _ = chosen(storages); cards, _ = chosen(bridges); return true })
					ref, there, keep := r.ref(), v.Target.ID, online.Peek()
					leave()
					a.change("“"+r.Name+"” is on its way", func(ctx context.Context, c *client.Client) error {
						return c.MoveTo(ctx, ref, there, disks, cards, keep)
					}, done)
				})
			})
		})
	})
}

func (a *App) vdcBackups(v client.VDC) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Binding, error) { return c.Bindings(ctx, v) })
	servers := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
		all, err := c.Places(ctx, "pbs")
		for _, p := range all {
			out = append(out, client.Named{ID: p.ID, Name: p.Name})
		}
		return out, err
	})
	id := func(b client.Binding) string { return b.ID }
	chosen, adding, gone := ui.NewSignal(""), ui.NewSignal(false), losses()
	current := ui.NewMemoFunc(func() *client.Binding { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add a place for backups").OnClick(func() { adding.Set(true) })
		ui.Button("Make its storage again").Disabled(func() bool { b := current.Get(); return b == nil || len(b.Storages) > 0 }).OnClick(func() {
			if b := current.Peek(); b != nil {
				binding := *b
				a.change("The storage is there", func(ctx context.Context, c *client.Client) error { return c.Rebind(ctx, v, binding) }, l.again)
			}
		})
		ui.Button("Take away").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if b := current.Peek(); b != nil {
				binding := *b
				gone.Set(&loss{name: b.Datastore, what: "Take this place for backups away?", label: "Take it away",
					lost: "The datacenter can no longer make backups there or restore them. The backups stay on the Backup Server, in the namespace “" + b.Namespace + "”.",
					do: func() {
						var warnings []string
						a.change("The place for backups is gone", func(ctx context.Context, c *client.Client) (err error) {
							warnings, err = c.Unbind(ctx, v, binding)
							return err
						}, func() {
							for _, w := range warnings {
								a.notify(w)
							}
							l.again()
						})
					}})
			}
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("It has no place for backups.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Backup Server", MinWidth: 140}, {Title: "Datastore", Width: 140}, {Title: "Namespace", MinWidth: 200}, {Title: "Storage in Proxmox", MinWidth: 180}}, func(b client.Binding, col int) {
		storage := "missing"
		if len(b.Storages) > 0 {
			storage = b.Storages[0].Name
		}
		ui.Text([...]string{b.ServerName, b.Datastore, b.Namespace, storage}[col]).Style(single)
	}).Select(chosen).RowLabel(func(b client.Binding) string { return b.Datastore + " " + b.Namespace }).Label("Places for backups").Style(s.Grow(1))
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a place for backups").Style(s.Width(440))
		on, datastore, namespace, there, storage := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(0), ui.NewSignal("")
		ui.Text("Add a place for backups").Style(title)
		ui.Segmented(there, "Make one", "Use one that is there")
		ui.Text(func() string {
			if there.Get() == 1 {
				return "You made the namespace, its access token and the storage in Proxmox yourself. The server does not check that the token sees only this namespace."
			}
			return "The datacenter gets a namespace and an access token of its own, so it sees only its own backups."
		}).Style(muted)
		choice("Backup Server", on, servers.list.Get)()
		ui.DynamicOn(on.Get, func(id string) {
			if id == "" {
				return
			}
			stores := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.Datastores(ctx, id) })
			choice("Datastore", datastore, func() []client.Named { return strung(stores.list.Get()) })()
			ui.Text(stores.problem).Style(warning)
		})
		ui.DynamicOn(there.Get, func(own int) {
			if own == 0 {
				ui.Field("Namespace", func() { ui.TextInput(namespace).Placeholder("the server chooses") })
				return
			}
			entry("Namespace", namespace)()
			storages := load(a, 0, func(ctx context.Context, c *client.Client) (out []string, err error) {
				all, _, err := c.Storages(ctx)
				for _, s := range all {
					if s.Cluster == v.Cluster && s.Type == "pbs" && !slices.Contains(out, s.Name) {
						out = append(out, s.Name)
					}
				}
				return out, err
			})
			choice("Its storage in Proxmox", storage, func() []client.Named {
				return append([]client.Named{{ID: "", Name: "None yet"}}, strung(storages.list.Get())...)
			})()
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool {
				return on.Get() == "" || datastore.Get() == "" || there.Get() == 1 && strings.TrimSpace(namespace.Get()) == ""
			}).OnClick(func() {
				where, store, space, problem := on.Peek(), datastore.Peek(), strings.TrimSpace(namespace.Peek()), ""
				adding.Set(false)
				if there.Peek() == 1 {
					in := storage.Peek()
					a.change("The place for backups is noted", func(ctx context.Context, c *client.Client) error {
						return c.BindExisting(ctx, v, where, store, space, in)
					}, l.again)
					return
				}
				a.change("The datacenter can make backups there", func(ctx context.Context, c *client.Client) (err error) {
					if problem, err = c.Bind(ctx, v, where, store, space); err == nil && problem != "" {
						err = fmt.Errorf("the place is there, but not its storage in Proxmox: %s", problem)
					}
					return err
				}, l.again)
			})
		})
	})
}

// cardName names a graphics card, or a part of one.
func cardName(g client.GPUs) string {
	if g.Profile != "" {
		return cmp.Or(g.Name, g.Model) + ", " + g.Profile
	}
	return cmp.Or(g.Name, g.Model)
}

func (a *App) vdcCards(v client.VDC) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.GPUShare, error) {
		g, err := c.GPUShare(ctx, v)
		return []client.GPUShare{g}, err
	})
	settled(l, func(g client.GPUShare) {
		rows, key := ui.NewSignalFunc(g.Entries, nil), func(e client.GPUs) string { return e.Kind + "/" + e.Model + "/" + e.Profile }
		chosen, adding, q := ui.NewSignal(""), ui.NewSignal(false), questions()
		save := func(next []client.GPUs) {
			a.change("The graphics cards are saved", func(ctx context.Context, c *client.Client) error { return c.SetGPUShare(ctx, v, next) }, l.again)
		}
		without := func(k string) []client.GPUs {
			return slices.DeleteFunc(slices.Clone(g.Entries), func(e client.GPUs) bool { return key(e) == k })
		}
		ui.Row().Style(bar).Children(func() {
			ui.Button("Allow a card").Disabled(len(g.Offers) == 0).OnClick(func() { adding.Set(true) })
			ui.Button("Take away").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() {
				k := chosen.Peek()
				q.ask("Take these cards away?", "Guests that have one keep it until they stop. No other guest can get one.", func() { save(without(k)) })
			})
			ui.Text(func() string {
				switch {
				case !g.Readable:
					return "The cluster does not say which cards it has."
				case len(g.Offers) == 0:
					return "The nodes of this datacenter have no graphics cards to share."
				}
				return ""
			}).Style(muted, push)
			ui.Button("Refresh").OnClick(l.again)
		})
		if len(g.Entries) == 0 {
			ui.Text("It may not use graphics cards.").Style(muted, s.Padding(8, 12))
		}
		ui.Table(rows, key, []ui.TableColumn{{Title: "Card", MinWidth: 240}, {Title: "Kind", Width: 120}, {Title: "Allowed", Width: 90, Align: s.End}, {Title: "In use", Width: 90, Align: s.End}}, func(e client.GPUs, col int) {
			ui.Text([...]string{cardName(e), map[bool]string{true: "whole card", false: "part of a card"}[e.Kind == "whole"], itoa(e.Count), itoa(e.Held)}[col]).Style(single)
		}).Select(chosen).RowLabel(cardName).Label("Graphics cards it may use").Style(s.Grow(1))
		ui.Dialog(adding, func(panel ui.Element) {
			panel.Label("Allow a card").Style(s.Width(420))
			which, count := ui.NewSignal(""), ui.NewSignal("1")
			ui.Text("Allow a card").Style(title)
			choice("Card", which, func() (out []client.Named) {
				for _, o := range g.Offers {
					out = append(out, client.Named{ID: key(o.GPUs), Name: fmt.Sprintf("%s (%d free)", cardName(o.GPUs), o.Free)})
				}
				return out
			})()
			entry("How many", count)()
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { adding.Set(false) })
				ui.PrimaryButton("Save").Disabled(func() bool { return which.Get() == "" }).OnClick(func() {
					n, ok := whole(count.Peek())
					if !ok || n == nil || *n < 1 || *n > 64 {
						a.notify("Allow from 1 to 64 cards.")
						return
					}
					for _, o := range g.Offers {
						if k := key(o.GPUs); k == which.Peek() {
							o.Count = *n
							save(append(without(k), o.GPUs))
						}
					}
					adding.Set(false)
				})
			})
		})
	})
}
