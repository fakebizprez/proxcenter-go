package app

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// This file is the provider's side of the load balancers of tenants, see
// docs/load-balancers.md: where their machines stand and what they are made from, how many
// a virtual datacenter may have, the look after an import, and all of them with their
// machines, which their tenants do not see.

var (
	balancerStates = map[string]string{"building": "is being made", "serving": "serves", "changing": "is being changed", "degraded": "serves partly", "waiting": "serves, a change waits",
		"down": "does not serve", "unknown": "nobody knows", "failed": "its work stopped", "deleting": "is being deleted"}
	balancerMachines = map[string]string{"": "nobody has looked yet", "serves": "serves", "broken": "a program in it does not run", "silent": "its guest agent does not answer", "off": "is off", "missing": "is gone", "unseen": "Proxmox does not answer"}
	templateStates   = map[string]string{"making": "is being made", "ready": "ready", "old": "old, still there"}
	// balancerFindings are short names for what a comparison finds.
	balancerFindings = map[string]string{"noMachine": "No machine", "noRow": "Not stored", "address": "Address", "differs": "Runs something else", "unread": "Cannot be read", "broken": "Cannot be built"}
)

func (a *App) balancers() {
	a.guarded("Load balancers", true, []string{"admin.settings.view"}, func(h client.Held) {
		opened, tab, may := ui.NewSignal(""), ui.NewSignal(0), h.Has("admin.settings.vdcs")
		ui.DynamicOn(opened.Get, func(cluster string) {
			if cluster != "" {
				a.balancerPlatform(cluster, may, func() { opened.Set("") })
				return
			}
			ui.Row().Style(bar).Children(func() { ui.Text("Load balancers").Style(title) })
			ui.Tabs(tab, "Clusters", "Those of all tenants").Style(s.Padding(0, 12))
			ui.DynamicOn(tab.Get, func(at int) {
				if at == 0 {
					a.balancerPlatforms(may, opened.Set)
				} else {
					a.tenantBalancers(may)
				}
			})
		})
	})
}

// balancerReady says whether tenants can make load balancers on a cluster, or why not.
func balancerReady(p client.BalancerPlatform) string {
	switch {
	case !p.Set:
		return "Not set up"
	case p.Paused:
		return "Rests since an import"
	case p.Ready:
		return "Ready"
	}
	return p.Why
}

func (a *App) balancerPlatforms(may bool, open func(cluster string)) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.BalancerPlatform, error) {
		return c.BalancerPlatforms(ctx)
	})
	id := func(p client.BalancerPlatform) string { return p.Cluster }
	show := func(p client.BalancerPlatform) { open(p.Cluster) }
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.BalancerPlatform](nil)
	current := ui.NewMemoFunc(func() *client.BalancerPlatform { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		details(l.list, id, chosen, show)
		ui.Button("Set it up").Disabled(func() bool { p := current.Get(); return !may || p == nil || p.Paused }).OnClick(func() { p := *current.Peek(); editing.Set(&p) })
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No cluster belongs to the provider.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Cluster", MinWidth: 130}, {Title: "State", MinWidth: 280}, {Title: "Load balancers", Width: 130, Align: s.End}, {Title: "Limit of each", Width: 120, Align: s.End}, {Title: "Age of template", Width: 140}}, func(p client.BalancerPlatform, col int) {
		most, old := "", ""
		if p.Set {
			most = itoa(p.Most)
		}
		for _, t := range p.Templates { // the newest is first
			if t.State == "ready" && t.Ours {
				old = age(t.Made)
				break
			}
		}
		text := ui.Text([...]string{p.Name, balancerReady(p), itoa(p.Balancers), most, old}[col]).Style(single)
		if col == 1 && p.Set && !p.Ready {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(show).RowLabel(func(p client.BalancerPlatform) string { return p.Name }).Label("Clusters").Style(s.Grow(1))
	a.balancerForm(editing, l.again)
}

// balancerPlatform shows one cluster.
func (a *App) balancerPlatform(cluster string, may bool, back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.BalancerPlatform, err error) {
		all, err := c.BalancerPlatforms(ctx)
		if p := pick(all, func(p client.BalancerPlatform) string { return p.Cluster }, cluster); p != nil {
			out = append(out, *p)
		}
		return out, err
	})
	tab, editing, run := ui.NewSignal(0), ui.NewSignal[*client.BalancerPlatform](nil), ui.NewSignal("")
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return "Load balancers on “" + cmp.Or(l.now().Name, "…") + "”" }).Style(title, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Tabs(tab, "How it is set", "Template", "Limits", "After an import").Style(s.Padding(0, 12))
	settled(l, func(p client.BalancerPlatform) {
		switch {
		case p.Paused:
			ui.Text("Load balancers rest here since the configuration was imported. Those that are there serve, and nobody can change one. Compare them under “After an import”, and then let them go on.").Style(warning, s.Padding(4, 12))
		case p.Set && !p.Ready:
			ui.Text("Nobody can make one now: "+p.Why+".").Style(warning, s.Padding(4, 12))
		}
		ui.DynamicOn(tab.Get, func(at int) {
			switch at {
			case 0:
				a.balancerSettings(p, may, func() { editing.Set(&p) })
			case 1:
				a.balancerTemplates(p, may, run, l.again)
			case 2:
				a.balancerLimits(p, may, l.again)
			case 3:
				a.balancerComparison(p, may, l.again)
			}
		})
	})
	a.balancerForm(editing, l.again)
	a.followingBy(run, (*client.Client).BalancerPreparation, (*client.Client).ChangeBalancerPreparation, l.again)
}

func (a *App) balancerSettings(p client.BalancerPlatform, may bool, change func()) {
	ui.Row().Style(bar).Children(func() { ui.Button("Set it up").Disabled(!may || p.Paused).OnClick(change) })
	if !p.Set {
		ui.Text("Nobody has said yet where the machines of load balancers stand. Set it up, and then make the template.").Style(muted, s.Padding(8, 12))
		return
	}
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Gap(6), s.Padding(4, 12)).Children(func() {
			fact("Tenants can make them", yesNo[p.Offered])
			fact("A datacenter may have", itoa(p.Most)+", unless it has a limit of its own")
			heading("Where the machines stand")
			fact("Nodes", strings.Join(p.Nodes, ", "))
			fact("Storage for disks", p.Storage)
			fact("Pool", p.Pool)
			fact("Numbers", "from "+itoa(p.First))
			heading("What the template needs")
			fact("Storage for the image", p.Images)
			fact("Storage for snippets", p.Snippets)
			way := p.Network.Bridge
			if p.Network.VLAN > 0 {
				way += ", VLAN " + itoa(p.Network.VLAN)
			}
			fact("Network", way)
			fact("Address", cmp.Or(p.Network.Address, "the machine asks for one"))
			fact("Gateway", p.Network.Gateway)
			fact("Name servers", strings.Join(p.Network.DNS, ", "))
			fact("Proxy for packages", cmp.Or(p.Proxy, "none"))
			fact("Templates of yours", cmp.Or(vmids(p.Own()), "none"))
		})
	})
}

func vmids(all []int) string {
	var out []string
	for _, n := range all {
		out = append(out, itoa(n))
	}
	return strings.Join(out, ", ")
}

// balancerForm is the dialog with the settings of a cluster. It stays open until the
// server has taken them, because a cluster often lacks something at first.
func (a *App) balancerForm(open *ui.Signal[*client.BalancerPlatform], done func()) {
	ui.DialogFor(open, func(p *client.BalancerPlatform, panel ui.Element) {
		panel.Label("Load balancers of a cluster").Style(s.Width(660))
		ui.Text("Load balancers on “" + p.Name + "”").Style(title)
		ui.Column().Style(s.Gap(12), wide).Children(func() {
			settled(just(a, 0, func(ctx context.Context, c *client.Client) (client.BalancerGround, error) {
				return c.BalancerGround(ctx, p.Cluster)
			}), func(g client.BalancerGround) {
				a.balancerFields(*p, g, func() { open.Set(nil) }, done)
			})
		})
	})
}

func (a *App) balancerFields(p client.BalancerPlatform, g client.BalancerGround, end, done func()) {
	// lone is what was chosen, or the only thing there is to choose.
	lone := func(was string, all []string) *ui.Signal[string] {
		if was == "" && len(all) == 1 {
			was = all[0]
		}
		return ui.NewSignal(was)
	}
	offered, busy := ui.NewSignal(p.Offered || !p.Set), ui.NewSignal(false)
	disks, images, snippets, bridge := lone(p.Storage, g.Disks), lone(p.Images, g.Images), lone(p.Snippets, g.Snippets), lone(p.Network.Bridge, g.Bridges)
	pool, first, most, vlan := ui.NewSignal(p.Pool), ui.NewSignal(itoa(p.First)), ui.NewSignal(itoa(p.Most)), ui.NewSignal("")
	fixed, address, gateway, servers := ui.NewSignal(0), ui.NewSignal(p.Network.Address), ui.NewSignal(p.Network.Gateway), ui.NewSignal(strings.Join(p.Network.DNS, ", "))
	proxy, own := ui.NewSignal(p.Proxy), ui.NewSignal(vmids(p.Own()))
	if p.Network.VLAN > 0 {
		vlan.Set(itoa(p.Network.VLAN))
	}
	if p.Network.Address != "" {
		fixed.Set(1)
	}
	nodes := slices.Clone(g.Nodes)
	for _, n := range p.Nodes { // one that is gone can be taken away
		if !slices.Contains(nodes, n) {
			nodes = append(nodes, n)
		}
	}
	on := map[string]*ui.Signal[bool]{}
	for _, n := range nodes {
		on[n] = ui.NewSignal(!p.Set || slices.Contains(p.Nodes, n))
	}

	// typed reads the form, or says what is wrong in it.
	typed := func() (next client.BalancerPlatform, templates []int, wrong string) {
		next = client.BalancerPlatform{Cluster: p.Cluster, Offered: offered.Peek(), Nodes: []string{}, Storage: disks.Peek(), Images: images.Peek(), Snippets: snippets.Peek(), Pool: strings.TrimSpace(pool.Peek()), Proxy: strings.TrimSpace(proxy.Peek())}
		for _, n := range nodes {
			if on[n].Peek() {
				next.Nodes = append(next.Nodes, n)
			}
		}
		if slices.Contains([]string{next.Storage, next.Images, next.Snippets, bridge.Peek()}, "") {
			return next, nil, "Choose the three storages and the network with internet."
		}
		next.Network = client.BalancerWay{Bridge: bridge.Peek(), DNS: append([]string{}, commas(servers.Peek())...)}
		if fixed.Peek() == 1 {
			if next.Network.Address, next.Network.Gateway = strings.TrimSpace(address.Peek()), strings.TrimSpace(gateway.Peek()); next.Network.Address == "" {
				return next, nil, "Type the fixed address, or let the machine ask for one."
			}
		}
		number, ok := whole(vlan.Peek())
		if !ok {
			return next, nil, "A VLAN is a number."
		}
		if number != nil {
			next.Network.VLAN = *number
		}
		many, ok := whole(most.Peek())
		lowest, ok2 := whole(first.Peek())
		if !ok || !ok2 || many == nil || lowest == nil {
			return next, nil, "Say how many a datacenter may have, and the first number for machines."
		}
		next.Most, next.First = *many, *lowest
		for _, text := range commas(own.Peek()) {
			n, err := strconv.Atoi(text)
			if err != nil {
				return next, nil, "Name your templates by their numbers in Proxmox."
			}
			templates = append(templates, n)
		}
		return next, templates, ""
	}
	storage := func(label string, chosen *ui.Signal[string], all []string) func() {
		return choice(label, chosen, func() []client.Named { return strung(all) })
	}
	ui.ScrollView().Style(s.MaxHeight(560), wide).Children(func() {
		ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
			ui.Checkbox(offered, "Tenants can make load balancers here")
			ui.Text("While this is off, nobody makes a new one. Those that are there go on.").Style(muted)
			ui.Field("A datacenter may have", func() { ui.TextInput(most) }).Description("Load balancers. Under “Limits” one datacenter gets another number.")
			heading("Where the machines stand")
			ui.Text("Two machines of one load balancer go to different nodes where that is possible.").Style(muted)
			ui.Row().Style(s.Gap(16), s.Wrap(true), wide).Children(func() {
				for _, n := range nodes {
					ui.Checkbox(on[n], n)
				}
			})
			beside(storage("Storage for disks", disks, g.Disks), entry("First number for machines", first))
			ui.Field("Pool", func() { ui.TextInput(pool) }).Description("One of yours for these machines alone. It is made when it is not there.")
			heading("What the template needs")
			ui.Text("ProxCenter makes one machine with Ubuntu and HAProxy, and copies it for each load balancer. Only that first machine needs a way into the internet.").Style(muted)
			beside(storage("Storage for the image", images, g.Images), storage("Storage for snippets", snippets, g.Snippets))
			for _, need := range []struct {
				all        []string
				what, name string
			}{{g.Disks, "disks", "Disk image"}, {g.Images, "images to import", "Import"}, {g.Snippets, "snippets", "Snippets"}} {
				if len(need.all) == 0 {
					ui.Text("No storage of this cluster takes " + need.what + ". Switch on the content “" + need.name + "” for one in Proxmox, under “Datacenter”, “Storage”.").Style(warning)
				}
			}
			beside(storage("Network with internet", bridge, g.Bridges), func() { ui.Field("VLAN", func() { ui.TextInput(vlan).Placeholder("none") }) })
			ui.Segmented(fixed, "The machine asks for an address", "A fixed address")
			ui.Show(func() bool { return fixed.Get() == 1 }, func() {
				beside(func() { ui.Field("Address", func() { ui.TextInput(address).Placeholder("10.0.0.5/24") }) }, func() { ui.Field("Gateway", func() { ui.TextInput(gateway).Placeholder("10.0.0.1") }) })
			})
			ui.Field("Name servers", func() { ui.TextInput(servers).Placeholder("those it is told") }).Description("With commas between them, at most 3. A fixed address needs one.")
			ui.Field("Proxy for packages", func() { ui.TextInput(proxy).Placeholder("none") }).Description("Such as http://proxy.example.com:3128, without a name or a password.")
			heading("Seldom needed")
			ui.Field("Templates of yours", func() { ui.TextInput(own).Placeholder("none") }).Description("Their numbers in Proxmox, with commas between them. They are used in place of ProxCenter's, and never changed. They need HAProxy, keepalived, socat and the guest agent.")
		})
	})
	ui.Row().Style(buttons).Children(func() {
		ui.Show(busy, func() { ui.Spinner() })
		ui.Button("Cancel").OnClick(end)
		ui.PrimaryButton("Save").Disabled(busy.Get).OnClick(func() {
			next, templates, wrong := typed()
			if wrong != "" {
				a.notify(wrong)
				return
			}
			busy.Set(true)
			a.change("The settings of “"+p.Name+"” are saved", func(ctx context.Context, c *client.Client) error {
				err := c.SaveBalancerPlatform(ctx, next, templates...)
				a.post(func() { busy.Set(false) })
				return err
			}, func() { end(); done() })
		})
	})
}

func (a *App) balancerTemplates(p client.BalancerPlatform, may bool, run *ui.Signal[string], again func()) {
	rows, q := ui.NewSignalFunc(p.Templates, nil), questions()
	ui.Row().Style(bar).Children(func() {
		ui.PrimaryButton("Make the template").Disabled(!may || !p.Set || p.Paused).OnClick(func() {
			q.ask("Make the template on “"+p.Name+"”?", "ProxCenter makes a machine, installs HAProxy in it and turns it into a template: one for each node, or one for all on a shared storage. That takes some minutes. Then the templates that it made before are deleted. Load balancers that are there keep their machines until somebody renews them.", func() {
				a.change("The template is being made", func(ctx context.Context, c *client.Client) error {
					_, err := c.PrepareBalancers(ctx, p)
					return err
				}, func() { run.Set(p.Cluster); again() })
			})
		})
		ui.Button("Its last work").Disabled(!p.Set).OnClick(func() { run.Set(p.Cluster) })
	})
	ui.Text("Security updates come only with a new template. Make one from time to time, and then renew the load balancers.").Style(muted, s.Padding(0, 12, 8))
	if len(p.Templates) == 0 {
		ui.Text("There is no template yet.").Style(muted, s.Padding(8, 12))
	}
	ui.Table(rows, func(t client.BalancerTemplate) string { return t.ID }, []ui.TableColumn{{Title: "Number", Width: 80}, {Title: "Node", Width: 110}, {Title: "State", Width: 120}, {Title: "Made by", Width: 95}, {Title: "Made", Width: 140}, {Title: "Age", Width: 70}, {Title: "Versions", MinWidth: 420}}, func(t client.BalancerTemplate, col int) {
		number, node, by := itoa(t.VMID), t.Node, "you"
		if t.VMID == 0 {
			number = "–"
		}
		if t.Shared {
			node += ", for all"
		}
		if t.Ours {
			by = "ProxCenter"
		}
		var versions []string
		for _, name := range []string{"haproxy", "keepalived"} {
			if v := t.Versions[name]; v != "" {
				versions = append(versions, map[string]string{"haproxy": "HAProxy", "keepalived": "keepalived"}[name]+" "+v)
			}
		}
		text := ui.Text([...]string{number, node, named(templateStates, t.State), by, clock(t.Made.Time), age(t.Made), strings.Join(versions, ", ")}[col]).Style(single)
		if col == 2 && t.State == "old" {
			text.Style(warning)
		}
	}).RowLabel(func(t client.BalancerTemplate) string { return itoa(t.VMID) }).Label("Templates").Style(s.Grow(1))
}

func (a *App) balancerLimits(p client.BalancerPlatform, may bool, again func()) {
	rows := ui.NewSignalFunc(p.Limits, nil)
	id := func(v client.BalancerLimit) string { return v.VDC }
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.BalancerLimit](nil)
	none := func() bool { return !may || pick(rows.Get(), id, chosen.Get()) == nil }
	current := func() client.BalancerLimit { return *pick(rows.Peek(), id, chosen.Peek()) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Set a limit").Disabled(!may || !p.Set).OnClick(func() { editing.Set(&client.BalancerLimit{Most: p.Most}) })
		ui.Button("Change").Disabled(none).OnClick(func() { v := current(); editing.Set(&v) })
		ui.Button("Take the limit away").Disabled(none).OnClick(func() {
			v := current()
			a.change("“"+v.Name+"” may have as many as the others", func(ctx context.Context, c *client.Client) error { return c.LimitBalancers(ctx, v.VDC, nil) }, again)
		})
	})
	ui.Text("A datacenter may have "+counted(p.Most, "load balancer", "load balancers")+", unless it has a number here. A lower number takes nothing away.").Style(muted, s.Padding(0, 12, 8))
	ui.Table(rows, id, []ui.TableColumn{{Title: "Datacenter", MinWidth: 200}, {Title: "Tenant", MinWidth: 200}, {Title: "It may have", Width: 120, Align: s.End}}, func(v client.BalancerLimit, col int) {
		ui.Text([...]string{v.Name, v.Tenant, itoa(v.Most)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.BalancerLimit) string { return v.Name }).Label("Limits").Style(s.Grow(1))
	ui.DialogFor(editing, func(v *client.BalancerLimit, panel ui.Element) {
		panel.Label("Limit of a datacenter").Style(s.Width(420))
		vdc, most := ui.NewSignal(v.VDC), ui.NewSignal(itoa(v.Most))
		if v.VDC == "" {
			ui.Text("Set a limit").Style(title)
			there := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
				all, err := c.VDCs(ctx)
				for _, d := range all {
					if d.Cluster == p.Cluster {
						out = append(out, client.Named{ID: d.ID, Name: d.Name + " of " + d.TenantName})
					}
				}
				return out, err
			})
			there.shows("No virtual datacenter is on this cluster.")
			choice("Datacenter", vdc, there.list.Get)()
		} else {
			ui.Text("Limit of “" + v.Name + "”").Style(title)
		}
		ui.Field("Load balancers it may have", func() { ui.TextInput(most) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return vdc.Get() == "" }).OnClick(func() {
				n, ok := whole(most.Peek())
				if !ok || n == nil || *n < 0 {
					a.notify("Say how many it may have.")
					return
				}
				of := vdc.Peek()
				editing.Set(nil)
				a.change("The datacenter may have "+counted(*n, "load balancer", "load balancers"), func(ctx context.Context, c *client.Client) error { return c.LimitBalancers(ctx, of, n) }, again)
			})
		})
	})
}

// balancerComparison shows what is stored beside the machines. After an import it ends the
// pause, only for what the person has seen here.
func (a *App) balancerComparison(p client.BalancerPlatform, may bool, again func()) {
	if !p.Set {
		ui.Text("There is nothing to compare, because nobody has set up load balancers here.").Style(muted, s.Padding(8, 12))
		return
	}
	l, q := just(a, 0, func(ctx context.Context, c *client.Client) (client.BalancerComparison, error) {
		return c.CompareBalancers(ctx, p.Cluster)
	}), questions()
	ui.Row().Style(bar).Children(func() {
		ui.Button("Compare again").OnClick(l.again)
		ui.Show(func() bool { return l.now().Paused }, func() {
			ui.PrimaryButton("Let them go on").Disabled(func() bool { return !may || l.problem.Get() != "" }).OnClick(func() {
				seen := ui.Untrack(l.now).Seen
				q.ask("Let the load balancers on “"+p.Name+"” go on?", "What the list says will happen: machines that run something else get what is stored here. Do not go on when this server is a copy, or when another ProxCenter still looks after this cluster. Both would change the same machines.", func() {
					a.change("The load balancers on “"+p.Name+"” go on", func(ctx context.Context, c *client.Client) error {
						err := c.ResumeBalancers(ctx, p.Cluster, seen)
						if client.ComparedBefore(err) {
							a.post(l.again)
						}
						return err
					}, again)
				})
			})
		})
	})
	ui.Text("This compares what is stored with the machines on the cluster. It changes nothing.").Style(muted, s.Padding(0, 12, 8))
	settled(l, func(v client.BalancerComparison) {
		if len(v.Findings) == 0 {
			ui.Text("All machines are as they are stored.").Style(s.Padding(8, 12), s.FontWeight(s.Bold))
			return
		}
		ui.ScrollView().Style(s.Grow(1)).Children(func() {
			ui.Column().Style(s.Gap(10), s.Padding(4, 12), wide).Children(func() {
				for _, f := range v.Findings {
					ui.Row().Style(s.Gap(12), s.Align(s.Start), wide).Children(func() {
						ui.Text(named(balancerFindings, f.Kind)).Style(s.Width(150), s.Shrink(0), s.FontWeight(s.Bold))
						ui.Text(f.Text+".").Style(push, s.Basis(0)).Selectable()
					})
				}
			})
		})
	})
}

// whereabouts lists the machines of a load balancer with their nodes.
func whereabouts(b client.TenantBalancer) string {
	var out []string
	for _, g := range b.Guests {
		if g.VMID > 0 {
			out = append(out, itoa(g.VMID)+" on "+g.Node)
		}
	}
	return strings.Join(out, ", ")
}

// remarks is what the provider should know of a load balancer.
func remarks(b client.TenantBalancer) string {
	var out []string
	if b.Problem != "" {
		out = append(out, b.Problem)
	}
	for _, g := range b.Guests {
		if g.Changed {
			out = append(out, "Somebody has changed the machine "+itoa(g.VMID)+" by hand.")
		}
		if g.Old {
			out = append(out, "The machine "+itoa(g.VMID)+" is still to be replaced.")
		}
	}
	if b.SameHost {
		out = append(out, "Both machines stand on one node.")
	}
	if b.Newer {
		out = append(out, "There is a newer template.")
	}
	return strings.Join(out, " ")
}

func (a *App) tenantBalancers(may bool) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.TenantBalancer, error) {
		return c.TenantBalancers(ctx)
	})
	id := func(b client.TenantBalancer) string { return b.ID }
	chosen, opened, q := ui.NewSignal(""), ui.NewSignal[*client.TenantBalancer](nil), questions()
	current := ui.NewMemoFunc(func() *client.TenantBalancer { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	show := func(b client.TenantBalancer) { opened.Set(&b) }
	// unless switches a button off for load balancers that do not fit it.
	unless := func(fits func(client.TenantBalancer) bool) func() bool {
		return func() bool { b := current.Get(); return !may || b == nil || !fits(*b) }
	}
	ui.Row().Style(bar).Children(func() {
		details(l.list, id, chosen, show)
		ui.Button("Start its machines").Disabled(unless(func(b client.TenantBalancer) bool {
			return slices.ContainsFunc(b.Guests, func(g client.BalancerGuest) bool { return g.How == "off" })
		})).OnClick(func() {
			b := *current.Peek()
			q.ask("Start the machines of “"+b.Name+"” that are off?", "Somebody may have switched one off for a reason, such as work on its node. The load balancer belongs to “"+b.VDCName+"” of "+b.Tenant+".", func() {
				a.change("The machines of “"+b.Name+"” have started", func(ctx context.Context, c *client.Client) error { return c.StartBalancer(ctx, b) }, l.again)
			})
		})
		ui.Button("Renew its machines").Disabled(unless(func(b client.TenantBalancer) bool {
			return !slices.Contains([]string{"building", "changing", "deleting"}, b.State)
		})).OnClick(func() {
			b := *current.Peek()
			q.ask("Renew the machines of “"+b.Name+"”?", "New machines from the template take the place of the old ones, one after another, and the old ones are deleted. When the public address moves, open connections break. The load balancer belongs to “"+b.VDCName+"” of "+b.Tenant+".", func() {
				a.change("“"+b.Name+"” gets new machines", func(ctx context.Context, c *client.Client) error { return c.RenewBalancer(ctx, b) }, l.again)
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No tenant has a load balancer.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 100}, {Title: "Datacenter", MinWidth: 130}, {Title: "Address", Width: 120}, {Title: "State", Width: 160}, {Title: "What to know", MinWidth: 170}, {Title: "Machines", MinWidth: 200}}, func(b client.TenantBalancer, col int) {
		text := ui.Text([...]string{b.Name, b.VDCName + " of " + b.Tenant, b.Address(), named(balancerStates, b.State), remarks(b), whereabouts(b)}[col]).Style(single)
		if col == 4 || col == 3 && slices.Contains([]string{"degraded", "waiting", "down", "unknown", "failed"}, b.State) {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(show).RowLabel(func(b client.TenantBalancer) string { return b.Name }).Label("Load balancers").Style(s.Grow(1))
	a.insideBalancer(opened, may, l.again)
}

// insideBalancer is the dialog with the machines of a load balancer and the log of its last
// work, which its tenant does not read.
func (a *App) insideBalancer(open *ui.Signal[*client.TenantBalancer], may bool, done func()) {
	ui.DialogFor(open, func(b *client.TenantBalancer, panel ui.Element) {
		panel.Label("Load balancer").Style(s.Width(820), s.MaxWidth(820))
		l := just(a, 3*time.Second, func(ctx context.Context, c *client.Client) (client.TenantBalancer, error) {
			return c.TenantBalancer(ctx, b.ID)
		})
		ui.Text(b.Name).Style(title)
		l.failed()
		ui.DynamicOn(func() string {
			v := l.now()
			v.Log, v.Work = nil, nil
			raw, _ := json.Marshal(v)
			return string(raw)
		}, func(string) {
			v := ui.Untrack(l.now)
			if v.ID == "" {
				return
			}
			fact("State", named(balancerStates, v.State)+", looked at "+at(v.Checked))
			if text := remarks(v); text != "" {
				ui.Text(text).Style(warning).Selectable()
			}
			fact("Of", "“"+v.VDCName+"” of "+v.Tenant+", on "+ui.Untrack(func() string { return a.clusterName(v.Cluster) }))
			fact("Size", v.Size+", "+counted(v.Machines, "machine", "machines"))
			fact("Public address", v.Address())
			fact("Network", v.Network.Name+", "+v.Network.CIDR+", with "+strings.Join(v.Private, " and "))
			var rows [][]string
			for _, g := range v.Guests {
				number := "no number yet"
				if g.VMID > 0 {
					number = itoa(g.VMID) + " on " + g.Node
				}
				rows = append(rows, []string{number, g.Name, balancerMachines[g.How], yesNo[g.Holds]})
			}
			small([]string{"Machine", "Name", "State", "Public address"}, rows, nil)
			for _, g := range v.Guests {
				if g.Why != "" {
					ui.Text(itoa(g.VMID) + ": " + g.Why + ".").Style(warning).Selectable()
				}
			}
		})
		ui.Show(func() bool { return l.now().Work != nil }, func() {
			run := func() (r client.KubeRun) {
				v := l.now()
				if v.Work != nil {
					r.Title, r.Status, r.Steps, r.Lines = v.Work.Title, v.Work.Status, v.Work.Steps, v.Log
				}
				return r
			}
			heading("Its last work")
			ui.Text(func() string { r := run(); return r.Title + ": " + strings.ToLower(runState(r)) }).Style(muted)
			workLog(run)
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Show(func() bool { w := l.now().Work; return may && w != nil && w.CanGoOn }, func() {
				ui.Button("Go on with the work").OnClick(func() {
					a.change("The work goes on", func(ctx context.Context, c *client.Client) error { return c.ContinueBalancer(ctx, *b) }, func() { l.again(); done() })
				})
			})
			ui.PrimaryButton("Close").OnClick(func() { open.Set(nil) })
		})
	})
}
