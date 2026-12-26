package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// networks shows the software defined network of one cluster at a time.
func (a *App) networks() { a.byCluster("Networks", a.sdn) }

func (a *App) sdn(cluster string) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Networks, error) {
		v, err := c.Networks(ctx, cluster)
		return []client.Networks{v}, err
	})
	state := func() client.Networks {
		if v := l.list.Get(); len(v) > 0 {
			return v[0]
		}
		return client.Networks{}
	}
	asked := ui.NewSignal[*applying](nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			v := state()
			switch {
			case l.first.Get():
				return "Reading…"
			case v.Waiting:
				return "Changes wait. The nodes use them once they are applied."
			case len(v.Late) > 0:
				return "Not up to date: " + strings.Join(v.Late, ", ") + ". Apply again to fix it."
			}
			return "Every node is up to date."
		}).Style(push)
		ui.Button("Apply").Disabled(func() bool { return len(l.list.Get()) == 0 }).OnClick(func() {
			c, now := a.client, &applying{}
			a.work(func(ctx context.Context) (err error) {
				now.NetworkChanges, err = c.NetworkChanges(ctx, cluster)
				return err
			}, func(err error) {
				switch {
				case client.SignedOut(err):
					a.leave(sessionOver)
				case err != nil:
					a.notify(err.Error())
				default:
					asked.Set(now)
				}
			})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return l.problem.Get() != "" }, func() { ui.Text(l.problem).Style(warning, s.Padding(8, 12)) })
	a.applies(cluster, asked, l.again)
	tab := ui.NewSignal(0)
	ui.Tabs(tab, "VNets", "Zones").Style(s.Padding(0, 12))
	ui.TabPanels(tab, func() { a.vnets(cluster, state, l.again) }, func() { a.zones(cluster, state, l.again) }).Style(s.Grow(1), s.Align(s.Stretch))
}

// applying is what an apply would make real. again says that a person has seen
// another list before.
type applying struct {
	client.NetworkChanges
	again bool
}

// applies is the dialog that shows what an apply takes, also from others, and
// applies exactly that.
func (a *App) applies(cluster string, opened *ui.Signal[*applying], done func()) {
	ui.DialogFor(opened, func(v *applying, panel ui.Element) {
		panel.Label("Apply the changes").Style(s.Width(560))
		ui.Text("Apply the changes?").Style(title)
		if v.again {
			ui.Text("What waits has changed since you looked, so nothing was applied. Look at the list again.").Style(warning)
		}
		text := "Every node loads its network again."
		if v.Digest != "" {
			text += " This becomes real on the whole cluster, also what others have not finished:"
		}
		ui.Text(text).Style(muted)
		whatWaits(v.NetworkChanges)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Apply it").OnClick(func() {
				opened.Set(nil)
				a.change("The nodes load their network", func(ctx context.Context, c *client.Client) error {
					err := c.ApplyNetworks(ctx, cluster, v.Digest)
					var unseen *client.Unseen
					if errors.As(err, &unseen) {
						a.post(func() { opened.Set(&applying{unseen.NetworkChanges, true}) })
					}
					return err
				}, done)
			})
		})
	})
}

// whatWaits lists what an apply would make real.
func whatWaits(v client.NetworkChanges) {
	ui.ScrollView().Label("What waits").Style(s.MaxHeight(420), wide).Children(func() {
		for _, c := range v.Changes {
			ui.Column().Style(s.Gap(2), s.Padding(6, 0)).Children(func() {
				ui.Text(c.Title()).Style(s.FontWeight(s.Bold))
				if by := belongs(c.Owner); by != "" {
					ui.Text("It belongs to: " + by).Style(muted)
				}
				for _, line := range c.Details() {
					ui.Text(line).Selectable()
				}
				if c.Diff != "" {
					ui.Text(c.Diff).Style(mono).Selectable()
				}
			})
		}
		for _, node := range v.Silent {
			ui.Text("The node “"+node+"” does not say what waits there. It may load that too.").Style(warning, s.Padding(6, 0))
		}
	})
}

// pauses is the dialog that says why a change of a virtual datacenter did not
// come to the network of its cluster. Only the page "Networks" can apply what
// others have put aside.
func (a *App) pauses() {
	ui.DialogFor(a.blocked, func(v *client.Blocked, panel ui.Element) {
		panel.Label("Network changes are paused").Style(s.Width(560))
		name := "“" + ui.Untrack(func() string { return a.clusterName(v.Cluster) }) + "”"
		ui.Text("Network changes are paused").Style(title)
		ui.Text(map[string]string{
			client.BlockedAll:  "Somebody else is changing the network of " + name + ", so nothing was changed. Otherwise their work would become real before they have finished it.",
			client.BlockedSome: "Only some of the virtual datacenters have the change, because the network of " + name + " could not be changed any more. Do the same again later for the rest.",
			client.BlockedUse:  "The change is written down, but " + name + " does not use it yet. It waits until the network of the cluster is applied.",
			client.BlockedDark: "The cluster " + name + " does not say whether somebody else is changing its network, so nothing was changed.",
		}[v.Code])
		if v.Reason != "" {
			ui.Text("It says: " + v.Reason).Style(warning).Selectable()
		}
		if v.Digest != "" {
			ui.Text("This waits there. Once it is right, apply it on the page “Networks”:").Style(muted)
			whatWaits(v.NetworkChanges)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Close").OnClick(func() { a.blocked.Set(nil) })
			ui.PrimaryButton("Show its networks").OnClick(func() {
				a.blocked.Set(nil)
				a.cluster = v.Cluster
				a.page.Set("networks")
			})
		})
	})
}

// belongs names what manages a zone or a network, or says "".
func belongs(o *client.Owner) string {
	if o == nil {
		return ""
	}
	switch o.Kind {
	case "vlanPool":
		return "VLANs of virtual datacenters"
	case "evpn":
		return "shared zone " + o.Name
	}
	return "virtual datacenter " + o.Name
}

func (a *App) zones(cluster string, state func() client.Networks, again func()) {
	list := ui.NewMemoFunc(func() []client.Zone { return state().Zones }, nil)
	id := func(z client.Zone) string { return z.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.Zone](nil), questions()
	current := ui.NewMemoFunc(func() *client.Zone { return pick(list.Get(), id, chosen.Get()) }, nil)
	fixed := func() bool { z := current.Get(); return z == nil || z.Owner != nil || z.State == "deleted" }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New zone").OnClick(func() { editing.Set(&client.Zone{Type: "vlan"}) })
		ui.Button("Change").Disabled(func() bool {
			z := current.Get()
			return fixed() || !slices.Contains([]string{"simple", "vlan", "vxlan"}, z.Type)
		}).OnClick(func() {
			if z := current.Peek(); z != nil {
				zone := *z
				editing.Set(&zone)
			}
		})
		ui.Button("Delete").Disabled(fixed).OnClick(func() {
			if z := current.Peek(); z != nil {
				id := z.ID
				q.ask("Delete the zone “"+id+"”?", "The nodes drop it when you apply the changes. Proxmox refuses while it has networks.", func() {
					a.change("“"+id+"” will be deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteZone(ctx, cluster, id) }, again)
				})
			}
		})
	})
	ui.Table(list, id, []ui.TableColumn{{Title: "Zone", MinWidth: 90}, {Title: "Kind", Width: 80}, {Title: "Uses", MinWidth: 160}, {Title: "Nodes", MinWidth: 110}, {Title: "Belongs to", MinWidth: 160}, {Title: "Waiting", Width: 120}}, func(z client.Zone, col int) {
		ui.Text([...]string{z.ID, z.Type, cmp.Or(z.Bridge, z.Peers), cmp.Or(z.Nodes, "all"), belongs(z.Owner), z.Waits()}[col]).Style(single)
	}).Select(chosen).RowLabel(id).Label("Zones").Style(s.Grow(1))
	a.zoning(cluster, editing, again)
}

// zoning is the dialog that makes or changes a zone. One without an id is new.
func (a *App) zoning(cluster string, opened *ui.Signal[*client.Zone], done func()) {
	ui.DialogFor(opened, func(z *client.Zone, panel ui.Element) {
		panel.Label("Zone").Style(s.Width(480))
		isNew := z.ID == ""
		kinds := []string{"vlan", "vxlan", "simple"}
		kind := ui.NewSignal(max(slices.Index(kinds, z.Type), 0))
		id, bridge, peers, nodes, mtu := ui.NewSignal(z.ID), ui.NewSignal(z.Bridge), ui.NewSignal(z.Peers), ui.NewSignal(z.Nodes), ui.NewSignal(string(z.MTU))
		bridges := ui.NewSignalFunc([]string(nil), nil)
		dhcp := ui.NewSignal(z.DHCP != "")
		c := ui.Current()
		found := load(a, 0, func(ctx context.Context, on *client.Client) ([]string, error) {
			addresses, names, err := on.Peers(ctx, cluster)
			c.Post(func() {
				bridges.Set(names)
				if isNew && peers.Peek() == "" {
					peers.Set(strings.Join(addresses, ", "))
				}
				if isNew && bridge.Peek() == "" {
					bridge.Set(first(names))
				}
			})
			return names, err
		})
		heading := "New zone"
		if !isNew {
			heading = "Change the zone “" + z.ID + "”"
		}
		ui.Text(heading).Style(title)
		if isNew {
			ui.Field("Name", func() { ui.TextInput(id).Focus() }).Description("2 to 8 small letters or digits, starting with a letter.")
			ui.Segmented(kind, "VLAN", "VXLAN", "Simple")
		}
		ui.DynamicOn(kind.Get, func(k int) {
			switch kinds[k] {
			case "vlan":
				ui.Field("Bridge that carries the VLANs", func() {
					ui.Select(bridge, func() []string {
						all := bridges.Get()
						if v := bridge.Get(); v != "" && !slices.Contains(all, v) {
							return append([]string{v}, all...)
						}
						return all
					}).Style(s.Width(s.Fill))
				})
			case "vxlan":
				ui.Field("Addresses of the nodes", func() { ui.TextInput(peers) }).Description("Usually every node of the cluster.")
			case "simple":
				ui.Checkbox(dhcp, "Give out addresses with DHCP")
			}
		})
		beside(func() { ui.Field("Only on these nodes", func() { ui.TextInput(nodes).Placeholder("all") }) }, func() { ui.Field("MTU", func() { ui.TextInput(mtu).Placeholder("as Proxmox does") }) })
		ui.Show(func() bool { return found.problem.Get() != "" }, func() { ui.Text(found.problem).Style(warning) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(id.Get()) == "" }).OnClick(func() {
				next := *z
				next.ID, next.Type, next.Bridge, next.Peers = strings.TrimSpace(id.Peek()), kinds[kind.Peek()], bridge.Peek(), peers.Peek()
				next.Nodes, next.MTU, next.DHCP = nodes.Peek(), client.Loose(strings.TrimSpace(mtu.Peek())), ""
				if dhcp.Peek() && next.Type == "simple" {
					next.DHCP, next.IPAM = "dnsmasq", cmp.Or(next.IPAM, "pve") // which DHCP needs
				}
				opened.Set(nil)
				a.change("“"+next.ID+"” is saved. Apply the changes to use it.", func(ctx context.Context, c *client.Client) error { return c.SaveZone(ctx, cluster, isNew, next) }, done)
			})
		})
	})
}

func (a *App) vnets(cluster string, state func() client.Networks, again func()) {
	list := ui.NewMemoFunc(func() []client.VNet { return state().VNets }, nil)
	id := func(v client.VNet) string { return v.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.VNet](nil), questions()
	current := ui.NewMemoFunc(func() *client.VNet { return pick(list.Get(), id, chosen.Get()) }, nil)
	fixed := func() bool { v := current.Get(); return v == nil || v.Owner != nil || v.State == "deleted" }
	// open are the zones that take a new network here.
	open := func() (out []string) {
		for _, z := range state().Zones {
			if z.Owner == nil && z.State != "deleted" {
				out = append(out, z.ID)
			}
		}
		return out
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("New VNet").Disabled(func() bool { return len(open()) == 0 }).OnClick(func() {
			editing.Set(&client.VNet{Zone: first(ui.Untrack(open))})
		})
		ui.Button("Change").Disabled(fixed).OnClick(func() {
			if v := current.Peek(); v != nil {
				vnet := *v
				editing.Set(&vnet)
			}
		})
		ui.Button("Delete").Disabled(fixed).OnClick(func() {
			if v := current.Peek(); v != nil {
				id := v.ID
				q.ask("Delete the VNet “"+id+"”?", "Guests on it lose this network when you apply the changes.", func() {
					a.change("“"+id+"” will be deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteVNet(ctx, cluster, id) }, again)
				})
			}
		})
	})
	ui.Table(list, id, []ui.TableColumn{{Title: "VNet", MinWidth: 90}, {Title: "Name", MinWidth: 140}, {Title: "Zone", Width: 100}, {Title: "Tag", Width: 80, Align: s.End}, {Title: "Belongs to", MinWidth: 160}, {Title: "Waiting", Width: 120}}, func(v client.VNet, col int) {
		ui.Text([...]string{v.ID, v.Alias, v.Zone, string(v.Tag), belongs(v.Owner), v.Waits()}[col]).Style(single)
	}).Select(chosen).RowLabel(id).Label("VNets").Style(s.Grow(1))
	a.networking(cluster, state, open, editing, again)
	key := func() [2]string {
		if v := current.Get(); v != nil {
			held := ""
			if v.Owner != nil || v.State == "deleted" {
				held = "held"
			}
			return [2]string{v.ID, held}
		}
		return [2]string{}
	}
	ui.DynamicOn(key, func(k [2]string) {
		if k[0] != "" {
			a.subnets(cluster, k[0], k[1] != "", again)
		}
	})
}

// networking is the dialog that makes or changes a VNet. One without an id is
// new.
func (a *App) networking(cluster string, state func() client.Networks, open func() []string, opened *ui.Signal[*client.VNet], done func()) {
	ui.DialogFor(opened, func(v *client.VNet, panel ui.Element) {
		panel.Label("VNet").Style(s.Width(440))
		isNew := v.ID == ""
		id, alias, zone, tag, aware := ui.NewSignal(v.ID), ui.NewSignal(v.Alias), ui.NewSignal(v.Zone), ui.NewSignal(string(v.Tag)), ui.NewSignal(v.Aware == "1")
		kinds := map[string]string{}
		for _, z := range ui.Untrack(state).Zones {
			kinds[z.ID] = z.Type
		}
		heading := "New VNet"
		if !isNew {
			heading = "Change the VNet “" + v.ID + "”"
		}
		ui.Text(heading).Style(title)
		if isNew {
			ui.Field("Id", func() { ui.TextInput(id).Focus() }).Description("2 to 8 small letters or digits, starting with a letter. It is the name of the bridge on the nodes.")
			ui.Field("Zone", func() { ui.Select(zone, ui.Untrack(open)).Style(s.Width(s.Fill)) })
		}
		ui.Field("Name", func() { ui.TextInput(alias) })
		ui.DynamicOn(func() bool { return kinds[zone.Get()] == "simple" }, func(simple bool) {
			if !simple {
				ui.Field("Tag", func() { ui.TextInput(tag) }).Description("The VLAN, or the VNI in a VXLAN zone.")
			}
		})
		ui.Checkbox(aware, "Guests may use VLANs of their own on it")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(id.Get()) == "" }).OnClick(func() {
				next := *v
				next.ID, next.Alias, next.Zone, next.Tag, next.Aware = strings.TrimSpace(id.Peek()), alias.Peek(), zone.Peek(), client.Loose(strings.TrimSpace(tag.Peek())), ""
				if kinds[next.Zone] == "simple" {
					next.Tag = ""
				}
				if aware.Peek() {
					next.Aware = "1"
				}
				opened.Set(nil)
				a.change("“"+next.ID+"” is saved. Apply the changes to use it.", func(ctx context.Context, c *client.Client) error { return c.SaveVNet(ctx, cluster, isNew, next) }, done)
			})
		})
	})
}

// subnets shows the subnets of a VNet under the list. held is for one that is
// managed elsewhere.
func (a *App) subnets(cluster, vnet string, held bool, changed func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Subnet, error) {
		return c.Subnets(ctx, cluster, vnet)
	})
	again := func() {
		l.again()
		changed()
	}
	id := func(v client.Subnet) string { return v.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.Subnet](nil), questions()
	current := ui.NewMemoFunc(func() *client.Subnet { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	fixed := func() bool { v := current.Get(); return held || v == nil || v.State == "deleted" }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Subnets of “"+vnet+"”").Style(s.FontWeight(s.Bold), push)
		ui.Button("New subnet").Disabled(held).OnClick(func() { editing.Set(&client.Subnet{}) })
		ui.Button("Change the subnet").Disabled(fixed).OnClick(func() {
			if v := current.Peek(); v != nil {
				subnet := *v
				editing.Set(&subnet)
			}
		})
		ui.Button("Delete the subnet").Disabled(fixed).OnClick(func() {
			if v := current.Peek(); v != nil {
				subnet := *v
				q.ask("Delete the subnet “"+subnet.CIDR+"”?", "Its gateway and its DHCP stop when you apply the changes.", func() {
					a.change("“"+subnet.CIDR+"” will be deleted", func(ctx context.Context, c *client.Client) error {
						return c.DeleteSubnet(ctx, cluster, vnet, subnet.ID)
					}, again)
				})
			}
		})
	})
	l.shows("No subnets.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Subnet", MinWidth: 130}, {Title: "Gateway", Width: 130}, {Title: "DHCP", MinWidth: 200}, {Title: "SNAT", Width: 60}, {Title: "Waiting", Width: 120}}, func(v client.Subnet, col int) {
		hides := "no"
		if v.SNAT {
			hides = "yes"
		}
		ui.Text([...]string{v.CIDR, v.Gateway, v.DHCP(), hides, v.Waits()}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Subnet) string { return v.CIDR }).Label("Subnets").Style(s.Height(170))

	ui.DialogFor(editing, func(v *client.Subnet, panel ui.Element) {
		panel.Label("Subnet").Style(s.Width(440))
		isNew := v.ID == ""
		cidr, gateway, snat, ranges, dns := ui.NewSignal(v.CIDR), ui.NewSignal(v.Gateway), ui.NewSignal(v.SNAT), ui.NewSignal(v.DHCP()), ui.NewSignal(v.DNS)
		heading := "New subnet"
		if !isNew {
			heading = "Change “" + v.CIDR + "”"
		}
		ui.Text(heading).Style(title)
		if isNew {
			ui.Field("Network", func() { ui.TextInput(cidr).Placeholder("10.20.0.0/24").Focus() })
		}
		ui.Field("Gateway", func() { ui.TextInput(gateway) })
		ui.Field("DHCP ranges", func() { ui.TextInput(ranges).Placeholder("10.20.0.100-10.20.0.200") }).Description("With commas between them. Only a simple zone has DHCP.")
		ui.Field("DNS domain", func() { ui.TextInput(dns) })
		ui.Checkbox(snat, "Hide guests behind the address of the node (SNAT)")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(cidr.Get()) == "" }).OnClick(func() {
				next, dhcp := *v, ranges.Peek()
				next.CIDR, next.Gateway, next.SNAT, next.DNS = strings.TrimSpace(cidr.Peek()), gateway.Peek(), snat.Peek(), dns.Peek()
				editing.Set(nil)
				a.change("“"+next.CIDR+"” is saved. Apply the changes to use it.", func(ctx context.Context, c *client.Client) error {
					return c.SaveSubnet(ctx, cluster, vnet, isNew, next, dhcp)
				}, again)
			})
		})
	})
}
