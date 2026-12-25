package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var vdcReaders = []string{"admin.settings.view", "admin.settings.vdcs", "admin.settings"}

// sharedNetworks are the networks that reach over several clusters.
func (a *App) sharedNetworks() {
	a.guarded("Shared networks", true, vdcReaders, func(client.Held) {
		var which client.SharedZone
		opened := ui.NewSignal("")
		ui.DynamicOn(opened.Get, func(id string) {
			if id != "" {
				a.sharedZone(which, func() { opened.Set("") })
				return
			}
			ui.Row().Style(bar).Children(func() { ui.Text("Shared networks").Style(title) })
			tab := ui.NewSignal(0)
			ui.Tabs(tab, "Zones over clusters", "Networks of tenants", "Numbers used twice").Style(s.Padding(0, 12))
			ui.TabPanels(tab, func() {
				a.sharedZones(func(z client.SharedZone) {
					which = z
					opened.Set(z.ID)
				})
			}, a.stretches, a.collisions).Style(s.Grow(1), s.Align(s.Stretch))
		})
	})
}

// late says which clusters do not use a change yet.
func (a *App) late(waiting []string) {
	for _, w := range waiting {
		a.notify("Not in use yet on " + w)
	}
}

func (a *App) sharedZones(open func(client.SharedZone)) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.SharedZone, error) { return c.Shared(ctx) })
	id := func(z client.SharedZone) string { return z.ID }
	chosen, editing, gone := ui.NewSignal(""), ui.NewSignal[*client.SharedZone](nil), losses()
	current := ui.NewMemoFunc(func() *client.SharedZone { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New zone").OnClick(func() { editing.Set(&client.SharedZone{}) })
		ui.Button("Its clusters").Disabled(none).OnClick(func() { open(*current.Peek()) })
		ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
		ui.Button("Delete").Disabled(none).OnClick(func() {
			z := *current.Peek()
			gone.Set(&loss{name: z.Name, what: "Delete the zone “" + z.Name + "”?", label: "Delete it", lost: "It goes from every cluster that runs it. The server refuses while a datacenter or a network uses it.", do: func() {
				var waiting []string
				a.change("The zone “"+z.Name+"” is deleted", func(ctx context.Context, c *client.Client) (err error) {
					waiting, err = c.DeleteShared(ctx, z)
					return err
				}, func() {
					a.late(waiting)
					l.again()
				})
			}})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No zones. A zone over several clusters lets the guests of a tenant reach each other wherever they run.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Name in Proxmox", Width: 130}, {Title: "Clusters", MinWidth: 160}, {Title: "Numbers", Width: 160}, {Title: "Datacenters", Width: 100, Align: s.End}, {Title: "Networks", Width: 90, Align: s.End}}, func(z client.SharedZone, col int) {
		var clusters []string
		for _, m := range z.Members {
			clusters = append(clusters, m.Name)
		}
		ui.Text([...]string{z.Name, z.Zone, strings.Join(clusters, ", "), fmt.Sprintf("%d to %d", z.First, z.Last), itoa(z.VDCs), itoa(z.Networks)}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(func(z client.SharedZone) string { return z.Name }).Label("Zones over clusters").Style(s.Grow(1))
	ui.DialogFor(editing, func(z *client.SharedZone, panel ui.Element) {
		panel.Label("Zone").Style(s.Width(520))
		a.sharedZoning(*z, func() { editing.Set(nil) }, l.again)
	})
}

// sharedZoning is the form that makes or changes a zone.
func (a *App) sharedZoning(z client.SharedZone, leave, done func()) {
	isNew := z.ID == ""
	number := func(n int) string {
		if n == 0 {
			return ""
		}
		return itoa(n)
	}
	name, description, zone, vrf, mtu := ui.NewSignal(z.Name), ui.NewSignal(z.Description), ui.NewSignal(z.Zone), ui.NewSignal(number(z.VRF)), ui.NewSignal(shownNumber(z.MTU))
	from, to, cluster := ui.NewSignal(number(z.First)), ui.NewSignal(number(z.Last)), ui.NewSignal("")
	var joining func() (client.Joining, string)
	if isNew {
		ui.Text("New zone").Style(title)
	} else {
		ui.Text("Change “" + z.Name + "”").Style(title)
	}
	if isNew {
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
			ui.Field("Name in Proxmox", func() { ui.TextInput(zone) }).Description("Up to 8 letters and digits.")
		})
	} else {
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
	}
	entry("Description", description)()
	if isNew {
		beside(entry("Zone number", vrf), entry("Networks from", from), entry("to", to), func() { ui.Field("Packet size", func() { ui.TextInput(mtu).Placeholder("usual") }) })
		ui.Text("Each network gets a number from this range. The zone needs one outside of it.").Style(muted)
		choice("First cluster", cluster, func() []client.Named { return a.clusters() })()
		ui.DynamicOn(cluster.Get, func(on string) {
			joining = nil
			if on != "" {
				joining = a.joining(on)
			}
		})
	} else {
		beside(entry("Networks from", from), entry("to", to))
	}
	ui.Row().Style(buttons).Children(func() {
		ui.Button("Cancel").OnClick(leave)
		ui.PrimaryButton("Save").OnClick(func() {
			next := z
			next.Name, next.Description = strings.TrimSpace(name.Peek()), strings.TrimSpace(description.Peek())
			first, ok1 := whole(from.Peek())
			last, ok2 := whole(to.Peek())
			own, ok3 := whole(vrf.Peek())
			packet, ok4 := whole(mtu.Peek())
			if next.Name == "" || !ok1 || !ok2 || !ok3 || !ok4 || first == nil || last == nil || own == nil {
				a.notify("Fill in the name and the numbers.")
				return
			}
			next.First, next.Last = *first, *last
			if !isNew {
				leave()
				a.change("The zone “"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.ChangeShared(ctx, next) }, done)
				return
			}
			next.Zone, next.VRF, next.MTU = strings.TrimSpace(zone.Peek()), *own, packet
			if joining == nil {
				a.notify("Choose a first cluster.")
				return
			}
			j, problem := joining()
			if problem != "" {
				a.notify(problem)
				return
			}
			leave()
			var waiting []string
			a.change("The zone “"+next.Name+"” is made", func(ctx context.Context, c *client.Client) (err error) {
				waiting, err = c.AddShared(ctx, next, j)
				return err
			}, func() {
				a.late(waiting)
				done()
			})
		})
	})
}

// clusters names the clusters the user sees.
func (a *App) clusters() (out []client.Named) {
	if inv := a.inventory.Get(); inv != nil {
		for _, c := range inv.Clusters {
			out = append(out, client.Named{ID: c.ID, Name: c.Name})
		}
	}
	return out
}

// joining are the fields for a cluster that is to run a zone. The function it
// returns reads them, or says what is wrong.
func (a *App) joining(cluster string) func() (client.Joining, string) {
	const fresh = "\x00new"
	which, name, asn, peers := ui.NewSignal(""), ui.NewSignal("evpn1"), ui.NewSignal("65000"), ui.NewSignal("")
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.RunningEVPN, error) {
		f, err := c.FindEVPN(ctx, cluster)
		return []client.RunningEVPN{f}, err
	})
	settled(l, func(f client.RunningEVPN) {
		if !f.Reachable {
			ui.Text("The cluster does not answer.").Style(warning)
			return
		}
		if len(f.Missing) > 0 {
			ui.Text("Install the package frr-pythontools first on " + strings.Join(f.Missing, ", ") + ".").Style(warning)
		}
		all := []client.Named{}
		for _, c := range f.Controllers {
			all = append(all, client.Named{ID: c.Name, Name: c.Name})
		}
		all = append(all, client.Named{ID: fresh, Name: "A new one"})
		which.Set(all[0].ID)
		peers.Set(strings.Join(f.Addresses, ", "))
		choice("Controller, which tells the nodes where guests are", which, func() []client.Named { return all })()
		ui.Show(func() bool { return which.Get() == fresh }, func() {
			ui.Column().Style(s.Gap(12), wide).Children(func() {
				beside(entry("Name of the controller", name), func() {
					ui.Field("AS number", func() { ui.TextInput(asn) }).Description("The same on every cluster.")
				})
				ui.Field("Addresses of the nodes", func() { ui.TextInput(peers) }).Description("Of every cluster that runs the zone, with commas between them.")
			})
		})
	})
	return func() (client.Joining, string) {
		j := client.Joining{Cluster: cluster, Controller: which.Peek()}
		if j.Controller == "" {
			return j, "The cluster has not answered yet."
		}
		if j.Controller == fresh {
			number, ok := whole(asn.Peek())
			if !ok || number == nil {
				return j, "The AS number must be a whole number."
			}
			j.New, j.Controller, j.ASN, j.Peers = true, strings.TrimSpace(name.Peek()), *number, commas(peers.Peek())
		}
		return j, ""
	}
}

var zoneStates = map[string]string{"ok": "runs", "pending": "has changes that wait", "missing": "is gone there", "drift": "is different there", "controller-missing": "has no controller", "unreachable": "the cluster does not answer"}

// sharedZone shows which clusters run a zone, and how.
func (a *App) sharedZone(z client.SharedZone, back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ZoneState, error) {
		v, err := c.SharedZone(ctx, z)
		return v.Status, err
	})
	id := func(m client.ZoneState) string { return m.Cluster }
	chosen, adding, q := ui.NewSignal(""), ui.NewSignal(false), questions()
	current := ui.NewMemoFunc(func() *client.ZoneState { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(z.Name).Style(title)
		ui.Text("runs on these clusters").Style(muted, push, single)
		ui.Button("Add a cluster").OnClick(func() { adding.Set(true) })
		ui.Button("Repair").Disabled(none).OnClick(func() {
			m := *current.Peek()
			a.change("“"+m.Name+"” got the zone again", func(ctx context.Context, c *client.Client) error {
				_, err := c.RepairShared(ctx, z, m.Cluster)
				return err
			}, l.again)
		})
		ui.Button("Take away").Disabled(none).OnClick(func() {
			m := *current.Peek()
			q.ask("Take “"+z.Name+"” away from “"+m.Name+"”?", "Guests there no longer reach those on the other clusters. The server refuses while a datacenter there uses the zone.", func() {
				var waiting []string
				a.change("“"+m.Name+"” no longer runs the zone", func(ctx context.Context, c *client.Client) (err error) {
					waiting, err = c.LeaveShared(ctx, z, m.Cluster)
					return err
				}, func() {
					a.late(waiting)
					l.again()
				})
			})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No cluster runs it.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Cluster", MinWidth: 140}, {Title: "The zone", Width: 190}, {Title: "Networks", Width: 90, Align: s.End}, {Title: "More", MinWidth: 260}}, func(m client.ZoneState, col int) {
		text := ui.Text([...]string{m.Name, cmp.Or(zoneStates[m.State], m.State), itoa(m.Networks), m.Detail}[col]).Style(single)
		if col == 1 && m.State != "ok" {
			text.Style(s.FontWeight(s.Bold))
		}
	}).Select(chosen).RowLabel(func(m client.ZoneState) string { return m.Name }).Label("Clusters of the zone").Style(s.Grow(1))
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add a cluster").Style(s.Width(480))
		cluster := ui.NewSignal("")
		var joining func() (client.Joining, string)
		ui.Text("Add a cluster").Style(title)
		choice("Cluster", cluster, func() []client.Named {
			return slices.DeleteFunc(a.clusters(), func(n client.Named) bool { return pick(l.list.Get(), id, n.ID) != nil })
		})()
		ui.DynamicOn(cluster.Get, func(on string) {
			joining = nil
			if on != "" {
				joining = a.joining(on)
			}
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return cluster.Get() == "" }).OnClick(func() {
				j, problem := joining()
				if problem != "" {
					a.notify(problem)
					return
				}
				adding.Set(false)
				var waiting []string
				a.change("The cluster runs the zone now", func(ctx context.Context, c *client.Client) (err error) {
					waiting, err = c.JoinShared(ctx, z, j)
					return err
				}, func() {
					a.late(waiting)
					l.again()
				})
			})
		})
	})
}

// clash is one network of a number that is used twice.
type clash struct {
	number                           int
	joined, movable                  bool
	cluster, zone, name, vdc, tenant string
	network, key                     string
}

func (a *App) collisions() {
	unread := ui.NewSignal("")
	var missing []string
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []clash, err error) {
		all, silent, err := c.Collisions(ctx)
		missing = silent
		for _, one := range all {
			for _, h := range one.Holders {
				out = append(out, clash{one.Number, one.Joined, h.Movable, h.Cluster, h.Zone, cmp.Or(h.Alias, h.VNet, "the zone itself"), h.VDC, h.Tenant, h.ID, fmt.Sprint(one.Number, " ", h.Cluster, " ", h.Zone, " ", h.VNet)})
			}
		}
		return out, err
	})
	ui.WatchFunc(l.list.Get, func(_, _ []clash) {
		unread.Set("")
		if len(missing) > 0 {
			unread.Set("These clusters did not answer: " + strings.Join(missing, ", ") + ".")
		}
	}, nil)
	key := func(v clash) string { return v.key }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *clash { return pick(l.list.Get(), key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Give it another number").Disabled(func() bool { v := current.Get(); return v == nil || !v.movable }).OnClick(func() {
			v := *current.Peek()
			q.ask("Give “"+v.name+"” another number?", "Its guests lose this network for some seconds.", func() {
				a.change("“"+v.name+"” has another number", func(ctx context.Context, c *client.Client) error { _, err := c.Renumber(ctx, v.network); return err }, l.again)
			})
		})
		ui.Text("Two networks with one number become one where their clusters are joined.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Text(unread).Style(warning, s.Padding(0, 12))
	l.shows("No number is used twice.")
	ui.Table(l.list, key, []ui.TableColumn{{Title: "Number", Width: 90, Align: s.End}, {Title: "Cluster", MinWidth: 110}, {Title: "Zone", Width: 100}, {Title: "Network", MinWidth: 130}, {Title: "Datacenter", MinWidth: 120}, {Title: "Tenant", MinWidth: 110}, {Title: "Joined now", Width: 100}}, func(v clash, col int) {
		ui.Text([...]string{itoa(v.number), v.cluster, v.zone, v.name, cmp.Or(v.vdc, "–"), cmp.Or(v.tenant, "–"), yesNo[v.joined]}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v clash) string { return v.name + " on " + v.cluster }).Label("Numbers used twice").Style(s.Grow(1))
}

// stretches are networks of a tenant that span its datacenters.
func (a *App) stretches() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Stretch, error) { return c.Stretches(ctx) })
	id := func(n client.Stretch) string { return n.ID }
	chosen, adding, reaching, testing, gone := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal[*client.Stretch](nil), ui.NewSignal[*client.Stretch](nil), losses()
	current := ui.NewMemoFunc(func() *client.Stretch { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New network").OnClick(func() { adding.Set(true) })
		ui.Button("Where it reaches").Disabled(none).OnClick(func() { reaching.Set(current.Peek()) })
		ui.Button("Test it").Disabled(none).OnClick(func() { testing.Set(current.Peek()) })
		ui.Button("Repair").Disabled(none).OnClick(func() {
			n := *current.Peek()
			a.change("Every datacenter knows again where “"+n.Name+"” is", func(ctx context.Context, c *client.Client) error { return c.SyncStretch(ctx, n) }, l.again)
		})
		ui.Button("Delete").Disabled(none).OnClick(func() {
			n := *current.Peek()
			gone.Set(&loss{name: n.Name, what: "Delete the network “" + n.Name + "”?", label: "Delete it", lost: "Its addresses go with it. The server refuses while a datacenter carries it.", do: func() {
				a.change("The network “"+n.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteStretch(ctx, n) }, l.again)
			}})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No networks. A network here is one and the same in several datacenters of a tenant.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 120}, {Title: "Tenant", MinWidth: 110}, {Title: "Number", Width: 80, Align: s.End}, {Title: "Addresses", Width: 140}, {Title: "Gateway", Width: 120}, {Title: "Reaches", MinWidth: 160}, {Title: "Description", MinWidth: 110}}, func(n client.Stretch, col int) {
		var members []string
		for _, m := range n.Members {
			members = append(members, m.Name)
		}
		cidr, gateway := "–", "–"
		if n.Subnet != nil {
			cidr, gateway = n.Subnet.CIDR, cmp.Or(n.Subnet.Gateway, "–")
		}
		ui.Text([...]string{n.Name, n.TenantName, itoa(n.Number), cidr, gateway, cmp.Or(strings.Join(members, ", "), "nothing yet"), n.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(n client.Stretch) string { return n.Name }).Label("Networks of tenants").Style(s.Grow(1))

	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("New network").Style(s.Width(480))
		tenant, name, description, cidr, gateway, servers := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		customers := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
			all, err := c.Tenants(ctx)
			for _, t := range all {
				if t.Kind == client.Datacenters {
					out = append(out, client.Named{ID: t.ID, Name: t.Name})
				}
			}
			return out, err
		})
		ui.Text("New network").Style(title)
		choice("Tenant", tenant, customers.list.Get)()
		beside(entry("Name", name), entry("Description", description))
		beside(func() { ui.Field("Addresses", func() { ui.TextInput(cidr).Placeholder("10.0.0.0/24") }) }, func() { ui.Field("Gateway", func() { ui.TextInput(gateway).Placeholder("10.0.0.1") }) })
		ui.Field("Name servers", func() { ui.TextInput(servers).Placeholder("9.9.9.9, 1.1.1.1") })
		ui.Text("Afterwards, choose where it reaches.").Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Make it").Disabled(func() bool { return tenant.Get() == "" || strings.TrimSpace(name.Get()) == "" }).OnClick(func() {
				n := client.Stretch{Tenant: tenant.Peek(), Name: strings.TrimSpace(name.Peek()), Description: strings.TrimSpace(description.Peek())}
				net, router, dns := strings.TrimSpace(cidr.Peek()), strings.TrimSpace(gateway.Peek()), commas(servers.Peek())
				adding.Set(false)
				a.change("The network “"+n.Name+"” is made", func(ctx context.Context, c *client.Client) error { return c.AddStretch(ctx, n, net, router, dns) }, l.again)
			})
		})
	})
	ui.DialogFor(reaching, func(n *client.Stretch, panel ui.Element) {
		network := *n
		panel.Label("Where it reaches").Style(s.Width(480))
		ui.Text("Where “" + n.Name + "” reaches").Style(title)
		all := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.VDC, error) {
			all, err := c.VDCs(ctx)
			return slices.DeleteFunc(all, func(v client.VDC) bool { return v.Tenant != network.Tenant }), err
		})
		all.shows("The tenant has no virtual datacenters.")
		ui.Dynamic(func() {
			for _, v := range all.list.Get() {
				in := slices.ContainsFunc(network.Members, func(m struct {
					VDC  string `json:"vdcId"`
					Name string `json:"vdcName"`
				}) bool {
					return m.VDC == v.ID
				})
				ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
					ui.Text(v.Name).Style(push, single)
					label, done := "Bring it here", "“"+n.Name+"” reaches “"+v.Name+"” now"
					if in {
						label, done = "Take it away", "“"+n.Name+"” no longer reaches “"+v.Name+"”"
					}
					ui.Button(label).OnClick(func() {
						reaching.Set(nil)
						a.change(done, func(ctx context.Context, c *client.Client) error { return c.CarryStretch(ctx, network, v.ID, !in) }, l.again)
					})
				})
			}
		})
		ui.Text("The server takes it away only where no guest uses it.").Style(muted)
		ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { reaching.Set(nil) }) })
	})
	ui.DialogFor(testing, func(n *client.Stretch, panel ui.Element) {
		network := *n
		panel.Label("Test").Style(s.Width(620), s.Height(420))
		ui.Text("Do the ends of “" + n.Name + "” reach each other?").Style(title)
		results := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Reach, error) {
			return c.TestStretch(ctx, network)
		})
		results.shows("There is nothing to test, because it reaches one cluster or none.")
		ui.Table(results.list, func(r client.Reach) string { return r.Cluster + r.Node + r.Peer }, []ui.TableColumn{{Title: "From", MinWidth: 140}, {Title: "To", Width: 130}, {Title: "Result", MinWidth: 240}}, func(r client.Reach, col int) {
			ui.Text([...]string{r.Node + " on " + r.Cluster, r.Peer, strings.TrimSuffix(map[string]string{"reachable": "reached", "unreachable": "not reached", "unavailable": "could not test"}[r.State]+": "+r.Message, ": ")}[col]).Style(single)
		}).RowLabel(func(r client.Reach) string { return r.Node + " to " + r.Peer }).Label("Results").Style(s.Grow(1))
		ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { testing.Set(nil) }) })
	})
}

func (a *App) policies() {
	a.guarded("Storage policies", true, vdcReaders, func(client.Held) {
		a.byCluster("Storage policies", a.policiesOf)
	})
}

// speed writes a limit on the speed of disks.
func speed(limit *int, unit string) string {
	if limit == nil {
		return "no limit"
	}
	return strconv.Itoa(*limit) + unit
}

func (a *App) policiesOf(cluster string) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Policy, error) { return c.Policies(ctx, cluster) })
	id := func(p client.Policy) string { return p.ID }
	chosen, editing, applying, q := ui.NewSignal(""), ui.NewSignal[*client.Policy](nil), ui.NewSignal[*client.Policy](nil), questions()
	current := ui.NewMemoFunc(func() *client.Policy { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New policy").OnClick(func() { editing.Set(&client.Policy{}) })
		ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
		ui.Button("Apply to disks").Disabled(none).OnClick(func() { applying.Set(current.Peek()) })
		ui.Button("Delete").Disabled(none).OnClick(func() {
			p := *current.Peek()
			q.ask("Delete the policy “"+p.Name+"”?", "Disks keep the limits they have. The server refuses while a datacenter uses the policy.", func() {
				a.change("The policy “"+p.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeletePolicy(ctx, cluster, p) }, l.again)
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No policies. A policy limits how fast the disks of tenants are on a storage.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 110}, {Title: "Storage", MinWidth: 100}, {Title: "Reads", Width: 100, Align: s.End}, {Title: "Writes", Width: 100, Align: s.End}, {Title: "Read speed", Width: 110, Align: s.End}, {Title: "Write speed", Width: 110, Align: s.End}, {Title: "Datacenters", Width: 100, Align: s.End}, {Title: "Description", MinWidth: 110}}, func(p client.Policy, col int) {
		ui.Text([...]string{p.Name, p.Storage, speed(p.Reads, " / s"), speed(p.Writes, " / s"), speed(p.ReadMB, " MB/s"), speed(p.WriteMB, " MB/s"), itoa(p.VDCs), p.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(p client.Policy) string { return p.Name }).Label("Storage policies").Style(s.Grow(1))
	ui.DialogFor(editing, func(p *client.Policy, panel ui.Element) {
		panel.Label("Policy").Style(s.Width(480))
		next := *p
		name, description, storage := ui.NewSignal(p.Name), ui.NewSignal(p.Description), ui.NewSignal(p.Storage)
		reads, writes, readMB, writeMB := ui.NewSignal(shownNumber(p.Reads)), ui.NewSignal(shownNumber(p.Writes)), ui.NewSignal(shownNumber(p.ReadMB)), ui.NewSignal(shownNumber(p.WriteMB))
		storages := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.SharedStorages(ctx, cluster) })
		ui.Text(map[bool]string{true: "New policy", false: "Change “" + p.Name + "”"}[p.ID == ""]).Style(title)
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, choice("On the storage", storage, func() []client.Named { return strung(storages.list.Get()) }))
		entry("Description", description)()
		limit := func(label string, text *ui.Signal[string]) func() {
			return func() { ui.Field(label, func() { ui.TextInput(text).Placeholder("no limit") }) }
		}
		beside(limit("Most reads a second", reads), limit("Most writes a second", writes))
		beside(limit("Most MB read a second", readMB), limit("Most MB written a second", writeMB))
		if p.ID != "" {
			ui.Text("Disks that exist keep their limits until you apply the policy to them.").Style(muted)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" || storage.Get() == "" }).OnClick(func() {
				next.Name, next.Description, next.Storage = strings.TrimSpace(name.Peek()), strings.TrimSpace(description.Peek()), storage.Peek()
				good := true
				for from, to := range map[*ui.Signal[string]]**int{reads: &next.Reads, writes: &next.Writes, readMB: &next.ReadMB, writeMB: &next.WriteMB} {
					n, ok := whole(from.Peek())
					good = good && ok
					*to = n
				}
				if !good {
					a.notify("Limits are whole numbers, or empty.")
					return
				}
				editing.Set(nil)
				a.change("The policy “"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SavePolicy(ctx, cluster, next) }, l.again)
			})
		})
	})
	ui.DialogFor(applying, func(p *client.Policy, panel ui.Element) {
		policy := *p
		type count struct{ disks, other int }
		panel.Label("Apply to disks").Style(s.Width(420))
		ui.Text("Apply “" + p.Name + "” to disks?").Style(title)
		counts := load(a, 0, func(ctx context.Context, c *client.Client) ([]count, error) {
			disks, other, err := c.Outdated(ctx, cluster, policy)
			return []count{{disks, other}}, err
		})
		other := func() int {
			if all := counts.list.Get(); len(all) > 0 {
				return all[0].other
			}
			return 0
		}
		counts.shows("")
		ui.Text(func() string {
			if all := counts.list.Get(); len(all) > 0 {
				return fmt.Sprintf("%d of the %d disks it covers have other limits. They get these at once, while their guests run.", all[0].other, all[0].disks)
			}
			return ""
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { applying.Set(nil) })
			ui.PrimaryButton("Apply it").Disabled(func() bool { return other() == 0 }).OnClick(func() {
				applying.Set(nil)
				changed, failed := 0, 0
				a.change("“"+policy.Name+"” is applied", func(ctx context.Context, c *client.Client) (err error) {
					if changed, failed, err = c.ApplyPolicy(ctx, cluster, policy); err == nil && failed > 0 {
						err = fmt.Errorf("%d guests got the limits, and %d did not. The audit log says why", changed, failed)
					}
					return err
				}, l.again)
			})
		})
	})
}
