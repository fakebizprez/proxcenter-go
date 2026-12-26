package app

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// This file is the provider's side of public addresses, see docs/public-addresses.md: the
// pools, who may take how many, who has which address and who had it before, and what
// is in use without having been taken.

var (
	publicStates  = map[string]string{"held": "no guest has it", "attaching": "goes on a guest", "attached": "on a guest", "detaching": "comes off its guest", "over": "given back"}
	publicHolders = map[string]string{"balancer": "a load balancer has it"}
	publicMoves   = map[string]string{"attaching": "goes on a load balancer", "detaching": "comes off a load balancer"} // on one of its machines at least
	userKinds     = map[string]string{"node": "node", "qemu": "machine", "lxc": "container"}
)

// The tabs of a pool.
const (
	poolHolders = iota
	poolHistory
	poolGrants
	poolInUse
)

func (a *App) publicPools() {
	a.guarded("Public addresses", true, []string{"admin.settings.view"}, func(h client.Held) {
		opened, may := ui.NewSignal(""), h.Has("admin.settings.vdcs")
		ui.DynamicOn(opened.Get, func(id string) {
			if id == "" {
				a.publicPoolList(may, opened.Set)
				return
			}
			a.publicPool(id, may, func() { opened.Set("") })
		})
	})
}

// poolNetwork says where the addresses of a pool are.
func poolNetwork(p client.PublicPool) string {
	if p.VLAN == nil {
		return p.Network
	}
	return p.Network + ", VLAN " + itoa(*p.VLAN)
}

// poolTrouble says why a pool gives out no addresses, or soon will not. It is "" for one
// that is well.
func poolTrouble(p client.PublicPool) string {
	why := strings.TrimSuffix(p.Problem, ".") + "."
	const old = "Nobody can take an address now, because the last good look at the cluster is older than a day."
	switch {
	case p.Problem != "" && p.Looked == nil:
		return "Nobody can take an address before a look has seen everything. The last one did not: " + why
	case p.Paused && p.Looked != nil && p.Problem != "":
		return old + " The one after it did not see everything: " + why
	case p.Paused && p.Looked != nil:
		return old
	case p.Problem != "":
		return "The last look did not see everything: " + why + " A day after the last good look, nobody can take an address any more."
	case p.Looked == nil:
		return "Nobody can take an address before ProxCenter has looked at the cluster."
	}
	return ""
}

// poolFree is how many addresses nobody has, or a dash while nobody knows.
func poolFree(p client.PublicPool) string {
	if p.Paused {
		return "–"
	}
	return itoa(p.Free)
}

func (a *App) publicPoolList(may bool, open func(id string)) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.PublicPool, error) { return c.PublicPools(ctx) })
	id := func(p client.PublicPool) string { return p.ID }
	chosen, editing, gone := ui.NewSignal(""), ui.NewSignal[*client.PublicPool](nil), losses()
	current := ui.NewMemoFunc(func() *client.PublicPool { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	fixed := func() bool { return !may || none() }
	with := func(f func(client.PublicPool)) func() {
		return func() {
			if p := current.Peek(); p != nil {
				f(*p)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Public addresses").Style(title, push)
		ui.Button("Add a pool").Disabled(func() bool { return !may }).OnClick(func() { editing.Set(&client.PublicPool{RestHours: 24}) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(none).OnClick(with(func(p client.PublicPool) { open(p.ID) }))
		ui.Button("Change").Disabled(fixed).OnClick(with(func(p client.PublicPool) { editing.Set(&p) }))
		ui.Button("Look at the cluster").Disabled(fixed).OnClick(with(func(p client.PublicPool) { a.lookAtPool(p, l.again) }))
		ui.Button("Delete").Disabled(fixed).OnClick(with(func(p client.PublicPool) {
			gone.Set(&loss{name: p.Name, what: "Delete the pool “" + p.Name + "”?", label: "Delete it", lost: "ProxCenter forgets the range, what is reserved and who may take addresses. Who had one before stays known. It is refused while a datacenter has an address.", do: func() {
				a.change("“"+p.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeletePublicPool(ctx, p) }, l.again)
			}})
		}))
	})
	l.shows("No pools. With one, tenants take public addresses and put them on their guests.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 110}, {Title: "Cluster", Width: 90}, {Title: "Network", MinWidth: 140}, {Title: "Addresses", MinWidth: 200}, {Title: "Taken", Width: 70, Align: s.End}, {Title: "Free", Width: 60, Align: s.End}, {Title: "What is wrong", MinWidth: 200}}, func(p client.PublicPool, col int) {
		if col == 1 {
			ui.Text(func() string { return a.clusterName(p.Cluster) }).Style(single)
			return
		}
		text := ui.Text([...]string{p.Name, "", poolNetwork(p), p.First + " – " + p.Last, itoa(p.Used), poolFree(p), poolTrouble(p)}[col]).Style(single)
		if col == 6 {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(func(p client.PublicPool) { open(p.ID) }).RowLabel(func(p client.PublicPool) string { return p.Name }).Label("Pools").Style(s.Grow(1))
	a.poolEditing(editing, l.again)
}

func (a *App) lookAtPool(p client.PublicPool, again func()) {
	a.change("The look at “"+p.Name+"” is over", func(ctx context.Context, c *client.Client) error { return c.LookAtPublicPool(ctx, p) }, again)
}

// ipv4s reads addresses with commas between them. wrong is the first that is none.
func ipv4s(text string) (all []string, wrong string) {
	for _, one := range commas(text) {
		ip, err := netip.ParseAddr(one)
		if err != nil || !ip.Is4() {
			return nil, one
		}
		all = append(all, ip.String())
	}
	return all, ""
}

// poolEditing is the dialog that adds or changes a pool. It stays open until the server
// takes the pool, because a network can be refused for many reasons. When somebody else
// changed the pool meanwhile, done reads the list again for whoever opens the form anew.
func (a *App) poolEditing(open *ui.Signal[*client.PublicPool], done func()) {
	ui.DialogFor(open, func(p *client.PublicPool, panel ui.Element) {
		panel.Label("Pool of public addresses").Style(s.Width(620))
		once, fresh, busy := a.once(), p.ID == "", ui.NewSignal(false)
		name, cluster, network, vlan := ui.NewSignal(p.Name), ui.NewSignal(p.Cluster), ui.NewSignal(p.Network), ui.NewSignal(shownNumber(p.VLAN))
		cidr, gateway, from, to := ui.NewSignal(p.CIDR), ui.NewSignal(p.Gateway), ui.NewSignal(p.First), ui.NewSignal(p.Last)
		reserved, dns, rest := ui.NewSignal(strings.Join(p.Reserved, ", ")), ui.NewSignal(strings.Join(p.DNS, ", ")), ui.NewSignal(itoa(p.RestHours))
		// typed reads the fields, or says what is wrong with them.
		typed := func() (next client.PublicPool, wrong string) {
			next = client.PublicPool{ID: p.ID, Updated: p.Updated, Name: strings.TrimSpace(name.Peek()), Cluster: cluster.Peek(), Network: strings.TrimSpace(network.Peek()), CIDR: strings.TrimSpace(cidr.Peek())}
			tag, ok := whole(vlan.Peek())
			if !ok {
				return next, "A VLAN is a number, or empty."
			}
			next.VLAN = tag
			if _, err := netip.ParsePrefix(next.CIDR); err != nil {
				return next, "Write the network of the addresses as 203.0.113.0/24."
			}
			for _, one := range []struct {
				text *ui.Signal[string]
				to   *string
				name string
			}{{gateway, &next.Gateway, "gateway"}, {from, &next.First, "first address"}, {to, &next.Last, "last address"}} {
				all, bad := ipv4s(one.text.Peek())
				if len(all) != 1 || bad != "" {
					return next, "Write the " + one.name + " as 203.0.113.1."
				}
				*one.to = all[0]
			}
			for _, many := range []struct {
				text *ui.Signal[string]
				to   *[]string
			}{{reserved, &next.Reserved}, {dns, &next.DNS}} {
				all, bad := ipv4s(many.text.Peek())
				if bad != "" {
					return next, "“" + bad + "” is no IPv4 address."
				}
				*many.to = all
			}
			hours, ok := whole(rest.Peek())
			if !ok || hours == nil {
				return next, "Say how many hours an address rests. 0 is possible."
			}
			next.RestHours = *hours
			return next, ""
		}
		say := "Add a pool"
		if !fresh {
			say = "Change “" + p.Name + "”"
		}
		ui.Text(say).Style(title)
		ui.ScrollView().Style(s.MaxHeight(560), wide).Children(func() {
			ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
				ui.Field("Name", func() { ui.TextInput(name).Focus() }).Description("Tenants read it where they take an address.")
				if fresh {
					choice("Cluster", cluster, a.clusters)()
				} else {
					fact("Cluster", ui.Untrack(func() string { return a.clusterName(p.Cluster) }))
				}
				beside(func() { ui.Field("Bridge or VNet", func() { ui.TextInput(network).Placeholder("vmbr1") }) }, func() { ui.Field("VLAN", func() { ui.TextInput(vlan).Placeholder("none") }) })
				ui.Text("It is for this pool alone. No datacenter may share the bridge, or make a network with this VLAN on it. A VNet has its VLAN already.").Style(muted)
				beside(func() {
					ui.Field("Network of the addresses", func() { ui.TextInput(cidr).Placeholder("203.0.113.0/24") })
				}, func() { ui.Field("Gateway", func() { ui.TextInput(gateway).Placeholder("203.0.113.1") }) })
				beside(func() {
					ui.Field("First address for tenants", func() { ui.TextInput(from).Placeholder("203.0.113.10") })
				}, func() { ui.Field("Last address for tenants", func() { ui.TextInput(to).Placeholder("203.0.113.250") }) })
				if !fresh {
					ui.Text("While a datacenter has an address, the bridge, the VLAN, the network and the gateway stay as they are, and the range keeps that address.").Style(muted)
				}
				ui.Field("Reserved addresses", func() { ui.TextInput(reserved).Placeholder("none") }).Description("Nobody gets these, such as those of your routers. With commas between them, at most 256. The gateway and what a look finds in use are never given out either.")
				ui.Field("DNS servers", func() { ui.TextInput(dns).Placeholder("none") }).Description("For guests that have none. At most three.")
				ui.Field("Hours an address rests", func() { ui.TextInput(rest) }).Description("After it was given back, nobody else gets it for so long, because names and neighbors still point to the one before.")
			})
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Show(busy, func() { ui.Spinner() })
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool {
				return busy.Get() || strings.TrimSpace(name.Get()) == "" || cluster.Get() == "" || strings.TrimSpace(network.Get()) == ""
			}).OnClick(func() {
				next, wrong := typed()
				if wrong != "" {
					a.notify(wrong)
					return
				}
				busy.Set(true)
				a.change("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error {
					defer a.post(func() { busy.Set(false) })
					err := c.SavePublicPool(ctx, once, next)
					if client.PublicPoolChanged(err) {
						a.post(done)
					}
					return err
				}, func() {
					open.Set(nil)
					done()
				})
			})
		})
	})
}

// pastQuestion is what somebody wants to know about the past of a pool.
type pastQuestion struct {
	address string
	at      time.Time // or the zero time
}

// publicPool shows one pool.
func (a *App) publicPool(id string, may bool, back func()) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.PublicPool, error) { return c.PublicPool(ctx, id) })
	tab, past := ui.NewSignal(poolHolders), ui.NewSignal(pastQuestion{})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return l.now().Name }).Style(title, push)
		ui.Button("Look at the cluster").Disabled(func() bool { return !may || l.now().ID == "" }).OnClick(func() { a.lookAtPool(ui.Untrack(l.now), l.again) })
	})
	ui.Show(func() bool { return l.now().ID != "" }, func() {
		ui.Column().Style(s.Gap(4), s.Padding(4, 12), wide).Children(func() {
			ui.Dynamic(func() { a.poolFacts(l.now()) })
		})
	})
	ui.Tabs(tab, "Who has which", "Who had one", "Who may take some", "Used without ProxCenter").Style(s.Padding(0, 12))
	settled(l, func(p client.PublicPool) {
		ui.DynamicOn(tab.Get, func(at int) {
			switch at {
			case poolHolders:
				a.publicHolders(p, may, func(address string) { past.Set(pastQuestion{address: address}); tab.Set(poolHistory) }, l.again)
			case poolHistory:
				a.publicHistory(p, past)
			case poolGrants:
				a.publicGrants(p, may, l.again)
			case poolInUse:
				a.publicInUse(p)
			}
		})
	})
}

func (a *App) poolFacts(p client.PublicPool) {
	fact("Addresses", p.First+" – "+p.Last+" of "+p.CIDR+", gateway "+p.Gateway)
	fact("Network", poolNetwork(p)+" on "+a.clusterName(p.Cluster))
	fact("Reserved", some(p.Reserved, 10))
	fact("DNS servers", strings.Join(p.DNS, ", "))
	fact("After giving back", "an address rests for "+counted(p.RestHours, "hour", "hours"))
	free := itoa(p.Free) + " free"
	if p.Paused {
		free = "how many are free is not known"
	}
	fact("Now", itoa(p.Used)+" taken or resting, "+free+". Last good look: "+at(p.Looked))
	if len(p.MissingOn) > 0 {
		ui.Text("These nodes do not have the network: " + some(p.MissingOn, 10) + ". A guest with an address of this pool does not start there.").Style(warning)
	}
	if wrong := poolTrouble(p); wrong != "" {
		ui.Text(wrong).Style(warning).Selectable()
	}
}

// some names the first of many things.
func some(all []string, most int) string {
	if len(all) <= most {
		return strings.Join(all, ", ")
	}
	return strings.Join(all[:most], ", ") + " and " + itoa(len(all)-most) + " more"
}

// publicState says in a few words what is with an address.
func publicState(t client.PublicTenure) string {
	switch {
	case t.State == "resting" && t.Rests != nil:
		return "rests until " + at(t.Rests)
	case t.State != "resting" && t.State != "over" && t.Holder != "":
		for _, m := range t.Cards {
			if text := publicMoves[m.State]; text != "" {
				return text
			}
		}
		return cmp.Or(publicHolders[t.Holder], t.Holder)
	}
	return cmp.Or(publicStates[t.State], t.State)
}

func tenureOf(t client.PublicTenure) string { return t.VDCName + " of " + t.TenantName }

// tenures loads who has or had some addresses. The first line of the view it returns says
// when the server knows of more, and what to do then.
func (a *App) tenures(read func(context.Context, *client.Client) ([]client.PublicTenure, bool, error)) (l *loaded[client.PublicTenure], shows func(empty, then string)) {
	more := ui.NewSignal(false)
	l = load(a, 0, func(ctx context.Context, c *client.Client) ([]client.PublicTenure, error) {
		all, others, err := read(ctx, c)
		a.post(func() { more.Set(others) })
		return all, err
	})
	return l, func(empty, then string) {
		ui.Show(more, func() {
			ui.Text(func() string { return "There are more than these " + itoa(len(l.list.Get())) + ". " + then }).Style(warning, s.Padding(4, 12))
		})
		l.shows(empty)
	}
}

// settling says what it means to settle an address.
func settling(t client.PublicTenure) string {
	if t.Holder != "" {
		return "This says that no machine of the load balancer has the address any more. Do it only when nobody can prove that, such as after a node was lost for good. Look for each machine in Proxmox first. The load balancer keeps the address, and " + tenureOf(t) + " cannot use it for anything else. Somebody has to have it renewed then, so that new machines get the address. Should an old one come back, its public card can send nothing. The server refuses while a machine surely has the card."
	}
	return "This says that no guest has the address any more. Do it only when nobody can prove that, such as after a node was lost for good. Look for the guest in Proxmox first. " + tenureOf(t) + " keeps the address and can put it on another guest at once. Should the old one come back, its public card can send nothing. The server refuses while the guest surely has the card."
}

// publicHolders lists who has the addresses of a pool now. before shows who had one.
func (a *App) publicHolders(p client.PublicPool, may bool, before func(address string), again func()) {
	l, shows := a.tenures(func(ctx context.Context, c *client.Client) ([]client.PublicTenure, bool, error) {
		return c.PublicHolders(ctx, p)
	})
	id := func(t client.PublicTenure) string { return t.ID }
	chosen, gone := ui.NewSignal(""), losses()
	current := ui.NewMemoFunc(func() *client.PublicTenure { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Who had it before").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { before(current.Peek().Address) })
		ui.Button("Settle").Disabled(func() bool {
			t := current.Get()
			return !may || t == nil || !slices.Contains([]string{"attaching", "attached", "detaching"}, t.State)
		}).OnClick(func() {
			t := *current.Peek()
			gone.Set(&loss{name: t.Address, kind: "the address", what: "Settle " + t.Address + "?", label: "Settle it",
				lost: settling(t),
				more: func() { a.lastSeen(t) },
				do: func() {
					a.change(t.Address+" is settled", func(ctx context.Context, c *client.Client) error { return c.SettlePublic(ctx, p, t, t.Address) }, again)
				}})
		}).Tooltip("Say that no guest has it any more, where nobody can prove it.")
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(again)
	})
	shows("Nobody has an address of this pool.", "Ask for a single address under “Who had one”.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Address", Width: 125}, {Title: "Datacenter", MinWidth: 160}, {Title: "State", MinWidth: 190}, {Title: "Since", Width: 150}, {Title: "Taken by", MinWidth: 160}, {Title: "Note", MinWidth: 120}}, func(t client.PublicTenure, col int) {
		ui.Text([...]string{t.Address, tenureOf(t), publicState(t), clock(t.TakenAt), cmp.Or(t.TakenBy, "–"), t.Note}[col]).Style(single)
	}).Select(chosen).RowLabel(func(t client.PublicTenure) string { return t.Address }).Label("Addresses").Style(s.Grow(1))
}

// lastSeen says where an address was last, and what does not fit.
func (a *App) lastSeen(t client.PublicTenure) {
	settled(just(a, 0, func(ctx context.Context, c *client.Client) (client.PublicAddress, error) {
		return c.PublicAddress(ctx, t.VDC, t.ID)
	}), func(v client.PublicAddress) {
		switch {
		case v.On != nil:
			fact("Last seen at", cmp.Or(v.Guest, "guest")+" ("+itoa(v.On.VMID)+") on "+cmp.Or(v.On.Node, "an unknown node")+", card "+v.On.Card)
		case v.Holder != "":
			fact("Used by", "the load balancer “"+v.Holder+"”")
			for _, m := range t.Cards {
				fact("Last seen at", cmp.Or(m.Name, "machine")+" ("+itoa(m.VMID)+") on "+cmp.Or(m.Node, "an unknown node")+", card "+m.Card)
				for _, text := range m.Problems {
					ui.Text(text).Style(warning).Selectable()
				}
			}
		}
		for _, text := range v.Problems {
			ui.Text(text).Style(warning).Selectable()
		}
	})
}

// publicHistory says who had an address, or who had those of the pool at a moment. That is
// what a report of abuse asks for.
func (a *App) publicHistory(p client.PublicPool, past *ui.Signal[pastQuestion]) {
	was := past.Peek()
	address, moment := ui.NewSignal(was.address), instantOr(nil, time.Now())
	if !was.at.IsZero() {
		moment = instantOr(&was.at, was.at)
	}
	ui.Row().Style(s.Padding(8, 12), s.Gap(12), s.Align(s.End)).Children(func() {
		ui.Column().Style(s.Width(200)).Children(func() {
			ui.Field("Address", func() { ui.TextInput(address).Placeholder("203.0.113.10") })
		})
		moment.field("At one moment")()
		ui.PrimaryButton("Look it up").Disabled(func() bool { return strings.TrimSpace(address.Get()) == "" && !moment.set.Get() }).OnClick(func() {
			next := pastQuestion{}
			if text := strings.TrimSpace(address.Peek()); text != "" {
				all, wrong := ipv4s(text)
				if len(all) != 1 || wrong != "" {
					a.notify("“" + text + "” is no IPv4 address.")
					return
				}
				next.address = all[0]
			}
			if t := moment.at(); t != nil {
				next.at = *t
			}
			past.Set(next)
		})
	})
	ui.DynamicOn(past.Get, func(v pastQuestion) {
		if v == (pastQuestion{}) {
			ui.Text("Type an address to see everybody who had it, also in a pool that is deleted. Choose a moment to see only who had it then. Without an address, it shows all of this pool at that moment.").Style(muted, s.Padding(8, 12))
			return
		}
		l, shows := a.tenures(func(ctx context.Context, c *client.Client) ([]client.PublicTenure, bool, error) {
			var then *time.Time
			if !v.at.IsZero() {
				then = &v.at
			}
			return c.PublicHistory(ctx, p, v.address, then)
		})
		what, when := cmp.Or(v.address, "the addresses of this pool"), ""
		if !v.at.IsZero() {
			when = " at " + clock(v.at)
		}
		ui.Text("Who had "+what+when).Style(s.FontWeight(s.Bold), s.Padding(4, 12))
		narrower := "Ask for a single address."
		if v.address != "" {
			narrower = "Choose a moment too."
		}
		shows("Nobody.", narrower)
		ui.Table(l.list, func(t client.PublicTenure) string { return t.ID }, []ui.TableColumn{{Title: "Address", Width: 125}, {Title: "Datacenter", MinWidth: 160}, {Title: "From", Width: 150}, {Title: "Until", Width: 150}, {Title: "Taken by", MinWidth: 150}, {Title: "Given back by", MinWidth: 150}, {Title: "Pool", MinWidth: 90}}, func(t client.PublicTenure, col int) {
			until := "still has it"
			if t.GivenBackAt != nil {
				until = at(t.GivenBackAt)
			}
			ui.Text([...]string{t.Address, tenureOf(t), clock(t.TakenAt), until, cmp.Or(t.TakenBy, "–"), cmp.Or(t.GivenBackBy, "–"), t.PoolName}[col]).Style(single)
		}).RowLabel(func(t client.PublicTenure) string { return t.Address }).Label("Who had one").Style(s.Grow(1))
	})
}

func (a *App) publicGrants(p client.PublicPool, may bool, again func()) {
	rows := ui.NewSignalFunc(p.Grants, nil)
	id := func(g client.PublicGrant) string { return g.VDC }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.PublicGrant](nil), questions()
	current := ui.NewMemoFunc(func() *client.PublicGrant { return pick(rows.Get(), id, chosen.Get()) }, nil)
	fixed := func() bool { return !may || current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Let a datacenter take some").Disabled(func() bool { return !may }).OnClick(func() { editing.Set(&client.PublicGrant{Most: 1}) })
		ui.Button("Change").Disabled(fixed).OnClick(func() { g := *current.Peek(); editing.Set(&g) })
		ui.Button("Take it away").Disabled(fixed).OnClick(func() {
			g := *current.Peek()
			q.ask("Take the pool from “"+g.VDCName+"”?", "It can take no addresses here any more. It is refused while it has some. A limit of 0 lets it keep those and take no more.", func() {
				a.change("“"+g.VDCName+"” does not use the pool any more", func(ctx context.Context, c *client.Client) error { return c.RevokePublic(ctx, p, g.VDC) }, again)
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(again)
	})
	if len(p.Grants) == 0 {
		ui.Text("No datacenter may take addresses yet.").Style(muted, s.Padding(8, 12))
	}
	ui.Table(rows, id, []ui.TableColumn{{Title: "Datacenter", MinWidth: 180}, {Title: "Tenant", MinWidth: 180}, {Title: "Addresses", Width: 130, Align: s.End}}, func(g client.PublicGrant, col int) {
		ui.Text([...]string{g.VDCName, g.TenantName, itoa(g.Used) + " of " + itoa(g.Most)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(g client.PublicGrant) string { return g.VDCName }).Label("Who may take some").Style(s.Grow(1))
	ui.DialogFor(editing, func(g *client.PublicGrant, panel ui.Element) {
		panel.Label("Addresses of a datacenter").Style(s.Width(460))
		vdc, most := ui.NewSignal(g.VDC), ui.NewSignal(itoa(g.Most))
		if g.VDC == "" {
			ui.Text("Let a datacenter take addresses of “" + p.Name + "”").Style(title)
			l := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
				all, err := c.VDCs(ctx)
				for _, v := range all {
					if v.Cluster == p.Cluster && !slices.ContainsFunc(p.Grants, func(g client.PublicGrant) bool { return g.VDC == v.ID }) {
						out = append(out, client.Named{ID: v.ID, Name: v.Name + " of " + v.TenantName})
					}
				}
				return out, err
			})
			l.shows("Every datacenter on the cluster of this pool may take some already, or there is none.")
			choice("Datacenter", vdc, l.list.Get)()
		} else {
			ui.Text("Addresses of “" + g.VDCName + "”").Style(title)
		}
		ui.Field("Addresses it may have", func() { ui.TextInput(most) }).Description("Those that rest and those of its load balancers count too. A lower number takes nothing away.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return vdc.Get() == "" }).OnClick(func() {
				n, ok := whole(most.Peek())
				if !ok || n == nil || *n < 0 {
					a.notify("Say how many addresses it may have.")
					return
				}
				to := vdc.Peek()
				editing.Set(nil)
				a.change("The datacenter may have "+counted(*n, "address", "addresses"), func(ctx context.Context, c *client.Client) error { return c.GrantPublic(ctx, p, to, *n) }, again)
			})
		})
	})
}

// userOf names what a look found: a node, or a guest with its node.
func userOf(v client.PublicInUse) string {
	if v.Kind == "node" {
		return "node " + v.Node
	}
	return cmp.Or(userKinds[v.Kind], v.Kind) + " " + v.Name + " (" + itoa(v.VMID) + ") on " + v.Node
}

// publicInUse shows what the last look found that did not come from here.
func (a *App) publicInUse(p client.PublicPool) {
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Gap(6), s.Padding(4, 12)).Children(func() {
			if p.Looked == nil { // the server may still have what was found for another range
				ui.Text("Nobody knows yet what is in use on this network. A look at the cluster has to see everything first.").Style(warning)
				return
			}
			ui.Text("As the last good look at " + at(p.Looked) + " found it. ProxCenter looks every hour, and changes none of this.").Style(muted)
			heading("Addresses in use that nobody took here")
			if len(p.Found) == 0 {
				ui.Text("None.").Style(muted)
			} else {
				ui.Text("They are not given out as long as they are in use.").Style(muted)
			}
			for _, v := range p.Found {
				by := userOf(v)
				if v.Card != "" {
					by += ", card " + v.Card
				}
				fact(v.Address, by)
			}
			heading("Cards that should not be on this network")
			if len(p.Strays) == 0 {
				ui.Text("None.").Style(muted)
			} else {
				ui.Text("They are at guests of tenants, or come from an old copy of a guest. Such a guest of a datacenter does not start from here. Take the card off in Proxmox.").Style(warning)
			}
			for _, v := range p.Strays {
				fact("card "+v.Card, userOf(v))
			}
		})
	})
}
