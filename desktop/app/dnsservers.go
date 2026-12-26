package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// This file is the provider's side of the domains of tenants, see docs/tenant-dns.md:
// the servers, which virtual datacenter may have domains on them, and all domains.

var (
	domainStates = map[string]string{"waiting": "waits for its proof", "making": "is being made", "active": "there", "removing": "is being deleted"}
	domainBases  = map[string]string{"proof": "its tenant proved it", "parent": "below a parent domain", "provider": "you vouched for it"}
	dnsKinds     = []client.Named{{ID: "Native", Name: "Their database copies the zones"}, {ID: "Master", Name: "They fetch the zones"}}
	dnsStates    = map[string]string{"ok": "Good", "warn": "Look at it", "error": "Wrong"}
)

func (a *App) dnsServers() {
	a.guarded("DNS servers", true, []string{"admin.settings.view"}, func(client.Held) {
		opened := ui.NewSignal("")
		ui.DynamicOn(opened.Get, func(id string) {
			if id == "" {
				a.dnsServerList(opened.Set)
				return
			}
			a.dnsServer(id, func() { opened.Set("") })
		})
	})
}

// dnsState says in a word how a server is.
func dnsState(v client.DNSServer) string {
	switch {
	case v.Paused:
		return "rests"
	case v.Problem != "":
		return "has a problem"
	case v.Looked == nil:
		return "not looked at yet"
	}
	return "good"
}

func (a *App) dnsServerList(open func(id string)) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.DNSServer, error) { return c.DNSServers(ctx) })
	id := func(v client.DNSServer) string { return v.ID }
	chosen, editing, trying, gone, q := ui.NewSignal(""), ui.NewSignal[*client.DNSServer](nil), ui.NewSignal[*client.DNSServer](nil), losses(), questions()
	current := ui.NewMemoFunc(func() *client.DNSServer { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	with := func(f func(client.DNSServer)) func() {
		return func() {
			if v := current.Peek(); v != nil {
				f(*v)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("DNS servers").Style(title, push)
		ui.Button("Add a server").OnClick(func() {
			v := client.DNSServer{Kind: "Native", ServerID: "localhost", HoldDays: 90}
			v.Keep.Least, v.Keep.Most = 60, 86400
			editing.Set(&v)
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(none).OnClick(with(func(v client.DNSServer) { open(v.ID) }))
		ui.Button("Change").Disabled(none).OnClick(with(func(v client.DNSServer) { editing.Set(&v) }))
		ui.Button("Test it").Disabled(none).OnClick(with(func(v client.DNSServer) { trying.Set(&v) }))
		ui.Button(func() string {
			if v := current.Get(); v != nil && v.Paused {
				return "Let it go on"
			}
			return "Pause it"
		}).Disabled(none).OnClick(with(func(v client.DNSServer) {
			next := v
			next.Paused = !v.Paused
			if v.Paused {
				q.ask("Let “"+v.Name+"” go on?", "ProxCenter writes and deletes zones on it again. After an import, look at “Domains” in its details first: a second copy of ProxCenter would change the zones of the first one.", func() {
					a.change("“"+v.Name+"” goes on", func(ctx context.Context, c *client.Client) error { return c.SaveDNSServer(ctx, nil, next, "") }, l.again)
				})
				return
			}
			q.ask("Pause “"+v.Name+"”?", "Its domains go on answering, and nobody can change them until you let it go on.", func() {
				a.change("“"+v.Name+"” rests", func(ctx context.Context, c *client.Client) error { return c.SaveDNSServer(ctx, nil, next, "") }, l.again)
			})
		}))
		ui.Button("Delete").Disabled(none).OnClick(with(func(v client.DNSServer) {
			gone.Set(&loss{name: v.Name, what: "Delete the DNS server “" + v.Name + "”?", label: "Delete it", lost: "ProxCenter forgets it, its key and who may use it. Nothing is deleted on the server itself. It is refused while tenants have domains there.", do: func() {
				a.change("“"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteDNSServer(ctx, v) }, l.again)
			}})
		}))
	})
	l.shows("No DNS servers. With one, tenants put their domains on your name servers and edit the records.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 120}, {Title: "Name servers", MinWidth: 220}, {Title: "Parent domains", MinWidth: 150}, {Title: "State", Width: 130}, {Title: "Looked at", Width: 140}, {Title: "What is wrong", MinWidth: 220}}, func(v client.DNSServer, col int) {
		text := ui.Text([...]string{v.Name, strings.Join(v.NameServers, ", "), cmp.Or(strings.Join(v.Parents, ", "), "none"), dnsState(v), at(v.Looked), v.Problem}[col]).Style(single)
		if col == 3 && (v.Paused || v.Problem != "") || col == 5 {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(func(v client.DNSServer) { open(v.ID) }).RowLabel(func(v client.DNSServer) string { return v.Name }).Label("DNS servers").Style(s.Grow(1))
	a.dnsEditing(editing, l.again)
	a.dnsTest(trying)
}

// dnsTest is the dialog that says what a test of a server found.
func (a *App) dnsTest(open *ui.Signal[*client.DNSServer]) {
	ui.DialogFor(open, func(v *client.DNSServer, panel ui.Element) {
		panel.Label("Test of the DNS server").Style(s.Width(560))
		type result struct {
			version string
			checks  []client.DNSCheck
		}
		ui.Text("Test of “" + v.Name + "”").Style(title)
		settled(load(a, 0, func(ctx context.Context, c *client.Client) ([]result, error) {
			version, checks, err := c.TestDNSServer(ctx, *v)
			return []result{{version, checks}}, err
		}), func(r result) {
			if r.version != "" {
				ui.Text("PowerDNS " + r.version).Style(muted)
			}
			for _, one := range r.checks {
				ui.Row().Style(s.Gap(12), s.Align(s.Start), wide).Children(func() {
					state := ui.Text(cmp.Or(dnsStates[one.State], one.State)).Style(s.Width(80), s.Shrink(0), s.FontWeight(s.Bold))
					if one.State != "ok" {
						state.Style(warning)
					}
					ui.Text(one.Text).Style(push, s.Basis(0)).Selectable()
				})
			}
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { open.Set(nil) }) })
	})
}

// dnsEditing is the dialog that adds or changes a server.
func (a *App) dnsEditing(open *ui.Signal[*client.DNSServer], done func()) {
	ui.DialogFor(open, func(v *client.DNSServer, panel ui.Element) {
		panel.Label("DNS server").Style(s.Width(620))
		once, fresh := a.once(), v.ID == ""
		name, address, key, ca, id := ui.NewSignal(v.Name), ui.NewSignal(v.Address), ui.NewSignal(""), ui.NewSignal(v.CA), ui.NewSignal(v.ServerID)
		hosts, kind, contact := ui.NewSignal(strings.Join(v.NameServers, ", ")), ui.NewSignal(v.Kind), ui.NewSignal(v.Start.Contact)
		parents, reserved, reverse := ui.NewSignal(strings.Join(v.Parents, ", ")), ui.NewSignal(strings.Join(v.Reserved, ", ")), ui.NewSignal(strings.Join(v.ReverseZones, ", "))
		numbers := map[string]*ui.Signal[string]{}
		number := func(label string, n int) func() {
			text := ui.NewSignal("")
			if n > 0 || label == "Days" {
				text.Set(itoa(n))
			}
			numbers[label] = text
			return entry(label, text)
		}
		say := "Add a DNS server"
		if !fresh {
			say = "Change “" + v.Name + "”"
		}
		ui.Text(say).Style(title)
		ui.ScrollView().Style(s.MaxHeight(560), wide).Children(func() {
			ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
				ui.Field("Name", func() { ui.TextInput(name).Focus() })
				ui.Field("Address of its API", func() { ui.TextInput(address).Placeholder("https://dns.example.net:8081") }).Description("PowerDNS with its HTTP API. Without https only an address in your own network, because the key goes with each request.")
				f := ui.Field("Key of the API", func() { ui.TextInput(key).Password(true) })
				if !fresh {
					f.Description("Leave it empty to keep the one that is set. It is asked again when the address or the authority changes.")
				}
				ui.Field("Name servers", func() { ui.TextInput(hosts).Placeholder("ns1.example.net, ns2.example.net") }).Description("Domains point to these. With commas between them, at most 8.")
				choice("How the name servers get the zones", kind, func() []client.Named { return dnsKinds })()
				ui.Field("Contact", func() { ui.TextInput(contact).Placeholder("hostmaster@example.net") }).Description("An e-mail address. It stands in each new zone, where everybody can read it.")
				ui.Field("Parent domains", func() { ui.TextInput(parents).Placeholder("none") }).Description("Such as customers.example.net. A tenant gets a name right below one without a proof. Never one that ProxCenter itself is in.")
				ui.Field("Names that nobody gets", func() { ui.TextInput(reserved).Placeholder("none") }).Description("A domain, with all above and below it, or a word that nobody gets below a parent domain.")
				ui.Field("Reverse zones", func() { ui.TextInput(reverse).Placeholder("none") }).Description("Each tenant with a public address in them can set its reverse name, once that name leads to the address. Only zones of whole networks, such as 113.0.203.in-addr.arpa for 203.0.113.0/24, or of a /16 or /8. They must be on this server already: ProxCenter writes names into them, and does not make them.")
				heading("Times")
				beside(number("Shortest TTL", v.Keep.Least), number("Longest TTL", v.Keep.Most), number("Days", v.HoldDays))
				ui.Text("The TTL is in seconds, and holds for the records of tenants. For so many days only its last tenant gets a name below a parent domain that was given back.").Style(muted)
				beside(number("Refresh", v.Start.Refresh), number("Retry", v.Start.Retry), number("Expire", v.Start.Expire), number("Minimum", v.Start.Minimum))
				ui.Text("For new zones, in seconds. Empty means the usual ones.").Style(muted)
				heading("Seldom needed")
				ui.Field("Id of the server in its API", func() { ui.TextInput(id) })
				ui.Field("Certificate authority", func() {
					ui.TextArea(ca).Placeholder("-----BEGIN CERTIFICATE-----").Style(s.Height(90), wide)
				}).Description("In PEM, when the certificate of the API is from an authority of your own.")
			})
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool {
				return strings.TrimSpace(name.Get()) == "" || strings.TrimSpace(address.Get()) == "" || len(commas(hosts.Get())) == 0 || strings.TrimSpace(contact.Get()) == "" || fresh && key.Get() == ""
			}).OnClick(func() {
				next := *v
				for label, to := range map[string]*int{"Shortest TTL": &next.Keep.Least, "Longest TTL": &next.Keep.Most, "Days": &next.HoldDays, "Refresh": &next.Start.Refresh, "Retry": &next.Start.Retry, "Expire": &next.Start.Expire, "Minimum": &next.Start.Minimum} {
					n, ok := whole(numbers[label].Peek())
					if !ok || n != nil && *n < 0 {
						a.notify("Times are whole numbers.")
						return
					}
					if *to = 0; n != nil {
						*to = *n
					}
				}
				next.Name, next.Address, next.CA, next.ServerID = strings.TrimSpace(name.Peek()), strings.TrimSpace(address.Peek()), strings.TrimSpace(ca.Peek()), strings.TrimSpace(id.Peek())
				next.NameServers, next.Kind, next.Start.Contact = commas(hosts.Peek()), kind.Peek(), strings.TrimSpace(contact.Peek())
				next.Parents, next.Reserved = append([]string{}, commas(parents.Peek())...), append([]string{}, commas(reserved.Peek())...)
				next.ReverseZones = append([]string{}, commas(reverse.Peek())...)
				hidden := key.Peek()
				open.Set(nil)
				a.change("“"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveDNSServer(ctx, once, next, hidden) }, done)
			})
		})
	})
}

// dnsServer shows one server: who may use it, and what is on it.
func (a *App) dnsServer(id string, back func()) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.DNSServer, error) {
		v, err := c.DNSServer(ctx, id)
		return []client.DNSServer{v}, err
	})
	tab := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string {
			if all := l.list.Get(); len(all) > 0 {
				return all[0].Name
			}
			return ""
		}).Style(title, push)
	})
	ui.Tabs(tab, "Who may use it", "Domains", "Held names").Style(s.Padding(0, 12))
	settled(l, func(v client.DNSServer) {
		if v.Problem != "" {
			ui.Text(v.Problem).Style(warning, s.Padding(4, 12)).Selectable()
		}
		if v.Paused {
			ui.Text("It rests, so nothing is written to it. After an import, compare its domains first, and then let it go on.").Style(warning, s.Padding(4, 12))
		}
		ui.DynamicOn(tab.Get, func(at int) {
			switch at {
			case 0:
				a.dnsGrants(v, l.again)
			case 1:
				a.dnsZones(v)
			case 2:
				a.heldNames(v)
			}
		})
	})
}

// vdcsFor reads the virtual datacenters to choose from: those that fit, or all without fits.
func (a *App) vdcsFor(fits func(client.VDC) bool) *loaded[client.Named] {
	return load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
		all, err := c.VDCs(ctx)
		for _, v := range all {
			if fits == nil || fits(v) {
				out = append(out, client.Named{ID: v.ID, Name: v.Name + " of " + v.TenantName})
			}
		}
		return out, err
	})
}

func (a *App) dnsGrants(v client.DNSServer, again func()) {
	rows := ui.NewSignalFunc(v.Grants, nil)
	id := func(g client.DNSGrant) string { return g.VDC }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.DNSGrant](nil), questions()
	current := ui.NewMemoFunc(func() *client.DNSGrant { return pick(rows.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Let a datacenter use it").OnClick(func() { editing.Set(&client.DNSGrant{Most: 5}) })
		ui.Button("Change").Disabled(none).OnClick(func() { g := *current.Peek(); editing.Set(&g) })
		ui.Button("Take it away").Disabled(none).OnClick(func() {
			g := *current.Peek()
			q.ask("Take the DNS server from “"+g.VDCName+"”?", "It can have no domains any more. What waits for its proof goes with it. It is refused while the datacenter has domains.", func() {
				a.change("“"+g.VDCName+"” does not use the DNS server any more", func(ctx context.Context, c *client.Client) error { return c.RevokeDNS(ctx, v, g.VDC) }, again)
			})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(again)
	})
	if len(v.Grants) == 0 {
		ui.Text("No datacenter may use it yet.").Style(muted, s.Padding(8, 12))
	}
	ui.Table(rows, id, []ui.TableColumn{{Title: "Datacenter", MinWidth: 150}, {Title: "Tenant", MinWidth: 150}, {Title: "Domains", Width: 110, Align: s.End}, {Title: "Parent domains", MinWidth: 220}}, func(g client.DNSGrant, col int) {
		ui.Text([...]string{g.VDCName, g.TenantName, itoa(g.Used) + " of " + itoa(g.Most), cmp.Or(strings.Join(g.Parents, ", "), "none")}[col]).Style(single)
	}).Select(chosen).RowLabel(func(g client.DNSGrant) string { return g.VDCName }).Label("Who may use it").Style(s.Grow(1))
	ui.DialogFor(editing, func(g *client.DNSGrant, panel ui.Element) {
		panel.Label("Domains of a datacenter").Style(s.Width(460))
		vdc, most, fresh := ui.NewSignal(g.VDC), ui.NewSignal(itoa(g.Most)), g.VDC == ""
		below := map[string]*ui.Signal[bool]{}
		if fresh {
			ui.Text("Let a datacenter use “" + v.Name + "”").Style(title)
			choice("Datacenter", vdc, a.vdcsFor(nil).list.Get)()
		} else {
			ui.Text("Domains of “" + g.VDCName + "”").Style(title)
		}
		ui.Field("Domains it may have", func() { ui.TextInput(most) }).Description("Names that are held for it count too. A lower number takes nothing away.")
		if len(v.Parents) > 0 {
			heading("Names right below these, without a proof")
		}
		for _, p := range v.Parents {
			below[p] = ui.NewSignal(slices.Contains(g.Parents, p))
			ui.Checkbox(below[p], p)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return vdc.Get() == "" }).OnClick(func() {
				n, ok := whole(most.Peek())
				if !ok || n == nil || *n < 0 {
					a.notify("Say how many domains it may have.")
					return
				}
				next := client.DNSGrant{VDC: vdc.Peek(), Most: *n}
				for _, p := range v.Parents {
					if below[p].Peek() {
						next.Parents = append(next.Parents, p)
					}
				}
				editing.Set(nil)
				a.change("The datacenter may have "+counted(*n, "domain", "domains"), func(ctx context.Context, c *client.Client) error { return c.GrantDNS(ctx, v, next) }, again)
			})
		})
	})
}

func (a *App) dnsZones(v client.DNSServer) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.DNSZones, error) {
		z, err := c.DNSZones(ctx, v)
		return []client.DNSZones{z}, err
	})
	type row struct {
		client.DNSZone
		key string
	}
	rows := ui.NewMemoFunc(func() (out []row) {
		for _, all := range l.list.Get() {
			for i, z := range all.Zones {
				out = append(out, row{z, cmp.Or(z.ID, z.Name+" "+itoa(i))})
			}
		}
		return out
	}, nil)
	key := func(r row) string { return r.key }
	chosen, vouching, gone := ui.NewSignal(""), ui.NewSignal[*client.DNSZone](nil), losses()
	current := ui.NewMemoFunc(func() *row { return pick(rows.Get(), key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Give a domain to a datacenter").OnClick(func() { vouching.Set(&client.DNSZone{}) })
		ui.Button("Give this one").Disabled(func() bool { r := current.Get(); return r == nil || r.ID != "" && r.State != "active" }).OnClick(func() { z := current.Peek().DNSZone; vouching.Set(&z) })
		ui.Button("Delete").Disabled(func() bool { r := current.Get(); return r == nil || r.ID == "" }).OnClick(func() {
			z := current.Peek().DNSZone
			gone.Set(&loss{name: z.Name, what: "Delete the domain “" + z.Name + "”?", label: "Delete it", lost: "The zone goes from the server with all its records, so nothing below it answers any more, mail too. One that has another mark on the server stays there, and only the entry here goes. “" + z.VDCName + "” of " + z.TenantName + " has it.", do: func() {
				a.change("“"+z.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteZoneOf(ctx, z) }, l.again)
			}})
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	settled(l, func(all client.DNSZones) {
		if all.Problem != "" {
			ui.Text("The server does not answer, so only what ProxCenter knows shows: "+all.Problem).Style(warning, s.Padding(4, 12)).Selectable()
		}
		if len(all.Zones) == 0 {
			ui.Text("There are no domains.").Style(muted, s.Padding(8, 12))
		}
	})
	ui.Table(rows, key, []ui.TableColumn{{Title: "Domain", MinWidth: 170}, {Title: "Datacenter", MinWidth: 150}, {Title: "State", Width: 150}, {Title: "Because", Width: 170}, {Title: "On the server", Width: 130}, {Title: "What is wrong", MinWidth: 260}}, func(r row, col int) {
		owner, state, basis := "nobody here", "", ""
		if r.ID != "" {
			owner, state, basis = r.VDCName+" of "+r.TenantName, cmp.Or(domainStates[r.State], r.State), cmp.Or(domainBases[r.Basis], r.Basis)
		}
		text := ui.Text([...]string{r.Name, owner, state, basis, yesNo[r.OnServer], strings.Join(r.Problems, " ")}[col]).Style(single)
		if col == 5 {
			text.Style(warning)
		}
	}).Select(chosen).RowLabel(func(r row) string { return r.Name }).Label("Domains").Style(s.Grow(1))
	a.vouching(v, vouching, l.again)
}

// vouching is the dialog that gives a datacenter a domain without a proof.
func (a *App) vouching(v client.DNSServer, open *ui.Signal[*client.DNSZone], done func()) {
	ui.DialogFor(open, func(z *client.DNSZone, panel ui.Element) {
		panel.Label("Give a domain").Style(s.Width(480))
		once := a.once()
		name, vdc, reason := ui.NewSignal(z.Name), ui.NewSignal(z.VDC), ui.NewSignal("")
		ui.Text("Give a domain to a datacenter").Style(title)
		ui.Text("Your word stands for the proof, so be sure that the domain belongs to this tenant. One that is on the server already keeps its records.").Style(muted)
		ui.Field("Domain", func() { ui.TextInput(name).Placeholder("example.org").Disabled(z.Name != "") })
		var all []client.Named
		for _, g := range v.Grants {
			all = append(all, client.Named{ID: g.VDC, Name: g.VDCName + " of " + g.TenantName})
		}
		choice("Datacenter", vdc, func() []client.Named { return all })()
		ui.Field("Why it gets the domain", func() { ui.TextInput(reason) }).Description("It goes into the audit log.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Give it").Disabled(func() bool {
				return strings.TrimSpace(name.Get()) == "" || vdc.Get() == "" || strings.TrimSpace(reason.Get()) == ""
			}).OnClick(func() {
				domain, to, why := strings.TrimSpace(name.Peek()), vdc.Peek(), strings.TrimSpace(reason.Peek())
				open.Set(nil)
				a.change("The datacenter has “"+domain+"” now", func(ctx context.Context, c *client.Client) error {
					return c.VouchForZone(ctx, once, v, domain, to, why)
				}, done)
			})
		})
	})
}

func (a *App) heldNames(v client.DNSServer) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.HeldName, error) {
		all, err := c.DNSZones(ctx, v)
		return all.Held, err
	})
	name := func(h client.HeldName) string { return h.Name }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *client.HeldName { return pick(l.list.Get(), name, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Let everybody have it").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			h := *current.Peek()
			q.ask("Let everybody have “"+h.Name+"”?", "Visitors, cookies and sign-ins of the last tenant may still go there. Whoever takes the name next gets them.", func() {
				a.change("Everybody can have “"+h.Name+"”", func(ctx context.Context, c *client.Client) error { return c.EndHold(ctx, v, h.Name) }, l.again)
			})
		})
		ui.Text("Names below a parent domain that were given back. Until then only their last tenant gets them.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No name is held.")
	ui.Table(l.list, name, []ui.TableColumn{{Title: "Name", MinWidth: 200}, {Title: "Held for", MinWidth: 200}, {Title: "Until", Width: 160}}, func(h client.HeldName, col int) {
		of := cmp.Or(h.TenantName, "a tenant that is deleted")
		if h.VDCName != "" {
			of = h.VDCName + " of " + of
		}
		ui.Text([...]string{h.Name, of, clock(h.Until)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Held names").Style(s.Grow(1))
}
