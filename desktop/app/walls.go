package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// This file is about walls: a guest that sends only from its own addresses, and one
// that opens no connection by itself. Every order is a question first, which has all
// that would change, see docs/guest-walls.md.

var (
	wallStates = map[string]string{
		client.WallHeld: "held", client.WallWide: "held to what nobody has", client.WallNone: "not held", client.WallWaiting: "waiting", client.WallPaused: "rests", client.WallChanged: "changed by hand",
	}
	wallSays = map[string]string{
		client.WallHeld:    "It can send only from its own addresses.",
		client.WallWide:    "It can send from every address of its network that nobody else has, because nobody knows which one is its own.",
		client.WallNone:    "It can send from any address, also from that of another guest or of the gateway.",
		client.WallWaiting: "Its wall is not whole yet.",
		client.WallPaused:  "Its wall rests since the configuration was imported. Let the walls go on in the list of its virtual datacenter.",
		client.WallChanged: "Somebody changed its wall in Proxmox.",
	}
	wallFrom = map[string]string{
		"given-out": "given out here", "configuration": "its configuration", "network": "its network, without what others have", "lease": "to ask for a lease", "link-local": "made from its hardware address",
		"everything": "nothing holds it", "person": "a person allowed it", "container": "its configuration", "public-address": "a public address", "balancer": "a load balancer", "until-restart": "until its next start",
	}
	wallRefused = map[string]string{
		"gateway": "does not count: it is the gateway", "taken": "does not count: another guest or a balancer has it", "outside": "does not count: it is not one for guests of this network", "other": "does not count: the card was given another one",
	}
)

// wallQuestion is an order for the walls of a guest, with what it would do.
type wallQuestion struct {
	ref         client.Ref
	title, done string
	order       client.WallOrder
	look        client.Walls
	again       bool // somebody has seen another list before
}

// wallQuestions adds the dialog that shows what an order would do, and does exactly
// that when a person agrees. propose looks and asks.
func (a *App) wallQuestions(after func()) (propose func(wallQuestion)) {
	asked := ui.NewSignal[*wallQuestion](nil)
	ui.DialogFor(asked, func(v *wallQuestion, panel ui.Element) {
		panel.Label("Look at the changes").Style(s.Width(560))
		ui.Text(v.title).Style(title)
		if v.again {
			ui.Text("Something has changed since you looked, so nothing was done. Look at it again.").Style(warning)
		}
		ui.ScrollView().Label("What changes").Style(s.MaxHeight(420), wide).Children(func() {
			ui.Column().Style(s.Gap(6), wide).Children(func() {
				if len(v.look.Changes) == 0 {
					ui.Text("Nothing changes in Proxmox.").Style(muted)
				} else {
					ui.Text("This changes:").Style(muted)
				}
				for _, text := range v.look.Changes {
					ui.Text(text).Selectable()
				}
				if len(v.look.Wakes) > 0 {
					ui.Text("This takes effect as well, although nobody ordered it:").Style(warning, s.FontWeight(s.Bold), s.Padding(8, 0, 0))
				}
				for _, text := range v.look.Wakes {
					ui.Text(text).Style(warning).Selectable()
				}
			})
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { asked.Set(nil) })
			ui.PrimaryButton("Do it").OnClick(func() {
				asked.Set(nil)
				a.change(v.done, func(ctx context.Context, c *client.Client) error {
					_, err := c.SetWalls(ctx, v.ref, v.order, v.look.Seen)
					if other := (*client.WallsChanged)(nil); errors.As(err, &other) {
						next := *v
						next.look, next.again = other.Walls, true
						a.post(func() { asked.Set(&next) })
					}
					if err != nil {
						a.post(after) // a part may be done
					}
					return err
				}, after)
			})
		})
	})
	return func(v wallQuestion) {
		c := a.client
		a.work(func(ctx context.Context) (err error) {
			v.look, err = c.LookAtWalls(ctx, v.ref, v.order)
			return err
		}, func(err error) {
			switch {
			case client.SignedOut(err):
				a.leave(sessionOver)
			case err != nil:
				a.notify(err.Error())
			default:
				asked.Set(&v)
			}
		})
	}
}

// toOwn is the order that switches the first protection of a guest.
func toOwn(ref client.Ref, name string, on bool) wallQuestion {
	v := wallQuestion{ref: ref, title: "Let “" + name + "” send from any address?", done: "“" + name + "” can send from any address"}
	if on {
		v.title, v.done = "Hold “"+name+"” to its own addresses?", "“"+name+"” is held to its own addresses"
	}
	v.order.Own = &client.OwnOrder{On: &on}
	return v
}

// wallAddress is a line of the table of a guest: an address that a card may use, or
// one that does not count.
type wallAddress struct {
	key, card, network, address, why string
	refused                          bool
}

func wallAddresses(v client.Walls) (out []wallAddress) {
	add := func(c client.WallCard, u client.WallAddress, words map[string]string, refused bool) {
		out = append(out, wallAddress{itoa(len(out)), c.Card, c.Network, cmp.Or(u.Address, "every address"), cmp.Or(words[u.Why], u.Why), refused})
	}
	for _, c := range v.Cards {
		for _, u := range c.Uses {
			add(c, u, wallFrom, false)
		}
		if len(c.Uses) == 0 {
			out = append(out, wallAddress{itoa(len(out)), c.Card, c.Network, "none", "nothing gets out", false})
		}
		for _, u := range c.Refused {
			add(c, u, wallRefused, true)
		}
	}
	return out
}

// outward says what a guest whose outbound traffic is blocked may still open.
func outward(v client.Walls) (out []string) {
	if o := v.Outbound; o.Blocked {
		servers := "It may ask no name server."
		if len(o.Servers) > 0 {
			servers = "It may ask the name servers " + strings.Join(o.Servers, ", ") + "."
		}
		out = append(out, "It answers who calls it, and opens no connection itself but these.", servers)
		for _, w := range o.Allowed {
			out = append(out, "It may reach "+allowedWay(w)+".")
		}
		if o.Others > 0 {
			out = append(out, "Its firewall has "+counted(o.Others, "rule of a person that lets", "rules of people that let")+" something else out.")
		}
		return out
	}
	return []string{"It may open connections to everybody."}
}

func allowedWay(w client.AllowedWay) string {
	text := w.To + " with " + zoneTraffic(w.Proto, w.Ports)
	if w.Note != "" {
		text += " (" + w.Note + ")"
	}
	return text
}

// guestWalls is the page with the walls of a guest.
func (a *App) guestWalls(name string, ref func() client.Ref) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Walls, error) {
		v, err := c.Walls(ctx, ref())
		return []client.Walls{v}, err
	})
	propose := a.wallQuestions(l.again)
	extra, outbound := ui.NewSignal[*client.Walls](nil), ui.NewSignal[*client.Walls](nil)
	a.extraAddresses(extra, name, ref, propose)
	a.blocking(outbound, name, ref, propose)
	settled(l, func(v client.Walls) {
		ui.Row().Style(bar).Children(func() {
			ui.Button("Hold it to its addresses").Disabled(!v.MayChange || v.Own.On && (v.State == client.WallHeld || v.State == client.WallWide)).OnClick(func() { propose(toOwn(ref(), name, true)) })
			ui.Button("Let it use any address").Disabled(!v.MayOpen || !v.Own.On && v.State != client.WallChanged).OnClick(func() { propose(toOwn(ref(), name, false)) })
			ui.Button("Extra addresses").Disabled(!v.MayChange || !v.Own.On).OnClick(func() { extra.Set(&v) })
			ui.Button("Outbound traffic").Disabled(!v.MayChange).OnClick(func() { outbound.Set(&v) })
			ui.Box().Style(push)
			ui.Button("Refresh").OnClick(l.again)
		})
		ui.Column().Style(s.Gap(4), s.Padding(4, 12)).Children(func() {
			ui.Text(cmp.Or(wallSays[v.State], v.State)).Style(s.FontWeight(s.Bold))
			if v.MayChange && !v.MayOpen && v.Own.On {
				ui.Text("Only your provider can switch this off, because it protects the other guests of the network.").Style(muted)
			}
			for _, p := range v.Problems {
				ui.Text(p).Style(warning).Selectable()
			}
			for _, text := range outward(v) {
				ui.Text(text).Selectable()
			}
		})
		ui.Table(ui.NewSignalFunc(wallAddresses(v), nil), func(w wallAddress) string { return w.key }, []ui.TableColumn{{Title: "Card", Width: 80}, {Title: "Network", Width: 130}, {Title: "It may send from", MinWidth: 220}, {Title: "Because of", MinWidth: 300}}, func(w wallAddress, col int) {
			text := ui.Text([...]string{w.card, w.network, w.address, w.why}[col]).Style(single)
			if w.refused {
				text.Style(warning)
			}
		}).RowLabel(func(w wallAddress) string { return w.address }).Label("Addresses of the cards").Style(s.Grow(1))
	})
}

// extraAddresses is the dialog for addresses that a guest may use besides its own.
func (a *App) extraAddresses(open *ui.Signal[*client.Walls], name string, ref func() client.Ref, propose func(wallQuestion)) {
	ui.DialogFor(open, func(v *client.Walls, panel ui.Element) {
		panel.Label("Extra addresses").Style(s.Width(560))
		all, card, address, note := ui.NewSignalFunc(v.Own.Extra, slices.Equal[[]client.ExtraAddress]), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		var cards []string
		for _, c := range v.Cards {
			cards = append(cards, c.Card)
		}
		card.Set(first(cards))
		ui.Text("Extra addresses of “" + name + "”").Style(title)
		ui.Text("For something that guests share, such as the address of a cluster. Nobody else gets one of these any more. One that you take away stops at once, also while the guest runs.").Style(muted)
		entries(all, "It uses only its own addresses.", func(e client.ExtraAddress) string {
			return strings.TrimSuffix(e.Address+" at "+e.Card+", "+e.Note, ", ")
		})
		beside(choice("Card", card, func() []client.Named { return strung(cards) }), entry("Address", address), entry("What for", note))
		add := func() {
			if typed := strings.TrimSpace(address.Peek()); typed != "" {
				all.Set(append(slices.Clone(all.Peek()), client.ExtraAddress{Card: card.Peek(), Address: typed, Note: strings.TrimSpace(note.Peek())}))
				address.Set("")
				note.Set("")
			}
		}
		ui.Row().Children(func() {
			ui.Button("Add address").Disabled(func() bool { return strings.TrimSpace(address.Get()) == "" }).OnClick(add)
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Look at the changes").OnClick(func() {
				add() // what is typed and not added yet is meant too
				next := append([]client.ExtraAddress{}, all.Peek()...)
				open.Set(nil)
				propose(wallQuestion{ref: ref(), title: "Change the extra addresses of “" + name + "”?", done: "The extra addresses of “" + name + "” are changed", order: client.WallOrder{Own: &client.OwnOrder{Extra: &next}}})
			})
		})
	})
}

// blocking is the dialog for what a guest may open by itself.
func (a *App) blocking(open *ui.Signal[*client.Walls], name string, ref func() client.Ref, propose func(wallQuestion)) {
	ui.DialogFor(open, func(v *client.Walls, panel ui.Element) {
		panel.Label("Outbound traffic").Style(s.Width(600))
		now := v.Outbound
		on, whose, typed := ui.NewSignal(now.Blocked), ui.NewSignal(0), ui.NewSignal(strings.Join(now.Typed, ", "))
		if now.Typed != nil {
			whose.Set(map[bool]int{true: 2, false: 1}[len(now.Typed) == 0])
		}
		allowed, to, proto, ports, note := ui.NewSignalFunc(now.Allowed, slices.Equal[[]client.AllowedWay]), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		add := func() {
			if where := strings.TrimSpace(to.Peek()); where != "" {
				w := client.AllowedWay{To: where, Proto: proto.Peek(), Note: strings.TrimSpace(note.Peek())}
				if w.Proto == "tcp" || w.Proto == "udp" {
					w.Ports = strings.TrimSpace(ports.Peek())
				}
				allowed.Set(append(slices.Clone(allowed.Peek()), w))
				to.Set("")
				ports.Set("")
				note.Set("")
			}
		}
		ui.Text("Outbound traffic of “" + name + "”").Style(title)
		ui.Checkbox(on, "Block it: the guest answers who calls it, and opens no connection itself")
		ui.Show(on.Get, func() {
			ui.ScrollView().Style(s.MaxHeight(420), wide).Children(func() {
				ui.Column().Style(s.Gap(12), wide, s.Padding(0, 12, 0, 0)).Children(func() {
					heading("Name servers it may ask")
					ui.Segmented(whose, "Those of the guest", "These", "None")
					ui.Show(func() bool { return whose.Get() == 1 }, func() {
						ui.Field("Their addresses", func() { ui.TextInput(typed) }).Description("With commas between them, at most 8.")
					})
					heading("Where it may go all the same")
					entries(allowed, "Nowhere.", allowedWay)
					beside(func() { ui.Field("To", func() { ui.TextInput(to).Placeholder("198.51.100.0/24") }) },
						choice("Protocol", proto, func() []client.Named {
							return []client.Named{{Name: "all"}, {ID: "tcp", Name: "tcp"}, {ID: "udp", Name: "udp"}, {ID: "icmp", Name: "icmp"}}
						}),
						func() {
							ui.Field("Ports", func() {
								ui.TextInput(ports).Placeholder("all").Disabled(func() bool { return proto.Get() != "tcp" && proto.Get() != "udp" })
							})
						}, entry("What for", note))
					ui.Row().Children(func() {
						ui.Button("Allow it").Disabled(func() bool { return strings.TrimSpace(to.Get()) == "" }).OnClick(add)
					})
				})
			})
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Look at the changes").Disabled(func() bool { return !on.Get() && !now.Blocked }).OnClick(func() {
				q := wallQuestion{ref: ref(), title: "Let “" + name + "” open connections again?", done: "“" + name + "” may open connections", order: client.WallOrder{Outbound: &client.OutboundOrder{}}}
				if on.Peek() {
					add() // what is typed and not added yet is meant too
					q.title, q.done = "Block the outbound traffic of “"+name+"”?", "The outbound traffic of “"+name+"” is blocked"
					o := &client.OutboundOrder{Blocked: true, Allowed: allowed.Peek()}
					switch whose.Peek() {
					case 1:
						if o.Servers = commas(typed.Peek()); len(o.Servers) == 0 {
							a.notify("Type the addresses of the name servers, or choose that it has none.")
							return
						}
					case 2:
						o.Servers = []string{}
					}
					q.order.Outbound = o
				}
				open.Set(nil)
				propose(q)
			})
		})
	})
}

// vdcWalls lists the guests of a virtual datacenter with their walls.
func (a *App) vdcWalls(v client.VDC) {
	opened := ui.NewSignal[*client.WalledGuest](nil)
	ui.DynamicOn(opened.Get, func(g *client.WalledGuest) {
		if g == nil {
			a.vdcWallList(v, func(g client.WalledGuest) { opened.Set(&g) })
			return
		}
		ref := client.Ref{Cluster: v.Cluster, Kind: g.Kind, Node: g.Node, VMID: g.VMID}
		ui.Row().Style(bar).Children(func() {
			ui.Button("Back to the list").OnClick(func() { opened.Set(nil) })
			ui.Text("Walls of “" + g.Name + "”").Style(s.FontWeight(s.Bold))
		})
		a.guestWalls(g.Name, func() client.Ref { return ref })
	})
}

func (a *App) vdcWallList(v client.VDC, open func(client.WalledGuest)) {
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.VDCWalls, error) {
		out, err := c.VDCWalls(ctx, v)
		return []client.VDCWalls{out}, err
	})
	list := func() client.VDCWalls {
		if all := l.list.Get(); len(all) > 0 {
			return all[0]
		}
		return client.VDCWalls{}
	}
	propose, q, resuming := a.wallQuestions(l.again), questions(), ui.NewSignal[*client.VDCWalls](nil)
	a.resuming(v, resuming, l.again)
	rows := ui.NewMemoFunc(func() []client.WalledGuest { return list().Guests }, nil)
	number := func(g client.WalledGuest) int { return g.VMID }
	chosen := ui.NewSignal(0)
	current := ui.NewMemoFunc(func() *client.WalledGuest { return pick(rows.Get(), number, chosen.Get()) }, nil)
	automatic := func(on bool, done string) {
		a.change(done, func(ctx context.Context, c *client.Client) error { return c.HoldNew(ctx, v, on) }, l.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { open(*current.Peek()) })
		ui.Button("Hold it to its addresses").Disabled(func() bool {
			g := current.Get()
			return g == nil || g.Own && (g.State == client.WallHeld || g.State == client.WallWide)
		}).OnClick(func() {
			g := *current.Peek()
			propose(toOwn(client.Ref{Cluster: v.Cluster, Kind: g.Kind, Node: g.Node, VMID: g.VMID}, g.Name, true))
		})
		ui.Text(func() string {
			switch {
			case len(l.list.Get()) == 0:
				return ""
			case list().Automatic:
				return "New guests are held by themselves."
			}
			return "New guests are not held until somebody does it."
		}).Style(muted, push)
		ui.Button(func() string {
			if list().Automatic {
				return "Do not hold new guests"
			}
			return "Hold new guests"
		}).Disabled(func() bool { return len(l.list.Get()) == 0 }).OnClick(func() {
			if !ui.Untrack(list).Automatic {
				automatic(true, "New guests of “"+v.Name+"” are held to their own addresses")
				return
			}
			q.ask("Do not hold new guests?", "A new guest of “"+v.Name+"” can then send from the address of any other. Guests that have a wall keep it.", func() { automatic(false, "New guests of “"+v.Name+"” are not held") })
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return list().Resting() > 0 }, func() {
		ui.Row().Style(bar).Children(func() {
			ui.Text(func() string {
				return "The configuration was imported, so the walls of " + counted(list().Resting(), "guest rest", "guests rest") + ". The server only looks, until you have seen what would change."
			}).Style(warning, push, s.Basis(0))
			ui.Button("Let walls go on").OnClick(func() {
				now := ui.Untrack(list)
				resuming.Set(&now)
			})
		})
	})
	l.shows("")
	ui.Show(func() bool { return !l.first.Get() && l.problem.Get() == "" && len(rows.Get()) == 0 }, func() { ui.Text("It has no guests.").Style(muted, s.Padding(8, 12)) })
	ui.Table(rows, number, []ui.TableColumn{{Title: "Guest", MinWidth: 160}, {Title: "Its addresses", Width: 190}, {Title: "Outbound traffic", Width: 140}, {Title: "What is wrong", MinWidth: 360}}, func(g client.WalledGuest, col int) {
		out := "open"
		if g.Blocked {
			out = "blocked"
		}
		text := ui.Text([...]string{labelled(g.VMID, g.Name), cmp.Or(wallStates[g.State], g.State), out, strings.Join(g.Problems, " ")}[col]).Style(single)
		if col == 1 && g.State != client.WallHeld || col == 3 {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(g client.WalledGuest) string { return labelled(g.VMID, g.Name) }).Label("Walls of its guests").Style(s.Grow(1))
	ui.Text("The list is what the server saw last. It looks every five minutes.").Style(muted, s.Padding(6, 12))
}

// resuming is the dialog that lets walls go on after an import, with every change.
func (a *App) resuming(v client.VDC, open *ui.Signal[*client.VDCWalls], again func()) {
	ui.DialogFor(open, func(w *client.VDCWalls, panel ui.Element) {
		panel.Label("Let walls go on").Style(s.Width(560))
		ui.Text("Let the walls of “" + v.Name + "” go on?").Style(title)
		ui.Text("The addresses in the file may be old. This is what the server changes in Proxmox within five minutes:").Style(muted)
		ui.ScrollView().Label("What changes").Style(s.MaxHeight(420), wide).Children(func() {
			for _, g := range w.Guests {
				if g.State != client.WallPaused {
					continue
				}
				ui.Column().Style(s.Gap(2), s.Padding(6, 0)).Children(func() {
					ui.Text(labelled(g.VMID, g.Name)).Style(s.FontWeight(s.Bold))
					if g.Unseen {
						ui.Text("Its wall rests on, because nobody knows yet what would change.").Style(muted)
					} else if len(g.Changes) == 0 {
						ui.Text("Nothing changes.").Style(muted)
					}
					for _, text := range g.Changes {
						ui.Text(text).Selectable()
					}
					for _, text := range g.Problems {
						ui.Text(text).Style(warning).Selectable()
					}
				})
			}
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Let them go on").OnClick(func() {
				open.Set(nil)
				done := "The walls of “" + v.Name + "” go on"
				if n := w.Unseen(); n > 0 {
					done = "The walls of “" + v.Name + "” go on, but not yet those of " + counted(n, "guest", "guests")
				}
				a.change(done, func(ctx context.Context, c *client.Client) error {
					err := c.ResumeWalls(ctx, v, w.Seen)
					if err != nil { // it may be another list by now
						a.post(again)
					}
					return err
				}, again)
			})
		})
	})
}
