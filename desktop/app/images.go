package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// making is a guest someone is about to make, with what is chosen already.
type making struct {
	name  string // of the image or blueprint
	image client.Image
	client.Order
}

// systems are the usual kinds of systems, as Proxmox calls them.
var systems = []client.Named{{ID: "l26", Name: "Linux"}, {ID: "win11", Name: "Windows 11, 2022 or 2025"}, {ID: "win10", Name: "Windows 10, 2016 or 2019"}, {ID: "other", Name: "Something else"}}

// images are the images and blueprints a guest can be made from, and what was
// made.
func (a *App) images() {
	order, adding := ui.NewSignal[*making](nil), ui.NewSignal[*client.OwnImage](nil)
	drawing := ui.NewSignal[*client.Blueprint](nil)
	tab := ui.NewSignal(0)
	ui.DynamicOn(func() int {
		switch {
		case adding.Get() != nil:
			return 1
		case drawing.Get() != nil:
			return 2
		}
		return 0
	}, func(form int) {
		switch form {
		case 1:
			a.addingImage(*adding.Peek(), func() { adding.Set(nil) })
			return
		case 2:
			a.drawing(*drawing.Peek(), func() { drawing.Set(nil) })
			return
		}
		ui.Row().Style(bar).Children(func() { ui.Text("Images").Style(title) })
		ui.Tabs(tab, "Images", "Your own images", "Blueprints", "Made from them").Style(s.Padding(0, 12))
		ui.TabPanels(tab, func() { a.catalog(order.Set) }, func() { a.ownImages(adding.Set) }, func() { a.blueprints(order.Set, drawing.Set) }, func() { a.deployments(order.Set) }).Style(s.Grow(1), s.Align(s.Stretch))
		a.deploying(order, func() { tab.Set(3) })
	})
}

// from starts to make a guest from an image as it recommends.
func from(v client.Image) *making {
	return &making{name: v.Name, image: v, Order: client.Order{Image: v.ID, Start: true, Hardware: client.Hardware{
		Cores: max(v.Cores, 1), Sockets: 1, Memory: max(v.Memory, 512), Disk: cmp.Or(v.Disk, "20G"), OSType: cmp.Or(v.OSType, "l26"), CPU: "x86-64-v2-AES", Agent: true}}}
}

func (a *App) catalog(make func(*making)) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Catalog, error) { return c.Catalog(ctx) })
	search, chosen, q := ui.NewSignal(""), ui.NewSignal(""), questions()
	id := func(v client.Image) string { return v.ID }
	shown := ui.NewMemoFunc(func() (out []client.Image) {
		for _, v := range l.now().Images {
			if has(search.Get(), v.Name, v.Vendor, v.Version) {
				out = append(out, v)
			}
		}
		return out
	}, nil)
	current := ui.NewMemoFunc(func() *client.Image { return pick(shown.Get(), id, chosen.Get()) }, nil)
	open := func(v client.Image) { make(from(v)) }
	updated := func() string {
		if m := l.now().About; m != nil {
			return m.Updated
		}
		return ""
	}
	checked := func() bool { m := l.now().About; return m == nil || m.Verify }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Make a guest").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { open(*current.Peek()) })
		ui.Show(func() bool { return updated() != "" && a.ours() }, func() {
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.Button("Look for new ones").OnClick(func() {
					n := 0
					a.change("The list of images is up to date", func(ctx context.Context, c *client.Client) (err error) { n, err = c.RefreshCatalog(ctx); return err }, func() {
						if n > 0 {
							a.notify(fmt.Sprintf("Images that are new, changed or gone: %d", n))
						}
						l.again()
					})
				})
				ui.Button(func() string {
					if checked() {
						return "Do not check certificates"
					}
					return "Check certificates again"
				}).OnClick(func() {
					verify := ui.Untrack(checked)
					set := func() {
						a.change("The setting is saved", func(ctx context.Context, c *client.Client) error { return c.VerifyVendors(ctx, !verify) }, l.again)
					}
					if verify {
						q.ask("Let nodes download without checking the certificate?", "Use this only when a proxy between the nodes and the internet has a certificate of its own. The checksums of the vendors are still checked.", set)
						return
					}
					set()
				})
			})
		})
		ui.Box().Style(push)
		ui.Text(func() string {
			if day := updated(); day != "" {
				return "The list is from " + day
			}
			return ""
		}).Style(muted, single)
		ui.SearchField(search).Label("Search images").Style(s.Width(220))
	})
	l.failed()
	ui.Show(func() bool { return !l.first.Get() && len(shown.Get()) == 0 }, func() { ui.Text("No images.").Style(muted, s.Padding(8, 12)) })
	ui.Table(shown, id, []ui.TableColumn{{Title: "Image", MinWidth: 220}, {Title: "Version", Width: 120}, {Title: "Needs", MinWidth: 200}, {Title: "Source", Width: 120}}, func(v client.Image, col int) {
		source := "catalogue"
		if v.Own {
			source = "your own"
		}
		ui.Text([...]string{v.Name, v.Version, itoa(v.Cores) + " processors, " + size(float64(v.Memory)*(1<<20)), source}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(func(v client.Image) string { return v.Name }).Label("Images").Style(s.Grow(1))
}

// ours reports whether the user works for the provider and not for a customer.
func (a *App) ours() bool {
	t := a.user.Get().Tenant
	return t == "" || t == client.Provider
}

// steps are the states of a deployment.
var steps = map[string]string{"pending": "waits", "downloading": "downloads the image", "creating": "is being made", "configuring": "is being set up", "starting": "starts", "completed": "ready", "failed": "failed"}

func (a *App) deployments(make func(*making)) {
	l := load(a, 5*time.Second, func(ctx context.Context, c *client.Client) ([]client.Deployment, error) { return c.Deployments(ctx) })
	id := func(v client.Deployment) string { return v.ID }
	guest := func(v client.Deployment) string { return cmp.Or(v.Name, itoa(v.Number)) }
	chosen, opened, task := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(taskRef{})
	current := ui.NewMemoFunc(func() *client.Deployment { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	forget := func(v client.Deployment) {
		a.change("“"+guest(v)+"” is out of the list", func(ctx context.Context, c *client.Client) error { return c.ForgetDeployment(ctx, v.ID) }, l.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(func() bool { return current.Get() == nil }).OnClick(func() { opened.Set(current.Peek().ID) })
		ui.Button("Take out of the list").Disabled(func() bool { v := current.Get(); return v == nil || v.Runs() }).OnClick(func() { forget(*current.Peek()) })
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No guest was made from an image yet.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Guest", MinWidth: 140}, {Title: "Node", Width: 100}, {Title: "Image", MinWidth: 130}, {Title: "Started", Width: 140}, {Title: "State", Width: 150}, {Title: "What it says", MinWidth: 220}}, func(v client.Deployment, col int) {
		text := ui.Text([...]string{guest(v), v.Node, v.Image, when(v.Started.Unix()), named(steps, v.Status), v.Error}[col]).Style(single)
		if col == 5 {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(func(v client.Deployment) { opened.Set(v.ID) }).RowLabel(guest).Label("Made from images").Style(s.Grow(1))
	ui.DialogFor(opened, func(which string, panel ui.Element) {
		panel.Label("Details").Style(s.Width(560))
		ui.DynamicOn(func() client.Deployment {
			if v := pick(l.list.Get(), id, which); v != nil {
				return *v
			}
			return client.Deployment{}
		}, func(v client.Deployment) {
			ui.Text(guest(v)).Style(title)
			ended := ""
			if v.Ended != nil {
				ended = clock(*v.Ended)
			}
			hw := v.Config.Hardware
			for _, f := range [][2]string{{"State", named(steps, v.Status)}, {"Number", itoa(v.Number)}, {"Cluster", ui.Untrack(func() string { return a.clusterName(v.Cluster) })}, {"Node", v.Node}, {"Image", v.Image}, {"Storage", v.Config.Storage},
				{"Hardware", fmt.Sprintf("%d processors, %s memory, %s disk", hw.Cores*max(hw.Sockets, 1), size(float64(hw.Memory)*(1<<20)), hw.Disk)}, {"Network", hw.Bridge}, {"Started", clock(v.Started)}, {"Ended", ended}} {
				if f[1] != "" {
					fact(f[0], f[1])
				}
			}
			if v.Error != "" {
				ui.Text(v.Error).Style(warning).Selectable()
			}
			if v.Status == "failed" && pick(guestsOf(a.inventory.Peek()), Row.key, [2]string{v.Cluster, "qemu/" + itoa(v.Number)}) != nil {
				ui.Text("What was made until then is still there. Look at the guest " + itoa(v.Number) + " before you try again.").Style(muted)
			}
			ui.Row().Style(buttons).Children(func() {
				if v.Task != "" {
					ui.Button("Its task").OnClick(func() { opened.Set(""); task.Set(taskRef{v.Cluster, v.Node, v.Task, guest(v)}) })
				}
				if v.Status == "failed" {
					ui.Button("Try again").OnClick(func() {
						opened.Set("")
						a.again(v, make)
					})
				}
				ui.PrimaryButton("Close").OnClick(func() { opened.Set("") })
			})
		})
	})
	a.taskDialog(task)
}

// again opens the form for a guest that could not be made, as it was filled in.
func (a *App) again(v client.Deployment, make func(*making)) {
	c, image := a.client, client.Image{ID: v.Image, Name: v.Image}
	a.work(func(ctx context.Context) error {
		all, err := c.Images(ctx)
		if m := pick(all, func(m client.Image) string { return m.ID }, v.Image); m != nil {
			image = *m
		}
		return err
	}, func(err error) {
		if err != nil {
			a.notify(err.Error())
			return
		}
		make(&making{name: image.Name, image: image, Order: client.Order{Cluster: v.Cluster, Node: v.Node, Image: v.Image, Blueprint: v.Blueprint, Name: v.Name, Storage: v.Config.Storage,
			Hardware: v.Config.Hardware, First: v.Config.First, HA: v.Config.HA, Start: true}})
	})
}

// nodesUp are the nodes that run, by "node (cluster)".
func (a *App) nodesUp() (places map[string][2]string, labels []string) {
	places = map[string][2]string{}
	if inv := a.inventory.Peek(); inv != nil {
		for _, c := range inv.Clusters {
			for _, n := range c.Nodes {
				if n.Status != "online" {
					continue
				}
				label := n.Name + " (" + c.Name + ")"
				for places[label] != [2]string{} { // two clusters of one name
					label += " "
				}
				places[label] = [2]string{c.ID, n.Name}
				labels = append(labels, label)
			}
		}
	}
	return places, labels
}

// hardware are the fields for what a guest gets. read returns them, or says what
// is wrong. more shows those that few people change.
func hardware(h client.Hardware) (usual, more func(), read func() (client.Hardware, string)) {
	cores, sockets, memory := ui.NewSignal(itoa(h.Cores)), ui.NewSignal(itoa(max(h.Sockets, 1))), ui.NewSignal(itoa(h.Memory))
	disk, system, cpu := ui.NewSignal(strings.TrimSuffix(h.Disk, "G")), ui.NewSignal(cmp.Or(h.OSType, "l26")), ui.NewSignal(h.CPU)
	uefi, q35, tpm, agent := ui.NewSignal(h.Firmware == "ovmf"), ui.NewSignal(h.Board == "q35"), ui.NewSignal(h.TPM), ui.NewSignal(h.Agent)
	bus, card, display := ui.NewSignal(cmp.Or(h.Bus, "scsi")), ui.NewSignal(cmp.Or(h.Card, "virtio")), ui.NewSignal(cmp.Or(h.Display, "std"))
	usual = func() { beside(entry("Processors", cores), entry("Memory in MB", memory), entry("Disk in GB", disk)) }
	more = func() {
		some := func(ids ...string) func() []client.Named { return func() []client.Named { return strung(ids) } }
		beside(entry("Sockets", sockets), choice("System", system, func() []client.Named { return systems }), func() { ui.Field("Kind of processor", func() { ui.TextInput(cpu).Placeholder("host") }) })
		beside(choice("Disk controller", bus, some("scsi", "virtio", "sata", "ide")), choice("Network card", card, some("virtio", "e1000e", "e1000", "rtl8139", "vmxnet3")), choice("Screen", display, some("std", "virtio", "qxl", "vmware", "serial0")))
		ui.Checkbox(uefi, "Start with UEFI and not with a BIOS")
		ui.Checkbox(q35, "The newer board q35")
		ui.Checkbox(tpm, "A TPM, which Windows 11 needs")
		ui.Checkbox(agent, "Its system has the guest agent")
	}
	read = func() (client.Hardware, string) {
		out, size := h, 0
		for _, n := range []struct {
			text  string
			to    *int
			least int
		}{{cores.Get(), &out.Cores, 1}, {sockets.Get(), &out.Sockets, 1}, {memory.Get(), &out.Memory, 128}, {disk.Get(), &size, 1}} {
			v, err := strconv.Atoi(strings.TrimSpace(n.text))
			if err != nil || v < n.least {
				return out, "Processors, sockets, memory and disk must be whole numbers."
			}
			*n.to = v
		}
		out.Disk, out.OSType, out.CPU, out.TPM, out.Agent = itoa(size)+"G", system.Get(), strings.TrimSpace(cpu.Get()), tpm.Get(), agent.Get()
		out.Bus, out.Card, out.Display = bus.Get(), card.Get(), display.Get()
		out.Firmware, out.Board = "seabios", "i440fx"
		if uefi.Get() {
			out.Firmware = "ovmf"
		}
		if q35.Get() {
			out.Board = "q35"
		}
		return out, ""
	}
	return usual, more, read
}

// firstStart are the fields for what a system is told as it starts for the first
// time.
func firstStart(f client.FirstStart, secret bool) (usual, more func(), read func() (client.FirstStart, string)) {
	at, router := f.Address()
	user, password, keys, address, gateway := ui.NewSignal(f.User), ui.NewSignal(""), ui.NewSignal(f.Keys), ui.NewSignal(at), ui.NewSignal(router)
	servers, domain, file := ui.NewSignal(f.Servers), ui.NewSignal(f.Domain), ui.NewSignal(f.File)
	instead := ui.NewSignal(f.Slot == "user")
	usual = func() {
		name := func() { ui.Field("User", func() { ui.TextInput(user).Placeholder("the usual one") }) }
		if secret {
			beside(name, func() { ui.Field("Password", func() { ui.TextInput(password).Password(true) }) })
		} else {
			name()
		}
		ui.Field("SSH keys", func() { ui.TextArea(keys).Placeholder("One on each line").Style(s.Height(56)) })
		beside(func() { ui.Field("Address", func() { ui.TextInput(address).Placeholder("by DHCP") }) }, entry("Gateway", gateway))
	}
	more = func() {
		beside(func() { ui.Field("Name servers", func() { ui.TextInput(servers).Placeholder("those of the node") }) }, entry("Domain", domain))
		ui.Field("File with more for cloud-init", func() { ui.TextInput(file).Placeholder("local:snippets/base.yaml") }).Description("It must be on a storage the node reaches.")
		ui.Checkbox(instead, "The file replaces the user, the password and the keys above")
	}
	read = func() (client.FirstStart, string) {
		out := f
		out.User, out.Password, out.Keys = strings.TrimSpace(user.Get()), password.Get(), strings.TrimSpace(keys.Get())
		out.Servers, out.Domain, out.File, out.Slot = strings.Join(commas(servers.Get()), " "), strings.TrimSpace(domain.Get()), strings.TrimSpace(file.Get()), ""
		if out.File != "" {
			out.Slot = map[bool]string{true: "user", false: "vendor"}[instead.Get()]
		}
		at, router := strings.TrimSpace(address.Get()), strings.TrimSpace(gateway.Get())
		if at != "" {
			if _, err := netip.ParsePrefix(at); err != nil {
				return out, "Write the address with its network, such as 10.0.0.5/24."
			}
		}
		if router != "" {
			if _, err := netip.ParseAddr(router); err != nil || at == "" {
				return out, "The gateway must be an address, and needs an address for the guest."
			}
		}
		out.SetAddress(at, router)
		return out, ""
	}
	return usual, more, read
}

// ordersFor makes the orders for some guests that differ only in their name and
// their address.
func ordersFor(o client.Order, n int) ([]client.Order, error) {
	if n == 1 {
		return []client.Order{o}, nil
	}
	at, gateway := o.First.Address()
	network, err := netip.ParsePrefix(at)
	if at != "" && err != nil {
		return nil, err
	}
	var out []client.Order
	for i, next := 0, network.Addr(); i < n; i, next = i+1, next.Next() {
		one := o
		one.Name = fmt.Sprintf("%s-%d", o.Name, i+1)
		if at != "" {
			if next.String() == gateway {
				next = next.Next()
			}
			if !network.Contains(next) {
				return nil, errors.New("the network of the address has no room for so many guests")
			}
			one.First.SetAddress(netip.PrefixFrom(next, network.Bits()).String(), gateway)
		}
		out = append(out, one)
	}
	return out, nil
}

// deploying is the dialog that makes guests from an image or a blueprint.
func (a *App) deploying(opened *ui.Signal[*making], done func()) {
	ui.DialogFor(opened, func(m *making, panel ui.Element) {
		panel.Label("Make a guest").Style(s.Width(560), s.MaxWidth(560))
		places, labels := a.nodesUp()
		ui.Text("Make a guest from “" + m.name + "”").Style(title)
		if len(labels) == 0 {
			ui.Text("No node is up.").Style(warning)
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(nil) }) })
			return
		}
		disc, first_ := m.image.Disc(), labels[0]
		for _, l := range labels {
			if places[l] == [2]string{m.Cluster, m.Node} {
				first_ = l
			}
		}
		name, on, count := ui.NewSignal(m.Name), ui.NewSignal(first_), ui.NewSignal("1")
		storage, discs, bridge, vlan := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(shownNumber(m.Hardware.VLAN))
		start, ha, showMore := ui.NewSignal(m.Start), ui.NewSignal(m.HA), ui.NewSignal(false)
		machine, moreMachine, readMachine := hardware(m.Hardware)
		system, moreSystem, readSystem := firstStart(m.First, true)
		orders := func() (all []client.Order, problem string) {
			at, o := places[on.Get()], m.Order
			o.Cluster, o.Node, o.Name, o.Storage, o.DiscStorage, o.Start, o.HA = at[0], at[1], strings.TrimSpace(name.Get()), storage.Get(), discs.Get(), start.Get(), ha.Get()
			if o.Hardware, problem = readMachine(); problem != "" {
				return nil, problem
			}
			tag, ok := whole(vlan.Get())
			if !ok || tag != nil && (*tag < 1 || *tag > 4094) {
				return nil, "The VLAN must be a number up to 4094, or empty."
			}
			o.Hardware.Bridge, o.Hardware.VLAN = bridge.Get(), tag
			n, ok := whole(count.Get())
			switch {
			case !ok || n == nil || *n < 1 || *n > 50:
				return nil, "You can make up to 50 guests at once."
			case !hostName.MatchString(o.Name):
				return nil, "The name can have letters, numbers and dashes."
			case o.Storage == "" || o.Hardware.Bridge == "" || disc && o.DiscStorage == "":
				return nil, "Choose a storage and a network."
			}
			if !disc {
				if o.First, problem = readSystem(); problem != "" {
					return nil, problem
				}
				if o.First.Password == "" && o.First.Keys == "" && o.First.File == "" {
					return nil, "Give a password or an SSH key, or nobody can sign in."
				}
			}
			all, err := ordersFor(o, *n)
			if err != nil {
				return nil, upper(err.Error()) + "."
			}
			return all, ""
		}
		ui.ScrollView().Style(s.MaxHeight(560), wide).Children(func() {
			ui.Column().Style(s.Gap(12), s.Padding(0, 12, 0, 0), wide).Children(func() {
				beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
					ui.Field("Node", func() { ui.Select(on, labels).Style(wide) })
				}, entry("How many", count))
				ui.Show(func() bool { n, _ := whole(count.Get()); return n != nil && *n > 1 }, func() {
					ui.Text("Their names end with a number, and each takes the next address after the first.").Style(muted)
				})
				machine()
				ui.DynamicOn(func() [2]string { return places[on.Get()] }, func(at [2]string) {
					l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Offer, error) {
						return c.Offers(ctx, at[0], at[1], "qemu")
					})
					storage.Set("")
					discs.Set("")
					bridge.Set("")
					ui.WatchFunc(l.now, func(o, _ client.Offer) {
						best := func(wanted string, all []string) string {
							if slices.Contains(all, wanted) {
								return wanted
							}
							return first(all)
						}
						storage.Set(best(m.Storage, o.Disks))
						discs.Set(first(o.Holds))
						bridge.Set(best(m.Hardware.Bridge, o.Bridges))
					}, nil)
					l.failed()
					fields := []func(){func() {
						ui.Field("Storage of the disk", func() { ui.Select(storage, func() []string { return l.now().Disks }).Style(wide) })
					}}
					if disc {
						fields = append(fields, func() {
							ui.Field("Storage of the disc", func() { ui.Select(discs, func() []string { return l.now().Holds }).Style(wide) })
						})
					}
					beside(append(fields, func() {
						ui.Field("Network", func() {
							ui.SelectNamed(bridge, func() []string { return l.now().Bridges }, func(v string) string { return cmp.Or(l.now().Called[v], v) }).Style(wide)
						})
					}, func() { ui.Field("VLAN", func() { ui.TextInput(vlan).Placeholder("none") }) })...)
					ui.Show(func() bool { return len(l.now().Missing) > 0 }, func() {
						ui.Text(func() string { return "Not everything could be read: " + strings.Join(l.now().Missing, ", ") }).Style(warning)
					})
				})
				if !disc {
					system()
				}
				ui.Checkbox(start, "Start it when it is ready")
				ui.Collapsible("More", showMore, func() {
					ui.Column().Style(s.Gap(12), s.Padding(8, 0), wide).Children(func() {
						if !disc {
							moreSystem()
						}
						moreMachine()
						ui.Checkbox(ha, "Keep it running on another node when its own fails")
					})
				})
			})
		})
		ui.Text(func() string { _, problem := orders(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Make it").Disabled(func() bool { _, problem := orders(); return problem != "" }).OnClick(func() {
				all := ui.Untrack(func() []client.Order { all, _ := orders(); return all })
				opened.Set(nil)
				said := "“" + all[0].Name + "” is being made"
				if len(all) > 1 {
					said = fmt.Sprintf("%d guests are being made", len(all))
				}
				started := 0
				a.change(said, func(ctx context.Context, c *client.Client) error {
					ids, err := c.NextIDs(ctx, all[0].Cluster, len(all))
					if err != nil {
						return err
					}
					for i, o := range all {
						o.Number = ids[i]
						if _, err := c.Deploy(ctx, o); err != nil {
							if started > 0 {
								return fmt.Errorf("%d of %d guests are being made, and the others are not: %w", started, len(all), err)
							}
							return err
						}
						started++
					}
					return nil
				}, done)
			})
		})
	})
}
