package app

import (
	"cmp"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// numbered asks for some numbers next to each other.
func numbered(labels []string, texts []*ui.Signal[string]) {
	var fields []func()
	for i, label := range labels {
		fields = append(fields, entry(label, texts[i]))
	}
	beside(fields...)
}

// picking asks for one of some texts.
func picking(label string, chosen *ui.Signal[string], all func() []string) func() {
	return func() { ui.Field(label, func() { ui.Select(chosen, all).Style(s.Width(s.Fill)) }) }
}

// sizing asks for the size of machines. read is false for one that is not possible.
func sizing(v client.MachineSize) (ask func(), read func(getter) (client.MachineSize, bool)) {
	texts := []*ui.Signal[string]{ui.NewSignal(itoa(v.Cores)), ui.NewSignal(itoa(v.Memory)), ui.NewSignal(itoa(v.Disk))}
	return func() { numbered([]string{"Processors", "Memory in MB", "Disk in GB"}, texts) }, func(get getter) (v client.MachineSize, ok bool) {
		for i, to := range []*int{&v.Cores, &v.Memory, &v.Disk} {
			n, err := strconv.Atoi(strings.TrimSpace(get(texts[i])))
			if err != nil || n < 1 {
				return v, false
			}
			*to = n
		}
		return v, true
	}
}

// addressesFrom counts up from an address.
func addressesFrom(first string, n int) (out []string, ok bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil || !a.Is4() {
		return nil, false
	}
	for range n {
		if !a.IsValid() {
			return nil, false
		}
		out, a = append(out, a.String()), a.Next()
	}
	return out, true
}

// spread puts machines on nodes in turn, with one address after the other.
func spread(role string, addresses, nodes []string, from int) (out []client.MachinePlace) {
	for i, a := range addresses {
		out = append(out, client.MachinePlace{Role: role, Node: nodes[(from+i)%len(nodes)], Address: a})
	}
	return out
}

// building is the dialog that builds a cluster.
func (a *App) building(open *ui.Signal[bool], run *ui.Signal[string]) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Build a cluster").Style(s.Width(700), s.MaxWidth(700))
		ui.Text("Build a Kubernetes cluster").Style(title)
		ui.Text("ProxCenter makes virtual machines with Ubuntu and installs k3s on them.").Style(muted)
		found := load(a, 0, func(ctx context.Context, c *client.Client) (all []client.Connection, err error) {
			all, err = c.Connections(ctx)
			return slices.DeleteFunc(all, func(v client.Connection) bool { return v.Kind != "pve" }), err
		})
		type releases struct {
			all    []string
			stable string
		}
		known := just(a, 0, func(ctx context.Context, c *client.Client) (r releases, err error) {
			r.all, r.stable, err = c.KubeVersions(ctx)
			return r, err
		})
		on, name, version := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		servers, workers := ui.NewSignal("1"), ui.NewSignal("2")
		nodes := ui.NewSignalFunc([]string(nil), slices.Equal)
		disks, images, snippets, bridge, vlan := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		network, gateway, dns, address, vip := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		trust, keys, more := ui.NewSignal(false), ui.NewSignal(""), ui.NewSignal(false)
		volumes, services := ui.NewSignal(true), ui.NewSignal("")
		serverSize, readServer := sizing(client.MachineSize{Cores: 2, Memory: 4096, Disk: 20})
		workerSize, readWorker := sizing(client.MachineSize{Cores: 2, Memory: 4096, Disk: 40})
		ui.Watch(func() string {
			for _, v := range found.list.Get() {
				return v.ID
			}
			return ""
		}, func(id, _ string) {
			if on.Peek() == "" {
				on.Set(id)
			}
		})
		ui.Watch(func() string { return known.now().stable }, func(v, _ string) { version.Set(v) })

		layout := func(get getter) (l client.KubeLayout, problem string) {
			l = client.KubeLayout{Name: strings.TrimSpace(get(name)), Connection: get(on), Version: get(version), Storage: get(disks), Images: get(images), Snippets: get(snippets), Bridge: get(bridge),
				CIDR: strings.TrimSpace(get(network)), Gateway: strings.TrimSpace(get(gateway)), DNS: commas(get(dns)), Keys: strings.TrimSpace(get(keys))}
			if l.Snippets == nothing {
				l.Snippets, l.TrustFirst = "", trust.Get()
			}
			var ok bool
			if l.Servers, ok = readServer(get); !ok {
				return l, "The size of a machine must be whole numbers."
			}
			if l.Workers, ok = readWorker(get); !ok {
				return l, "The size of a machine must be whole numbers."
			}
			if text := strings.TrimSpace(get(vlan)); text != "" {
				n, err := strconv.Atoi(text)
				if err != nil || n < 1 || n > 4094 {
					return l, "A VLAN has a number from 1 to 4094."
				}
				l.VLAN = n
			}
			n, err := strconv.Atoi(strings.TrimSpace(get(workers)))
			on := nodes.Get()
			switch count, _ := strconv.Atoi(get(servers)); {
			case !hostName.MatchString(l.Name) || l.Name != strings.ToLower(l.Name):
				return l, "Give it a name with small letters, digits and hyphens."
			case err != nil || n < 0 || n > 50:
				return l, "There can be up to 50 workers."
			case len(on) == 0:
				return l, "Choose the nodes that it runs on."
			case l.Storage == "" || l.Images == "" || l.Bridge == "":
				return l, "Choose the storages and the network."
			case get(snippets) == nothing && !trust.Get():
				return l, "Allow the first key of each machine, or choose a storage for snippets."
			default:
				all, fits := addressesFrom(get(address), count+n)
				in, err := netip.ParsePrefix(l.CIDR)
				if err != nil {
					return l, "Write the network as 10.0.0.0/24."
				}
				if last, _ := netip.ParseAddr(cmp.Or(lastOf(all), "::")); !fits || !in.Contains(last) || !in.Contains(netip.MustParseAddr(all[0])) {
					return l, "Give the first address of the machines, in this network. The others follow it."
				}
				if gate, err := netip.ParseAddr(l.Gateway); err != nil || !in.Contains(gate) {
					return l, "Give the gateway of this network."
				}
				if count > 1 {
					if l.VIP = strings.TrimSpace(get(vip)); l.VIP == "" {
						return l, "Several servers need a shared address."
					}
				}
				if volumes.Get() {
					l.AddOns = append(l.AddOns, client.WantedAddOn{Brick: "csi", Options: map[string]any{"storages": []string{l.Storage}, "makeDefault": true, "defaultStorage": l.Storage}})
				}
				if text := strings.TrimSpace(get(services)); text != "" {
					l.AddOns = append(l.AddOns, client.WantedAddOn{Brick: "metallb", Options: map[string]any{"range": text, "cidr": l.CIDR, "gateway": l.Gateway}})
				}
				l.Machines = append(spread("server", all[:count], on, 0), spread("worker", all[count:], on, count)...)
			}
			return l, ""
		}

		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(560)).Children(func() {
			ui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(0, 14, 0, 0)).Children(func() {
				found.failed()
				known.failed()
				beside(func() { ui.Field("Name", func() { ui.TextInput(name).Placeholder("shop").Focus() }) },
					choice("Proxmox", on, func() (out []client.Named) {
						for _, v := range found.list.Get() {
							out = append(out, client.Named{ID: v.ID, Name: v.Name})
						}
						return out
					}),
					picking("Version of k3s", version, func() []string { return known.now().all }))
				ui.DynamicOn(on.Get, func(id string) {
					if id == "" {
						return
					}
					type offers struct {
						nodes []client.NodeOffer
						ssh   bool
					}
					l := just(a, 0, func(ctx context.Context, c *client.Client) (o offers, err error) {
						o.nodes, o.ssh, err = c.KubePlaces(ctx, id)
						return o, err
					})
					l.failed()
					up := func() (names []string) {
						for _, n := range l.now().nodes {
							if n.Online {
								names = append(names, n.Node)
							}
						}
						return names
					}
					// Only what every chosen node has can be chosen.
					common := func(of func(client.NodeOffer) []string) []string {
						var out []string
						first := true
						for _, n := range l.now().nodes {
							if !slices.Contains(nodes.Get(), n.Node) {
								continue
							}
							if first {
								out, first = slices.Clone(of(n)), false
							}
							out = slices.DeleteFunc(out, func(v string) bool { return !slices.Contains(of(n), v) })
						}
						return out
					}
					lists := []struct {
						to *ui.Signal[string]
						of func() []string
					}{
						{disks, func() []string { return common(func(n client.NodeOffer) []string { return n.Disks }) }},
						{images, func() []string { return common(func(n client.NodeOffer) []string { return n.Images }) }},
						{snippets, func() []string {
							return append(common(func(n client.NodeOffer) []string { return n.Snippets }), nothing)
						}},
						{bridge, func() []string { return common(func(n client.NodeOffer) []string { return n.Bridges }) }},
					}
					ui.Watch(func() string { return strings.Join(up(), "\n") }, func(now, _ string) { nodes.Set(strings.Fields(now)) })
					for _, v := range lists {
						ui.Watch(func() string { return strings.Join(v.of(), "\n") }, func(now, _ string) {
							if all := strings.Split(now, "\n"); !slices.Contains(all, v.to.Peek()) || v.to.Peek() == nothing {
								v.to.Set(all[0])
							}
						})
					}
					ui.Field("Nodes", func() { ui.MultiSelect(nodes, up).Placeholder("Choose some").Style(s.Width(s.Fill), s.MaxWidth(650)) }).Description("The machines are spread over them.")
					beside(picking("Storage of the disks", disks, lists[0].of), picking("Storage of the image", images, lists[1].of), picking("Storage for snippets", snippets, lists[2].of))
					ui.Show(func() bool { return len(l.now().nodes) > 0 && len(nodes.Get()) > 0 && len(lists[1].of()) == 0 }, func() {
						ui.Text("No storage of these nodes takes images to import. Allow “Import” in the content of one, in Proxmox.").Style(warning)
					})
					ui.Show(func() bool { return snippets.Get() == nothing }, func() {
						why := "No storage of these nodes takes snippets, so the machines make their own keys."
						if !ui.Untrack(l.now).ssh {
							why = "The server may not sign in on the nodes with SSH, so the machines make their own keys."
						}
						ui.Text(why + " Someone in the network could then pretend to be a machine the first time.").Style(warning)
						ui.Checkbox(trust, "Take the first key of each machine as it is")
					})
					beside(picking("Network", bridge, lists[3].of), entry("VLAN", vlan), func() {
						ui.Field("Network of the machines", func() { ui.TextInput(network).Placeholder("10.0.0.0/24") })
					})
				})
				beside(func() { ui.Field("Gateway", func() { ui.TextInput(gateway).Placeholder("10.0.0.1") }) },
					func() { ui.Field("Name servers", func() { ui.TextInput(dns).Placeholder("the gateway") }) },
					func() { ui.Field("First address", func() { ui.TextInput(address).Placeholder("10.0.0.11") }) })
				ui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Align(s.End)).Children(func() {
					ui.Column().Style(s.Width(150)).Children(picking("Servers", servers, func() []string { return []string{"1", "3", "5"} }))
					ui.Column().Style(s.Grow(1)).Children(serverSize)
				})
				ui.Show(func() bool { return servers.Get() != "1" }, func() {
					ui.Field("Shared address of the servers", func() { ui.TextInput(vip).Placeholder("10.0.0.10") }).Description("It moves to another server when one is down. Nothing else may have it.")
				})
				ui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Align(s.End)).Children(func() {
					ui.Column().Style(s.Width(150)).Children(entry("Workers", workers))
					ui.Column().Style(s.Grow(1)).Children(workerSize)
				})
				ui.Field("Addresses for Services", func() { ui.TextInput(services).Placeholder("10.0.0.50-10.0.0.60") }).Description("Installs MetalLB, which gives them out. Without it, Services get the addresses of the machines.")
				ui.Checkbox(volumes, "Keep the volumes of pods on the storage of the disks")
				ui.Checkbox(more, "Let people sign in to the machines too")
				ui.Show(more, func() {
					ui.Field("Public SSH keys", func() {
						ui.TextArea(keys).Placeholder("ssh-ed25519 AAAA… ada").Style(mono, s.Height(70), s.Width(s.Fill))
					}).Description("One on each line, for the user proxcenter.")
				})
			})
		})
		plain := (*ui.Signal[string]).Get
		ui.Text(func() string {
			l, problem := layout(plain)
			if problem != "" {
				return problem
			}
			return itoa(len(l.Machines)) + " machines, from " + l.Machines[0].Address + " to " + l.Machines[len(l.Machines)-1].Address + "."
		}).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Build it").Disabled(func() bool { _, problem := layout(plain); return problem != "" }).OnClick(func() {
				l, _ := ui.Untrack(func() pair[client.KubeLayout] { l, p := layout(plain); return pair[client.KubeLayout]{l, p} }).both()
				a.startsRun(run, func(ctx context.Context, c *client.Client) (string, error) {
					id, err := c.BuildKube(ctx, l)
					return id, err
				}, nil)
				ui.Watch(run.Get, func(id, _ string) {
					if id != "" {
						open.Set(false)
					}
				})
			})
		})
	})
}

// pair carries what a function returns through one that takes one value.
type pair[T any] struct {
	v    T
	text string
}

func (p pair[T]) both() (T, string) { return p.v, p.text }

func lastOf(all []string) string {
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

var machineStates = map[string]string{"planned": "Not made", "made": "Made", "started": "Started", "joined": "In the cluster"}

// machines shows the machines of a cluster that ProxCenter built, and adds and
// removes workers.
func (k *kubeView) machines() {
	l := just(k.a, objectsEvery, func(ctx context.Context, c *client.Client) (client.KubeMachines, error) {
		return c.KubeMachines(ctx, k.id)
	})
	k.follows(l.again)
	rows := ui.NewMemoFunc(func() []client.KubeMachine { return l.now().All }, nil)
	name := func(v client.KubeMachine) string { return v.Name }
	chosen, adding, sure := ui.NewSignal(""), ui.NewSignal(false), losses()
	current := ui.NewMemoFunc(func() *client.KubeMachine { return pick(rows.Get(), name, chosen.Get()) }, nil)
	fixed := func() bool { return !l.now().CanChange || l.now().Run != "" }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add workers").Disabled(fixed).OnClick(func() { adding.Set(true) })
		ui.Button("Remove the worker").Disabled(func() bool { v := current.Get(); return fixed() || v == nil || v.Role != "worker" }).OnClick(func() {
			if v := current.Peek(); v != nil {
				one := *v
				sure.Set(&loss{name: one.Name, what: "Remove the worker “" + one.Name + "”?", label: "Remove it",
					lost: "Its pods move to other nodes, and then its machine " + itoa(one.VMID) + " is destroyed with its disks. Volumes that are only on this machine are lost.",
					do: func() {
						k.starts(func(ctx context.Context, c *client.Client) (string, error) {
							return c.RemoveWorker(ctx, k.id, one.Name)
						})
					}})
			}
		})
		ui.Show(func() bool { return l.now().Run != "" }, func() {
			ui.Button("What works on them now").OnClick(func() { k.run.Set(ui.Untrack(l.now).Run) })
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.Show(func() bool { return len(l.list.Get()) > 0 && !l.now().Built }, func() {
		ui.Text("ProxCenter did not build this cluster, so it cannot add or remove machines. Its nodes are under Objects.").Style(muted, s.Padding(8, 12))
	})
	ui.Table(rows, name, []ui.TableColumn{{Title: "Machine", MinWidth: 160}, {Title: "Role", Width: 90}, {Title: "Address", Width: 130}, {Title: "Runs on", MinWidth: 110}, {Title: "Number", Width: 80, Align: s.End}, {Title: "State", Width: 130}}, func(v client.KubeMachine, col int) {
		ui.Text([...]string{v.Name, v.Role, v.Address, v.Node, itoa(v.VMID), named(machineStates, v.State)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Machines of the cluster").Style(s.Grow(1))

	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add workers").Style(s.Width(520))
		at := ui.Untrack(l.now)
		number, address, nodes := ui.NewSignal("1"), ui.NewSignal(""), ui.NewSignalFunc([]string(nil), slices.Equal)
		offers := just(k.a, 0, func(ctx context.Context, c *client.Client) ([]client.NodeOffer, error) {
			all, _, err := c.KubePlaces(ctx, at.Connection)
			return all, err
		})
		up := func() (names []string) {
			for _, n := range offers.now() {
				if n.Online {
					names = append(names, n.Node)
				}
			}
			return names
		}
		ui.Watch(func() string { return strings.Join(up(), "\n") }, func(now, _ string) { nodes.Set(strings.Fields(now)) })
		size, read := sizing(at.Size)
		plan := func(get getter) (v client.MachineSize, places []client.MachinePlace, problem string) {
			n, err := strconv.Atoi(strings.TrimSpace(get(number)))
			if err != nil || n < 1 || n > at.AtOnce {
				return v, nil, "Add from 1 to " + itoa(at.AtOnce) + " at a time."
			}
			v, ok := read(get)
			if !ok {
				return v, nil, "The size of a machine must be whole numbers."
			}
			all, ok := addressesFrom(get(address), n)
			if !ok {
				return v, nil, "Give the first address of the new machines, in " + at.CIDR + ". The others follow it."
			}
			if len(nodes.Get()) == 0 {
				return v, nil, "Choose where they run."
			}
			return v, spread("", all, nodes.Get(), 0), ""
		}
		ui.Text("Add workers").Style(title)
		offers.failed()
		beside(entry("How many", number), func() {
			ui.Field("First address", func() { ui.TextInput(address).Focus() })
		})
		if at.Range != "" {
			ui.Text("MetalLB gives " + at.Range + " to Services. Take other addresses.").Style(muted)
		}
		ui.Field("Nodes", func() { ui.MultiSelect(nodes, up).Placeholder("Choose some").Style(s.Width(s.Fill), s.MaxWidth(480)) }).Description("They are spread over them.")
		size()
		plain := (*ui.Signal[string]).Get
		ui.Text(func() string { _, _, problem := plan(plain); return cmp.Or(problem, " ") }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add them").Disabled(func() bool { _, _, problem := plan(plain); return problem != "" }).OnClick(func() {
				size, places, _ := plan((*ui.Signal[string]).Peek)
				adding.Set(false)
				k.starts(func(ctx context.Context, c *client.Client) (string, error) {
					return c.AddWorkers(ctx, k.id, size, places)
				})
			})
		})
	})
}

// version shows what the nodes run, and upgrades them.
func (k *kubeView) version() {
	l := just(k.a, time.Minute, func(ctx context.Context, c *client.Client) (client.KubeUpgrade, error) {
		return c.KubeUpgrade(ctx, k.id)
	})
	k.follows(l.again)
	to, q := ui.NewSignal(""), questions()
	ui.Watch(func() string { return strings.Join(l.now().Versions, "\n") }, func(now, _ string) {
		all := strings.Fields(now)
		stable := ui.Untrack(l.now).Stable
		if slices.Contains(all, stable) {
			to.Set(stable)
			return
		}
		to.Set(first(all))
	})
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			v := l.now()
			switch {
			case len(l.list.Get()) == 0:
				return ""
			case !v.Built:
				return "ProxCenter did not build this cluster, so it cannot upgrade it."
			case v.Problem != "":
				return v.Problem
			case len(v.Versions) == 0:
				return "The cluster has " + v.Current + ", and there is nothing newer."
			}
			return "The cluster has " + v.Current + "."
		}).Style(push)
		ui.Show(func() bool { return len(l.now().Versions) > 0 && l.now().CanUpgrade }, func() {
			ui.Select(to, func() []string { return l.now().Versions }).Label("New version").Style(s.Width(170))
			ui.PrimaryButton("Upgrade").Disabled(func() bool { return to.Get() == "" || l.now().Run != "" }).OnClick(func() {
				version := to.Peek()
				q.ask("Upgrade to "+version+"?", "A copy of the database is made first. Then one node after the other is emptied, gets the new version and must be ready again. The first that fails stops it, and the others stay as they are. An older version cannot come back without a restore.", func() {
					k.starts(func(ctx context.Context, c *client.Client) (string, error) { return c.UpgradeKube(ctx, k.id, version) })
				})
			})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	type node struct{ name, role, version, state string }
	rows := ui.NewMemoFunc(func() (out []node) {
		for _, n := range l.now().Nodes {
			state := map[bool]string{true: "Ready", false: "Not ready"}[n.Ready]
			if n.Kept {
				state += ", takes no new pods"
			}
			out = append(out, node{n.Name, n.Role, cmp.Or(n.Version, "–"), state})
		}
		return out
	}, nil)
	ui.Table(rows, func(n node) string { return n.name }, []ui.TableColumn{{Title: "Node", MinWidth: 180}, {Title: "Role", Width: 100}, {Title: "Version", Width: 150}, {Title: "State", MinWidth: 180}}, func(n node, col int) {
		ui.Text([...]string{n.name, n.role, n.version, n.state}[col]).Style(single)
	}).RowLabel(func(n node) string { return n.name }).Label("Versions").Style(s.Grow(1))
}

// addOn is one that ProxCenter installs.
type addOn struct{ id, name, what, loses string }

var addOns = []addOn{
	{"csi", "Proxmox storage", "Volumes of pods become disks on a storage of Proxmox, which move with the pod.", "Pods get no new volumes from Proxmox after that. The user that ProxCenter made for the driver in Proxmox goes too."},
	{"metallb", "MetalLB", "Services of the type LoadBalancer get an address of your network.", "Services lose the addresses that it gave them, and cannot be reached there any more."},
	{"kyverno", "Kyverno", "Checks the rules under Safety before something is changed in the cluster.", "The rules under Safety are not checked any more, and their settings go."},
}

func (k *kubeView) addOns() {
	l := just(k.a, objectsEvery, func(ctx context.Context, c *client.Client) (client.AddOns, error) { return c.AddOns(ctx, k.id) })
	k.follows(l.again)
	editing, sure := ui.NewSignal(""), losses()
	ui.Row().Style(bar).Children(func() {
		ui.Text("What ProxCenter can install in this cluster and looks after. Velero is under Copies.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.Show(func() bool { return len(l.list.Get()) > 0 && l.now().Found == nil }, func() { ui.Text("The cluster does not answer.").Style(warning, s.Padding(0, 12)) })
	ui.DynamicOn(func() bool { return len(l.list.Get()) > 0 }, func(there bool) {
		if !there {
			return
		}
		ui.Row().Style(cards, s.Align(s.Start)).Children(func() {
			for _, o := range addOns {
				brick := func() *client.AddOn {
					return pick(l.now().Bricks, func(b client.AddOn) string { return b.Brick }, o.id)
				}
				foreign := func() bool {
					f := l.now().Found
					return f != nil && map[string]string{"csi": f.CSI, "metallb": f.MetalLB, "kyverno": f.Kyverno}[o.id] == "foreign"
				}
				busy := func() bool { b := brick(); return b != nil && (b.Status == "installing" || b.Status == "uninstalling") }
				ui.Column().Style(tile, s.Width(290), s.Align(s.Stretch)).Children(func() {
					ui.Text(o.name).Style(title)
					ui.Text(func() string {
						b := brick()
						switch {
						case foreign():
							return "Installed by someone else"
						case b == nil:
							return "Not installed. ProxCenter has " + l.now().Versions[o.id] + "."
						case b.Status == "installing":
							return "Being installed"
						case b.Status == "uninstalling":
							return "Being removed"
						case b.Status == "failed":
							return "Failed. " + b.Problem
						case b.Version != "" && b.Version != l.now().Versions[o.id]:
							return "Installed, " + b.Version + ". " + l.now().Versions[o.id] + " is there."
						}
						return "Installed, " + b.Version
					}).Style(muted)
					ui.Text(o.what)
					ui.Row().Style(s.Gap(8), s.Padding(8, 0, 0)).Children(func() {
						ui.Button(func() string {
							if brick() == nil {
								return "Install"
							}
							return "Change"
						}).Label(func() string {
							if brick() == nil {
								return "Install " + o.name
							}
							return "Change " + o.name
						}).Disabled(func() bool { return foreign() || busy() || l.now().Found == nil }).OnClick(func() { editing.Set(o.id) })
						ui.Show(func() bool { return brick() != nil }, func() {
							ui.Button("Remove").Label("Remove " + o.name).Disabled(busy).OnClick(func() {
								sure.Set(&loss{name: o.name, what: "Remove " + o.name + "?", lost: o.loses, label: "Remove it", do: func() {
									k.starts(func(ctx context.Context, c *client.Client) (string, error) { return c.RemoveAddOn(ctx, k.id, o.id) })
								}})
							})
						})
					})
				})
			}
		})
	})
	ui.DialogFor(editing, func(id string, panel ui.Element) {
		panel.Label("Add-on").Style(s.Width(520))
		o := *pick(addOns, func(o addOn) string { return o.id }, id)
		at := ui.Untrack(l.now)
		var options json.RawMessage
		if b := pick(at.Bricks, func(b client.AddOn) string { return b.Brick }, id); b != nil {
			options = b.Options
		}
		ui.Text(o.name).Style(title)
		ui.Text(o.what)
		read := map[string]func(json.RawMessage, client.AddOns) func(getter) (any, string){"csi": k.askCSI, "metallb": askMetalLB, "kyverno": askKyverno}[id](options, at)
		guests := ui.NewSignal[*[]client.BehindNode](nil)
		plain := (*ui.Signal[string]).Get
		start := func(confirmed []int) {
			value, _ := ui.Untrack(func() pair[any] { v, p := read(plain); return pair[any]{v, p} }).both()
			k.a.startsRun(k.run, func(ctx context.Context, c *client.Client) (string, error) {
				return c.InstallAddOn(ctx, k.id, id, value, confirmed)
			}, func(err error) bool {
				if all := client.ToConfirm(err); len(all) > 0 {
					guests.Set(&all)
					return true
				}
				return false
			})
		}
		ui.Watch(k.run.Get, func(run, _ string) {
			if run != "" {
				editing.Set("")
			}
		})
		ui.DynamicOn(guests.Get, func(all *[]client.BehindNode) {
			if all == nil {
				return
			}
			ui.Text("Only the names of the nodes say which machines they are, and whoever writes to the cluster can choose those. Is this right?").Style(warning)
			for _, g := range *all {
				ui.Text(g.Node + " is the machine " + itoa(g.VMID) + " on " + g.Host)
			}
		})
		ui.Text(func() string { _, problem := read(plain); return cmp.Or(problem, " ") }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set("") })
			ui.PrimaryButton(func() string {
				if guests.Get() != nil {
					return "These are its machines"
				}
				return "Install it"
			}).Disabled(func() bool { _, problem := read(plain); return problem != "" }).OnClick(func() {
				var numbers []int
				if all := guests.Peek(); all != nil {
					for _, g := range *all {
						numbers = append(numbers, g.VMID)
					}
				}
				start(numbers)
			})
		})
	})
}

// askCSI asks for the storages of the driver.
func (k *kubeView) askCSI(options json.RawMessage, at client.AddOns) func(getter) (any, string) {
	var now struct{ Storages []string }
	_ = json.Unmarshal(options, &now)
	all := just(k.a, 0, func(ctx context.Context, c *client.Client) (names []string, err error) {
		nodes, _, err := c.KubePlaces(ctx, at.Eligibility.Connection)
		for _, n := range nodes {
			for _, d := range n.Disks {
				if !slices.Contains(names, d) {
					names = append(names, d)
				}
			}
		}
		return names, err
	})
	if len(at.Eligibility.Unlinked) > 0 {
		ui.Text("It is not known on which machines these nodes run: " + strings.Join(at.Eligibility.Unlinked, ", ") + ".").Style(warning)
	}
	chosen, usual := ui.NewSignalFunc(now.Storages, slices.Equal), ui.NewSignal(len(options) == 0)
	all.failed()
	ui.Field("Storages for volumes", func() {
		ui.MultiSelect(chosen, all.now).Placeholder("Choose some").Style(s.Width(s.Fill), s.MaxWidth(480))
	}).Description("Each becomes a storage class of the cluster.")
	ui.Checkbox(usual, "Use the first for volumes that name no class")
	ui.Text("ProxCenter makes a user for the driver in Proxmox. It may only use these storages and the disks of the machines of this cluster.").Style(muted)
	return func(getter) (any, string) {
		list := chosen.Get()
		if len(list) == 0 {
			return nil, "Choose a storage."
		}
		v := map[string]any{"storages": list, "makeDefault": usual.Get()}
		if usual.Get() {
			v["defaultStorage"] = list[0]
		}
		return v, ""
	}
}

func askMetalLB(options json.RawMessage, at client.AddOns) func(getter) (any, string) {
	var now struct{ Range, CIDR, Gateway string }
	_ = json.Unmarshal(options, &now)
	addresses, network, gateway := ui.NewSignal(now.Range), ui.NewSignal(cmp.Or(now.CIDR, at.Subnet)), ui.NewSignal(now.Gateway)
	ui.Field("Addresses to give", func() { ui.TextInput(addresses).Placeholder("10.0.0.50-10.0.0.60").Focus() }).Description("Nothing else may use them, and no DHCP server may give them.")
	beside(entry("Network", network), entry("Gateway", gateway))
	return func(get getter) (any, string) {
		if !strings.Contains(get(addresses), "-") || !strings.Contains(get(network), "/") {
			return nil, "Give the first and the last address, and the network they are in."
		}
		return map[string]string{"range": strings.TrimSpace(get(addresses)), "cidr": strings.TrimSpace(get(network)), "gateway": strings.TrimSpace(get(gateway))}, ""
	}
}

func askKyverno(options json.RawMessage, _ client.AddOns) func(getter) (any, string) {
	now := struct {
		Replicas int
		Mirror   string
		Excluded []string
	}{Replicas: 1}
	_ = json.Unmarshal(options, &now)
	replicas, mirror, excluded := ui.NewSignal(itoa(now.Replicas)), ui.NewSignal(now.Mirror), ui.NewSignal(strings.Join(now.Excluded, ", "))
	ui.Field("It runs", func() {
		ui.SelectNamed(replicas, []string{"1", "3"}, func(n string) string {
			return map[string]string{"1": "Once", "3": "Three times, so that it may refuse what it cannot check"}[n]
		}).Style(s.Width(s.Fill))
	})
	ui.Field("Namespaces it leaves alone", func() { ui.TextInput(excluded).Placeholder("shop, tools") }).Description("Those of the system are always left alone.")
	ui.Field("Registry that mirrors its images", func() { ui.TextInput(mirror).Placeholder("the usual ones") })
	return func(get getter) (any, string) {
		n, _ := strconv.Atoi(get(replicas))
		return map[string]any{"replicas": n, "mirror": strings.TrimSpace(get(mirror)), "excluded": append([]string{}, commas(get(excluded))...)}, ""
	}
}
