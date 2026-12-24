package app

import (
	"cmp"
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// images lists the images a guest can be made from, and what was made.
func (a *App) images() {
	making := ui.NewSignal[*client.Image](nil)
	tab := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() { ui.Text("Images").Style(title) })
	ui.Tabs(tab, "Images", "Made from them").Style(s.Padding(0, 12))
	ui.TabPanels(tab, func() {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Image, error) { return c.Images(ctx) })
		search, chosen := ui.NewSignal(""), ui.NewSignal("")
		id := func(v client.Image) string { return v.ID }
		shown := ui.NewMemoFunc(func() (out []client.Image) {
			text := strings.ToLower(strings.TrimSpace(search.Get()))
			for _, v := range l.list.Get() {
				if strings.Contains(strings.ToLower(v.Name+" "+v.Vendor+" "+v.Version), text) {
					out = append(out, v)
				}
			}
			return out
		}, nil)
		current := ui.NewMemoFunc(func() *client.Image { return pick(shown.Get(), id, chosen.Get()) }, nil)
		open := func(v client.Image) { making.Set(&v) }
		ui.Row().Style(bar).Children(func() {
			ui.Button("Make a guest").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
				if v := current.Peek(); v != nil {
					open(*v)
				}
			})
			ui.Box().Style(push)
			ui.TextInput(search).Placeholder("Search").Label("Search images").Style(s.Width(220))
		})
		l.shows("No images.")
		ui.Table(shown, id, []ui.TableColumn{{Title: "Image", MinWidth: 220}, {Title: "Version", Width: 120}, {Title: "Needs", MinWidth: 200}, {Title: "Source", Width: 120}}, func(v client.Image, col int) {
			source := "catalogue"
			if v.Own {
				source = "your own"
			}
			ui.Text([...]string{v.Name, v.Version, itoa(v.Cores) + " processors, " + size(float64(v.Memory)*(1<<20)), source}[col]).Style(single)
		}).Select(chosen).OnActivate(open).RowLabel(func(v client.Image) string { return v.Name }).Label("Images").Style(s.Grow(1))
	}, func() {
		l := load(a, 5*time.Second, func(ctx context.Context, c *client.Client) ([]client.Deployment, error) { return c.Deployments(ctx) })
		ui.Row().Style(bar).Children(func() { ui.Button("Refresh").OnClick(l.again) })
		l.shows("No guest was made from an image yet.")
		ui.Table(l.list, func(v client.Deployment) string { return v.ID }, []ui.TableColumn{{Title: "Guest", MinWidth: 140}, {Title: "Node", Width: 100}, {Title: "Image", MinWidth: 130}, {Title: "Started", Width: 140}, {Title: "State", Width: 100}, {Title: "What it says", MinWidth: 220}}, func(v client.Deployment, col int) {
			text := ui.Text([...]string{cmp.Or(v.Name, itoa(v.Number)), v.Node, v.Image, when(v.Started.Unix()), v.Status, cmp.Or(v.Error, v.Step)}[col]).Style(single)
			if col == 5 && v.Error != "" {
				text.Style(warning)
			}
		}).RowLabel(func(v client.Deployment) string { return cmp.Or(v.Name, itoa(v.Number)) }).Label("Made from images").Style(s.Grow(1))
	}).Style(s.Grow(1), s.Align(s.Stretch))
	a.deploying(making, func() { tab.Set(1) })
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

// deploying is the dialog that makes a guest from an image.
func (a *App) deploying(opened *ui.Signal[*client.Image], done func()) {
	ui.DialogFor(opened, func(v *client.Image, panel ui.Element) {
		panel.Label("Make a guest").Style(s.Width(540), s.MaxWidth(540))
		places, labels := a.nodesUp()
		ui.Text("Make a guest from “" + v.Name + "”").Style(title)
		if len(labels) == 0 {
			ui.Text("No node is up.").Style(warning)
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(nil) }) })
			return
		}
		name, on := ui.NewSignal(""), ui.NewSignal(labels[0])
		cores, memory, disk := ui.NewSignal(itoa(max(v.Cores, 1))), ui.NewSignal(itoa(max(v.Memory, 512))), ui.NewSignal(cmp.Or(strings.TrimSuffix(v.Disk, "G"), "20"))
		storage, bridge, vlan := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		user, secret, keys, address, gateway := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		start := ui.NewSignal(true)
		order := func() (o client.Order, problem string) {
			at := places[on.Get()]
			o = client.Order{Cluster: at[0], Node: at[1], Image: *v, Name: strings.TrimSpace(name.Get()), Storage: storage.Get(), Bridge: bridge.Get(), Start: start.Get(),
				User: strings.TrimSpace(user.Get()), Password: secret.Get(), Keys: keys.Get(), Address: strings.TrimSpace(address.Get()), Gateway: strings.TrimSpace(gateway.Get())}
			for _, n := range []struct {
				text  string
				to    *int
				least int
			}{{cores.Get(), &o.Cores, 1}, {memory.Get(), &o.Memory, 128}, {disk.Get(), &o.Disk, 1}, {cmp.Or(strings.TrimSpace(vlan.Get()), "0"), &o.VLAN, 0}} {
				got, err := strconv.Atoi(strings.TrimSpace(n.text))
				if err != nil || got < n.least {
					return o, "Processors, memory, disk and VLAN must be whole numbers."
				}
				*n.to = got
			}
			switch {
			case !hostName.MatchString(o.Name):
				return o, "The name can have letters, numbers and dashes."
			case o.Storage == "" || o.Bridge == "":
				return o, "Choose a storage and a network."
			case o.Password == "" && strings.TrimSpace(o.Keys) == "":
				return o, "Give a password or an SSH key, or nobody can sign in."
			}
			if o.Address != "" {
				if _, err := netip.ParsePrefix(o.Address); err != nil {
					return o, "Write the address with its network, such as 10.0.0.5/24."
				}
			}
			if o.Gateway != "" {
				if _, err := netip.ParseAddr(o.Gateway); err != nil || o.Address == "" {
					return o, "The gateway must be an address, and needs an address for the guest."
				}
			}
			return o, ""
		}
		input := func(label string, text *ui.Signal[string]) func() {
			return func() { ui.Field(label, func() { ui.TextInput(text) }) }
		}
		beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
			ui.Field("Node", func() { ui.Select(on, labels).Style(s.Width(s.Fill)) })
		})
		beside(input("Processors", cores), input("Memory in MB", memory), input("Disk in GB", disk))
		ui.DynamicOn(func() [2]string { return places[on.Get()] }, func(at [2]string) {
			l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Offer, error) {
				o, err := c.Offers(ctx, at[0], at[1], "qemu")
				return []client.Offer{o}, err
			})
			storage.Set("")
			bridge.Set("")
			offer := func() (o client.Offer) {
				for _, v := range l.list.Get() {
					o = v
				}
				return o
			}
			ui.Watch(func() [2]string { o := offer(); return [2]string{first(o.Disks), first(o.Bridges)} }, func(got, _ [2]string) {
				storage.Set(got[0])
				bridge.Set(got[1])
			})
			l.shows("")
			beside(func() {
				ui.Field("Storage of the disk", func() { ui.Select(storage, func() []string { return offer().Disks }).Style(s.Width(s.Fill)) })
			}, func() {
				ui.Field("Network", func() { ui.Select(bridge, func() []string { return offer().Bridges }).Style(s.Width(s.Fill)) })
			}, func() { ui.Field("VLAN", func() { ui.TextInput(vlan).Placeholder("none") }) })
		})
		beside(func() { ui.Field("User", func() { ui.TextInput(user).Placeholder("the usual one") }) }, func() { ui.Field("Password", func() { ui.TextInput(secret).Password(true) }) })
		ui.Field("SSH keys", func() { ui.TextArea(keys).Placeholder("One on each line").Style(s.Height(56)) })
		beside(func() { ui.Field("Address", func() { ui.TextInput(address).Placeholder("by DHCP") }) }, input("Gateway", gateway))
		ui.Checkbox(start, "Start it when it is ready")
		ui.Text(func() string { _, problem := order(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Make it").Disabled(func() bool { _, problem := order(); return problem != "" }).OnClick(func() {
				o := ui.Untrack(func() client.Order { o, _ := order(); return o })
				opened.Set(nil)
				a.change("“"+o.Name+"” is being made", func(ctx context.Context, c *client.Client) error {
					_, err := c.Deploy(ctx, o)
					return err
				}, done)
			})
		})
	})
}
