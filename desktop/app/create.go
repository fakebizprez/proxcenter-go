package app

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// hostName is what Proxmox takes as the name of a guest.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// nothing is the choice of no disc and no network.
const nothing = "None"

// creating is the dialog that makes a guest.
func (a *App) creating(open *ui.Signal[bool]) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("New guest").Style(s.Width(520), s.MaxWidth(520))
		// The nodes that are up, by "node (cluster)".
		places, labels := map[string][2]string{}, []string{}
		if inv := a.inventory.Peek(); inv != nil {
			for _, c := range inv.Clusters {
				for _, n := range c.Nodes {
					if n.Status == "online" {
						label := n.Name + " (" + c.Name + ")"
						for places[label] != [2]string{} { // two clusters of one name
							label += " "
						}
						places[label] = [2]string{c.ID, n.Name}
						labels = append(labels, label)
					}
				}
			}
		}
		ui.Text("New guest").Style(title)
		if len(labels) == 0 {
			ui.Text("No node is up.").Style(warning)
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { open.Set(false) }) })
			return
		}
		kind, on, name := ui.NewSignal(0), ui.NewSignal(labels[0]), ui.NewSignal("")
		cores, memory, disk := ui.NewSignal("2"), ui.NewSignal("2048"), ui.NewSignal("32")
		windows, start := ui.NewSignal(false), ui.NewSignal(false)
		storage, source, bridge, secret := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
		kindNow := func() string { return []string{"qemu", "lxc"}[kind.Get()] }

		plan := func() (p client.Plan, problem string) {
			at := places[on.Get()]
			p = client.Plan{Cluster: at[0], Node: at[1], Kind: kindNow(), Name: strings.TrimSpace(name.Get()), Storage: storage.Get(), Source: source.Get(), Bridge: bridge.Get(), Start: start.Get()}
			for _, n := range []struct {
				text  string
				to    *int
				least int
			}{{cores.Get(), &p.Cores, 1}, {memory.Get(), &p.Memory, 16}, {disk.Get(), &p.Disk, 1}} {
				v, err := strconv.Atoi(strings.TrimSpace(n.text))
				if err != nil || v < n.least {
					return p, "Processors, memory and disk must be whole numbers."
				}
				*n.to = v
			}
			for _, choice := range []*string{&p.Source, &p.Bridge} {
				if *choice == nothing {
					*choice = ""
				}
			}
			switch {
			case !hostName.MatchString(p.Name):
				return p, "The name can have letters, numbers and dashes."
			case p.Storage == "":
				return p, "Choose where its disk goes."
			}
			if p.Kind == "lxc" {
				p.Password = secret.Get()
				switch {
				case p.Source == "":
					return p, "Choose a template. New ones are downloaded in the web interface, under the storage."
				case len(p.Password) < 5:
					return p, "The password of root needs at least 5 characters."
				}
				return p, ""
			}
			p.Windows = windows.Get()
			return p, ""
		}

		ui.Segmented(kind, "Virtual machine", "Container")
		beside(
			func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) },
			func() { ui.Field("Node", func() { ui.Select(on, labels).Style(s.Width(s.Fill)) }) },
		)
		ui.Row().Style(s.Gap(12)).Children(func() {
			for _, n := range []struct {
				label string
				text  *ui.Signal[string]
			}{{"Processors", cores}, {"Memory in MB", memory}, {"Disk in GB", disk}} {
				ui.Column().Style(s.Grow(1)).Children(func() { ui.Field(n.label, func() { ui.TextInput(n.text) }) })
			}
		})
		ui.DynamicOn(func() [3]string { at := places[on.Get()]; return [3]string{at[0], at[1], kindNow()} }, func(at [3]string) {
			l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Offer, error) {
				o, err := c.Offers(ctx, at[0], at[1], at[2])
				return []client.Offer{o}, err
			})
			storage.Set("")
			source.Set(nothing)
			bridge.Set(nothing)
			offer := func() (o client.Offer) {
				for _, v := range l.list.Get() {
					o = v
				}
				return o
			}
			ui.Watch(func() string { o := offer(); return cmp.Or(first(o.Disks), "") + "\n" + first(o.Bridges) }, func(got, _ string) {
				d, b, _ := strings.Cut(got, "\n")
				storage.Set(d)
				bridge.Set(cmp.Or(b, nothing))
			})
			l.shows("")
			beside(func() {
				ui.Field("Storage of the disk", func() {
					ui.Select(storage, func() []string { return offer().Disks }).Style(s.Width(s.Fill))
				})
			}, func() {
				ui.Field("Network", func() {
					ui.Select(bridge, func() []string { return slices.Concat([]string{nothing}, offer().Bridges) }).Style(s.Width(s.Fill))
				})
			})
			what := "Install from"
			if at[2] == "lxc" {
				what = "Template"
			}
			ui.Field(what, func() {
				ui.Select(source, func() []string { return slices.Concat([]string{nothing}, offer().Sources) }).Style(s.Width(s.Fill))
			})
			ui.Show(func() bool { return len(offer().Missing) > 0 }, func() {
				ui.Text(func() string { return "Not everything could be read: " + strings.Join(offer().Missing, ", ") }).Style(warning)
			})
			if at[2] == "lxc" {
				ui.Field("Password of root", func() { ui.TextInput(secret).Password(true) })
			} else {
				ui.Checkbox(windows, "It gets Windows")
			}
		})
		ui.Checkbox(start, "Start it when it is ready")
		ui.Text(func() string { _, problem := plan(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Create").Disabled(func() bool { _, problem := plan(); return problem != "" }).OnClick(func() {
				p := ui.Untrack(func() client.Plan { p, _ := plan(); return p })
				open.Set(false)
				a.change("“"+p.Name+"” is being made", func(ctx context.Context, c *client.Client) error {
					_, err := c.Create(ctx, p)
					return err
				}, func() { a.refresh(true) })
			})
		})
	})
}

// beside puts two fields next to each other.
func beside(fields ...func()) {
	ui.Row().Style(s.Gap(12), s.Width(s.Fill), s.Align(s.Start)).Children(func() {
		for _, f := range fields {
			ui.Column().Style(s.Grow(1), s.Basis(0)).Children(f)
		}
	})
}

func first(all []string) string {
	if len(all) == 0 {
		return ""
	}
	return all[0]
}

// copying is the dialog that copies a guest.
func (a *App) copying(r Row, open *ui.Signal[bool], ref func() client.Ref) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Copy the guest").Style(s.Width(380))
		name, full := ui.NewSignal(r.Name+"-copy"), ui.NewSignal(true)
		valid := func() bool { return hostName.MatchString(strings.TrimSpace(name.Get())) }
		ui.Text("Copy “" + r.Name + "”").Style(title)
		ui.Field("Name of the copy", func() { ui.TextInput(name).Focus() }).Description("Letters, numbers and dashes.")
		if r.Template {
			ui.Checkbox(full, "Copy the disks too")
			ui.Text("Without that, the copy is made at once but needs the template as long as it exists.").Style(muted)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Copy it").Disabled(func() bool { return !valid() }).OnClick(func() {
				name, full := strings.TrimSpace(name.Peek()), full.Peek()
				open.Set(false)
				a.change("“"+name+"” is being made", func(ctx context.Context, c *client.Client) error {
					_, err := c.Clone(ctx, ref(), name, full)
					return err
				}, func() { a.refresh(true) })
			})
		})
	})
}
