package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

const mayMigrate = "vm.migrate"

var powers = map[string]string{"running": "Runs", "stopped": "Off", "suspended": "Suspended"}

// foreign is the page with the machines of other platforms.
func (a *App) foreign() {
	a.guarded("Other machines", false, []string{mayMigrate}, func(h client.Held) {
		sources := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Connection, error) {
			all, err := c.Connections(ctx)
			slices.SortFunc(all, func(a, b client.Connection) int { return strings.Compare(a.Name, b.Name) })
			return slices.DeleteFunc(all, func(v client.Connection) bool { return !v.Source() }), err
		})
		from := ui.NewSignal("")
		ui.Watch(func() string {
			for _, v := range sources.list.Get() {
				return v.ID
			}
			return ""
		}, func(id, _ string) { from.Set(id) })
		ui.Show(func() bool { return len(sources.list.Get()) == 0 }, func() {
			ui.Row().Style(bar).Children(func() { ui.Text("Other machines").Style(title) })
			sources.shows("No other platform is connected. Add VMware, Hyper-V, Nutanix or XCP-ng to bring its machines to Proxmox.")
			ui.Row().Style(bar).Children(func() { ui.Button("Open the connections").OnClick(func() { a.page.Set("connections") }) })
		})
		// What shows of the machines of the source: the list, one of them, or a
		// form to bring some over.
		step := ui.NewSignal("")
		var some []client.Foreign
		to := func(name string) func(...client.Foreign) {
			return func(all ...client.Foreign) {
				some = all
				step.Set(name)
			}
		}
		back := func() { step.Set("") }
		ui.DynamicOn(from.Get, func(id string) {
			v := pick(sources.list.Peek(), func(v client.Connection) string { return v.ID }, id)
			if v == nil {
				return
			}
			ui.DynamicOn(step.Get, func(name string) {
				switch name {
				case "details":
					a.foreignMachine(*v, some[0], back, to("one"))
				case "one":
					a.bringing(h, *v, some[0], back)
				case "many":
					a.bringingMany(h, *v, some, back)
				default:
					a.foreignList(*v, sources.list.Peek(), from, to("details"), to("one"), to("many"))
				}
			})
		})
	})
}

func detailOf(m client.Foreign) client.ForeignDetail {
	return client.ForeignDetail{Foreign: m, System: m.System, CPUs: m.CPUs, Memory: m.Memory}
}

func (a *App) foreignList(v client.Connection, all []client.Connection, from *ui.Signal[string], details, one, many func(...client.Foreign)) {
	state := just(a, 0, func(ctx context.Context, c *client.Client) (client.SourceState, error) { return c.SourceState(ctx, v) })
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Foreign, error) { return c.Foreign(ctx, v) })
	moves := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.Migration, error) {
		return c.Migrations(ctx, v.ID, "")
	})
	search, chosen := ui.NewSignal(""), ui.NewSet[string]()
	id := func(m client.Foreign) string { return m.ID }
	shown := ui.NewMemoFunc(func() []client.Foreign {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(m client.Foreign) bool { return !has(search.Get(), m.Name, m.System, m.Host, m.Cluster) })
	}, nil)
	picked := func() []client.Foreign {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(m client.Foreign) bool { return !chosen.Has(m.ID) })
	}
	last := func(m client.Foreign) *client.Migration { // the server gives the newest first
		return pick(moves.list.Get(), func(j client.Migration) string { return j.Machine }, m.ID)
	}
	open := func(m client.Foreign) bool { j := last(m); return j != nil && !j.Over() }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Other machines").Style(title)
		ui.Text("You can choose several at once.").Style(muted, push, single)
		ui.SelectNamed(from, func() (ids []string) {
			for _, v := range all {
				ids = append(ids, v.ID)
			}
			return ids
		}, func(id string) string {
			if v := pick(all, func(v client.Connection) string { return v.ID }, id); v != nil {
				return v.Name
			}
			return id
		}).Label("From")
		ui.SearchField(search).Label("Search these").Style(s.Width(200))
		ui.Button("Refresh").OnClick(func() {
			state.again()
			l.again()
			moves.again()
		})
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Details").Disabled(func() bool { return len(picked()) != 1 }).OnClick(func() { details(ui.Untrack(picked)...) })
		ui.PrimaryButton(func() string {
			if n := len(picked()); n > 1 {
				return "Bring " + itoa(n) + " over"
			}
			return "Bring it over"
		}).Label("Bring over").Disabled(func() bool { p := picked(); return len(p) == 0 || slices.ContainsFunc(p, open) }).OnClick(func() {
			if p := ui.Untrack(picked); len(p) == 1 {
				one(p...)
			} else {
				many(p...)
			}
		})
		ui.Text(func() string {
			if state.first.Get() || state.problem.Get() != "" {
				return platform(v)
			}
			text, more, _ := answered(state.now())
			return strings.TrimSpace(text + " " + more)
		}).Style(muted, push)
	})
	l.shows("This platform has no machines.")
	ui.Table(shown, id, []ui.TableColumn{{Title: "Machine", MinWidth: 115}, {Title: "State", Width: 90}, {Title: "CPUs", Width: 55, Align: s.End}, {Title: "Memory", Width: 75, Align: s.End}, {Title: "Disks", Width: 75, Align: s.End}, {Title: "System", MinWidth: 130}, {Title: "In the way", MinWidth: 190}, {Title: "Migration", Width: 145}}, func(m client.Foreign, col int) {
		if col == 7 {
			ui.Text(func() string {
				if j := last(m); j != nil {
					return progressOf(*j)
				}
				return ""
			}).Style(single)
			return
		}
		inTheWay := standing(v, detailOf(m), "", true)
		text := ""
		for _, h := range inTheWay {
			text += h.text + " "
		}
		cell := ui.Text([...]string{m.Name, named(powers, m.Status), amount(m.CPUs), size(m.Memory * (1 << 20)), orDash(m.Used), m.System, text}[col]).Style(single)
		if col == 6 {
			cell.Tooltip(text)
			if worst(inTheWay) == stop {
				cell.Style(warning)
			}
		}
	}).SelectMany(chosen).OnActivate(func(m client.Foreign) { details(m) }).RowLabel(func(m client.Foreign) string { return m.Name }).Label("Machines").Style(s.Grow(1))
}

// amount writes a number that is 0 when nobody told it.
func amount(n float64) string {
	if n == 0 {
		return "–"
	}
	return fmt.Sprintf("%.4g", n)
}

func orDash(bytes float64) string {
	if bytes == 0 {
		return "–"
	}
	return size(bytes)
}

// foreignMachine shows everything known about a machine.
func (a *App) foreignMachine(v client.Connection, m client.Foreign, back func(), bring func(...client.Foreign)) {
	l := just(a, 0, func(ctx context.Context, c *client.Client) (client.ForeignDetail, error) {
		return c.ForeignDetail(ctx, v, m.ID)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(m.Name).Style(title)
		ui.Text("on "+v.Name).Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
		ui.PrimaryButton("Bring it over").OnClick(func() { bring(m) })
	})
	settled(l, func(d client.ForeignDetail) {
		ui.ScrollView().Style(s.Grow(1), s.Padding(4, 12, 24), s.Gap(4), s.Align(s.Stretch)).Children(func() {
			ui.Text("In the way").Style(section)
			d = withPlace(d, m)
			if all := standing(v, d, "", true); len(all) > 0 {
				hinting(all)
			} else {
				ui.Text("Nothing that is known here.").Style(muted)
			}
			ui.Text("The machine").Style(section)
			fact("State", named(powers, d.Status))
			fact("System", d.System)
			processors := amount(d.CPUs)
			if d.Sockets > 1 {
				processors += fmt.Sprintf(" on %.0f sockets", d.Sockets)
			}
			fact("Processors", processors)
			fact("Memory", size(d.Memory*(1<<20)))
			fact("Starts with", map[string]string{"efi": "UEFI", "uefi": "UEFI", "bios": "BIOS"}[d.Firmware])
			if d.TPM {
				fact("TPM", "yes")
			}
			fact("Address", d.Address)
			fact("Runs on", strings.Join(slices.DeleteFunc([]string{d.Host, d.Cluster, d.Datacenter}, func(s string) bool { return s == "" }), ", "))
			if d.Snapshots > 0 {
				fact("Snapshots", itoa(d.Snapshots))
			}
			fact("Notes", d.Notes)
			if len(d.Disks) > 0 {
				ui.Text("Disks").Style(section)
				var rows [][]string
				for _, k := range d.Disks {
					kind := "full size"
					if k.Thin {
						kind = "grows"
					}
					rows = append(rows, []string{k.Label, orDash(k.Size), kind, unlessRef(k.File)})
				}
				small([]string{"Disk", "Size", "Kind", "File"}, rows, nil)
			}
			if len(d.Files) > 0 {
				ui.Text("Disks").Style(section)
				for i, f := range d.Files {
					seen := ""
					if i < len(d.Mounts) {
						seen = d.Mounts[i]
					}
					fact(f, seen)
				}
			}
			if all := cardsOf(d); len(all) > 0 {
				ui.Text("Network cards").Style(section)
				var rows [][]string
				for _, k := range all {
					rows = append(rows, []string{k.Label, k.Network, k.Type, k.MAC})
				}
				small([]string{"Card", "Network", "Kind", "Address"}, rows, nil)
			}
		})
	})
}

// cardsOf returns the network cards, which only VMware tells in full.
func cardsOf(d client.ForeignDetail) []client.ForeignCard {
	all := d.Cards
	if len(all) == 0 {
		all = slices.Clone(d.Networks)
	}
	for i := range all {
		all[i].Network = unlessRef(all[i].Network)
	}
	return all
}

// unlessRef leaves out the names a pool has only for itself.
func unlessRef(name string) string {
	if strings.HasPrefix(name, "OpaqueRef:") {
		return ""
	}
	return name
}
