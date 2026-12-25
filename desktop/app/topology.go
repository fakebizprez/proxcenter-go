package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// drawing is a cluster as a picture: nodes with their guests on the left, the
// networks on the right, and a line for each guest in a network.
type drawing struct {
	rows   []drawnRow
	nets   []drawnNet
	lines  []drawnLine
	height float32
	more   int // guests left out
	silent int // guests whose networks are not known
}

type drawnRow struct {
	node   string // of a guest or, without a guest, itself
	status string
	guest  string // its name within the cluster
	name   string
	vmid   int
}

type drawnNet struct {
	client.Segment
	guests int
	at     float32
}

type drawnLine struct{ row, net int }

const (
	rowHigh, netHigh, netGap = float32(28), float32(46), float32(10)
	mostDrawn                = 300
)

// draw lays a cluster out. in has the networks of its guests, and wanted chooses
// the guests to show.
func draw(c client.Cluster, in map[string][]client.Segment, wanted func(client.Node, client.Guest) bool) (d drawing) {
	at := map[string]int{}
	var heights []float32 // the sum of the places of the guests of each network
	shown := 0
	for _, n := range c.Nodes {
		d.rows = append(d.rows, drawnRow{node: n.Name, status: n.Status})
		guests := slices.Clone(n.Guests)
		slices.SortFunc(guests, func(a, b client.Guest) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.VMID, b.VMID)) })
		for _, g := range guests {
			if !wanted(n, g) {
				continue
			}
			if shown == mostDrawn {
				d.more++
				continue
			}
			shown++
			id, row := client.GuestName(g.Kind, g.VMID), len(d.rows)
			d.rows = append(d.rows, drawnRow{node: n.Name, status: g.Status, guest: id, name: g.Name, vmid: g.VMID})
			list, known := in[id]
			if !known {
				d.silent++
			}
			for _, v := range list {
				i, there := at[v.Key]
				if !there {
					i = len(d.nets)
					at[v.Key] = i
					d.nets, heights = append(d.nets, drawnNet{Segment: v}), append(heights, 0)
				}
				d.nets[i].guests++
				heights[i] += (float32(row) + 0.5) * rowHigh
				d.lines = append(d.lines, drawnLine{row, i})
			}
		}
	}
	// Each network goes as near to the middle of its guests as the others let it.
	order := make([]int, len(d.nets))
	for i := range order {
		order[i] = i
		d.nets[i].at = heights[i]/float32(d.nets[i].guests) - netHigh/2
	}
	slices.SortFunc(order, func(a, b int) int {
		return cmp.Or(cmp.Compare(d.nets[a].at, d.nets[b].at), cmp.Compare(d.nets[a].Key, d.nets[b].Key))
	})
	free := float32(0)
	for _, i := range order {
		d.nets[i].at = max(free, d.nets[i].at)
		free = d.nets[i].at + netHigh + netGap
	}
	d.height = max(float32(len(d.rows))*rowHigh, free)
	return d
}

// topology is the page with the picture of a cluster.
func (a *App) topology() {
	cluster, search, running, chosen := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal("")
	clusters := ui.NewMemoFunc(func() (out []client.Cluster) {
		if inv := a.inventory.Get(); inv != nil {
			out = inv.Clusters
		}
		return out
	}, nil)
	id := func(c client.Cluster) string { return c.ID }
	ui.Effect(func() {
		if all := clusters.Get(); len(all) > 0 && pick(all, id, cluster.Get()) == nil {
			cluster.Set(all[0].ID)
		}
	})
	again := func() {}
	ui.Row().Style(bar, s.Wrap(true)).Children(func() {
		ui.Text("Topology").Style(title, push)
		ui.Show(func() bool { return len(clusters.Get()) > 1 }, func() {
			ui.SelectNamed(cluster, func() (ids []string) {
				for _, c := range clusters.Get() {
					ids = append(ids, c.ID)
				}
				return ids
			}, func(which string) string {
				if c := pick(clusters.Peek(), id, which); c != nil {
					return c.Name
				}
				return which
			}).Label("Cluster")
		})
		ui.Checkbox(running, "Only running")
		ui.SearchField(search).Label("Search the picture").Style(s.Width(200))
		ui.Button("Open the guest").Disabled(func() bool { return !isGuest(chosen.Get()) }).OnClick(func() {
			a.opened.Set([2]string{cluster.Peek(), chosen.Peek()})
			a.page.Set("guests")
		})
		ui.Button("Refresh").OnClick(func() { a.refresh(true); again() })
	})
	ui.Show(func() bool { return len(clusters.Get()) == 0 }, func() { ui.Text("There is no cluster yet.").Style(muted, s.Padding(8, 12)) })
	ui.DynamicOn(cluster.Get, func(which string) {
		if which == "" {
			return
		}
		chosen.Set("")
		var inv atomic.Pointer[client.Inventory] // for the work in the background
		inv.Store(a.inventory.Peek())
		l := just(a, 0, func(ctx context.Context, c *client.Client) (map[string][]client.Segment, error) {
			var all []client.Guest
			for _, r := range guestsOf(inv.Load()) {
				if r.Cluster == which {
					all = append(all, r.Guest)
				}
			}
			return c.Segments(ctx, which, all)
		})
		again = l.again
		// A guest that is new, or on another node, is asked for its networks.
		who := ui.NewMemo(func() string {
			inv.Store(a.inventory.Get())
			var all []string
			for _, r := range guestsOf(a.inventory.Get()) {
				if r.Cluster == which {
					all = append(all, client.GuestName(r.Kind, r.VMID)+" "+r.Node)
				}
			}
			slices.Sort(all)
			return strings.Join(all, "\n")
		})
		ui.Watch(who.Get, func(_, _ string) { l.again() })
		now := ui.NewMemoFunc(func() drawing {
			c := pick(clusters.Get(), id, which)
			if c == nil {
				return drawing{}
			}
			text, only := search.Get(), running.Get()
			return draw(*c, l.now(), func(n client.Node, g client.Guest) bool {
				g.Node = n.Name
				return finds(Row{Guest: g, ClusterName: c.Name}, text) && (!only || g.Status == "running")
			})
		}, nil)
		l.failed()
		ui.Show(func() bool { return now.Get().more > 0 }, func() {
			ui.Text(func() string {
				return itoa(now.Get().more) + " more guests are left out. Search for a name, a tag, a node or a pool to see them."
			}).Style(warning, s.Padding(0, 12))
		})
		ui.Show(func() bool { return !l.first.Get() && l.problem.Get() == "" && now.Get().silent > 0 }, func() {
			ui.Text(func() string { return "The networks of " + plural(now.Get().silent, "guest") + " are not known." }).Style(muted, s.Padding(0, 12))
		})
		ui.ScrollView().Style(s.Grow(1)).Children(func() {
			ui.DynamicOn(func() string { return fmt.Sprint(now.Get()) }, func(string) { picture(ui.Untrack(now.Get), chosen) })
		})
	})
}

func isGuest(chosen string) bool { return chosen != "" && !strings.HasPrefix(chosen, "net ") }

// picture shows a drawing. A click on a guest or a network shows only its lines.
func picture(d drawing, chosen *ui.Signal[string]) {
	netID := func(n drawnNet) string { return "net " + n.Key }
	touched := func(l drawnLine, by string) bool {
		return by == "" || d.rows[l.row].guest == by || netID(d.nets[l.net]) == by
	}
	press := func(id string) func() {
		return func() {
			if chosen.Peek() == id {
				id = ""
			}
			chosen.Set(id)
		}
	}
	look := func(id string) s.Attr {
		return s.Of(s.Radius(6), s.Background(s.Palette.Surface), s.Hover(s.Background(s.Palette.Border)), s.When(func() bool { return chosen.Get() == id }, s.Background(s.Palette.Selection)))
	}
	ui.Row().Style(s.Padding(8, 12), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
		ui.Column().Style(s.Width(300), s.Shrink(0)).Children(func() {
			for _, r := range d.rows {
				if r.guest == "" {
					ui.Row().Style(s.Height(rowHigh), s.Gap(8), s.Align(s.Center), wide).Children(func() {
						ui.Text(r.node).Style(s.FontWeight(s.Bold), single)
						ui.Text(r.status).Style(muted, single)
					})
					continue
				}
				colored := s.Palette.TextMuted
				if r.status == "running" {
					colored = s.Palette.Success
				}
				ui.Column().Style(s.Height(rowHigh), wide, s.Padding(1, 0, 1, 16)).Children(func() {
					ui.ButtonBase().Label(r.name).OnClick(press(r.guest)).Style(s.Grow(1), wide, s.Gap(8), s.Padding(0, 8), look(r.guest)).Children(func() {
						ui.Box().Style(s.Width(8), s.Height(8), s.Radius(4), s.Background(colored))
						ui.Text(r.name).Style(single, push)
						ui.Text(itoa(r.vmid)).Style(muted, single)
					})
				})
			}
		})
		ui.DynamicOn(chosen.Get, func(by string) {
			ui.Box().Style(s.Grow(1), s.MinWidth(120), s.Height(d.height)).Draw(func(p *ui.Painter, r ui.Rect) {
				for _, l := range d.lines {
					if !touched(l, by) {
						continue
					}
					from, to := r.Y+(float32(l.row)+0.5)*rowHigh, r.Y+d.nets[l.net].at+netHigh/2
					path := new(ui.Path).MoveTo(r.X, from).CubeTo(r.X+r.W/2, from, r.X+r.W/2, to, r.X+r.W, to)
					p.StrokePath(path, 1.5, lineColors[l.net%len(lineColors)])
				}
			})
		})
		ui.Column().Style(s.Width(230), s.Shrink(0)).Children(func() {
			order := slices.Clone(d.nets)
			slices.SortFunc(order, func(a, b drawnNet) int { return cmp.Compare(a.at, b.at) })
			free := float32(0)
			for _, n := range order {
				ui.Box().Style(s.Height(n.at - free))
				free = n.at + netHigh
				ui.ButtonBase().Label(n.Name).OnClick(press(netID(n))).Style(s.Direction(s.Vertical), s.Align(s.Start), s.Height(netHigh), wide, s.Padding(4, 10), look(netID(n))).Children(func() {
					ui.Text(n.Name).Style(s.FontWeight(s.Bold), single)
					about := plural(n.guests, "guest")
					if n.Via != n.Name {
						about = n.Via + ", " + about
					}
					ui.Text(about).Style(muted, single)
				})
			}
		})
	})
}
