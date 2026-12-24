package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// advice is a recommended move with its cluster.
type advice struct {
	client.Move
	cluster, named string
}

// balance shows how even the clusters are and which moves would help.
func (a *App) balance() {
	type line struct {
		cluster, id, node string
		cpu, memory       float64
		guests            int
		open              bool
	}
	var nodes []line
	lines := ui.NewSignalFunc([]line(nil), nil)
	problems := ui.NewSignal("")
	l := load(a, 5*time.Minute, func(ctx context.Context, c *client.Client) (out []advice, err error) {
		all, err := c.Balances(ctx)
		nodes = nil
		text := ""
		for _, b := range all {
			if b.Problem != "" {
				text += b.Name + ": " + b.Problem + "\n"
			}
			for _, n := range b.Nodes {
				nodes = append(nodes, line{b.Name, b.Cluster, n.Name, n.CPU, n.Memory, n.Guests, n.Open})
			}
			for _, m := range b.Moves {
				out = append(out, advice{m, b.Cluster, b.Name})
			}
		}
		found := nodes
		a.post(func() {
			lines.Set(found)
			problems.Set(text)
		})
		return out, err
	})
	key := func(v advice) string { return v.cluster + " " + v.VMID }
	chosen, q := ui.NewSignal(""), questions()
	current := ui.NewMemoFunc(func() *advice { return pick(l.list.Get(), key, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Balance").Style(title)
		ui.Text("Moves that would spread the load of the last hours. Nothing moves by itself.").Style(muted, push, single)
		ui.Button("Move it").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if v := current.Peek(); v != nil {
				one := *v
				q.ask("Move “"+one.Name+"” to "+one.To+"?", "It keeps running while it moves. The network is busy meanwhile.", func() {
					a.change("The move to "+one.To+" has started", func(ctx context.Context, c *client.Client) error { return c.Move(ctx, one.Ref(one.cluster), one.To) }, nil)
				})
			}
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return problems.Get() != "" }, func() { ui.Text(problems).Style(muted, s.Padding(0, 12)) })
	l.shows("The clusters are even enough, so there is nothing to move.")
	ui.Table(l.list, key, []ui.TableColumn{{Title: "Guest", MinWidth: 160}, {Title: "Cluster", MinWidth: 110}, {Title: "From", Width: 120}, {Title: "To", Width: 120}, {Title: "What it does", MinWidth: 280}}, func(v advice, col int) {
		what := "memory"
		if v.For == "cpu" {
			what = "processor"
		}
		ui.Text([...]string{v.Name + " (" + v.VMID + ")", v.named, v.From, v.To, fmt.Sprintf("The %s of %s goes from %.0f to %.0f %%.", what, v.From, v.Before*100, v.After*100)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v advice) string { return v.Name }).Label("Recommended moves").Style(s.Grow(1))
	ui.Text("Nodes").Style(s.FontWeight(s.Bold), s.Padding(8, 12))
	ui.Table(lines, func(v line) string { return v.id + " " + v.node }, []ui.TableColumn{{Title: "Node", MinWidth: 140}, {Title: "Cluster", MinWidth: 140}, {Title: "Processor", Width: 110, Align: s.End}, {Title: "Memory", Width: 110, Align: s.End}, {Title: "Guests running", Width: 120, Align: s.End}, {Title: "Takes guests", Width: 110}}, func(v line, col int) {
		open := "no"
		if v.open {
			open = "yes"
		}
		ui.Text([...]string{v.node, v.cluster, fmt.Sprintf("%.0f %%", v.cpu*100), fmt.Sprintf("%.0f %%", v.memory*100), itoa(v.guests), open}[col]).Style(single)
	}).Label("Nodes and their load").Style(s.Grow(1))
}

// emptying is the dialog that moves all guests off a node.
func (a *App) emptying(h host, open *ui.Signal[bool]) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Empty the node").Style(s.Width(620), s.MaxWidth(620))
		stuck := ui.NewSignalFunc([]string(nil), nil)
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Move, error) {
			v, err := c.Emptying(ctx, h.cluster, h.Name)
			var left []string
			for _, g := range v.Stuck {
				left = append(left, g.Name+" ("+g.VMID+"): "+g.Reason)
			}
			a.post(func() { stuck.Set(left) })
			return v.Moves, err
		})
		ui.Text("Move all running guests off “" + h.Name + "”?").Style(title)
		l.shows("No guest can move.")
		ui.ScrollView().Style(s.MaxHeight(300), s.Width(s.Fill)).Children(func() {
			ui.For(l.list, func(m client.Move) string { return m.VMID }, func(m client.Move) {
				text := m.Name + " (" + m.VMID + ") goes to " + m.To + "."
				if m.Note != "" {
					text += " " + m.Note
				}
				ui.Text(text).Style(s.Padding(3, 0))
			})
			ui.For(stuck, func(v string) string { return v }, func(v string) { ui.Text("It stays: "+v).Style(warning, s.Padding(3, 0)) })
		})
		ui.Text("They move one after another. Keep the app open until all have moved, because the next one starts from here. Guests that are off stay.").Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(false) })
			ui.PrimaryButton("Move them").Disabled(func() bool { return len(l.list.Get()) == 0 }).OnClick(func() {
				moves := l.list.Peek()
				open.Set(false)
				a.notify("The guests of “" + h.Name + "” start to move")
				a.change("“"+h.Name+"” is empty", func(ctx context.Context, c *client.Client) error {
					var failed error
					for _, m := range moves {
						if err := c.MoveThrough(ctx, m.Ref(h.cluster), m.To); err != nil {
							failed = errors.Join(failed, fmt.Errorf("“%s” did not move: %w", m.Name, err))
						}
					}
					return failed
				}, func() { a.refresh(true) })
			})
		})
	})
}
