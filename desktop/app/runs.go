package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var runStates = map[string]string{"running": "at work", "waiting": "waits for you", "failed": "stopped", "interrupted": "interrupted", "done": "done", "ended": "ended"}

var stepStates = map[string]string{"next": "to come", "checking": "is being checked", "emptying": "its guests leave", "updating": "installs updates", "restarting": "restarts",
	"empty": "is empty", "settling": "comes back", "returning": "its guests return", "done": "done", "current": "had nothing to update"}

// updateRuns is the page that updates clusters node by node.
func (a *App) updateRuns() {
	a.guarded("Updates", false, []string{"automation.view"}, func(h client.Held) {
		opened, making := ui.NewSignal(""), ui.NewSignal("")
		ui.DynamicOn(func() string { return opened.Get() + " " + making.Get() }, func(string) {
			switch id, kind := ui.Untrack(opened.Get), ui.Untrack(making.Get); {
			case kind == client.UpdateServer:
				a.newServerRun(func(id string) { opened.Set(id); making.Set("") })
			case kind != "":
				a.newRun(kind, func(id string) { opened.Set(id); making.Set("") })
			case id != "":
				a.nodeRun(id, h, func() { opened.Set("") })
			default:
				a.nodeRuns(h, opened, making)
			}
		})
	})
}

func nodeNames(r client.NodeRun) string {
	var names []string
	for _, n := range r.Nodes {
		names = append(names, n.Name)
	}
	return strings.Join(names, ", ")
}

func (a *App) nodeRuns(h client.Held, opened, making *ui.Signal[string]) {
	l := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.NodeRun, error) { return c.NodeRuns(ctx) })
	id := func(r client.NodeRun) string { return r.ID }
	chosen, may := ui.NewSignal(""), h.Has("automation.execute")
	ui.Row().Style(bar).Children(func() {
		ui.Text("Updates").Style(title, push)
		ui.Button("Open").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() { opened.Set(chosen.Peek()) })
		ui.Button("Empty a node").Disabled(func() bool { return !may }).OnClick(func() { making.Set(client.EmptyNode) })
		ui.Button("Update a backup server").Disabled(func() bool { return !may }).OnClick(func() { making.Set(client.UpdateServer) })
		ui.PrimaryButton("Update nodes").Disabled(func() bool { return !may }).OnClick(func() { making.Set(client.UpdateNodes) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Text("Nodes take their turn one after another, while the guests go on elsewhere.").Style(muted, s.Padding(0, 12, 8))
	l.shows("Nothing was updated from here yet.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Where", MinWidth: 130}, {Title: "What", Width: 90}, {Title: "Nodes", MinWidth: 200}, {Title: "State", Width: 120}, {Title: "Started", Width: 135}, {Title: "By", MinWidth: 120}}, func(r client.NodeRun, col int) {
		what := "update"
		if r.Kind == client.EmptyNode {
			what = "empty"
		}
		text := ui.Text([...]string{r.Cluster, what, nodeNames(r), cmp.Or(runStates[r.Status], r.Status), clock(r.Created), r.By}[col]).Style(single)
		if col == 3 && !r.Over() && r.Status != "running" {
			text.Style(warning)
		}
	}).Select(chosen).OnActivate(func(r client.NodeRun) { opened.Set(r.ID) }).RowLabel(func(r client.NodeRun) string { return r.Cluster + ": " + nodeNames(r) }).Label("Runs").Style(s.Grow(1))
}

// ahead says in words what a run would meet on a node.
func ahead(n client.NodeAhead, kind string) (text string, bad bool) {
	if !n.Online {
		return "It is offline, so no run can begin.", true
	}
	var parts []string
	if kind == client.UpdateNodes {
		switch {
		case n.Leap != "":
			return "It would go to Proxmox VE " + n.Leap + ", a new main version. That needs Proxmox's own guide.", true
		case n.Packages > 0:
			parts = append(parts, counted(n.Packages, "update waits", "updates wait")+".")
		default:
			parts = append(parts, "No updates are known.")
		}
		if n.Restart {
			parts = append(parts, "It needs a restart already.")
		}
	}
	if n.Guests > 0 {
		text := counted(n.Guests, "guest runs", "guests run") + " there"
		if n.Containers > 0 {
			text += ", with " + counted(n.Containers, "container that restarts", "containers that restart")
		}
		parts = append(parts, text+".")
	}
	if n.Problem != "" {
		parts, bad = append(parts, n.Problem), true
	}
	return strings.Join(parts, " "), bad
}

func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

// newRun is the form that starts a run.
func (a *App) newRun(kind string, done func(id string)) {
	cluster, heading := ui.NewSignal(""), "Update nodes"
	if kind == client.EmptyNode {
		heading = "Empty a node"
	}
	if all := ui.Untrack(a.clusters); len(all) == 1 {
		cluster.Set(all[0].ID)
	}
	picked := ui.NewSignalFunc([]string(nil), nil)
	restart, back, off, alone, ask := ui.NewSignal(true), ui.NewSignal(true), ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(0)
	q, busy := questions(), ui.NewSignal(false)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(func() { done("") })
		ui.Text(heading).Style(title, push)
		ui.PrimaryButton("Start").Disabled(func() bool { return busy.Get() || len(picked.Get()) == 0 }).OnClick(func() {
			run := client.NewRun{Cluster: cluster.Peek(), Kind: kind, Nodes: picked.Peek(), Restart: restart.Peek(), Off: off.Peek(), Back: back.Peek(), Alone: alone.Peek(), Ask: []string{"first", "every", "never"}[ask.Peek()]}
			text := "The guests of each node move away first."
			if run.Off {
				text += " Those that cannot are shut down, and start again afterwards."
			}
			if kind == client.UpdateNodes && run.Restart {
				text += " A node restarts when it needs to."
			}
			q.ask(heading+": "+strings.Join(run.Nodes, ", ")+"?", text, func() {
				busy.Set(true)
				a.startRun(run, func(id string) {
					busy.Set(false)
					if id != "" {
						done(id)
					}
				})
			})
		})
	})
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(720)).Children(func() {
			choice("Cluster", cluster, a.clusters)()
			ui.DynamicOn(cluster.Get, func(on string) {
				picked.Set(nil)
				if on == "" {
					return
				}
				l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Ahead, error) {
					v, err := c.Ahead(ctx, on)
					return []client.Ahead{v}, err
				})
				settled(l, func(v client.Ahead) { a.runForm(kind, v, picked, restart, back, off, alone, ask) })
			})
		})
	})
}

// startRun starts a run and tells its id, or "" when it could not begin.
func (a *App) startRun(run client.NewRun, then func(id string)) {
	id := ""
	on := a.client
	a.work(func(ctx context.Context) (err error) { id, err = on.StartRun(ctx, run); return err }, func(err error) {
		if client.SignedOut(err) {
			a.leave(sessionOver)
			return
		}
		if err != nil {
			a.notify(err.Error())
			id = ""
		}
		then(id)
	})
}

// newServerRun is the form that updates a Backup Server.
func (a *App) newServerRun(done func(id string)) {
	server, restart, busy, ready, q := ui.NewSignal(""), ui.NewSignal(true), ui.NewSignal(false), ui.NewSignal(false), questions()
	servers := load(a, 0, func(ctx context.Context, c *client.Client) (out []client.Named, err error) {
		all, err := c.Connections(ctx)
		for _, v := range all {
			if v.Kind == "pbs" {
				out = append(out, client.Named{ID: v.ID, Name: v.Name})
			}
		}
		return out, err
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(func() { done("") })
		ui.Text("Update a backup server").Style(title, push)
		ui.PrimaryButton("Start").Disabled(func() bool { return busy.Get() || !ready.Get() }).OnClick(func() {
			run := client.NewRun{Cluster: server.Peek(), Kind: client.UpdateServer, Restart: restart.Peek()}
			name := ""
			if v := pick(servers.list.Peek(), func(v client.Named) string { return v.ID }, run.Cluster); v != nil {
				name = v.Name
			}
			text := "It waits until no backup or restore runs."
			if run.Restart {
				text += " The server restarts when it needs to, and takes no backups for some minutes."
			}
			q.ask("Update “"+name+"”?", text, func() {
				busy.Set(true)
				a.startRun(run, func(id string) {
					busy.Set(false)
					if id != "" {
						done(id)
					}
				})
			})
		})
	})
	servers.shows("No Backup Server is connected.")
	ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(720)).Children(func() {
		choice("Backup server", server, servers.list.Get)()
		ui.DynamicOn(server.Get, func(on string) {
			ready.Set(false)
			if on == "" {
				return
			}
			l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ServerAhead, error) {
				v, err := c.ServerAhead(ctx, on)
				return []client.ServerAhead{v}, err
			})
			settled(l, func(v client.ServerAhead) {
				ready.Set(v.Problem == "" && v.Leap == "")
				if v.Version != "" {
					ui.Text("It runs Proxmox Backup Server " + v.Version + ".")
				}
				switch {
				case v.Leap != "":
					ui.Text("It would go to " + v.Leap + ", a new main version. That needs Proxmox's own guide.").Style(warning)
				case v.Packages > 0:
					ui.Text(counted(v.Packages, "update waits", "updates wait") + ".")
				default:
					ui.Text("No updates are known. A run looks for new ones first.")
				}
				if v.Restart {
					ui.Text("It needs a restart already.")
				}
				if len(v.Tasks) > 0 {
					ui.Text("The run waits for: " + strings.Join(v.Tasks, ", ") + ".")
				}
				if v.Problem != "" {
					ui.Text(v.Problem).Style(warning)
				}
				ui.Checkbox(restart, "Restart the server when its updates need it")
			})
		})
	})
}

func (a *App) runForm(kind string, v client.Ahead, picked *ui.Signal[[]string], restart, back, off, alone *ui.Signal[bool], ask *ui.Signal[int]) {
	if v.Problem != "" {
		ui.Text(v.Problem).Style(warning)
	}
	update := kind == client.UpdateNodes
	ui.Text("Nodes").Style(s.FontWeight(s.Bold))
	if update {
		ui.Text("They take their turn in the order in which you choose them.").Style(muted)
	}
	stuck, lonely := false, false
	for _, n := range v.Nodes {
		on := ui.NewSignal(false)
		ui.Watch(on.Get, func(now, _ bool) {
			rest := slices.DeleteFunc(slices.Clone(picked.Peek()), func(name string) bool { return name == n.Name })
			if now && !update {
				rest = nil
			}
			if now {
				rest = append(rest, n.Name)
			}
			picked.Set(rest)
		})
		ui.WatchFunc(picked.Get, func(now, _ []string) { on.Set(slices.Contains(now, n.Name)) }, slices.Equal)
		ui.Column().Style(s.Gap(2)).Children(func() {
			ui.Checkbox(on, n.Name).Disabled(func() bool { return !n.Online || update && n.Leap != "" })
			ui.Column().Style(s.Padding(0, 0, 0, 26), s.Gap(2)).Children(func() {
				text, bad := ahead(n, kind)
				line := ui.Text(text).Style(muted)
				if bad {
					line.Style(warning)
				}
				for _, g := range n.Stuck {
					stuck = true
					ui.Text(g.Name + " (" + g.VMID + ") cannot leave. " + g.Reason).Style(warning)
				}
			})
		})
		lonely = lonely || !n.Majority
	}
	ui.Text("How").Style(s.FontWeight(s.Bold))
	if update {
		ui.Checkbox(restart, "Restart a node when its updates need it")
	}
	ui.Checkbox(back, "Bring the guests back afterwards")
	if stuck {
		ui.Checkbox(off, "Shut down guests that cannot leave, and start them again afterwards")
		ui.Text("Without this, a node with such a guest is not touched. Never do this when this server itself runs in one of them.").Style(muted)
	}
	if update && lonely {
		if v.HA {
			ui.Text("Without one node this cluster has no majority, and high availability would restart the other nodes too. So no node restarts here. A third vote would help, such as a QDevice.").Style(warning)
		} else {
			ui.Checkbox(alone, "The cluster may be without its majority while a node restarts")
			ui.Text("Guests go on running then, but nothing can be started or changed.").Style(muted)
		}
	}
	if update {
		ui.Text("Wait for me").Style(s.FontWeight(s.Bold))
		ui.Segmented(ask, "After the first node", "After each node", "Never")
	}
}

type runView struct {
	run   client.NodeRun
	lines []client.RunLine
}

// nodeRun shows a run while it goes on.
func (a *App) nodeRun(id string, h client.Held, back func()) {
	l := load(a, 3*time.Second, func(ctx context.Context, c *client.Client) ([]runView, error) {
		r, lines, err := c.NodeRun(ctx, id)
		return []runView{{r, lines}}, err
	})
	q := questions()
	now := func() client.NodeRun {
		if all := l.list.Get(); len(all) > 0 {
			return all[0].run
		}
		return client.NodeRun{Status: "done"}
	}
	still := func() bool { r := now(); return !r.Over() && r.Status != "running" }
	may := h.Has("automation.execute")
	do := func(said string, f func(context.Context, *client.Client) error) { a.change(said, f, l.again) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return now().Cluster }).Style(title)
		ui.Text(func() string {
			r := now()
			switch {
			case r.Status == "running" && r.Ending:
				return "takes back what it did"
			case r.Status == "running" && r.Halt:
				return "stops after this node"
			}
			return runStates[r.Status]
		}).Style(muted, push, single)
		ui.Show(func() bool {
			return may && now().Status == "running" && !now().Halt && !now().Ending && len(now().Nodes) > 1
		}, func() {
			ui.Button("Stop after this node").OnClick(func() {
				do("No other node begins", func(ctx context.Context, c *client.Client) error { return c.StopRun(ctx, id) })
			})
		})
		ui.Show(func() bool { return may && still() }, func() {
			ui.Button("Close as it is").OnClick(func() {
				q.ask("Close the run as it is?", "Nothing is taken back. "+left(ui.Untrack(now)), func() {
					do("The run is closed", func(ctx context.Context, c *client.Client) error { return c.EndRun(ctx, id, true) })
				})
			})
			ui.Button("End").OnClick(func() {
				q.ask("End the run?", "It takes back maintenance and the flags in Ceph, starts the guests that it shut down, and brings back those that it moved. Updates that are installed stay.", func() {
					do("The run is ending", func(ctx context.Context, c *client.Client) error { return c.EndRun(ctx, id, false) })
				})
			})
			ui.PrimaryButton("Continue").OnClick(func() {
				do("The run goes on", func(ctx context.Context, c *client.Client) error { return c.ContinueRun(ctx, id) })
			})
		})
	})
	ui.Show(func() bool { return l.problem.Get() != "" || len(l.list.Get()) == 0 }, func() { l.shows("") })
	ui.Show(func() bool { return now().Problem != "" }, func() {
		ui.Text(func() string { return now().Problem }).Style(warning, s.Padding(8, 12)).Selectable()
	})
	type row struct{ name, state, versions, away string }
	rows := func() (out []row) {
		for _, n := range now().Nodes {
			versions := n.Before
			if n.After != "" && n.After != n.Before {
				versions += " to " + n.After
			}
			var away []string
			for _, g := range n.Off {
				away = append(away, g.Name+" is off")
			}
			for _, g := range n.Moved {
				away = append(away, g.Name+" on "+g.To)
			}
			state := cmp.Or(stepStates[n.State], n.State)
			if n.Maintenance {
				state += ", in maintenance"
			}
			out = append(out, row{n.Name, state, versions, strings.Join(away, ", ")})
		}
		return out
	}
	ui.Table(ui.NewMemoFunc(rows, slices.Equal), func(r row) string { return r.name }, []ui.TableColumn{{Title: "Node", Width: 130}, {Title: "Now", MinWidth: 200}, {Title: "Version", Width: 150}, {Title: "Guests elsewhere", MinWidth: 220}}, func(r row, col int) {
		ui.Text([...]string{r.name, r.state, r.versions, r.away}[col]).Style(single)
	}).Label("Nodes").Style(s.Height(230))
	ui.Text("Log").Style(s.FontWeight(s.Bold), s.Padding(8, 12))
	type entry struct {
		at   int
		line client.RunLine
	}
	ui.Table(ui.NewMemoFunc(func() (out []entry) {
		if all := l.list.Get(); len(all) > 0 {
			for i, one := range slices.Backward(all[0].lines) {
				out = append(out, entry{i, one})
			}
		}
		return out
	}, slices.Equal), func(e entry) int { return e.at }, []ui.TableColumn{{Title: "Time", Width: 150}, {Title: "Node", Width: 110}, {Title: "What happened", MinWidth: 420}}, func(e entry, col int) {
		ui.Text([...]string{e.line.At.Local().Format("2006-01-02 15:04:05"), e.line.Node, e.line.Text}[col]).Style(single)
	}).Label("Log").Style(s.Grow(1))
}

// left says what somebody has to do by hand after a run was closed.
func left(r client.NodeRun) string {
	var out []string
	for _, n := range r.Nodes {
		if n.State == "done" || n.State == "current" || n.State == "next" {
			continue
		}
		if n.Maintenance {
			out = append(out, n.Name+" stays in maintenance.")
		}
		if n.Noout != "" {
			out = append(out, "Ceph keeps noout for "+n.Noout+".")
		}
		if len(n.Off) > 0 {
			out = append(out, fmt.Sprintf("Guests stay off: %d.", len(n.Off)))
		}
		if len(n.Moved) > 0 {
			out = append(out, fmt.Sprintf("Guests stay on other nodes: %d.", len(n.Moved)))
		}
	}
	return cmp.Or(strings.Join(out, " "), "The run left nothing behind.")
}
