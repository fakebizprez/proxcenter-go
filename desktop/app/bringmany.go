package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// several is the form for a batch.
type several struct {
	*wishes
	all     []client.Foreign
	take    map[string]*ui.Signal[bool]
	node    map[string]*ui.Signal[string] // of machines that go elsewhere, as a label
	at      *ui.Signal[string]            // how many at once
	most    *ui.Signal[int]
	nets    *ui.Signal[[]*netForm]
	netsWhy *ui.Signal[string]
	keep    *ui.Signal[bool]
}

// netForm says where the cards on a network of VMware go.
type netForm struct {
	name         string
	machines     int
	bridge, vlan *ui.Signal[string]
}

// What holds unless a connection says otherwise.
const (
	usualTogether = 5  // machines on their way to a cluster at once
	mostTogether  = 20 // whatever it says
	usualInterval = 60 // seconds between two copies of changes
)

func (a *App) formForSeveral(from client.Connection, all []client.Foreign) *several {
	by := client.Offline
	if !slices.ContainsFunc(all, func(m client.Foreign) bool { return usualWay(from, m) != client.Warm }) {
		by = client.Warm
	}
	v := &several{wishes: a.wishing(from, by, true), all: all, take: map[string]*ui.Signal[bool]{}, node: map[string]*ui.Signal[string]{},
		at: ui.NewSignal("2"), most: ui.NewSignal(usualTogether), nets: ui.NewSignalFunc([]*netForm(nil), nil), netsWhy: ui.NewSignal(""), keep: ui.NewSignal(true)}
	for _, m := range all {
		v.take[m.ID], v.node[m.ID] = ui.NewSignal(true), ui.NewSignal(together)
		if m.EL10 {
			v.cpu.Set("x86-64-v3")
		}
	}
	return v
}

func (v *several) taken() []client.Foreign {
	return slices.DeleteFunc(slices.Clone(v.all), func(m client.Foreign) bool { return !v.take[m.ID].Get() })
}

func (v *several) nodeOf(m client.Foreign) string {
	if at := v.node[m.ID].Get(); at != together {
		return v.places[at][1]
	}
	return v.places[v.place.Get()][1]
}

func (v *several) wanted() (b client.NewBatch, problem string) {
	p, problem := v.plan()
	b = client.NewBatch{MigrationPlan: p}
	b.AtOnce, _ = strconv.Atoi(v.at.Get())
	for _, m := range v.taken() {
		b.Machines = append(b.Machines, client.BatchMachine{Machine: m.ID, Name: m.Name, Node: v.nodeOf(m), Size: m.Used, Datacenter: m.Datacenter, Cluster: m.Cluster, Host: m.Host})
	}
	if len(b.Machines) == 0 && problem == "" {
		problem = "Take at least one machine."
	}
	if v.from.Kind == client.VMware {
		for _, n := range v.nets.Get() {
			tag, ok := tagOf(n.vlan.Get())
			if !ok && problem == "" {
				problem = "A VLAN is a number from 1 to 4094."
			}
			if at := n.bridge.Get(); at != "" {
				b.Networks = append(b.Networks, client.NetworkMap{Source: n.name, Bridge: at, VLAN: tag})
			}
		}
		if len(b.Networks) > 0 {
			b.VLAN = 0
		}
	}
	return b, problem
}

func (v *several) key() string {
	var each strings.Builder
	for _, m := range v.taken() {
		fmt.Fprint(&each, m.ID, " ", v.nodeOf(m), "\n")
	}
	return fmt.Sprint(v.way.Get(), v.storage.Get(), v.work.Get(), v.convert.Get(), v.at.Get(), "\n", each.String())
}

// known groups what is odd about the machines, so that a remark about many of
// them shows once.
func (v *several) known() (out []hint) {
	names, el10 := map[hintText][]string{}, false
	for _, m := range v.taken() {
		el10 = el10 || m.EL10
		for _, h := range standing(v.from, detailOf(m), v.way.Get(), v.convert.Get()) {
			t := hintText{h.text, h.todo}
			if names[t] == nil {
				out = append(out, h)
			}
			names[t] = append(names[t], m.Name)
		}
	}
	for i, h := range out {
		out[i].text = namesOf(names[hintText{h.text, h.todo}]) + ": " + h.text
	}
	kind := v.cpu.Get()
	switch kind {
	case asUsual:
		kind = ""
	case another:
		kind = strings.TrimSpace(v.other.Get())
	}
	for _, node := range v.nodes() {
		out = append(out, cpuHint(kind, el10, node, v.ground.Get().levels)...)
	}
	return out
}

type hintText struct{ text, todo string }

// namesOf lists the first names and counts the rest.
func namesOf(all []string) string {
	const shown = 3
	if len(all) > shown+1 {
		return strings.Join(all[:shown], ", ") + " and " + itoa(len(all)-shown) + " more"
	}
	return strings.Join(all, ", ")
}

func (v *several) nodes() (out []string) {
	for _, m := range v.taken() {
		if n := v.nodeOf(m); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func (v *several) look(i *installer) func(context.Context, *client.Client) ([]hint, error) {
	b, _ := v.wanted()
	nodes, largest := v.nodes(), 0.0
	for _, m := range v.taken() {
		largest = max(largest, m.Used)
	}
	n := need{from: v.from, way: b.Way, converts: v.convert.Get(), work: b.Work, size: largest * float64(b.AtOnce), newest: slices.ContainsFunc(v.taken(), func(m client.Foreign) bool { return strings.Contains(m.System, "2025") })}
	return func(ctx context.Context, c *client.Client) (out []hint, err error) {
		if len(nodes) == 0 || b.Storage == "" {
			return nil, nil
		}
		found, err := c.CheckBatch(ctx, b, v.from.Kind)
		if err != nil {
			return nil, err
		}
		for _, h := range found {
			level := look
			if h.Stops {
				level = stop
			}
			out = append(out, hint{level: level, text: h.Text})
		}
		if len(found) == 0 {
			out = append(out, hint{text: b.Storage + " has room for all."})
		}
		for _, node := range nodes {
			n.at = client.Way{Source: v.from.ID, Target: b.Target, Node: node}
			more, err := nodeHints(ctx, c, n, i)
			if err != nil {
				return out, err
			}
			out = append(out, more...)
		}
		return out, nil
	}
}

// bringingMany is the page that brings several machines over.
func (a *App) bringingMany(h client.Held, from client.Connection, all []client.Foreign, back func()) {
	a.formForSeveral(from, all).view(h, back)
}

func (v *several) view(h client.Held, back func()) {
	a, tab, q := v.a, ui.NewSignal(0), questions()
	free := func() bool { return false }
	start := func() {
		b := ui.Untrack(func() client.NewBatch { b, _ := v.wanted(); return b })
		runs := slices.ContainsFunc(ui.Untrack(v.taken), func(m client.Foreign) bool { return m.Status != "stopped" })
		keep := v.keep.Peek() && len(b.Networks) > 0
		begin := func() {
			id := ""
			a.change(many(len(b.Machines), "machine")+" on the way", func(ctx context.Context, c *client.Client) (err error) {
				if id, err = c.MigrateBatch(ctx, b); err == nil && keep {
					err = remember(ctx, c, b.Source, b.Target, b.Networks)
				}
				return err
			}, func() { a.goTo("batches", id) })
		}
		if _, detail := loses(v.from, b.Way, "", runs); detail != "" {
			q.ask("Bring "+many(len(b.Machines), "machine")+" over?", "This is so for each that runs. "+detail, begin)
			return
		}
		begin()
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return "Bring " + many(len(v.taken()), "machine") + " over" }).Style(title)
		ui.Text(func() string { _, problem := v.wanted(); return cmp.Or(problem, "from "+v.from.Name) }).Style(muted, push, single)
		ui.PrimaryButton("Start").Disabled(func() bool { _, problem := v.wanted(); return problem != "" || !free() }).OnClick(start)
	})
	v.survey()
	v.surveyNets()
	halves(func() {
		ui.Tabs(tab, "Where to", "Machines", "Networks", "The new machines")
		ui.TabPanels(tab, func() {
			v.wayView()
			v.placeView("Node, unless one goes elsewhere")
			choice("At the same time", v.at, func() (out []client.Named) {
				for n := range v.most.Get() {
					out = append(out, client.Named{ID: itoa(n + 1), Name: many(n+1, "machine")})
				}
				return out
			})()
			ui.Show(v.warm, func() { v.warmView(nil) })
		}, v.machinesView, v.netsView, v.runView).Style(s.Gap(10), s.Align(s.Stretch))
	}, func() { free = a.review(h.Has("node.manage"), v.key, v.known, v.look) })
}

// remember stores networks beside those that are stored already.
func remember(ctx context.Context, c *client.Client, source, target string, these []client.NetworkMap) error {
	all, err := c.NetworkMaps(ctx, source, target)
	if err != nil {
		return fmt.Errorf("the machines are on the way, but the networks were not stored: %w", err)
	}
	all = slices.DeleteFunc(all, func(m client.NetworkMap) bool {
		return slices.ContainsFunc(these, func(n client.NetworkMap) bool { return n.Source == m.Source })
	})
	if err := c.SetNetworkMaps(ctx, source, target, append(all, these...)); err != nil {
		return fmt.Errorf("the machines are on the way, but the networks were not stored: %w", err)
	}
	return nil
}

// surveyNets reads the networks of the machines, and how many may move at once.
func (v *several) surveyNets() {
	a := v.a
	if v.from.Kind == client.VMware {
		ids := make([]string, len(v.all))
		for i, m := range v.all {
			ids[i] = m.ID
		}
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ForeignNetwork, error) {
			return c.ForeignNetworks(ctx, v.from.ID, ids)
		})
		ui.Watch(l.problem.Get, func(is, _ string) { v.netsWhy.Set(is) })
		ui.WatchFunc(func() ground { l.list.Get(); return v.ground.Get() }, func(g, _ ground) {
			var out []*netForm
			for _, n := range l.list.Peek() {
				f := &netForm{n.Name, n.Machines, ui.NewSignal(first(g.bridges)), ui.NewSignal("")}
				if old := pick(v.nets.Peek(), func(o *netForm) string { return o.name }, n.Name); old != nil && slices.Contains(g.bridges, (*old).bridge.Peek()) {
					f = *old
				} else if m := pick(g.maps, func(m client.NetworkMap) string { return m.Source }, n.Name); m != nil && slices.Contains(g.bridges, m.Bridge) {
					f.bridge.Set(m.Bridge)
					if m.VLAN != 0 {
						f.vlan.Set(itoa(m.VLAN))
					}
				}
				out = append(out, f)
			}
			v.nets.Set(out)
		}, func(a, b ground) bool { return false })
	}
	ui.DynamicOn(func() string { return v.places[v.place.Get()][0] }, func(cluster string) {
		if cluster == "" {
			return
		}
		l := just(a, 0, func(ctx context.Context, c *client.Client) (client.Settings, error) { return c.Settings(ctx, cluster) })
		ui.WatchFunc(l.list.Get, func(all, _ []client.Settings) {
			n := usualTogether
			if len(all) > 0 && all[0].AtOnce != nil {
				n = min(max(*all[0].AtOnce, 1), mostTogether)
			}
			v.most.Set(n)
			if at, _ := strconv.Atoi(v.at.Peek()); at > n {
				v.at.Set(itoa(n))
			}
		}, nil)
	})
}

func (v *several) machinesView() {
	ui.Text("Leave a machine out, or send it to another node of the same cluster.").Style(muted)
	for _, m := range v.all {
		beside(func() {
			ui.Checkbox(v.take[m.ID], m.Name)
			ui.Text(named(powers, m.Status) + ", " + orDash(m.Used)).Style(muted)
		}, choice("Node of "+m.Name, v.node[m.ID], func() []client.Named {
			out := []client.Named{{ID: together, Name: "With the others"}}
			for _, label := range v.labels {
				if v.places[label][0] == v.places[v.place.Get()][0] {
					out = append(out, client.Named{ID: label, Name: v.places[label][1]})
				}
			}
			return out
		}))
	}
}

func (v *several) netsView() {
	if v.from.Kind != client.VMware {
		ui.Text("All network cards go to this network.").Style(muted)
		v.networkView()
		return
	}
	ui.Text(v.netsWhy).Style(warning)
	ui.Dynamic(func() {
		all := v.nets.Get()
		if len(all) == 0 {
			ui.Text("These machines are on no network.").Style(muted)
		}
		for _, n := range all {
			ui.Text(n.name + ", " + many(n.machines, "machine")).Style(s.FontWeight(s.Bold))
			beside(choice("Network for "+n.name, n.bridge, v.bridges), func() { ui.Field("VLAN for "+n.name, func() { ui.TextInput(n.vlan).Placeholder("none") }) })
		}
	})
	ui.Checkbox(v.keep, "Keep these for the next time")
	choice("Addresses of the cards", v.macs, func() []client.Named {
		return []client.Named{{ID: asSource, Name: "As at the source"}, {ID: "regenerate", Name: "New ones"}}
	})()
}

var batchStates = map[string]string{"running": "At work", "paused": "Paused", "cancelled": "Cancelled", "completed": "Done"}

// tally writes the counts of a batch.
func tally(t client.Tally) string {
	var out []string
	for _, n := range []struct {
		n    int
		what string
	}{{t.Completed, "done"}, {t.Running, "at work"}, {t.Queued, "waiting"}, {t.Failed, "failed"}, {t.Cancelled, "cancelled"}} {
		if n.n > 0 {
			out = append(out, itoa(n.n)+" "+n.what)
		}
	}
	return strings.Join(out, ", ")
}

// batches is the page with machines that come over together.
func (a *App) batches() {
	a.guarded("Batches", false, []string{mayMigrate}, func(client.Held) {
		opened := ui.NewSignal(a.followed)
		a.followed = ""
		ui.DynamicOn(opened.Get, func(id string) {
			if id != "" {
				a.batch(id, func() { opened.Set("") })
				return
			}
			l := load(a, movesEvery, func(ctx context.Context, c *client.Client) ([]client.MigrationBatch, error) { return c.Batches(ctx) })
			_, name := a.connected()
			chosen, key := ui.NewSignal(""), func(b client.MigrationBatch) string { return b.ID }
			ui.Row().Style(bar).Children(func() {
				ui.Text("Batches").Style(title)
				ui.Text("Machines that come over together").Style(muted, push)
				ui.Button("Open").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() { opened.Set(chosen.Peek()) })
				ui.Button("Refresh").OnClick(l.again)
			})
			l.shows("No machines have come over together yet. Choose several on the page Other machines.")
			ui.Table(l.list, key, []ui.TableColumn{{Title: "Begun", Width: 140}, {Title: "From", MinWidth: 140}, {Title: "To", MinWidth: 140}, {Title: "State", Width: 100}, {Title: "Machines", Width: 90, Align: s.End}, {Title: "How far", MinWidth: 240}, {Title: "At once", Width: 80, Align: s.End}}, func(b client.MigrationBatch, col int) {
				ui.Text(func() string {
					return [...]string{clock(b.Created), name(b.Source), name(b.Target), named(batchStates, b.Status), itoa(b.Total), tally(b.Counts), itoa(b.AtOnce)}[col]
				}).Style(single)
			}).Select(chosen).OnActivate(func(b client.MigrationBatch) { opened.Set(b.ID) }).RowLabel(func(b client.MigrationBatch) string { return "Batch of " + clock(b.Created) }).Label("Batches").Style(s.Grow(1))
		})
	})
}

// batch shows the machines of a batch.
func (a *App) batch(id string, back func()) {
	var last *client.MigrationBatch // only the work in the background has it
	l := just(a, movesEvery, func(ctx context.Context, c *client.Client) (client.MigrationBatch, error) {
		b, err := c.Batch(ctx, id, last)
		if err == nil {
			last = &b
		}
		return b, err
	})
	_, name := a.connected()
	b, q, chosen, pacing, spacing := l.now, questions(), ui.NewSet[string](), ui.NewSignal(false), ui.NewSignal(false)
	jobs := ui.NewMemoFunc(func() []client.Migration { return b().Jobs }, nil)
	key := func(m client.Migration) string { return m.ID }
	warm := func() bool {
		return slices.ContainsFunc(jobs.Get(), func(m client.Migration) bool { return m.Chosen.Way == client.Warm })
	}
	ready := func() (out []client.Migration) {
		for _, m := range jobs.Get() {
			if m.Ready() && (chosen.Len() == 0 || chosen.Has(m.ID)) {
				out = append(out, m)
			}
		}
		return out
	}
	waiting := func() int { return b().Counts.Queued }
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return "From " + name(b().Source) + " to " + name(b().Target) }).Style(title)
		ui.Text(func() string {
			v := b()
			if v.ID == "" {
				return ""
			}
			return named(batchStates, v.Status) + ": " + tally(v.Counts) + ". At most " + itoa(v.AtOnce) + " at once."
		}).Style(muted, push, single)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar, s.Wrap(true)).Children(func() {
		ui.Button("Open").Disabled(func() bool { return chosen.Len() != 1 }).OnClick(func() { a.goTo("migrations", chosen.PeekKeys()[0]) })
		ui.PrimaryButton(func() string {
			if n := len(ready()); n > 0 {
				return "Cut " + itoa(n) + " over"
			}
			return "Cut over"
		}).Label("Cut over").Disabled(func() bool { return len(ready()) == 0 }).OnClick(func() {
			these := ui.Untrack(ready)
			ids, names := make([]string, len(these)), make([]string, len(these))
			for i, m := range these {
				ids[i], names[i] = m.ID, migrated(m)
			}
			q.ask("Cut "+namesOf(names)+" over now?", "Each source is shut down, its last changes are copied, and the new machine takes its place.", func() {
				a.reach("being cut over", func(ctx context.Context, c *client.Client) (int, []client.Unreached, error) {
					return c.CutBatchOver(ctx, id, ids)
				}, l.again)
			})
		})
		ui.Show(warm, func() {
			ui.Button("How often").Disabled(func() bool { return !b().Open() }).OnClick(func() { spacing.Set(true) })
			ui.Button("Speed").Disabled(func() bool { return !b().Open() }).OnClick(func() { pacing.Set(true) })
		})
		ui.Box().Style(push)
		ui.Show(func() bool { return b().Status == "running" }, func() {
			ui.Button("Pause").OnClick(func() {
				a.change("No more machines begin. Those on their way go on.", func(ctx context.Context, c *client.Client) error { return c.PauseBatch(ctx, id) }, l.again)
			})
		})
		ui.Show(func() bool { return b().Status == "paused" }, func() {
			ui.Button("Go on").OnClick(func() {
				a.change("The batch goes on", func(ctx context.Context, c *client.Client) error { return c.ResumeBatch(ctx, id) }, l.again)
			})
		})
		ui.Button("Cancel those that wait").Disabled(func() bool { return waiting() == 0 }).OnClick(func() {
			q.ask("Cancel "+many(ui.Untrack(waiting), "machine")+" that wait?", "They stay at the source, and nothing of them was copied. Those on their way go on.", func() {
				a.reach("cancelled", func(ctx context.Context, c *client.Client) (n int, _ []client.Unreached, err error) {
					n, err = c.CancelWaiting(ctx, id)
					return n, nil, err
				}, l.again)
			})
		})
	})
	l.failed()
	ui.Table(jobs, key, migrationColumns, func(m client.Migration, col int) { migrationCell(m, col, name) }).
		SelectMany(chosen).OnActivate(func(m client.Migration) { a.goTo("migrations", m.ID) }).RowLabel(migrated).Label("Machines of the batch").Style(s.Grow(1))

	a.pacing(pacing, func(ctx context.Context, c *client.Client) (client.CopyRate, error) {
		b, err := c.Batch(ctx, id, nil)
		return client.CopyRate{Limit: b.Limit}, err
	}, func(ctx context.Context, c *client.Client, v *client.CopyLimit) error {
		return c.SetBatchRate(ctx, id, v)
	})
	a.spacing(spacing, func(ctx context.Context, c *client.Client) (v client.SyncInterval, err error) {
		b, err := c.Batch(ctx, id, nil)
		if err != nil {
			return v, err
		}
		v.Usual = usualInterval
		if source, err := c.Settings(ctx, b.Source); err == nil && source.Interval != nil { // not everyone may read them
			v.Usual = *source.Interval
		}
		return v, nil
	}, func(ctx context.Context, c *client.Client, seconds int) error {
		_, _, err := c.SetBatchInterval(ctx, id, nil, seconds)
		return err
	})
}

// reach changes several migrations, and tells which it did not reach.
func (a *App) reach(done string, f func(context.Context, *client.Client) (int, []client.Unreached, error), after func()) {
	c, n := a.client, 0
	var missed []client.Unreached
	a.work(func(ctx context.Context) (err error) { n, missed, err = f(ctx, c); return err }, func(err error) {
		if client.SignedOut(err) {
			a.leave(sessionOver)
			return
		}
		if err != nil {
			a.notify(err.Error())
			return
		}
		text := many(n, "machine") + " " + done
		for _, m := range missed {
			text += ". " + m.Name + ": " + cmp.Or(m.Error, named(movePhases, m.Status))
		}
		a.notify(text)
		after()
	})
}
