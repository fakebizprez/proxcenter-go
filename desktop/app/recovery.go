package app

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	runKinds   = map[string]string{client.Rehearsal: "Rehearsal", client.Relocate: "Planned move", client.Emergency: "Emergency start"}
	siteStates = map[string]string{"running": "goes on", "waiting": "waits for you", "interrupted": "interrupted", "done": "good", "failed": "failed", "ended": "given up"}
	proofs     = map[string]string{"agent": "Its guest agent answered.", "ran": "It ran for the whole time without stopping."}
)

func (a *App) recovery() {
	opened := ui.NewSignal("") // the run that shows
	var of client.RecoveryPlan
	ui.DynamicOn(opened.Get, func(id string) {
		if id != "" {
			a.recoveryRun(of, id, func() { opened.Set("") })
			return
		}
		a.recoveryPlans(func(p client.RecoveryPlan, run string) {
			of = p
			opened.Set(run)
		})
	})
}

func (a *App) recoveryPlans(show func(client.RecoveryPlan, string)) {
	l := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.RecoveryPlan, error) {
		return c.RecoveryPlans(ctx)
	})
	chosen, editing, starting := ui.NewSignal(""), ui.NewSignal[*client.RecoveryPlan](nil), ui.NewSignal[*recovering](nil)
	q := questions()
	id := func(p client.RecoveryPlan) string { return p.ID }
	current := ui.NewMemoFunc(func() *client.RecoveryPlan { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	busy := func() bool {
		p := current.Get()
		return p == nil || len(p.Runs) > 0 && p.Runs[0].Open()
	}
	with := func(f func(client.RecoveryPlan)) func() {
		return func() {
			if p := current.Peek(); p != nil {
				f(*p)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Recovery plans").Style(title)
		ui.Text("How replicated guests start on the other cluster. Nothing here starts by itself.").Style(muted, push, single)
		ui.Button("New plan").OnClick(func() {
			editing.Set(&client.RecoveryPlan{Settle: 60, Shutdown: 180, Groups: []client.RecoveryGroup{{Name: "Group 1"}}})
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		for _, kind := range []string{client.Rehearsal, client.Relocate, client.Emergency} {
			ui.Button(runKinds[kind]).Disabled(busy).OnClick(with(func(p client.RecoveryPlan) { starting.Set(&recovering{p, kind}) }))
		}
		ui.Box().Style(push)
		ui.Button("Open the last run").Disabled(func() bool { p := current.Get(); return p == nil || len(p.Runs) == 0 }).OnClick(with(func(p client.RecoveryPlan) { show(p, p.Runs[0].ID) }))
		ui.Button("Change").Disabled(busy).OnClick(with(func(p client.RecoveryPlan) { editing.Set(&p) }))
		ui.Button("Delete").Disabled(busy).OnClick(with(func(p client.RecoveryPlan) {
			q.ask("Delete the plan “"+p.Name+"”?", "Its order, its networks and the record of its runs are lost. No machine changes, and replication goes on.", func() {
				a.change("The plan is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteRecovery(ctx, p.ID) }, l.again)
			})
		}))
	})
	l.shows("There is no recovery plan yet. Replicate some guests first, and then say here in which order they start.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Plan", MinWidth: 120}, {Title: "From", Width: 95}, {Title: "To", Width: 95}, {Title: "Guests", Width: 65, Align: s.End}, {Title: "Last run", Width: 120}, {Title: "Result", Width: 105}, {Title: "When", Width: 140}, {Title: "Last good rehearsal", MinWidth: 140}}, func(p client.RecoveryPlan, col int) {
		n, last, result, at := 0, "never", "–", "–"
		for _, g := range p.Groups {
			n += len(g.Guests)
		}
		if len(p.Runs) > 0 {
			r := p.Runs[0]
			last, result, at = runKinds[r.Kind], siteStates[r.Status], dated(&r.Created)
		}
		good := "none of late"
		if i := slices.IndexFunc(p.Runs, func(r client.RecoveryRun) bool { return r.Kind == client.Rehearsal && r.Status == "done" }); i >= 0 {
			good = ago(p.Runs[i].Finished)
		}
		text := ui.Text([...]string{p.Name, p.SourceName, p.TargetName, itoa(n), last, result, at, good}[col]).Style(single)
		if col == 5 && len(p.Runs) > 0 && slices.Contains([]string{"waiting", "interrupted", "failed"}, p.Runs[0].Status) {
			text.Style(warning, s.FontWeight(s.Bold))
		}
	}).Select(chosen).OnActivate(func(p client.RecoveryPlan) {
		if len(p.Runs) > 0 {
			show(p, p.Runs[0].ID)
		}
	}).RowLabel(func(p client.RecoveryPlan) string { return p.Name }).Label("Recovery plans").Style(s.Grow(1))
	a.planSite(editing, l.again)
	a.startRecovery(starting, show)
}

type recovering struct {
	client.RecoveryPlan
	kind string
}

var runHelp = map[string]string{
	client.Rehearsal: "The copies are cloned, the clones start without a way out, and they are deleted at the end. The guests and their copies are not touched.",
	client.Relocate:  "The guests are shut down, copied once more and started on the other cluster. They are off for that time. The old machines stay, switched off, and do not start by themselves any more.",
	client.Emergency: "The copies start as they are. What changed since the last copy is lost.",
}

// startRecovery is the dialog before a run. It shows what a person has to know.
func (a *App) startRecovery(opened *ui.Signal[*recovering], show func(client.RecoveryPlan, string)) {
	ui.DialogFor(opened, func(v *recovering, panel ui.Element) {
		panel.Label(runKinds[v.kind]).Style(s.Width(620), s.MaxWidth(620))
		look, typed := ui.NewSignal(false), ui.NewSignal("")
		ui.Text(runKinds[v.kind] + " of “" + v.Name + "”").Style(title)
		ui.Text(runHelp[v.kind])
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Readiness, error) {
			r, err := c.CheckRecovery(ctx, v.ID)
			return []client.Readiness{r}, err
		})
		if v.kind == client.Emergency {
			ui.Text("The guests on "+v.SourceName+" may still run, even if it does not answer. Two running copies of a guest destroy its data: both write, both answer under the same address, and nobody can join the two again. Make sure that the old machines are off, and stay off, before you go on.").Style(warning, s.FontWeight(s.Bold))
		}
		settled(l, func(r client.Readiness) {
			if r.Source == "silent" {
				ui.Text(v.SourceName + " does not answer. Nobody knows what still runs there.").Style(warning)
			}
			ui.ScrollView().Style(s.MaxHeight(260), s.Width(s.Fill)).Children(func() {
				for _, g := range r.Guests {
					text := labelled(g.VMID, g.Name) + ": the copy was made " + ago(g.Taken)
					if g.Taken == nil {
						text = labelled(g.VMID, g.Name) + " has no copy"
					} else if g.Late {
						text += ", which is older than its plan allows"
					}
					if g.Runs {
						text += ". It runs on " + v.SourceName + " now"
					}
					line := ui.Text(strings.Join(append([]string{text + "."}, g.Problems...), " ")).Style(s.Padding(3, 0))
					if g.Taken == nil || g.Late || len(g.Problems) > 0 || g.Runs && v.kind == client.Emergency {
						line.Style(warning)
					}
				}
			})
		})
		switch v.kind {
		case client.Rehearsal:
			ui.Checkbox(look, "Wait before the clones are deleted, so that I can look at them")
		case client.Emergency:
			ui.Field("Type the name of the plan to go on", func() { ui.TextInput(typed) }).Description(v.Name)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			start := map[string]string{client.Rehearsal: "Start the rehearsal", client.Relocate: "Shut down and move", client.Emergency: "Start the copies"}[v.kind]
			ui.Button(start).Disabled(func() bool { return v.kind == client.Emergency && typed.Get() != v.Name }).OnClick(func() {
				confirm, pause := typed.Peek(), look.Peek()
				opened.Set(nil)
				var run string
				a.change("“"+v.Name+"” has started", func(ctx context.Context, c *client.Client) (err error) {
					run, err = c.Recover(ctx, v.ID, v.kind, confirm, pause)
					return err
				}, func() { show(v.RecoveryPlan, run) })
			})
		})
	})
}

// recoveryRun shows a run step by step.
func (a *App) recoveryRun(p client.RecoveryPlan, id string, back func()) {
	l := load(a, 2*time.Second, func(ctx context.Context, c *client.Client) ([]client.RecoveryRun, error) {
		r, err := c.Recovery(ctx, id)
		return []client.RecoveryRun{r}, err
	})
	run := func() *client.RecoveryRun {
		if all := l.list.Get(); len(all) > 0 {
			return &all[0]
		}
		return nil
	}
	steps := ui.NewMemoFunc(func() []client.RecoveryStep {
		if r := run(); r != nil {
			return r.Steps
		}
		return nil
	}, nil)
	stands := func() bool { r := run(); return r != nil && (r.Status == "waiting" || r.Status == "interrupted") }
	step := func() *client.RecoveryStep {
		if r := run(); r != nil && stands() {
			return r.Current()
		}
		return nil
	}
	q := questions()
	do := func(done string, f func(context.Context, *client.Client) error) { a.change(done, f, l.again) }
	goOn := func(at *client.RecoveryStep, what string, once bool) {
		if at == nil {
			return
		}
		do("The run goes on", func(ctx context.Context, c *client.Client) error { return c.GoOn(ctx, id, at.Position, what, once) })
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string {
			if r := run(); r != nil {
				return runKinds[r.Kind] + " of “" + p.Name + "”"
			}
			return p.Name
		}).Style(title, push)
		ui.Text(func() string {
			if r := run(); r != nil {
				text := map[string]string{"running": "It goes on.", "waiting": "It waits for you.", "interrupted": "It was interrupted.", "done": "It went well.", "failed": "It failed.", "ended": "It was given up."}[r.Status]
				if r.Ending && r.Status == "running" {
					text = "It cleans up."
				}
				return "Started " + dated(&r.Created) + " by " + cmp.Or(reason(r.By), "–") + ". " + text
			}
			return ""
		}).Style(muted, single)
	})
	l.shows("")
	ui.Show(func() bool { r := run(); return r != nil && r.Error != nil && r.Open() }, func() {
		ui.Text(func() string {
			if v := step(); v != nil && v.Error != nil {
				return v.Title + ": " + *v.Error
			}
			if r := run(); r != nil {
				return reason(r.Error)
			}
			return ""
		}).Style(warning, s.FontWeight(s.Bold), s.Padding(4, 12))
	})
	ui.Row().Style(bar).Children(func() {
		ui.PrimaryButton(func() string {
			switch v := step(); {
			case v != nil && v.Kind == "look":
				return "I have looked, clean up"
			case v != nil && (v.Status == "failed" || v.Status == "interrupted"):
				return "Try again and go on"
			}
			return "Go on"
		}).Disabled(func() bool { return step() == nil }).OnClick(func() { goOn(ui.Untrack(step), "go", false) })
		ui.Button("Only the next step").Disabled(func() bool { v := step(); return v == nil || v.Kind == "look" }).OnClick(func() { goOn(ui.Untrack(step), "go", true) })
		ui.Button("Leave this out").Disabled(func() bool { v := step(); return v == nil || v.Kind == "look" }).OnClick(func() {
			v := ui.Untrack(step)
			if v == nil {
				return
			}
			text := "The other steps of this guest are left out too. If this run switched it off and its copy has not taken over, it starts again on " + p.SourceName + "."
			switch v.Kind {
			case "remove":
				text = "The clone stays, and you delete it by hand."
			case "prove", "aside", "back", "wait":
				text = "Only this step is left out."
			}
			q.ask("Leave out “"+v.Title+"”?", text, func() { goOn(v, "leave", false) })
		})
		ui.Show(func() bool { v := step(); return v != nil && v.Kind == "away" && v.Status == "failed" }, func() {
			ui.Button("Start it all the same").OnClick(func() {
				v := ui.Untrack(step)
				q.ask("Start the copy although the guest runs?", "Both then write different data and answer under the same address. Nobody can join the two again, so one side is lost. Do this only if the old machine must not matter any more.", func() { goOn(v, "anyway", false) })
			})
		})
		ui.Box().Style(push)
		ui.Button("Pause").Disabled(func() bool { r := run(); return r == nil || r.Status != "running" }).OnClick(func() {
			do("The run is paused", func(ctx context.Context, c *client.Client) error { return c.PauseRecovery(ctx, id) })
		})
		ui.Button("Give up").Disabled(func() bool { return !stands() }).OnClick(func() {
			r := ui.Untrack(run)
			if r == nil {
				return
			}
			text := map[string]string{
				client.Rehearsal: "The clones are deleted. The guests and their copies stay as they are.",
				client.Relocate:  "Guests that have not moved yet start again on " + p.SourceName + ". Those that have moved stay on " + p.TargetName + ".",
				client.Emergency: "Copies that have started stay on. The old machines are not kept from starting again when " + p.SourceName + " is back.",
			}[r.Kind]
			q.ask("Give up this run?", text, func() {
				do("The run is given up", func(ctx context.Context, c *client.Client) error { return c.EndRecovery(ctx, id) })
			})
		})
	})
	states := map[string]string{"open": "–", "running": "now", "waiting": "waits for you", "done": "good", "failed": "failed", "interrupted": "interrupted", "skipped": "left out"}
	ui.Table(steps, func(v client.RecoveryStep) string { return itoa(v.Position) }, []ui.TableColumn{{Title: "Step", MinWidth: 330}, {Title: "State", Width: 110}, {Title: "Machine", Width: 120}, {Title: "Result", MinWidth: 280}}, func(v client.RecoveryStep, col int) {
		machine := "–"
		if v.Detail.Machine != 0 {
			machine = itoa(v.Detail.Machine) + " on " + v.Detail.Node
		}
		text := ui.Text([...]string{v.Title, states[v.Status], machine, strings.Join(slices.DeleteFunc([]string{reason(v.Error), proofs[v.Detail.Proof], v.Detail.Note}, func(t string) bool { return t == "" }), " ")}[col]).Style(single)
		if v.Status == "failed" || v.Status == "interrupted" {
			text.Style(warning)
		}
	}).RowLabel(func(v client.RecoveryStep) string { return v.Title }).Label("Steps").Style(s.Grow(1))
}

// groupForm and siteNet are lines of the form of a plan.
type groupForm struct {
	key        int
	name, wait *ui.Signal[string]
	guests     *ui.Signal[[]string]
}

type siteNet struct {
	key           int
	from, to, tag *ui.Signal[string]
}

// planning is the dialog that makes or changes a plan.
func (a *App) planSite(opened *ui.Signal[*client.RecoveryPlan], done func()) {
	ui.DialogFor(opened, func(p *client.RecoveryPlan, panel ui.Element) {
		fresh := p.ID == ""
		heading := "Change the plan"
		if fresh {
			heading = "New recovery plan"
		}
		panel.Label(heading).Style(s.Width(680), s.MaxWidth(680))
		ui.Text(heading).Style(title)
		plans := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ReplicationPlan, error) {
			return c.Replication(ctx)
		})
		settledOr(plans, func(all []client.ReplicationPlan) {
			// A plan is for a way that replication goes already.
			var ways []client.Named
			names := map[int]string{}
			for _, r := range all {
				way := client.Named{ID: r.Source + " " + r.Target, Name: r.SourceName + " to " + r.TargetName}
				if !slices.Contains(ways, way) {
					ways = append(ways, way)
				}
			}
			if own := p.Source + " " + p.Target; !fresh && !slices.Contains(idsOf(ways, ""), own) {
				ways = append(ways, client.Named{ID: own, Name: p.SourceName + " to " + p.TargetName})
			}
			if len(ways) == 0 {
				ui.Text("No guest is replicated yet. Make a replication plan first.").Style(warning)
				ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(nil) }) })
				return
			}
			start := ways[0].ID
			if !fresh {
				start = p.Source + " " + p.Target
			}
			way, name := ui.NewSignal(start), ui.NewSignal(p.Name)
			settle, shutdown := ui.NewSignal(itoa(p.Settle)), ui.NewSignal(itoa(p.Shutdown))
			isolated := ui.NewSignal(cmp.Or(p.Isolated, nothing))
			next := 0
			groups := ui.NewSignalFunc([]groupForm(nil), nil)
			nets := ui.NewSignalFunc([]siteNet(nil), nil)
			addGroup := func(g client.RecoveryGroup) {
				next++
				f := groupForm{next, ui.NewSignal(cmp.Or(g.Name, "Group "+itoa(len(groups.Peek())+1))), ui.NewSignal(itoa(g.Wait)), ui.NewSignalFunc([]string{}, slices.Equal[[]string])}
				var chosen []string
				for _, n := range g.Guests {
					chosen = append(chosen, labelled(n, names[n]))
				}
				f.guests.Set(chosen)
				groups.Set(append(slices.Clone(groups.Peek()), f))
			}
			addNet := func(n client.RecoveryNet) {
				next++
				tag := ""
				if n.Tag > 0 {
					tag = itoa(n.Tag)
				}
				nets.Set(append(slices.Clone(nets.Peek()), siteNet{next, ui.NewSignal(n.From), ui.NewSignal(n.To), ui.NewSignal(tag)}))
			}
			for _, r := range all {
				for _, g := range r.Guests {
					names[g.VMID] = g.Name
				}
			}
			for _, g := range p.Groups {
				addGroup(g)
			}
			for _, n := range p.Networks {
				addNet(n)
			}
			copied := func() (out []string) {
				for _, r := range all {
					if r.Source+" "+r.Target == way.Get() {
						for _, g := range r.Guests {
							out = append(out, labelled(g.VMID, g.Name))
						}
					}
				}
				for _, g := range p.Groups { // one that is not replicated any more
					for _, n := range g.Guests {
						if l := labelled(n, names[n]); !fresh && !slices.Contains(out, l) {
							out = append(out, l)
						}
					}
				}
				slices.SortFunc(out, func(a, b string) int { return cmp.Compare(number(a), number(b)) })
				return out
			}

			plan := func() (out client.RecoveryPlan, problem string) {
				source, target, _ := strings.Cut(way.Get(), " ")
				out = client.RecoveryPlan{ID: p.ID, Name: strings.TrimSpace(name.Get()), Source: source, Target: target}
				if v := isolated.Get(); v != nothing {
					out.Isolated = v
				}
				for _, n := range []struct {
					text *ui.Signal[string]
					to   *int
				}{{settle, &out.Settle}, {shutdown, &out.Shutdown}} {
					v, err := strconv.Atoi(strings.TrimSpace(n.text.Get()))
					if err != nil || v < 10 || v > 3600 {
						return out, "The seconds must be whole numbers from 10 to 3600."
					}
					*n.to = v
				}
				seen := map[int]bool{}
				for _, g := range groups.Get() {
					wait, ok := whole(g.wait.Get())
					if !ok || wait != nil && *wait < 0 {
						return out, "The wait after a group must be a whole number of seconds."
					}
					one := client.RecoveryGroup{Name: strings.TrimSpace(g.name.Get()), Guests: numbersOf(g.guests.Get())}
					if wait != nil {
						one.Wait = *wait
					}
					if len(one.Guests) == 0 {
						return out, "Choose guests for each group, or take the group out."
					}
					for _, n := range one.Guests {
						if seen[n] {
							return out, "“" + names[n] + "” is in two groups."
						}
						seen[n] = true
					}
					out.Groups = append(out.Groups, one)
				}
				for _, n := range nets.Get() {
					tag, ok := whole(n.tag.Get())
					one := client.RecoveryNet{From: strings.TrimSpace(n.from.Get()), To: n.to.Get()}
					if !ok || tag != nil && (*tag < 1 || *tag > 4094) {
						return out, "A VLAN is a number from 1 to 4094, or empty."
					}
					if tag != nil {
						one.Tag = *tag
					}
					if one.From == "" || one.To == "" {
						return out, "Each network needs a bridge on both sides."
					}
					out.Networks = append(out.Networks, one)
				}
				switch {
				case out.Name == "":
					return out, "Give the plan a name."
				case len(out.Groups) == 0:
					return out, "The plan needs a group."
				}
				return out, ""
			}

			scrolled(func() {
				beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
					ui.Field("From and to", func() {
						ui.SelectNamed(way, idsOf(ways, ""), nameIn(ways, "", "")).Disabled(!fresh).Style(wide)
					})
				})
				ui.Text("The groups start one after another, in this order. A planned move shuts them down the other way round.").Style(muted)
				ui.For(groups, func(g groupForm) int { return g.key }, func(g groupForm) {
					ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.End)).Children(func() {
						ui.Column().Style(s.Width(130)).Children(entry("Group", g.name))
						ui.Column().Style(s.Grow(1), s.Basis(0)).Children(func() {
							ui.Field("Guests", func() { ui.MultiSelect(g.guests, copied).Placeholder("Choose").Style(wide, s.MaxWidth(400)) })
						})
						ui.Column().Style(s.Width(110)).Children(entry("Seconds after it", g.wait))
						ui.Button("Take out").Disabled(func() bool { return len(groups.Get()) < 2 }).OnClick(func() {
							groups.Set(slices.DeleteFunc(slices.Clone(groups.Peek()), func(v groupForm) bool { return v.key == g.key }))
						})
					})
				})
				ui.Row().Children(func() { ui.Button("Add a group").OnClick(func() { addGroup(client.RecoveryGroup{}) }) })
				ui.Text("Networks that have another name on the other side. The others stay as they are. A public address stays with its cluster, so the copy of a guest has none.").Style(muted)
				ui.DynamicOn(way.Get, func(v string) {
					_, target, _ := strings.Cut(v, " ")
					bridges := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) {
						var out []string
						for _, r := range all {
							if r.Target != target {
								continue
							}
							found, err := c.Bridges(ctx, target, r.Node)
							if err != nil {
								return out, err
							}
							for _, b := range found {
								if !slices.Contains(out, b) {
									out = append(out, b)
								}
							}
						}
						slices.Sort(out)
						return out, nil
					})
					ui.Show(func() bool { return bridges.problem.Get() != "" }, func() { ui.Text(bridges.problem).Style(warning) })
					options := func(also string) []string {
						out := slices.Clone(bridges.list.Get())
						if also != "" && also != nothing && !slices.Contains(out, also) {
							out = append(out, also)
						}
						return out
					}
					ui.For(nets, func(n siteNet) int { return n.key }, func(n siteNet) {
						ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.End)).Children(func() {
							ui.Column().Style(s.Grow(1), s.Basis(0)).Children(entry("Bridge on the source", n.from))
							ui.Column().Style(s.Grow(1), s.Basis(0)).Children(func() {
								ui.Field("Bridge on the target", func() { ui.Select(n.to, func() []string { return options(n.to.Get()) }).Style(wide) })
							})
							ui.Column().Style(s.Width(130)).Children(entry("VLAN, if another", n.tag))
							ui.Button("Take out").OnClick(func() {
								nets.Set(slices.DeleteFunc(slices.Clone(nets.Peek()), func(v siteNet) bool { return v.key == n.key }))
							})
						})
					})
					ui.Row().Children(func() { ui.Button("Add a network").OnClick(func() { addNet(client.RecoveryNet{From: "vmbr0"}) }) })
					ui.Field("Network of a rehearsal", func() {
						ui.Select(isolated, func() []string { return append([]string{nothing}, options(isolated.Get())...) }).Style(wide)
					}).Description("A bridge without ports and without an address of the node, or none.")
				})
				beside(
					func() {
						ui.Field("Seconds a guest must run", func() { ui.TextInput(settle) }).Description("Less if its guest agent answers.")
					},
					func() {
						ui.Field("Seconds to shut down", func() { ui.TextInput(shutdown) }).Description("Nothing is forced off after that.")
					},
				)
			})
			ui.Text(func() string { _, problem := plan(); return problem }).Style(muted)
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
				ui.PrimaryButton("Save").Disabled(func() bool { _, problem := plan(); return problem != "" }).OnClick(func() {
					out := ui.Untrack(func() client.RecoveryPlan { out, _ := plan(); return out })
					opened.Set(nil)
					a.change("The plan “"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveRecovery(ctx, out) }, done)
				})
			})
		})
	})
}

// settledOr shows a list that may be empty once it is read.
func settledOr[T any](l *loaded[T], view func([]T)) {
	ui.DynamicOn(func() bool { return l.first.Get() || l.problem.Get() != "" }, func(waits bool) {
		if waits {
			l.shows("")
			return
		}
		view(l.list.Peek())
	})
}
