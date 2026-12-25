package app

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	zoneModes     = []string{client.ZoneOff, client.ZoneWatched, client.ZoneEnforced}
	zoneFrom      = map[string]string{"typed": "typed in", "config": "configuration", "given": "given out here", "guest": "the guest says so"}
	zoneRunStates = map[string]string{"running": "It goes on.", "waiting": "It waits for you.", "interrupted": "It was interrupted.", "done": "It is through.", "ended": "It was closed before its end."}
	zoneSteps     = map[string]string{"open": "–", "running": "now", "done": "done", "failed": "failed", "interrupted": "interrupted"}
)

// zoneSelf is the source of a line that means the zone itself.
const zoneSelf = "self"

// zonePlace is the cluster that shows, and what of it.
type zonePlace struct {
	client.ZoneCluster
	shown *ui.Signal[string] // "", plan, clear, refused or the id of a run
}

// guestZones is the page that keeps guests of a cluster apart.
func (a *App) guestZones() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ZoneCluster, error) { return c.ZoneClusters(ctx) })
	settledOr(l, func(all []client.ZoneCluster) {
		if len(all) == 0 {
			ui.Text("There is no cluster whose zones you may see.").Style(muted, s.Padding(8, 12))
			return
		}
		start := all[0].ID
		if i := slices.IndexFunc(all, func(c client.ZoneCluster) bool { return c.Zones > 0 }); i >= 0 {
			start = all[i].ID
		}
		chosen, shown := ui.NewSignal(start), ui.NewSignal("")
		ui.Row().Style(bar).Children(func() {
			ui.Text("Guest zones").Style(title)
			ui.Text("Which guests may talk to each other. Nothing changes in Proxmox until you apply it.").Style(muted, push, single)
			var names []client.Named
			for _, c := range all {
				names = append(names, client.Named{ID: c.ID, Name: c.Name})
			}
			ui.SelectNamed(chosen, idsOf(names, ""), nameIn(names, "", "")).Label("Cluster").Style(s.Width(200)).Disabled(func() bool { return shown.Get() != "" })
		})
		ui.DynamicOn(func() string { return chosen.Get() + " " + shown.Get() }, func(string) {
			at := zonePlace{*pick(all, func(c client.ZoneCluster) string { return c.ID }, chosen.Peek()), shown}
			switch what := shown.Peek(); what {
			case "":
				a.zoneList(at)
			case "plan", "clear":
				a.zonePlan(at, what == "clear")
			case "refused":
				a.zoneRefused(at)
			default:
				a.zoneRun(at, what)
			}
		})
	})
}

func (a *App) zoneBook(at zonePlace, every time.Duration) *loaded[client.ZoneBook] {
	return load(a, every, func(ctx context.Context, c *client.Client) ([]client.ZoneBook, error) {
		b, err := c.Zones(ctx, at.ID)
		return []client.ZoneBook{b}, err
	})
}

// zoneCalled names a zone, or says that it is gone.
func zoneCalled(all []client.GuestZone, id string) string {
	if z := pick(all, func(z client.GuestZone) string { return z.ID }, id); z != nil {
		return z.Name
	}
	return "a zone that is gone"
}

// zoneTraffic says what a line lets in.
func zoneTraffic(proto, ports string) string {
	switch {
	case proto == "":
		return "everything"
	case ports == "":
		return proto
	}
	return proto + " " + strings.ReplaceAll(ports, ":", "-")
}

func zoneLine(z client.GuestZone, r client.ZoneRule, all []client.GuestZone) string {
	from := "anywhere"
	switch {
	case r.Source == "net":
		from = r.Net
	case r.Source == "zone" && r.Zone == z.ID:
		from = "itself"
	case r.Source == "zone":
		from = zoneCalled(all, r.Zone)
	}
	return zoneTraffic(r.Proto, r.Ports) + " from " + from
}

func zoneMode(z client.GuestZone) string {
	text := z.Mode
	if z.Mode == client.ZoneWatched && z.Applied == z.Mode && z.Since != nil {
		text += " since " + z.Since.Local().Format("2006-01-02")
	}
	if z.Mode != z.Applied {
		text += ", now " + z.Applied
	}
	return text
}

func (a *App) zoneList(at zonePlace) {
	l := a.zoneBook(at, 10*time.Second)
	// How Proxmox differs, looked at once as the page opens and after a change.
	plan := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ZonePlan, error) {
		b, err := c.Zones(ctx, at.ID)
		if err != nil || !slices.ContainsFunc(b.Zones, func(z client.GuestZone) bool { return z.Made || z.Mode != client.ZoneOff }) {
			return nil, err
		}
		p, err := c.ZoneChanges(ctx, at.ID, nil, false)
		return []client.ZonePlan{p}, err
	})
	again := func() { l.again(); plan.again() }
	book := func() client.ZoneBook {
		if all := l.list.Get(); len(all) > 0 {
			return all[0]
		}
		return client.ZoneBook{}
	}
	id := func(z client.GuestZone) string { return z.ID }
	rows := ui.NewMemoFunc(func() []client.GuestZone { return book().Zones }, nil)
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.GuestZone](nil)
	current := ui.NewMemoFunc(func() *client.GuestZone { return pick(rows.Get(), id, chosen.Get()) }, nil)
	open := func() bool { r := book().Run; return r != nil && (r.Stands() || r.Status == "running") }
	locked := func() bool { return !at.MayChange || l.first.Get() || open() }
	q := questions()
	with := func(f func(client.GuestZone)) func() {
		return func() {
			if z := current.Peek(); z != nil {
				f(*z)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("New zone").Disabled(locked).OnClick(func() { editing.Set(&client.GuestZone{Mode: client.ZoneOff}) })
		ui.Button("Change").Disabled(func() bool { return locked() || current.Get() == nil }).OnClick(with(func(z client.GuestZone) { editing.Set(&z) }))
		ui.Button("Delete").Disabled(func() bool { z := current.Get(); return locked() || z == nil || z.Made }).OnClick(with(func(z client.GuestZone) {
			q.ask("Delete the zone “"+z.Name+"”?", "Its guests and its lines are lost here. Nothing of it is in Proxmox.", func() {
				a.change("The zone is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteGuestZone(ctx, at.ID, z.ID) }, again)
			})
		}))
		ui.Box().Style(push)
		ui.Button("What nothing allows").OnClick(func() { at.shown.Set("refused") })
		ui.Button("The last run").Disabled(func() bool { return book().Run == nil }).OnClick(func() { at.shown.Set(ui.Untrack(book).Run.ID) })
		ui.Button("Take everything away").Disabled(locked).OnClick(func() { at.shown.Set("clear") })
		ui.PrimaryButton("Look at the changes").Disabled(func() bool { return l.first.Get() || open() }).OnClick(func() { at.shown.Set("plan") })
	})
	differs := func() string {
		r, all := book().Run, plan.list.Get()
		switch {
		case r != nil && r.Stands():
			return "The last run has not come to its end. Open it to go on or to close it. " + reason(r.Error)
		case r != nil && r.Status == "running":
			return "A run goes on now."
		case plan.problem.Get() != "":
			return "Nobody knows whether Proxmox still has what is set: " + plan.problem.Get()
		case len(all) == 0 || !all[0].Settles:
			return ""
		case all[0].Outside:
			return "Proxmox differs from what was applied. Somebody changed it there, or a guest has changed. Look at the changes and apply them again."
		}
		return "What is set here is not applied yet."
	}
	ui.Show(func() bool { return differs() != "" }, func() {
		ui.Text(differs).Style(warning, s.FontWeight(s.Bold), s.Padding(4, 12)).Selectable()
	})
	ui.Show(func() bool { return book().Problem != "" }, func() {
		ui.Text(func() string { return "The addresses could not be read " + ago(book().Looked) + ": " + book().Problem }).Style(warning, s.Padding(4, 12)).Selectable()
	})
	l.shows("")
	ui.Show(func() bool { return !l.first.Get() && l.problem.Get() == "" && len(rows.Get()) == 0 }, func() {
		ui.Text("There is no zone yet. Make one for each kind of guest, such as web and database, and watch them before you enforce them.").Style(muted, s.Padding(8, 12))
	})
	ui.Table(rows, id, []ui.TableColumn{{Title: "Zone", MinWidth: 130}, {Title: "State", MinWidth: 190}, {Title: "Guests", Width: 65, Align: s.End}, {Title: "What may come in", MinWidth: 400}}, func(z client.GuestZone, col int) {
		var in []string
		for _, r := range z.Rules {
			in = append(in, zoneLine(z, r, rows.Peek()))
		}
		ui.Text([...]string{z.Name, zoneMode(z), itoa(len(z.Guests)), cmp.Or(strings.Join(in, "; "), "nothing")}[col]).Style(single)
	}).Select(chosen).OnActivate(func(z client.GuestZone) {
		if !ui.Untrack(locked) {
			editing.Set(&z)
		}
	}).RowLabel(func(z client.GuestZone) string { return z.Name }).Label("Zones").Style(s.Grow(1))
	ui.Text(func() string {
		if z := current.Get(); z != nil {
			return "Guests of “" + z.Name + "”"
		}
		return "Choose a zone to see its guests."
	}).Style(s.FontWeight(s.Bold), s.Padding(8, 12))
	guests := ui.NewMemoFunc(func() []client.ZoneMember {
		if z := current.Get(); z != nil {
			return z.Guests
		}
		return nil
	}, nil)
	ui.Table(guests, func(m client.ZoneMember) int { return m.VMID }, []ui.TableColumn{{Title: "Guest", MinWidth: 160}, {Title: "Addresses", MinWidth: 500}}, func(m client.ZoneMember, col int) {
		var known []string
		for _, f := range m.Found {
			text := f.IP + " (" + zoneFrom[f.From]
			if f.Old {
				text += ", some time ago"
			}
			known = append(known, text+")")
		}
		where := cmp.Or(strings.Join(known, ", "), "not known yet")
		if m.Gone {
			where = "deleted in Proxmox"
		}
		text := ui.Text([...]string{labelled(m.VMID, m.Name), where}[col]).Style(single)
		if col == 1 && (m.Gone || len(known) == 0) {
			text.Style(warning)
		}
	}).RowLabel(func(m client.ZoneMember) string { return labelled(m.VMID, m.Name) }).Label("Guests of the zone").Style(s.Height(240))
	a.zoneEditor(at, editing, func() []client.GuestZone { return rows.Peek() }, again)
}

// zoneChange is one line of the list of changes.
type zoneChange struct {
	key                 int
	step, change, state string
	bad                 bool
}

func zoneChanges(steps []client.ZoneStep) (out []zoneChange) {
	for i, v := range steps {
		state := zoneSteps[v.Status]
		if v.Note != "" {
			state += ". " + v.Note
		}
		row := zoneChange{step: itoa(i+1) + ". " + v.Title, state: state, bad: v.Status == "failed" || v.Status == "interrupted"}
		for _, text := range append(slices.Clone(v.Changes), []string{""}[min(len(v.Changes), 1):]...) {
			row.key, row.change = len(out), text
			out = append(out, row)
			row.step, row.state = "", ""
		}
	}
	return out
}

// zonePlan shows every change before it is made.
func (a *App) zonePlan(at zonePlace, clear bool) {
	on := ui.NewSignalFunc([]int(nil), slices.Equal[[]int])
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ZonePlan, error) {
		p, err := c.ZoneChanges(ctx, at.ID, on.Peek(), clear)
		return []client.ZonePlan{p}, err
	})
	stale := ui.NewSignal(false) // the list is read again
	again := func() { stale.Set(true); l.again() }
	ui.Effect(func() { l.list.Get(); l.problem.Get(); stale.Set(false) })
	plan := func() client.ZonePlan {
		if all := l.list.Get(); len(all) > 0 {
			return all[0]
		}
		return client.ZonePlan{}
	}
	q := questions()
	heading, label := "What applying changes in Proxmox", "Apply"
	if clear {
		heading, label = "Take everything away", "Take it away"
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(func() { at.shown.Set("") })
		ui.Text(heading).Style(title, push)
		ui.Button("Compare again").Disabled(stale.Get).OnClick(again)
		ui.PrimaryButton(label).Disabled(func() bool {
			p := plan()
			return !at.MayChange || stale.Get() || l.first.Get() || l.problem.Get() != "" || len(p.Problems) > 0 || !p.Settles
		}).OnClick(func() {
			p, chosen := ui.Untrack(plan), on.Peek()
			n := len(zoneChanges(p.Steps))
			text := "What nothing allows is refused from then on in enforced zones. Connections that are open now stay open. Each change is made one after the other, and the first that fails stops the run."
			if clear {
				text = "No zone filters anything afterwards, and all of them are set to off. The zones stay here, so you can apply them again. Rules that somebody made by hand stay."
			}
			q.ask(map[bool]string{true: "Take everything away?", false: "Make " + counted(n, "change", "changes") + "?"}[clear], text, func() {
				var run string
				a.change("The run has started", func(ctx context.Context, c *client.Client) (err error) {
					run, err = c.ApplyZones(ctx, at.ID, p.Print, chosen, clear)
					return err
				}, func() { at.shown.Set(run) })
			})
		})
	})
	if clear {
		ui.Text("All rules, groups and sets that carry the mark [pc-microseg] go, also those of an earlier installation. What was switched on here is switched off again. The guests are then reachable as before.").Style(muted, s.Padding(0, 12, 6))
	}
	l.shows("")
	ui.DynamicOn(func() string {
		p := plan()
		return strings.Join(p.Problems, "\n") + "\x00" + strings.Join(p.Warnings, "\n")
	}, func(string) {
		p := ui.Untrack(plan)
		if len(p.Problems)+len(p.Warnings) == 0 {
			return
		}
		ui.ScrollView().Style(s.MaxHeight(200), s.Width(s.Fill), s.Shrink(0)).Children(func() {
			for _, text := range p.Problems {
				ui.Text(text).Style(warning, s.FontWeight(s.Bold), s.Padding(3, 12)).Selectable()
			}
			for _, text := range p.Warnings {
				ui.Text(text).Style(warning, s.Padding(3, 12)).Selectable()
			}
		})
	})
	ui.DynamicOn(func() string {
		var out strings.Builder
		for _, o := range plan().Offers {
			out.WriteString(itoa(o.VMID) + o.Name + o.Zone + strings.Join(o.Notes, " ") + "\n")
		}
		return out.String()
	}, func(string) {
		all := ui.Untrack(plan).Offers
		if len(all) == 0 {
			return
		}
		ui.Text("The firewall of these guests is off, so their zone does not protect them. Switch it on for those you choose:").Style(s.FontWeight(s.Bold), s.Padding(8, 12, 2))
		ui.ScrollView().Style(s.MaxHeight(180), s.Width(s.Fill), s.Shrink(0)).Children(func() {
			for _, o := range all {
				ticked := ui.NewSignal(slices.Contains(on.Peek(), o.VMID))
				ui.Column().Style(s.Padding(3, 12), s.Gap(2)).Children(func() {
					ui.Checkbox(ticked, labelled(o.VMID, o.Name)+" in “"+o.Zone+"”").OnChange(func() {
						next := slices.DeleteFunc(slices.Clone(on.Peek()), func(n int) bool { return n == o.VMID })
						if ticked.Peek() {
							next = append(next, o.VMID)
						}
						on.Set(next)
						again()
					})
					ui.Text(strings.Join(o.Notes, " ")).Style(muted)
				})
			}
		})
	})
	ui.Show(func() bool { return !l.first.Get() && l.problem.Get() == "" && len(plan().Steps) == 0 }, func() {
		ui.Text(func() string {
			if plan().Settles {
				return "Proxmox needs no change. Applying only marks the zones as they are set."
			}
			return "Proxmox has exactly what is set here."
		}).Style(muted, s.Padding(8, 12))
	})
	ui.Table(ui.NewMemoFunc(func() []zoneChange { return zoneChanges(plan().Steps) }, slices.Equal), func(v zoneChange) int { return v.key }, []ui.TableColumn{{Title: "Step", MinWidth: 300}, {Title: "Change", MinWidth: 560}}, func(v zoneChange, col int) {
		ui.Text([...]string{v.step, v.change}[col]).Style(single)
	}).RowLabel(func(v zoneChange) string { return v.step + " " + v.change }).Label("Changes").Style(s.Grow(1))
}

// zoneRun shows a run step by step.
func (a *App) zoneRun(at zonePlace, id string) {
	l := load(a, 2*time.Second, func(ctx context.Context, c *client.Client) ([]client.ZoneRun, error) {
		r, err := c.ZoneRun(ctx, at.ID, id)
		return []client.ZoneRun{r}, err
	})
	run := func() client.ZoneRun {
		if all := l.list.Get(); len(all) > 0 {
			return all[0]
		}
		return client.ZoneRun{}
	}
	stands := func() bool { return at.MayChange && run().Stands() }
	q := questions()
	tell := func(what, said string) {
		a.change(said, func(ctx context.Context, c *client.Client) error { return c.TellZoneRun(ctx, at.ID, id, what) }, l.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(func() { at.shown.Set("") })
		ui.Text(func() string {
			if run().Kind == "clear" {
				return "Taking everything away"
			}
			return "Applying the zones"
		}).Style(title, push)
		ui.Button("Stop after this step").Disabled(func() bool { r := run(); return !at.MayChange || r.Status != "running" || r.Stopping }).OnClick(func() { tell("stop", "The run stops after this step") })
		ui.Button("Close").Disabled(func() bool { return !stands() }).OnClick(func() {
			q.ask("Close this run?", "What it has done stays, so the zones are applied only in part. Look at the changes afterwards: they have what is left.", func() { tell("end", "The run is closed") })
		})
		ui.PrimaryButton("Continue").Disabled(func() bool { return !stands() }).OnClick(func() { tell("continue", "The run goes on") })
	})
	ui.Text(func() string {
		r := run()
		if r.ID == "" {
			return ""
		}
		state := zoneRunStates[r.Status]
		if r.Stopping && r.Status == "running" {
			state = "It stops after this step."
		}
		return "Started " + dated(&r.Created) + " by " + cmp.Or(reason(r.By), "–") + ". " + state
	}).Style(muted, s.Padding(2, 12))
	ui.Show(func() bool { return l.problem.Get() != "" || l.first.Get() }, func() { l.shows("") })
	ui.Show(func() bool { r := run(); return r.Error != nil && r.Stands() }, func() {
		ui.Text(func() string { return reason(run().Error) }).Style(warning, s.FontWeight(s.Bold), s.Padding(4, 12)).Selectable()
	})
	ui.Table(ui.NewMemoFunc(func() []zoneChange { return zoneChanges(run().Steps) }, slices.Equal), func(v zoneChange) int { return v.key }, []ui.TableColumn{{Title: "Step", MinWidth: 280}, {Title: "State", MinWidth: 110}, {Title: "Change", MinWidth: 480}}, func(v zoneChange, col int) {
		text := ui.Text([...]string{v.step, v.state, v.change}[col]).Style(single)
		if v.bad {
			text.Style(warning)
		}
	}).RowLabel(func(v zoneChange) string { return v.step + " " + v.change }).Label("Steps").Style(s.Grow(1))
}

// zoneRefused shows what no line allows, from the logs of the nodes.
func (a *App) zoneRefused(at zonePlace) {
	book := a.zoneBook(at, 0)
	spans := []client.Named{{ID: "1", Name: "Last hour"}, {ID: "24", Name: "Last day"}, {ID: "72", Name: "Last 3 days"}, {ID: "168", Name: "Last week"}}
	span, editing := ui.NewSignal("24"), ui.NewSignal[*client.GuestZone](nil)
	zones := func() []client.GuestZone {
		if all := book.list.Get(); len(all) > 0 {
			return all[0].Zones
		}
		return nil
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(func() { at.shown.Set("") })
		ui.Text("What nothing allows").Style(title, push)
		ui.SelectNamed(span, idsOf(spans, ""), nameIn(spans, "", "")).Label("Time").Style(s.Width(140))
	})
	ui.DynamicOn(span.Get, func(hours string) {
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.ZoneRefusals, error) {
			r, err := c.ZoneRefused(ctx, at.ID, number(hours))
			return []client.ZoneRefusals{r}, err
		})
		got := func() client.ZoneRefusals {
			if all := l.list.Get(); len(all) > 0 {
				return all[0]
			}
			return client.ZoneRefusals{}
		}
		key := func(v client.ZoneStranger) string {
			return strings.Join([]string{itoa(v.VMID), v.From, v.Proto, itoa(v.Port), v.Zone, map[bool]string{true: "1"}[v.LetThrough]}, " ")
		}
		rows := ui.NewMemoFunc(func() []client.ZoneStranger { return got().Rows }, nil)
		chosen := ui.NewSignal("")
		current := ui.NewMemoFunc(func() *client.ZoneStranger { return pick(rows.Get(), key, chosen.Get()) }, nil)
		ui.Row().Style(bar).Children(func() {
			ui.Button("Allow this").Disabled(func() bool {
				r := current.Get()
				return !at.MayChange || r == nil || pick(zones(), func(z client.GuestZone) string { return z.ID }, r.Zone) == nil
			}).OnClick(func() {
				r := current.Peek()
				if r == nil {
					return
				}
				z := *pick(ui.Untrack(zones), func(z client.GuestZone) string { return z.ID }, r.Zone)
				z.Rules = append(slices.Clone(z.Rules), zoneAllowing(*r))
				editing.Set(&z)
			})
			ui.Text("Read from the firewall logs of the nodes. Proxmox writes only a sample.").Style(muted, push, single)
			ui.Button("Refresh").OnClick(l.again)
		})
		ui.Show(func() bool { return len(got().Missing) > 0 || got().Cut }, func() {
			ui.Text(func() string {
				var out []string
				for _, m := range got().Missing {
					out = append(out, strings.TrimPrefix(m.Node+": ", ": ")+m.Message+".")
				}
				if got().Cut {
					out = append(out, "There is more than fits here. Choose a shorter time.")
				}
				return strings.Join(out, " ")
			}).Style(warning, s.Padding(4, 12)).Selectable()
		})
		l.shows("")
		ui.Show(func() bool { return !l.first.Get() && l.problem.Get() == "" && len(rows.Get()) == 0 }, func() {
			ui.Text("The logs have nothing. Zones must be applied and watched or enforced before anything is written.").Style(muted, s.Padding(8, 12))
		})
		ui.Table(rows, key, []ui.TableColumn{{Title: "Last", Width: 140}, {Title: "To", MinWidth: 110}, {Title: "Its zone", MinWidth: 90}, {Title: "From", MinWidth: 170}, {Title: "Of the zone", MinWidth: 90}, {Title: "What", Width: 90}, {Title: "Seen", Width: 55, Align: s.End}, {Title: "It was", Width: 95}}, func(v client.ZoneStranger, col int) {
			of, was, what := "–", "refused", v.Proto
			if v.FromZone != "" {
				of = zoneCalled(ui.Untrack(zones), v.FromZone)
			}
			if v.LetThrough {
				was = "let through"
			}
			if v.Port > 0 {
				what += " " + itoa(v.Port)
			}
			ui.Text([...]string{dated(&v.Last), labelled(v.VMID, v.Name), zoneCalled(ui.Untrack(zones), v.Zone), strings.TrimSpace(v.From + " " + v.FromGuest), of, what, itoa(v.Seen), was}[col]).Style(single)
		}).Select(chosen).RowLabel(func(v client.ZoneStranger) string {
			return labelled(v.VMID, v.Name) + " from " + v.From + " " + zoneTraffic(v.Proto, strings.TrimSuffix(itoa(v.Port), "0"[min(v.Port, 1):]))
		}).Label("What nothing allows").Style(s.Grow(1))
		a.zoneEditor(at, editing, func() []client.GuestZone { return ui.Untrack(zones) }, func() { book.again(); l.again() })
	})
}

// zoneAllowing is the line that would let some traffic in.
func zoneAllowing(v client.ZoneStranger) client.ZoneRule {
	r := client.ZoneRule{Source: "net", Net: v.From}
	if v.FromZone != "" {
		r = client.ZoneRule{Source: "zone", Zone: v.FromZone}
	}
	if slices.Contains([]string{"tcp", "udp", "icmp"}, v.Proto) {
		if r.Proto = v.Proto; v.Port > 0 && v.Proto != "icmp" {
			r.Ports = itoa(v.Port)
		}
	}
	return r
}

// zoneRuleForm and zoneTyped are lines of the form of a zone.
type zoneRuleForm struct {
	key                             int
	id                              string
	source, net, proto, ports, note *ui.Signal[string]
}

type zoneTyped struct {
	key         int
	guest, list *ui.Signal[string]
}

const (
	zoneAny     = "any"
	zoneNetwork = "net"
	zoneAll     = "All"
)

// zoneEditor is the dialog that makes or changes a zone.
func (a *App) zoneEditor(at zonePlace, opened *ui.Signal[*client.GuestZone], zones func() []client.GuestZone, done func()) {
	ui.DialogFor(opened, func(z *client.GuestZone, panel ui.Element) {
		heading := "Change the zone"
		if z.ID == "" {
			heading = "New zone"
		}
		panel.Label(heading).Style(s.Width(760), s.MaxWidth(760))
		ui.Text(heading).Style(title)
		others := slices.DeleteFunc(slices.Clone(zones()), func(o client.GuestZone) bool { return o.ID == z.ID })
		// Guests in another zone cannot be chosen.
		taken := map[int]bool{}
		for _, o := range others {
			for _, g := range o.Guests {
				taken[g.VMID] = true
			}
		}
		var free, chosen, tags []string
		tagged := map[string][]string{}
		for _, r := range guestsOf(a.inventory.Peek()) {
			if r.Cluster != at.ID || taken[r.VMID] || r.Template {
				continue
			}
			label := labelled(r.VMID, r.Name)
			free = append(free, label)
			for _, tag := range strings.FieldsFunc(r.Tags, func(c rune) bool { return c == ';' || c == ',' || c == ' ' }) {
				if tagged[tag] == nil {
					tags = append(tags, tag)
				}
				tagged[tag] = append(tagged[tag], label)
			}
		}
		slices.Sort(tags)
		next := 0
		typed := ui.NewSignalFunc([]zoneTyped(nil), nil)
		addTyped := func(guest, list string) {
			next++
			typed.Set(append(slices.Clone(typed.Peek()), zoneTyped{next, ui.NewSignal(guest), ui.NewSignal(list)}))
		}
		for _, g := range z.Guests {
			label := labelled(g.VMID, g.Name)
			if i := slices.IndexFunc(free, func(f string) bool { return number(f) == g.VMID }); i >= 0 {
				label = free[i]
			} else {
				free = append(free, label)
			}
			if chosen = append(chosen, label); len(g.Typed) > 0 {
				addTyped(label, strings.Join(g.Typed, ", "))
			}
		}
		slices.SortFunc(free, func(x, y string) int { return cmp.Compare(number(x), number(y)) })
		name, note := ui.NewSignal(z.Name), ui.NewSignal(z.Note)
		mode := ui.NewSignal(max(slices.Index(zoneModes, z.Mode), 0))
		guests := ui.NewSignalFunc(append([]string{}, chosen...), slices.Equal[[]string])
		rules := ui.NewSignalFunc([]zoneRuleForm(nil), nil)
		addRule := func(r client.ZoneRule) {
			next++
			from := r.Source
			if r.Source == "zone" {
				if from = r.Zone; r.Zone == z.ID {
					from = zoneSelf
				}
			}
			rules.Set(append(slices.Clone(rules.Peek()), zoneRuleForm{next, r.ID, ui.NewSignal(from), ui.NewSignal(r.Net), ui.NewSignal(cmp.Or(r.Proto, zoneAll)), ui.NewSignal(strings.ReplaceAll(r.Ports, ":", "-")), ui.NewSignal(r.Note)}))
		}
		for _, r := range z.Rules {
			addRule(r)
		}
		sources := []client.Named{{ID: zoneAny, Name: "Anywhere"}, {ID: zoneNetwork, Name: "A network"}, {ID: zoneSelf, Name: "This zone itself"}}
		for _, o := range others {
			sources = append(sources, client.Named{ID: o.ID, Name: "Zone " + o.Name})
		}

		zone := func() (out client.GuestZone, problem string) {
			out = client.GuestZone{ID: z.ID, Name: strings.TrimSpace(name.Get()), Note: strings.TrimSpace(note.Get()), Mode: zoneModes[mode.Get()]}
			byGuest := map[int][]string{}
			for _, t := range typed.Get() {
				list := commas(t.list.Get())
				if t.guest.Get() == "" || len(list) == 0 {
					return out, "Each typed address needs a guest and an address."
				}
				if !slices.Contains(guests.Get(), t.guest.Get()) {
					return out, "“" + t.guest.Get() + "” has a typed address, and is not in the zone."
				}
				n := number(t.guest.Get())
				byGuest[n] = append(byGuest[n], list...)
			}
			for _, n := range numbersOf(guests.Get()) {
				out.Guests = append(out.Guests, client.ZoneMember{VMID: n, Typed: byGuest[n]})
			}
			for _, r := range rules.Get() {
				one := client.ZoneRule{ID: r.id, Source: r.source.Get(), Ports: strings.TrimSpace(r.ports.Get()), Note: strings.TrimSpace(r.note.Get())}
				switch one.Source {
				case zoneAny:
				case zoneNetwork:
					if one.Net = strings.TrimSpace(r.net.Get()); one.Net == "" {
						return out, "A line from a network needs one, such as 10.0.0.0/24."
					}
				case zoneSelf:
					if one.Source, one.Zone = "zone", z.ID; z.ID == "" {
						one.Zone = zoneSelf
					}
				default:
					one.Source, one.Zone = "zone", one.Source
				}
				if one.Proto = r.proto.Get(); one.Proto == zoneAll {
					one.Proto = ""
				}
				if one.Proto != "tcp" && one.Proto != "udp" {
					one.Ports = ""
				}
				out.Rules = append(out.Rules, one)
			}
			if out.Name == "" {
				return out, "Give the zone a name."
			}
			return out, ""
		}

		scrolled(func() {
			beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, entry("Note", note))
			ui.Segmented(mode, "Off", "Watched", "Enforced")
			ui.Text(func() string {
				return [...]string{"The zone changes nothing.", "What nothing allows is let through and written into the log. Start with this.", "What nothing allows is refused and written into the log."}[mode.Get()]
			}).Style(muted)
			ui.Field("Guests", func() {
				ui.MultiSelect(guests, func() []string { return free }).Placeholder("Choose").Style(wide, s.MaxWidth(700))
			}).Description("A guest is in one zone at most. Those of other zones are not in the list.")
			if len(tags) > 0 {
				ui.Row().Style(s.Gap(6), s.Wrap(true)).Children(func() {
					for _, tag := range tags {
						ui.Button("Add all with the tag " + tag).OnClick(func() {
							all := slices.Clone(guests.Peek())
							for _, label := range tagged[tag] {
								if !slices.Contains(all, label) {
									all = append(all, label)
								}
							}
							guests.Set(all)
						})
					}
				})
			}
			ui.Text("Addresses are read from the configuration and the guest agent. Type one in only when nobody knows it, or it is wrong.").Style(muted)
			ui.For(typed, func(t zoneTyped) int { return t.key }, func(t zoneTyped) {
				ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.End)).Children(func() {
					ui.Column().Style(s.Width(220)).Children(func() {
						ui.Field("Guest", func() { ui.Select(t.guest, func() []string { return guests.Get() }).Style(wide) })
					})
					ui.Column().Style(s.Grow(1), s.Basis(0)).Children(entry("Its addresses, with commas", t.list))
					ui.Button("Take out").OnClick(func() {
						typed.Set(slices.DeleteFunc(slices.Clone(typed.Peek()), func(v zoneTyped) bool { return v.key == t.key }))
					})
				})
			})
			ui.Row().Children(func() {
				ui.Button("Type in an address").Disabled(func() bool { return len(guests.Get()) == 0 }).OnClick(func() { addTyped("", "") })
			})
			ui.Text("What may come in").Style(s.FontWeight(s.Bold))
			ui.Text("Guests of this zone may not talk to each other either, unless a line says so. What goes out is not filtered here.").Style(muted)
			ui.For(rules, func(r zoneRuleForm) int { return r.key }, func(r zoneRuleForm) {
				ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.End)).Children(func() {
					ui.Column().Style(s.Width(160)).Children(choice("From", r.source, func() []client.Named { return sources }))
					ui.Show(func() bool { return r.source.Get() == zoneNetwork }, func() {
						ui.Column().Style(s.Width(130)).Children(entry("Network", r.net))
					})
					ui.Column().Style(s.Width(100)).Children(func() {
						ui.Field("Protocol", func() { ui.Select(r.proto, []string{zoneAll, "tcp", "udp", "icmp"}).Style(wide, s.MinWidth(0)) })
					})
					ui.Show(func() bool { p := r.proto.Get(); return p == "tcp" || p == "udp" }, func() {
						ui.Column().Style(s.Width(130)).Children(entry("Ports, or none for all", r.ports))
					})
					ui.Column().Style(s.Grow(1), s.Basis(0)).Children(entry("Why", r.note))
					ui.Button("Take out").OnClick(func() {
						rules.Set(slices.DeleteFunc(slices.Clone(rules.Peek()), func(v zoneRuleForm) bool { return v.key == r.key }))
					})
				})
			})
			ui.Row().Children(func() {
				ui.Button("Add a line").OnClick(func() { addRule(client.ZoneRule{Source: zoneAny, Proto: "tcp"}) })
			})
		})
		ui.Text(func() string { _, problem := zone(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := zone(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.GuestZone { out, _ := zone(); return out })
				a.change("“"+out.Name+"” is saved. Nothing in Proxmox has changed yet", func(ctx context.Context, c *client.Client) error { return c.SaveGuestZone(ctx, at.ID, out) }, func() {
					opened.Set(nil)
					done()
				})
			})
		})
	})
}
