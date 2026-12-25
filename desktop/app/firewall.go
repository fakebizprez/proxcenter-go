package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// firewalls shows the firewall of a cluster or of a node.
func (a *App) firewalls() {
	places := ui.NewMemoFunc(func() (out []client.Named) {
		if inv := a.inventory.Get(); inv != nil {
			for _, c := range inv.Clusters {
				out = append(out, client.Named{ID: c.ID, Name: c.Name})
				for _, n := range c.Nodes {
					out = append(out, client.Named{ID: c.ID + "/" + n.Name, Name: c.Name + ", " + n.Name})
				}
			}
		}
		return out
	}, nil)
	id := func(v client.Named) string { return v.ID }
	chosen := ui.NewSignal("")
	ui.Watch(func() string {
		if all := places.Get(); pick(all, id, chosen.Get()) == nil && len(all) > 0 {
			return all[0].ID
		}
		return chosen.Get()
	}, func(now, _ string) { chosen.Set(now) })
	ui.Row().Style(bar).Children(func() {
		ui.Text("Firewall").Style(title)
		ui.Text("The one of a guest is with the guest.").Style(muted, push)
		ui.SelectNamed(chosen, func() (ids []string) {
			for _, p := range places.Get() {
				ids = append(ids, p.ID)
			}
			return ids
		}, func(key string) string {
			if p := pick(places.Get(), id, key); p != nil {
				return p.Name
			}
			return ""
		}).Label("Cluster or node").Style(s.Width(240))
	})
	ui.DynamicOn(chosen.Get, func(key string) {
		cluster, node, _ := strings.Cut(key, "/")
		w := client.Wall{Cluster: cluster, Node: node}
		rules := func() { a.wall(func() client.Wall { return w }) }
		switch {
		case key == "":
			ui.Text(func() string {
				if a.inventory.Get() == nil {
					return "Reading…"
				}
				return "There is no cluster."
			}).Style(muted, s.Padding(8, 12))
		case node != "":
			rules()
		default:
			tab := ui.NewSignal(0)
			ui.Tabs(tab, "Rules", "Groups", "Address sets", "Aliases", "Filtered guests").Style(s.Padding(0, 12))
			ui.TabPanels(tab, rules, func() { a.groups(cluster) }, func() { a.addressSets(cluster) }, func() { a.aliases(cluster) }, func() { a.filtered(cluster) }).Style(s.Grow(1), s.Align(s.Stretch))
		}
	})
}

// wall shows the switches and the rules of one firewall. Work in the background
// calls at.
func (a *App) wall(at func() client.Wall) {
	w := at()
	options := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.WallOptions, error) {
		v, err := c.WallOptions(ctx, at())
		return []client.WallOptions{v}, err
	})
	q, more := questions(), ui.NewSignal(false)
	on := func() bool { o := options.list.Get(); return len(o) > 0 && o[0]["enable"] == "1" }
	set := func(done string, v map[string]any) {
		a.change(done, func(ctx context.Context, c *client.Client) error { return c.SetWall(ctx, at(), v) }, options.again)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text(func() string {
			o := options.list.Get()
			switch {
			case len(o) == 0:
				return "…"
			case !on():
				return "The firewall is off."
			case w.Node != "":
				return "The firewall is on."
			}
			return "The firewall is on. What no rule names: in " + strings.ToLower(string(cmp.Or(o[0]["policy_in"], "DROP"))) + ", out " + strings.ToLower(string(cmp.Or(o[0]["policy_out"], "ACCEPT"))) + "."
		}).Style(push)
		if w.Node == "" {
			for _, p := range []struct{ key, label, usual string }{{"policy_in", "In", "DROP"}, {"policy_out", "Out", "ACCEPT"}} {
				ui.Button(func() string {
					if policy(options.list.Get(), p.key, p.usual) == "ACCEPT" {
						return p.label + ": drop the rest"
					}
					return p.label + ": accept the rest"
				}).Disabled(func() bool { return len(options.list.Get()) == 0 }).OnClick(func() {
					next := "ACCEPT"
					if policy(options.list.Peek(), p.key, p.usual) == "ACCEPT" {
						next = "DROP"
					}
					q.ask("Change what happens to the rest?", "What no rule names is then "+map[string]string{"ACCEPT": "accepted", "DROP": "dropped"}[next]+".", func() {
						set("The firewall is changed", map[string]any{p.key: next})
					})
				})
			}
		}
		ui.Button("Settings").Disabled(func() bool { return len(options.list.Get()) == 0 }).OnClick(func() { more.Set(true) })
		ui.Button(func() string {
			if on() {
				return "Turn off"
			}
			return "Turn on"
		}).Disabled(func() bool { return len(options.list.Get()) == 0 }).OnClick(func() {
			if ui.Untrack(on) {
				q.ask("Turn the firewall off?", "Its rules stay, but nothing is filtered any more.", func() { set("The firewall is off", map[string]any{"enable": 0}) })
				return
			}
			q.ask("Turn the firewall on?", "What no rule accepts may be cut off at once. Check the rules first.", func() { set("The firewall is on", map[string]any{"enable": 1}) })
		})
	})
	ui.Show(func() bool { return options.problem.Get() != "" }, func() { ui.Text(options.problem).Style(warning, s.Padding(8, 12)) })
	ui.Dialog(more, func(panel ui.Element) {
		a.wallSettings(panel, w, options.list.Peek()[0], func(v map[string]any) {
			more.Set(false)
			if len(v) > 0 {
				set("The firewall is changed", v)
			}
		})
	})
	a.rulesOf(at, options.again)
}

// rulesOf shows the rules of a firewall or of a security group. Refresh calls
// others too.
func (a *App) rulesOf(at func() client.Wall, others func()) {
	w := at()
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Rule, error) { return c.Rules(ctx, at()) })
	again := func() {
		others()
		l.again()
	}
	q, log := questions(), ui.NewSignal(false)
	chosen, editing := ui.NewSignal(-1), ui.NewSignal[*client.Rule](nil)
	place := func(r client.Rule) int { return r.Pos }
	current := ui.NewMemoFunc(func() *client.Rule { return pick(l.list.Get(), place, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	do := func(done string, f func(context.Context, *client.Client, client.Rule) error) func() {
		return func() {
			if r := current.Peek(); r != nil {
				rule := *r
				a.change(done, func(ctx context.Context, c *client.Client) error { return f(ctx, c, rule) }, again)
			}
		}
	}
	move := func(by int) func() {
		return func() {
			if r := current.Peek(); r != nil {
				rule, to := *r, r.Pos+by
				a.change("The rule is moved", func(ctx context.Context, c *client.Client) error { return c.MoveRule(ctx, at(), rule, to) }, func() {
					again()
					chosen.Set(to)
				})
			}
		}
	}

	ui.Row().Style(bar).Children(func() {
		ui.Button("New rule").Disabled(func() bool { return l.first.Get() || l.problem.Get() != "" }).OnClick(func() {
			editing.Set(&client.Rule{Pos: -1, Type: "in", Action: "ACCEPT", On: "1"})
		})
		ui.Button("Change").Disabled(none).OnClick(func() {
			if r := current.Peek(); r != nil {
				rule := *r
				editing.Set(&rule)
			}
		})
		ui.Button("Up").Disabled(func() bool { r := current.Get(); return r == nil || r.Pos == 0 }).OnClick(move(-1))
		ui.Button("Down").Disabled(func() bool { r := current.Get(); return r == nil || r.Pos >= len(l.list.Get())-1 }).OnClick(move(1))
		ui.Button(func() string {
			if r := current.Get(); r != nil && r.On != "1" {
				return "Use it"
			}
			return "Skip it"
		}).Disabled(none).OnClick(do("The rule is changed", func(ctx context.Context, c *client.Client, r client.Rule) error {
			next := 1
			if r.On == "1" {
				next = 0
			}
			return c.ChangeRule(ctx, at(), r, map[string]any{"enable": next})
		}))
		ui.Button("Delete").Disabled(none).OnClick(func() {
			if r := current.Peek(); r != nil {
				q.ask("Delete this rule?", sentence(*r), do("The rule is deleted", func(ctx context.Context, c *client.Client, r client.Rule) error { return c.DeleteRule(ctx, at(), r) }))
			}
		})
		ui.Box().Style(push)
		ui.Button("Log").OnClick(func() { log.Set(true) })
		ui.Button("Refresh").OnClick(again)
	})
	ui.Dialog(log, func(panel ui.Element) { a.packets(panel, at, func() { log.Set(false) }) })
	l.shows("No rules.")
	ui.Table(l.list, place, []ui.TableColumn{{Title: "", Width: 40, Align: s.End}, {Title: "Used", Width: 60}, {Title: "Way", Width: 60}, {Title: "Action", Width: 100}, {Title: "From", MinWidth: 110}, {Title: "To", MinWidth: 110}, {Title: "What", MinWidth: 130}, {Title: "Card", Width: 70}, {Title: "Comment", MinWidth: 120}}, func(r client.Rule, col int) {
		used := "yes"
		if r.On != "1" {
			used = "no"
		}
		ui.Text([...]string{itoa(r.Pos + 1), used, r.Type, r.Action, cmp.Or(r.Source, "any"), cmp.Or(r.Dest, "any"), traffic(r), r.Card, r.Comment}[col]).Style(single)
	}).Select(chosen).RowLabel(func(r client.Rule) string { return "Rule " + itoa(r.Pos+1) }).Label("Rules").Style(s.Grow(1))
	a.ruling(w, at, editing, func() (int, string) {
		all := l.list.Peek()
		if len(all) == 0 {
			return 0, ""
		}
		return beforeZones(all), all[0].Digest
	}, again)
}

// beforeZones is the place of a new rule. The rules of a zone are at the end of a
// guest, and nothing goes behind them.
func beforeZones(all []client.Rule) int {
	n := len(all)
	for n > 0 && strings.HasPrefix(all[n-1].Comment, "[pc-microseg]") {
		n--
	}
	return n
}

// policy is what a firewall does with what no rule names.
func policy(o []client.WallOptions, key, usual string) string {
	if len(o) == 0 {
		return usual
	}
	return cmp.Or(string(o[0][key]), usual)
}

// traffic says what a rule is about.
func traffic(r client.Rule) string {
	if r.Type == "group" {
		return "rules of the group"
	}
	parts := []string{}
	for _, v := range []string{r.Macro, string(r.Proto)} {
		if v != "" {
			parts = append(parts, v)
		}
	}
	if r.From != "" {
		parts = append(parts, "from port "+string(r.From))
	}
	if r.Ports != "" {
		parts = append(parts, "port "+string(r.Ports))
	}
	return cmp.Or(strings.Join(parts, " "), "everything")
}

func sentence(r client.Rule) string {
	if r.Type == "group" {
		return "It applies the group " + r.Action + "."
	}
	return r.Action + " " + r.Type + ", from " + cmp.Or(r.Source, "any") + " to " + cmp.Or(r.Dest, "any") + ", " + traffic(r) + "."
}

// ruling is the dialog that makes or changes a rule. One at -1 is new, and goes
// to the end that last returns, with the digest of the list.
func (a *App) ruling(w client.Wall, at func() client.Wall, opened *ui.Signal[*client.Rule], last func() (int, string), done func()) {
	ui.DialogFor(opened, func(r *client.Rule, panel ui.Element) {
		panel.Label("Rule").Style(s.Width(560), s.MaxWidth(560))
		groups := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Group, error) { return c.Groups(ctx, w.Cluster) })
		kinds, actions := []string{"in", "out", "group"}, []string{"ACCEPT", "DROP", "REJECT"}
		kind, action, group := ui.NewSignal(max(slices.Index(kinds, r.Type), 0)), ui.NewSignal(max(slices.Index(actions, r.Action), 0)), ui.NewSignal("")
		if r.Type == "group" {
			group.Set(r.Action)
		}
		texts := map[string]*ui.Signal[string]{}
		for name, v := range r.Fields() {
			if text, ok := v.(string); ok {
				texts[name] = ui.NewSignal(text)
			}
		}
		input := func(label, name string) func() {
			return func() { ui.Field(label, func() { ui.TextInput(texts[name]) }) }
		}
		// fields are what the form says, in the names of Proxmox.
		fields := func() (map[string]any, string) {
			out := map[string]any{"type": kinds[kind.Get()], "action": actions[action.Get()]}
			for _, name := range []string{"source", "dest", "proto", "dport", "sport", "macro", "iface", "log", "comment"} {
				out[name] = strings.TrimSpace(texts[name].Get())
			}
			switch {
			case out["type"] == "group":
				out["action"] = group.Get()
				for _, name := range []string{"source", "dest", "proto", "dport", "sport", "macro", "log"} {
					out[name] = "" // the group has its own
				}
				if group.Get() == "" {
					return out, "Choose a group."
				}
			case (out["dport"] != "" || out["sport"] != "") && out["proto"] == "":
				return out, "A port needs a protocol, such as tcp."
			}
			return out, ""
		}
		heading := "Change the rule"
		if r.Pos < 0 {
			heading = "New rule"
		}
		ui.Text(heading).Style(title)
		if w.Group != "" { // a group holds no other groups
			ui.Segmented(kind, "In", "Out")
		} else {
			ui.Segmented(kind, "In", "Out", "Group")
		}
		ui.DynamicOn(func() bool { return kinds[kind.Get()] == "group" }, func(isGroup bool) {
			if isGroup {
				ui.Field("Security group", func() {
					ui.Select(group, func() (names []string) {
						for _, g := range groups.list.Get() {
							names = append(names, g.Name)
						}
						return names
					}).Style(s.Width(s.Fill))
				})
				return
			}
			ui.Segmented(action, "Accept", "Drop", "Reject")
			beside(input("From", "source"), input("To", "dest"))
			ui.Text("An address, a network such as 10.0.0.0/24, an alias, or +name for an address set. Empty means any.").Style(muted)
			beside(input("Protocol", "proto"), input("Port", "dport"), input("Port it comes from", "sport"))
			beside(func() {
				ui.Field("Or a macro", func() { ui.TextInput(texts["macro"]) }).Description("Such as SSH, HTTPS or DNS.")
			}, choice("Write to the log", texts["log"], func() []client.Named { return logLevels }))
		})
		beside(input("Network card", "iface"), input("Comment", "comment"))
		ui.Text(func() string { _, problem := fields(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := fields(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() map[string]any { v, _ := fields(); return v })
				was := *r
				end, digest := last()
				opened.Set(nil)
				if was.Pos < 0 {
					rule := client.Rule{On: "1"}.With(out)
					a.change("The rule is added at the end", func(ctx context.Context, c *client.Client) error { return c.AddRule(ctx, at(), end, rule, digest) }, done)
					return
				}
				patch := was.Changes(out)
				if len(patch) == 0 {
					return
				}
				a.change("The rule is changed", func(ctx context.Context, c *client.Client) error { return c.ChangeRule(ctx, at(), was, patch) }, done)
			})
		})
	})
}
