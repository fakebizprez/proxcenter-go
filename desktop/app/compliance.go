package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	checkResults = map[string]string{client.Failed: "Failed", client.Warned: "Look at it", client.Accepted: "Risk accepted", client.Passed: "Passed", client.Skipped: "Not checked"}
	checkGroups  = map[string]string{"cluster": "Cluster", "node": "Nodes", "access": "Access", "vm": "Guests", "os": "System of nodes", "ssh": "SSH", "network": "Network", "services": "Services",
		"filesystem": "Files", "logging": "Logs", "workloads": "Workloads", "rbac": "Rights"}
	importances   = []string{"critical", "high", "medium", "low"}
	weights       = map[string]string{"0.5": "Half", "1": "Normal", "1.5": "One and a half", "2": "Double"}
	controlStates = map[string]string{"satisfied": "Met", "partial": "Met in part", "failed": "Not met", "not_assessed": "Not checked"}
)

// compliance also serves tenants with clusters of their own.
func (a *App) compliance() {
	a.guarded("Compliance", false, []string{"admin.compliance"}, func(client.Held) {
		tab, target := ui.NewSignal(0), ui.NewSignal("")
		targets := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Audited, error) { return c.Audited(ctx) })
		ui.WatchFunc(targets.list.Get, func(all, _ []client.Audited) {
			if len(all) > 0 && target.Peek() == "" {
				target.Set(all[0].ID)
			}
		}, nil)
		ui.Row().Style(bar).Children(func() { ui.Text("Compliance").Style(title) })
		ui.Tabs(tab, "Checks", "Frameworks", "Selections", "Sign-in rules", "Locked sign-ins").Style(s.Padding(0, 12))
		// of shows a tab about the chosen cluster.
		of := func(tools func(client.Audited), view func(client.Audited)) func() {
			return func() {
				ui.Show(func() bool { return len(targets.list.Get()) == 0 }, func() { targets.shows("There is no cluster to check.") })
				ui.DynamicOn(func() client.Audited {
					if v := pick(targets.list.Get(), func(t client.Audited) string { return t.ID }, target.Get()); v != nil {
						return *v
					}
					return client.Audited{}
				}, func(t client.Audited) {
					if t.ID == "" {
						return
					}
					ui.Row().Style(bar).Children(func() {
						ui.SelectNamed(target, func() (ids []string) {
							for _, v := range targets.list.Get() {
								ids = append(ids, v.ID)
							}
							return ids
						}, func(id string) string {
							v := pick(targets.list.Get(), func(t client.Audited) string { return t.ID }, id)
							switch {
							case v == nil:
								return id
							case v.Kubernetes:
								return v.Name + " (Kubernetes)"
							}
							return v.Name
						}).Label("Cluster to check").Style(s.Width(200))
						tools(t)
					})
					view(t)
				})
			}
		}
		node, again := ui.NewSignal(""), func() {}
		show := ui.NewSignal(0)
		ui.TabPanels(tab, of(func(t client.Audited) {
			node.Set("")
			if !t.Kubernetes {
				ui.SelectNamed(node, func() []string { return append([]string{""}, a.nodesOf(t.ID)...) }, func(n string) string { return cmp.Or(n, "Whole cluster") }).Label("Node to check").Style(s.Width(160))
			}
			ui.Segmented(show, "To do", "Accepted", "Everything")
			ui.Box().Style(push)
			ui.Button("Check again").OnClick(func() { again() })
		}, func(t client.Audited) {
			ui.DynamicOn(node.Get, func(n string) { again = a.hardening(t, n, show) })
		}), of(func(client.Audited) {}, a.standings), a.selections, a.signInRules, a.locks).Style(s.Grow(1), s.Align(s.Stretch))
	})
}

func (a *App) nodesOf(cluster string) (out []string) {
	if inv := a.inventory.Get(); inv != nil {
		for _, c := range inv.Clusters {
			for _, n := range c.Nodes {
				if c.ID == cluster {
					out = append(out, n.Name)
				}
			}
		}
	}
	return out
}

// hardening shows the checks of a cluster or node. The function it returns
// checks again.
func (a *App) hardening(t client.Audited, node string, show *ui.Signal[int]) (again func()) {
	fresh := &atomic.Bool{}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Hardening, error) {
		v, err := c.Hardening(ctx, t, node, fresh.Swap(false))
		return []client.Hardening{v}, err
	})
	chosen, accepting, q := ui.NewSignal(""), ui.NewSignal[*client.Check](nil), questions()
	a.accepting(accepting, t, l.again)
	settled(l, func(v client.Hardening) {
		order := []string{client.Failed, client.Warned, client.Accepted, client.Passed, client.Skipped}
		slices.SortStableFunc(v.Checks, func(x, y client.Check) int {
			return cmp.Or(slices.Index(order, x.Status)-slices.Index(order, y.Status), slices.Index(importances, x.Severity)-slices.Index(importances, y.Severity))
		})
		ui.Row().Style(s.Padding(0, 12), s.Gap(16), s.Align(s.Center)).Children(func() {
			ui.Text(itoa(v.Summary.Score) + " of 100").Style(big)
			ui.Column().Style(s.Gap(2), s.Grow(1), s.Basis(0)).Children(func() {
				ui.Text(fmt.Sprintf("%d passed, %d failed, %d to look at, %d accepted and %d not checked.", v.Summary.Passed, v.Summary.Failed, v.Summary.Warnings, v.Summary.Accepted, v.Summary.Skipped))
				ui.Text("Read " + clock(v.At) + ".").Style(muted)
			})
		})
		note := func(text string) { ui.Text(text).Style(muted, s.Padding(0, 12)) }
		switch {
		case t.Kubernetes:
		case !v.SSH.On:
			note("SSH is off for this cluster, so nothing inside the nodes was checked.")
		case v.SSH.Answered < v.SSH.Nodes:
			ui.Text(fmt.Sprintf("Only %d of %d nodes answered over SSH, so not everything inside the nodes was checked.", v.SSH.Answered, v.SSH.Nodes)).Style(warning, s.Padding(0, 12))
		}
		if v.Selection != "" {
			note("Only the checks of the selection in use count.")
		}
		if len(v.Cut) > 0 {
			ui.Text("Some lists of the cluster are too long to read whole, so more may fail.").Style(warning, s.Padding(0, 12))
		}
		id := func(k client.Check) string { return k.ID }
		rows := ui.NewMemoFunc(func() []client.Check {
			at := show.Get()
			return slices.DeleteFunc(slices.Clone(v.Checks), func(k client.Check) bool {
				return at == 0 && k.Status != client.Failed && k.Status != client.Warned || at == 1 && k.Status != client.Accepted
			})
		}, nil)
		ui.Show(func() bool { return len(rows.Get()) == 0 }, func() { note("No check is in this list.") })
		found := func(k client.Check) string {
			if k.Affected > 0 {
				return fmt.Sprintf("%d of %d fail", k.Affected, k.Total)
			}
			return k.Details
		}
		ui.Table(rows, id, []ui.TableColumn{{Title: "Result", Width: 110}, {Title: "Check", MinWidth: 220}, {Title: "Part", Width: 120}, {Title: "Importance", Width: 110}, {Title: "Found", MinWidth: 220}}, func(k client.Check, col int) {
			ui.Text([...]string{checkResults[k.Status], k.Name, checkGroups[k.Group], upper(k.Severity), found(k)}[col]).Style(single)
		}).Select(chosen).RowLabel(func(k client.Check) string { return k.Name }).Label("Checks").Style(s.Grow(1))
		ui.DynamicOn(chosen.Get, func(which string) {
			k := pick(v.Checks, id, which)
			if k == nil {
				return
			}
			ui.Divider()
			ui.Row().Style(bar).Children(func() {
				ui.Text(k.Name).Style(s.FontWeight(s.Bold))
				switch k.Status {
				case client.Failed, client.Warned:
					ui.Button("Accept the risk").OnClick(func() { accepting.Set(k) })
				case client.Accepted:
					ui.Button("Withdraw").OnClick(func() {
						q.ask("Withdraw the accepted risk?", "“"+k.Name+"” counts as a problem again. The reason and the name of who accepted it are deleted here, and stay in the audit log.", func() {
							a.change("The risk is no longer accepted", func(ctx context.Context, c *client.Client) error { return c.Withdraw(ctx, t, k.ID) }, l.again)
						})
					})
				}
			})
			ui.ScrollView().Style(s.MaxHeight(260)).Children(func() {
				ui.Column().Style(s.Gap(8), s.Padding(0, 12, 12, 12), wide).Children(func() {
					said := func(name, text string) {
						if text != "" {
							ui.Row().Style(s.Gap(12), wide, s.Align(s.Start)).Children(func() {
								ui.Text(name).Style(muted, s.Width(90))
								ui.Text(text).Style(s.Grow(1), s.Basis(0))
							})
						}
					}
					said("Found", cmp.Or(found(*k), checkResults[k.Status]))
					if k.Status != client.Passed && k.Status != client.Skipped {
						said("What to do", k.Advice)
					}
					if r := k.Accepted; r != nil {
						until := "for good"
						if r.Until != nil {
							until = "until " + clock(*r.Until)
						}
						said("Accepted", "By "+r.By+" on "+clock(r.At)+", "+until+".")
						said("Reason", r.Why)
					}
					if len(k.Findings) > 0 {
						var lines []string
						for _, f := range k.Findings {
							line := f.Kind + " " + f.Name
							if f.Namespace != "" {
								line += " in " + f.Namespace
							}
							if f.Container != "" {
								line += ", container " + f.Container
							}
							if f.Detail != "" {
								line += ": " + f.Detail
							}
							lines = append(lines, line)
						}
						if more := k.Affected - len(k.Findings); more > 0 {
							lines = append(lines, fmt.Sprintf("And %d more.", more))
						}
						said("Where", strings.Join(lines, "\n"))
					}
				})
			})
		})
	})
	return func() { fresh.Store(true); l.again() }
}

func upper(word string) string {
	if word == "" {
		return ""
	}
	return strings.ToUpper(word[:1]) + word[1:]
}

const shortestReason = 10

func (a *App) accepting(open *ui.Signal[*client.Check], t client.Audited, done func()) {
	ui.DialogFor(open, func(k *client.Check, panel ui.Element) {
		panel.Label("Accept the risk").Style(s.Width(460))
		why, lasting, until := ui.NewSignal(""), ui.NewSignal(0), ui.NewSignal(time.Now().AddDate(0, 3, 0))
		check := *k
		ui.Text("Accept the risk of “" + check.Name + "”?").Style(title)
		ui.Text("The check still fails, but it no longer counts as a problem. Reports show who accepted it and why.")
		ui.Field("Reason", func() { ui.TextArea(why).Style(s.Height(80)).Focus() }).Description("At least 10 characters, for whoever asks later.")
		ui.Segmented(lasting, "For good", "Until a day")
		ui.Show(func() bool { return lasting.Get() == 1 }, func() { ui.Field("Until", func() { ui.DateInput(until) }) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { open.Set(nil) })
			ui.PrimaryButton("Accept it").Disabled(func() bool { return utf8.RuneCountInString(strings.TrimSpace(why.Get())) < shortestReason }).OnClick(func() {
				reason, end := strings.TrimSpace(why.Peek()), (*time.Time)(nil)
				if lasting.Peek() == 1 {
					day := until.Peek()
					end = &day
				}
				open.Set(nil)
				a.change("The risk is accepted", func(ctx context.Context, c *client.Client) error { return c.Accept(ctx, t, check.ID, reason, end) }, done)
			})
		})
	})
}

// standings shows how a cluster does by each framework.
func (a *App) standings(t client.Audited) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Standing, error) { return c.Standings(ctx, t) })
	id := func(v client.Standing) string { return v.Framework }
	chosen, making, every := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal(false)
	current := ui.NewMemoFunc(func() *client.Standing { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	c, put := a.client, a.host.SaveFile
	ui.Row().Style(bar).Children(func() {
		ui.Text("How the checks look when they are set against a security standard. A person must judge what no check is about.").Style(muted, push, s.Basis(0))
		ui.Button(func() string {
			if making.Get() {
				return "Making the report…"
			}
			return "Save a report"
		}).Disabled(func() bool { return current.Get() == nil || making.Get() }).OnClick(func() {
			framework, name, saved := current.Peek().Framework, "", false
			making.Set(true)
			a.work(func(ctx context.Context) error {
				file, raw, err := c.Report(ctx, t, framework)
				if name = file; err == nil {
					saved, err = put(name, raw)
				}
				return err
			}, func(err error) {
				making.Set(false)
				switch {
				case client.SignedOut(err):
					a.leave(sessionOver)
				case err != nil:
					a.notify(err.Error())
				case saved:
					a.notify("“" + name + "” is saved")
				}
			})
		})
	})
	l.shows("The server knows no framework for this cluster.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Framework", MinWidth: 260}, {Title: "Score", Width: 90, Align: s.End}, {Title: "Met", Width: 70, Align: s.End}, {Title: "In part", Width: 70, Align: s.End}, {Title: "Not met", Width: 80, Align: s.End}, {Title: "Checked", Width: 140, Align: s.End}}, func(v client.Standing, col int) {
		score := "–"
		if v.Score != nil {
			score = itoa(*v.Score) + " %"
		}
		ui.Text([...]string{v.Name(), score, itoa(v.Satisfied), itoa(v.Partial), itoa(v.Failed), fmt.Sprintf("%d of %d", v.Assessed, v.Total)}[col]).Style(single)
	}).Select(chosen).RowLabel(client.Standing.Name).Label("Frameworks").Style(s.Height(230))
	ui.Dynamic(func() {
		v := current.Get()
		if v == nil {
			ui.Text("Choose a framework to see its demands.").Style(muted, s.Padding(8, 12))
			return
		}
		ui.Row().Style(bar).Children(func() {
			ui.Text("Demands of "+v.Name()).Style(s.FontWeight(s.Bold), push)
			ui.Checkbox(every, "Also those no check is about")
		})
		order := []string{"failed", "partial", "satisfied", "not_assessed"}
		all := slices.Clone(v.Controls)
		slices.SortStableFunc(all, func(x, y client.Control) int { return slices.Index(order, x.Status) - slices.Index(order, y.Status) })
		rows := ui.NewMemoFunc(func() []client.Control {
			if every.Get() {
				return all
			}
			return slices.DeleteFunc(slices.Clone(all), func(k client.Control) bool { return k.Status == "not_assessed" })
		}, nil)
		ui.Table(rows, func(k client.Control) string { return k.ID }, []ui.TableColumn{{Title: "State", Width: 100}, {Title: "Number", Width: 90}, {Title: "Demand", MinWidth: 240}, {Title: "Checks that do not pass", MinWidth: 240}}, func(k client.Control, col int) {
			var bad []string
			for _, c := range k.Checks {
				if c.Status == client.Failed || c.Status == client.Warned || c.Status == client.Accepted {
					bad = append(bad, c.Name)
				}
			}
			ui.Text([...]string{controlStates[k.Status], k.ID, k.Title, strings.Join(bad, ", ")}[col]).Style(single)
		}).RowLabel(func(k client.Control) string { return k.ID }).Label("Demands").Style(s.Grow(1))
	})
}

func (a *App) selections() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Selection, error) { return c.Selections(ctx) })
	id := func(v client.Selection) string { return v.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.Selection](nil), questions()
	current := ui.NewMemoFunc(func() *client.Selection { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	used := func() bool { v := current.Get(); return v != nil && bool(v.Used) }
	where := func(cluster string) string {
		if cluster == "" {
			return "Every cluster"
		}
		return a.clusterName(cluster)
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("New selection").OnClick(func() { editing.Set(&client.Selection{}) })
		ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
		ui.Button(func() string {
			if used() {
				return "Stop using it"
			}
			return "Use it"
		}).Disabled(none).OnClick(func() {
			v, use := *current.Peek(), !used()
			done := "“" + v.Name + "” is in use"
			if !use {
				done = "Every check counts again"
			}
			a.change(done, func(ctx context.Context, c *client.Client) error { return c.UseSelection(ctx, v, use) }, l.again)
		})
		ui.Button("Delete").Disabled(none).OnClick(func() {
			v := *current.Peek()
			lost := "Which checks it has and how much they count is lost."
			if v.Used {
				lost += " It is in use, so every check counts again."
			}
			q.ask("Delete the selection “"+v.Name+"”?", lost, func() {
				a.change("The selection “"+v.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteSelection(ctx, v) }, l.again)
			})
		})
	})
	ui.Text("A selection says which checks of Proxmox clusters count, and how much. Only one is in use for a cluster, so using one ends the others there, and also one for every cluster.").Style(muted, s.Padding(0, 12, 8, 12))
	l.shows("No selections. Every check counts.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 180}, {Title: "For", MinWidth: 140}, {Title: "In use", Width: 80}, {Title: "Description", MinWidth: 220}}, func(v client.Selection, col int) {
		ui.Text([...]string{v.Name, where(v.Cluster), yesNo[bool(v.Used)], v.Description}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Selection) string { return v.Name }).Label("Selections of checks").Style(s.Grow(1))
	ui.DialogFor(editing, func(v *client.Selection, panel ui.Element) {
		panel.Label("Selection").Style(s.Width(640))
		was := *v
		form := func(v client.Selection) {
			name, description, cluster := ui.NewSignal(v.Name), ui.NewSignal(v.Description), ui.NewSignal(v.Cluster)
			beside(func() { ui.Field("Name", func() { ui.TextInput(name).Focus() }) }, func() {
				if v.ID != "" {
					ui.Field("For", func() { ui.Text(where(v.Cluster)) })
					return
				}
				choice("For", cluster, func() []client.Named {
					return append([]client.Named{{Name: "Every cluster"}}, a.clusters()...)
				})()
			})
			entry("Description", description)()
			type mark struct {
				on     *ui.Signal[bool]
				weight *ui.Signal[string]
			}
			marks := map[string]mark{}
			for _, k := range client.KnownChecks {
				m := mark{ui.NewSignal(v.ID == ""), ui.NewSignal("1")}
				if had := pick(v.Checks, func(w client.Weighed) string { return w.ID }, k.ID); had != nil {
					m.on.Set(true)
					m.weight.Set(plainNumber(min(max(had.Weight, 0.5), 2))) // as the server counts it
				}
				marks[k.ID] = m
			}
			all := func(on bool) func() {
				return func() {
					for _, m := range marks {
						m.on.Set(on)
					}
				}
			}
			ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
				heading("Checks that count")
				ui.Box().Style(push)
				ui.Button("All of them").OnClick(all(true))
				ui.Button("None of them").OnClick(all(false))
			})
			ui.ScrollView().Label("Checks that count").Style(wide, s.Height(300)).Children(func() {
				ui.Column().Style(s.Gap(6), wide, s.Padding(0, 12, 0, 0)).Children(func() {
					var groups []string
					for _, k := range client.KnownChecks {
						if !slices.Contains(groups, k.Group) {
							groups = append(groups, k.Group)
						}
					}
					grouped := slices.Clone(client.KnownChecks)
					slices.SortStableFunc(grouped, func(x, y client.Known) int { return slices.Index(groups, x.Group) - slices.Index(groups, y.Group) })
					for i, k := range grouped {
						if i == 0 || grouped[i-1].Group != k.Group {
							heading(checkGroups[k.Group])
						}
						m := marks[k.ID]
						ui.Row().Style(s.Gap(8), s.Align(s.Center), wide).Children(func() {
							ui.Checkbox(m.on, k.Name).Style(push)
							ui.SelectNamed(m.weight, func() []string {
								out := []string{"0.5", "1", "1.5", "2"}
								if w := m.weight.Get(); !slices.Contains(out, w) {
									out = append(out, w)
								}
								return out
							}, func(w string) string { return cmp.Or(weights[w], w+" times") }).Label("Weight of " + k.Name).Style(s.Width(150)).Disabled(func() bool { return !m.on.Get() })
						})
					}
				})
			})
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
				ui.PrimaryButton("Save").Disabled(func() bool {
					some := false
					for _, m := range marks {
						some = m.on.Get() || some
					}
					return !some || strings.TrimSpace(name.Get()) == ""
				}).OnClick(func() {
					next := v
					next.Name, next.Description, next.Cluster, next.Checks = strings.TrimSpace(name.Peek()), strings.TrimSpace(description.Peek()), cluster.Peek(), nil
					for _, k := range client.KnownChecks {
						if m := marks[k.ID]; m.on.Peek() {
							w := client.Weighed{ID: k.ID, Group: &k.Group}
							if had := pick(v.Checks, func(w client.Weighed) string { return w.ID }, k.ID); had != nil {
								w = *had
							}
							w.Weight, _ = strconv.ParseFloat(m.weight.Peek(), 64)
							next.Checks = append(next.Checks, w)
						}
					}
					editing.Set(nil)
					a.change("The selection “"+next.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveSelection(ctx, next) }, l.again)
				})
			})
		}
		if was.ID == "" {
			ui.Text("New selection").Style(title)
			form(was)
			return
		}
		ui.Text("Change “" + was.Name + "”").Style(title)
		settled(load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Selection, error) {
			v, err := c.Selection(ctx, was.ID)
			return []client.Selection{v}, err
		}), form)
	})
}

func (a *App) signInRules() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.SignInRules, error) {
		v, err := c.SignInRules(ctx)
		return []client.SignInRules{v}, err
	})
	t := a.user.Peek().Tenant
	ours := t == "" || t == client.Provider
	q := questions()
	settled(l, func(r client.SignInRules) {
		was := r
		type number struct {
			label, hint string
			to          *int
			least       int
			text        *ui.Signal[string]
		}
		counted := func(label, hint string, to *int, least int) *number {
			return &number{label, hint, to, least, ui.NewSignal(itoa(*to))}
		}
		length := counted("Shortest password", "Characters", &r.PasswordLength, 1)
		session, sessions := counted("Sign out after", "Minutes, or 0 for never", &r.SessionMinutes, 0), counted("Sign-ins at the same time", "For one user, or 0 for any number", &r.Sessions, 0)
		attempts, tries, lock := counted("Wrong passwords for an account", "Or 0 for any number", &r.Attempts, 0), counted("Wrong passwords from an address", "Or 0 for any number", &r.AddressTries, 0), counted("Lock for", "Minutes", &r.LockMinutes, 0)
		proxies, days := counted("Proxies in front of the server", "1 also without one", &r.Proxies, 0), counted("Keep the audit log for", "Days, at least 30", &r.AuditDays, 30)
		guests := counted("Guests read at once", "From 1 to 10", &r.AtOnce, 1)
		numbers := []*number{length, session, sessions, attempts, tries, lock, proxies, days, guests}
		switches := map[*ui.Signal[bool]]*bool{}
		check := func(label string, to *bool) func() {
			on := ui.NewSignal(*to)
			switches[on] = to
			return func() { ui.Checkbox(on, label) }
		}
		keep := ui.NewSignal(itoa(r.KeepMinutes))
		uppercase, lowercase, digits, special := check("Uppercase letters", &r.Uppercase), check("Lowercase letters", &r.Lowercase), check("Digits", &r.Digits), check("Other characters", &r.Special)
		second, cleanup := check("Super administrators need a second factor", &r.SecondFactor), check("Delete older entries of the audit log for good", &r.AuditCleanup)
		field := func(n *number) func() {
			return func() { ui.Field(n.label, func() { ui.TextInput(n.text) }).Description(n.hint) }
		}
		ui.Row().Style(bar).Children(func() {
			ui.PrimaryButton("Save the rules").OnClick(func() {
				for _, n := range numbers {
					v, ok := whole(n.text.Peek())
					if !ok || v == nil || *v < n.least {
						a.notify(fmt.Sprintf("“%s” is a whole number from %d up.", n.label, n.least))
						return
					}
					*n.to = *v
				}
				for from, to := range switches {
					*to = from.Peek()
				}
				r.KeepMinutes, _ = strconv.Atoi(keep.Peek())
				next := r
				save := func() {
					a.change("The rules are saved", func(ctx context.Context, c *client.Client) error { return c.SetSignInRules(ctx, next) }, l.again)
				}
				if next.AuditCleanup && (!was.AuditCleanup || next.AuditDays < was.AuditDays) {
					q.ask("Delete old entries of the audit log?", fmt.Sprintf("The server deletes every entry older than %d days for good, within the hour and from then on. Nobody can see any more who did what before that.", next.AuditDays), save)
					return
				}
				save()
			})
		})
		ui.ScrollView().Label("Rules").Style(s.Grow(1)).Children(func() {
			ui.Column().Style(s.Gap(12), s.Padding(0, 12, 12, 12), s.MaxWidth(760)).Children(func() {
				if ours {
					heading("Passwords")
					beside(field(length), func() {}, func() {})
					ui.Row().Style(s.Gap(16), s.Wrap(true)).Children(func() {
						ui.Text("A password needs")
						for _, f := range []func(){uppercase, lowercase, digits, special} {
							f()
						}
					})
					heading("Signing in")
					beside(field(session), field(sessions), field(lock))
					beside(field(attempts), field(tries), field(proxies))
					ui.Text("Users behind one proxy or router share an address, so allow it more wrong passwords than an account. The number of proxies decides which address the server believes: a wrong number locks out the wrong one. It is 1 when users reach the server directly or through a proxy on the same machine, and one more for each proxy on another.").Style(muted)
					ui.Show(func() bool { return strings.TrimSpace(proxies.text.Get()) == "0" }, func() {
						ui.Text("With 0 the server knows the address of nobody, also without a proxy in front of it. Wrong passwords then lock no address, the audit log has none, and only the limit for each account holds up who asks for links to new passwords.").Style(warning)
					})
					second()
					heading("Audit log")
					beside(field(days), func() {}, func() {})
					cleanup()
				} else {
					ui.Text("The provider of this server sets the rules for passwords and signing in. You can set how the checks read your clusters.").Style(muted)
				}
				heading("How the checks read a cluster")
				beside(func() {
					ui.Field("Use what was read for", func() {
						ui.SelectNamed(keep, func() []string { return []string{"0", "1", "5", "15", "30"} }, func(n string) string {
							return cmp.Or(map[string]string{"0": "Never", "1": "1 minute"}[n], n+" minutes")
						}).Style(wide)
					}).Description("“Check again” always reads anew")
				}, field(guests), func() {})
			})
		})
	})
}

func (a *App) locks() {
	l := load(a, 30*time.Second, func(ctx context.Context, c *client.Client) ([]client.Lock, error) { return c.Locks(ctx) })
	id := func(v client.Lock) string { return v.Kind + " " + v.Key }
	chosen := ui.NewSignal("")
	current := ui.NewMemoFunc(func() *client.Lock { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Accounts and addresses that may not sign in for a while, after too many wrong passwords.").Style(muted, push, s.Basis(0))
		ui.Button("Unlock").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			v := *current.Peek()
			a.change("“"+v.Name+"” can sign in again", func(ctx context.Context, c *client.Client) error { return c.Unlock(ctx, v) }, l.again)
		})
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nothing is locked.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Who", MinWidth: 240}, {Title: "Kind", Width: 140}, {Title: "Wrong tries", Width: 100, Align: s.End}, {Title: "Locked until", Width: 150}}, func(v client.Lock, col int) {
		kind := map[string]string{"account": "Account", "ip": "Address", "totp": "Second factor"}[v.Kind]
		ui.Text([...]string{v.Name, kind, itoa(v.Failed), clock(v.Until)}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Lock) string { return v.Name }).Label("Locked sign-ins").Style(s.Grow(1))
}
