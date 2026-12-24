package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// alerting is the page about when alerts are made and who hears of them.
func (a *App) alerting() {
	tab := ui.NewSignal(0)
	ui.Row().Style(bar).Children(func() { ui.Text("Alert rules").Style(title) })
	ui.Tabs(tab, "Rules", "Silenced", "Messages").Style(s.Padding(0, 12))
	ui.TabPanels(tab, a.alertRules, a.silences, a.messages).Style(s.Grow(1), s.Align(s.Stretch))
}

// metrics is what a rule can look at, in the order of the form. A limit of a
// metric without a unit has no meaning for people: it is so or not.
var metrics = []struct{ id, label, unit string }{
	{"cpu", "Processor use", "%"}, {"memory", "Memory use", "%"}, {"disk", "Disk use", "%"}, {"uptime", "Uptime", "days"}, {"node_offline", "A node is offline", ""}, {"vm_stopped", "A guest is stopped", ""},
}

var operators = []struct{ id, label string }{{"gt", "above"}, {"gte", "at least"}, {"lt", "below"}, {"lte", "at most"}, {"eq", "exactly"}, {"neq", "not"}}

// condition says in words when a rule makes an alert.
func condition(r client.AlertRule) string {
	out := r.Metric
	for _, m := range metrics {
		if m.id != r.Metric {
			continue
		}
		out = m.label
		if m.unit == "" {
			if r.Operator == "eq" && r.Threshold == 1 {
				break
			}
		}
		word := r.Operator
		for _, o := range operators {
			if o.id == r.Operator {
				word = o.label
			}
		}
		out += " " + word + " " + strings.TrimSpace(strconv.FormatFloat(r.Threshold, 'f', -1, 64)+" "+m.unit)
	}
	if r.Minutes > 0 {
		out += fmt.Sprintf(" for %d min", r.Minutes)
	}
	return out
}

// targets are the things a rule can be about, by what a rule calls them.
func targets(inv *client.Inventory, scope string) (ids []string, names map[string]string) {
	names = map[string]string{}
	add := func(id, name string) {
		if _, known := names[id]; !known {
			ids = append(ids, id)
			names[id] = name
		}
	}
	if inv == nil {
		return nil, names
	}
	for _, c := range inv.Clusters {
		if scope == "connection" {
			add(c.ID, c.Name)
		}
		for _, n := range c.Nodes {
			if scope == "node" {
				add(c.ID+"/"+n.Name, n.Name+" ("+c.Name+")")
			}
			for _, g := range n.Guests {
				if scope == "vm" {
					add(c.ID+"/"+itoa(g.VMID), g.Name+" ("+itoa(g.VMID)+", "+c.Name+")")
				}
			}
		}
	}
	return ids, names
}

func (a *App) alertRules() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.AlertRule, error) { return c.AlertRules(ctx) })
	id := func(r client.AlertRule) string { return r.ID }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.AlertRule](nil), questions()
	current := ui.NewMemoFunc(func() *client.AlertRule { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New alert rule").OnClick(func() {
			editing.Set(&client.AlertRule{On: true, Metric: "cpu", Operator: "gt", Threshold: 90, Minutes: 5, Severity: "warning", Scope: "all"})
		})
		ui.Button("Change").Disabled(none).OnClick(func() {
			if r := current.Peek(); r != nil {
				rule := *r
				editing.Set(&rule)
			}
		})
		ui.Button(func() string {
			if r := current.Get(); r != nil && !r.On {
				return "Turn on"
			}
			return "Turn off"
		}).Disabled(none).OnClick(func() {
			if r := current.Peek(); r != nil {
				rule := *r
				rule.On = !rule.On
				a.change("“"+rule.Name+"” is changed", func(ctx context.Context, c *client.Client) error { return c.SaveAlertRule(ctx, rule) }, l.again)
			}
		})
		ui.Button("Delete").Disabled(none).OnClick(func() {
			if r := current.Peek(); r != nil {
				rule := *r
				q.ask("Delete the rule “"+rule.Name+"”?", "Its alerts end at the next check.", func() {
					a.change("“"+rule.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteAlertRule(ctx, rule.ID) }, l.again)
				})
			}
		})
		ui.Text("The server checks the rules every minute.").Style(muted, push)
	})
	l.shows("No rules, so nothing makes alerts.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Rule", MinWidth: 150}, {Title: "Alert when", MinWidth: 220}, {Title: "On", MinWidth: 160}, {Title: "Severity", Width: 90}, {Title: "Used", Width: 60}}, func(r client.AlertRule, col int) {
		used := "yes"
		if !r.On {
			used = "no"
		}
		on := "everything"
		if r.Scope != "all" {
			_, names := targets(ui.Untrack(a.inventory.Get), r.Scope)
			on = cmp.Or(names[r.Target], r.Target)
		}
		ui.Text([...]string{r.Name, condition(r), on, r.Severity, used}[col]).Style(single)
	}).Select(chosen).RowLabel(func(r client.AlertRule) string { return r.Name }).Label("Alert rules").Style(s.Grow(1))
	a.alertRule(editing, l.again)
}

// alertRule is the dialog that makes or changes a rule. One without an id is
// new.
func (a *App) alertRule(opened *ui.Signal[*client.AlertRule], done func()) {
	ui.DialogFor(opened, func(r *client.AlertRule, panel ui.Element) {
		panel.Label("Alert rule").Style(s.Width(500))
		heading := "New alert rule"
		if r.ID != "" {
			heading = "Change the alert rule"
		}
		pickID := func(ids []string, id string) int { return max(slices.Index(ids, id), 0) }
		levels, scopes := []string{"info", "warning", "critical"}, []string{"all", "connection", "node", "vm"}
		var metricIDs, metricNames, operatorIDs, operatorNames []string
		for _, m := range metrics {
			metricIDs, metricNames = append(metricIDs, m.id), append(metricNames, m.label)
		}
		for _, o := range operators {
			operatorIDs, operatorNames = append(operatorIDs, o.id), append(operatorNames, o.label)
		}
		name, level, scope := ui.NewSignal(r.Name), ui.NewSignal(pickID(levels, r.Severity)), ui.NewSignal(pickID(scopes, r.Scope))
		metric, operator := ui.NewSignal(cmp.Or(r.Metric, "cpu")), ui.NewSignal(cmp.Or(r.Operator, "gt"))
		limit, minutes, target := ui.NewSignal(strconv.FormatFloat(r.Threshold, 'f', -1, 64)), ui.NewSignal(itoa(r.Minutes)), ui.NewSignal(r.Target)
		plain := func() bool { return metrics[pickID(metricIDs, metric.Get())].unit != "" }
		rule := func() (out client.AlertRule, problem string) {
			out = *r
			out.Name, out.Metric, out.Severity, out.Scope, out.Target = strings.TrimSpace(name.Get()), metric.Get(), levels[level.Get()], scopes[scope.Get()], target.Get()
			var err error
			if out.Minutes, err = strconv.Atoi(strings.TrimSpace(minutes.Get())); err != nil || out.Minutes < 0 {
				return out, "The minutes must be a whole number."
			}
			if plain() {
				out.Operator = operator.Get()
				if out.Threshold, err = strconv.ParseFloat(strings.TrimSpace(limit.Get()), 64); err != nil {
					return out, "The limit must be a number."
				}
			} else if r.Metric != out.Metric || r.ID == "" {
				out.Operator, out.Threshold = "eq", 1
			}
			switch {
			case out.Name == "":
				return out, "Give the rule a name."
			case out.Scope == "all":
				out.Target = ""
			case out.Target == "":
				return out, "Choose what the rule is about."
			}
			return out, ""
		}
		named := func(ids, names []string) func(string) string {
			return func(id string) string { return names[pickID(ids, id)] }
		}
		ui.Text(heading).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
		ui.Field("Alert when", func() { ui.SelectNamed(metric, metricIDs, named(metricIDs, metricNames)).Style(s.Width(s.Fill)) })
		ui.DynamicOn(plain, func(is bool) {
			fields := []func(){func() { ui.Field("For this many minutes", func() { ui.TextInput(minutes) }) }}
			if is {
				fields = append([]func(){func() {
					ui.Field("Is", func() {
						ui.SelectNamed(operator, operatorIDs, named(operatorIDs, operatorNames)).Style(s.Width(s.Fill))
					})
				}, func() {
					ui.Field("Limit", func() { ui.TextInput(limit) })
				}}, fields...)
			}
			beside(fields...)
		})
		ui.Segmented(scope, "Everything", "A cluster", "A node", "A guest")
		ui.DynamicOn(scope.Get, func(i int) {
			if i == 0 {
				return
			}
			ids, names := targets(a.inventory.Peek(), scopes[i])
			if !slices.Contains(ids, target.Peek()) {
				if scopes[i] == r.Scope && r.Target != "" { // it may be away for now
					ids, names[r.Target] = append([]string{r.Target}, ids...), r.Target
					target.Set(r.Target)
				} else {
					target.Set(first(ids))
				}
			}
			ui.Field("Which", func() {
				ui.SelectNamed(target, ids, func(id string) string { return cmp.Or(names[id], id) }).Style(s.Width(s.Fill))
			})
		})
		ui.Segmented(level, "Notice", "Warning", "Critical")
		ui.Text(func() string { _, problem := rule(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := rule(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.AlertRule { out, _ := rule(); return out })
				opened.Set(nil)
				a.change("“"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveAlertRule(ctx, out) }, done)
			})
		})
	})
}

// muting is the dialog that silences an alert.
func (a *App) muting(opened *ui.Signal[*client.Alert]) {
	ui.DialogFor(opened, func(v *client.Alert, panel ui.Element) {
		panel.Label("Silence the alert").Style(s.Width(420))
		longs := []string{"1h", "6h", "24h", "7d", "indefinite"}
		long, reason := ui.NewSignal(1), ui.NewSignal("")
		ui.Text("Silence this alert?").Style(title)
		ui.Text(v.Message)
		ui.Text("It stays in the list, but sends no messages.").Style(muted)
		ui.Segmented(long, "1 hour", "6 hours", "1 day", "7 days", "Always")
		ui.Field("Reason", func() { ui.TextInput(reason).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Silence it").OnClick(func() {
				print, l, why := v.Fingerprint, longs[long.Peek()], strings.TrimSpace(reason.Peek())
				opened.Set(nil)
				a.change("The alert is silenced", func(ctx context.Context, c *client.Client) error { return c.Mute(ctx, print, l, why) }, nil)
			})
		})
	})
}

func (a *App) silences() {
	type quiet struct {
		client.Silence
		message string
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) (out []quiet, err error) {
		all, err := c.Silences(ctx)
		if err != nil {
			return nil, err
		}
		alerts, err := c.Alerts(ctx, "")
		texts := map[string]string{}
		for _, v := range alerts {
			texts[v.Fingerprint] = v.Message
		}
		for _, v := range all {
			if v.Until == nil || v.Until.After(time.Now()) {
				out = append(out, quiet{v, cmp.Or(texts[v.Fingerprint], "An alert that is gone")})
			}
		}
		return out, err
	})
	print := func(v quiet) string { return v.Fingerprint }
	chosen := ui.NewSignal("")
	current := ui.NewMemoFunc(func() *quiet { return pick(l.list.Get(), print, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("End the silence").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if v := current.Peek(); v != nil {
				fingerprint := v.Fingerprint
				a.change("The silence is over", func(ctx context.Context, c *client.Client) error { return c.Unmute(ctx, fingerprint) }, l.again)
			}
		})
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No alert is silenced.")
	ui.Table(l.list, print, []ui.TableColumn{{Title: "Alert", MinWidth: 260}, {Title: "Since", Width: 140}, {Title: "Until", Width: 140}, {Title: "Reason", MinWidth: 160}}, func(v quiet, col int) {
		until := "for ever"
		if v.Until != nil {
			until = clock(*v.Until)
		}
		ui.Text([...]string{v.message, clock(v.Since), until, v.Reason}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v quiet) string { return v.message }).Label("Silenced alerts").Style(s.Grow(1))
}

// messages shows and changes where alerts are sent.
func (a *App) messages() {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Messages, error) {
		m, err := c.Messages(ctx)
		return []client.Messages{m}, err
	})
	// The form keeps what it was opened with. Saving opens it again.
	ui.Show(func() bool { return len(l.list.Get()) == 0 }, func() { l.shows("") })
	version := ui.NewSignal(0)
	ui.Watch(func() bool { return len(l.list.Get()) > 0 }, func(bool, bool) { version.Set(version.Peek() + 1) })
	ui.DynamicOn(version.Get, func(int) {
		all := l.list.Peek()
		if len(all) == 0 {
			return
		}
		a.messageForm(all[0], func() {
			l.list.Set(nil)
			l.first.Set(true)
			l.again()
		})
	})
}

func (a *App) messageForm(m client.Messages, saved func()) {
	levels, kinds := []string{"info", "warning", "critical"}, []string{"tls", "starttls", "none"}
	level, ended := ui.NewSignal(max(slices.Index(levels, m.Severity), 0)), ui.NewSignal(m.Ended)
	on, host, port, kind := ui.NewSignal(m.Mail.On), ui.NewSignal(m.Mail.Host), ui.NewSignal(itoa(m.Mail.Port)), ui.NewSignal(max(slices.Index(kinds, m.Mail.Security), 0))
	user, secret, from, to := ui.NewSignal(m.Mail.User), ui.NewSignal(""), ui.NewSignal(m.Mail.From), ui.NewSignal(strings.Join(m.Mail.To, ", "))
	hooks := ui.NewSignalFunc(m.Hooks, nil)
	adding := ui.NewSignal(false)
	input := func(label string, text *ui.Signal[string]) func() {
		return func() { ui.Field(label, func() { ui.TextInput(text) }) }
	}
	ui.Row().Style(bar).Children(func() {
		ui.Box().Style(push)
		ui.Button("Send a test").OnClick(func() {
			a.notify("A test is sent with what was saved last")
			c := a.client
			var tried []client.Tried
			a.work(func(ctx context.Context) (err error) { tried, err = c.TryMessages(ctx); return err }, func(err error) {
				if err != nil {
					a.notify(err.Error())
				}
				for _, v := range tried {
					if v.Error != "" {
						a.notify(v.Name + " did not work: " + v.Error)
					} else {
						a.notify(v.Name + " took the test")
					}
				}
			})
		})
		ui.PrimaryButton("Save").OnClick(func() {
			number, err := strconv.Atoi(strings.TrimSpace(port.Peek()))
			if err != nil {
				a.notify("The port must be a number")
				return
			}
			next := client.Messages{Severity: levels[level.Peek()], Ended: ended.Peek(), Hooks: hooks.Peek(), Mail: client.Mail{
				On: on.Peek(), Host: strings.TrimSpace(host.Peek()), Port: number, Security: kinds[kind.Peek()], User: strings.TrimSpace(user.Peek()), Password: secret.Peek(), From: strings.TrimSpace(from.Peek()),
				To: strings.FieldsFunc(to.Peek(), func(r rune) bool { return strings.ContainsRune(",; \n", r) }),
			}}
			a.change("The messages are saved", func(ctx context.Context, c *client.Client) error { return c.SetMessages(ctx, next) }, saved)
		})
	})
	ui.ScrollView().Style(s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12), s.Gap(12), s.MaxWidth(640)).Children(func() {
			ui.Text("Send alerts of at least this severity").Style(s.FontWeight(s.Bold))
			ui.Segmented(level, "Notice", "Warning", "Critical")
			ui.Checkbox(ended, "Tell the end of an alert too")
			ui.Text("E-mail").Style(s.FontWeight(s.Bold))
			ui.Checkbox(on, "Send e-mail")
			beside(input("Mail server", host), input("Port", port))
			ui.Segmented(kind, "TLS", "STARTTLS", "Not encrypted")
			beside(input("User", user), func() {
				ui.Field("Password", func() {
					hint := ""
					if m.HasPassword {
						hint = "stays as it is"
					}
					ui.TextInput(secret).Password(true).Placeholder(hint)
				})
			})
			beside(input("Sender", from), input("Recipients, with commas between them", to))
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				ui.Text("Web addresses").Style(s.FontWeight(s.Bold), push)
				ui.Button("Add an address").OnClick(func() { adding.Set(true) })
			})
			ui.Text("For Slack, Mattermost, Discord, Gotify and others that take JSON.").Style(muted)
			key := func() string {
				var out []string
				for _, h := range hooks.Get() {
					out = append(out, h.ID+" "+h.Name+" "+h.URL)
				}
				return strings.Join(out, "\n")
			}
			ui.DynamicOn(key, func(string) {
				for i, h := range hooks.Peek() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Text(h.Name+", at "+cmp.Or(h.Host, "a new address")).Style(push, single)
						ui.Button("Take away").Label("Take away " + h.Name).OnClick(func() { hooks.Set(slices.Delete(slices.Clone(hooks.Peek()), i, i+1)) })
					})
				}
			})
		})
	})
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("Add an address").Style(s.Width(460))
		name, address := ui.NewSignal(""), ui.NewSignal("")
		ready := func() bool {
			v := strings.TrimSpace(address.Get())
			return strings.TrimSpace(name.Get()) != "" && (strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://"))
		}
		ui.Text("Add an address").Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
		ui.Field("Address", func() { ui.TextInput(address).Placeholder("https://…") }).Description("It is stored encrypted and not shown again.")
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Add").Disabled(func() bool { return !ready() }).OnClick(func() {
				hooks.Set(append(slices.Clone(hooks.Peek()), client.Hook{Name: strings.TrimSpace(name.Peek()), URL: strings.TrimSpace(address.Peek())}))
				adding.Set(false)
			})
		})
	})
}
