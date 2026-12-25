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

// incidents is the register of what went wrong.
func (a *App) incidents() {
	a.guarded("Incidents", false, []string{"alerts.view"}, func(h client.Held) {
		opened := ui.NewSignal("")
		ui.DynamicOn(opened.Get, func(id string) {
			if id == "" {
				a.incidentList(h, opened.Set)
			} else {
				a.incident(h, id, func() { opened.Set("") })
			}
		})
	})
}

func incidentLasted(from time.Time, to *time.Time) string {
	end := time.Now()
	if to != nil {
		end = *to
	}
	return long(int64(end.Sub(from).Seconds()))
}

func (a *App) incidentList(h client.Held, open func(string)) {
	states := []string{"open", "solved"}
	tab, adding, name := ui.NewSignal(0), ui.NewSignal(false), ui.NewSignal("")
	may := h.Has("alerts.manage")
	ui.Row().Style(bar).Children(func() {
		ui.Text("Incidents").Style(title, push)
		if may {
			ui.Button("New incident").OnClick(func() { name.Set(""); adding.Set(true) })
		}
	})
	ui.Tabs(tab, "Open", "Solved").Style(s.Padding(0, 12))
	ui.DynamicOn(tab.Get, func(i int) {
		l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.Incident, error) {
			return c.Incidents(ctx, states[i])
		})
		chosen := ui.NewSignal("")
		ui.Row().Style(bar).Children(func() {
			ui.Text("Open one to write down what you found and what is left to do.").Style(muted, push)
			ui.Button("Open it").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() { open(chosen.Peek()) })
		})
		l.shows([]string{"No open incidents.", "No solved incidents."}[i])
		ui.Table(l.list, func(v client.Incident) string { return v.ID }, []ui.TableColumn{{Title: "Severity", Width: 90}, {Title: "Incident", MinWidth: 260}, {Title: "Began", Width: 140}, {Title: "Lasted", Width: 110, Align: s.End}, {Title: "Alerts", Width: 65, Align: s.End}, {Title: "Open tasks", Width: 90, Align: s.End}, {Title: "Opened by", Width: 140}}, func(v client.Incident, col int) {
			text := ui.Text([...]string{cmp.Or(severities[v.Severity], v.Severity), v.Title, clock(v.Started), incidentLasted(v.Started, v.Ended), itoa(v.Alerts), itoa(v.Tasks), v.By}[col]).Style(single)
			if col == 0 && v.Severity == "crit" {
				text.Style(s.FontWeight(s.Bold))
			}
		}).Select(chosen).OnActivate(func(v client.Incident) { open(v.ID) }).RowLabel(func(v client.Incident) string { return v.Title }).Label("Incidents").Style(s.Grow(1))
	})
	a.openIncident(adding, name, nil, open)
}

// openIncident asks for the title of a new incident. alert is what it is
// about, or nil.
func (a *App) openIncident(adding *ui.Signal[bool], name *ui.Signal[string], alert func() string, done func(string)) {
	ui.Dialog(adding, func(panel ui.Element) {
		panel.Label("New incident").Style(s.Width(460))
		ui.Text("New incident").Style(title)
		ui.Field("What went wrong", func() { ui.TextInput(name).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(false) })
			ui.PrimaryButton("Create").Disabled(func() bool { return strings.TrimSpace(name.Get()) == "" }).OnClick(func() {
				text, id := strings.TrimSpace(name.Peek()), ""
				var about []string
				if alert != nil {
					about = []string{alert()}
				}
				adding.Set(false)
				a.change("The incident is open", func(ctx context.Context, c *client.Client) (err error) {
					id, err = c.OpenIncident(ctx, text, about...)
					return err
				}, func() { done(id) })
			})
		})
	})
}

func (a *App) incident(h client.Held, id string, back func()) {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.IncidentRecord, error) {
		v, err := c.Incident(ctx, id)
		return []client.IncidentRecord{v}, err
	})
	editing, writing, taking, gone, q := ui.NewSignal[*client.Incident](nil), ui.NewSignal[*client.IncidentEntry](nil), ui.NewSignal(false), losses(), questions()
	may := h.Has("alerts.manage")
	do := func(done string, f func(context.Context, *client.Client) error) { a.change(done, f, l.again) }
	settled(l, func(r client.IncidentRecord) {
		i := r.Incident
		ui.Row().Style(bar).Children(func() {
			ui.Button("Back").OnClick(back)
			ui.Text(i.Title).Style(title, push, single)
			ui.Button("Save as PDF").OnClick(func() {
				a.saveAs("Incident "+i.Started.Local().Format(time.DateOnly)+".pdf", func(ctx context.Context, c *client.Client) ([]byte, error) { return c.IncidentReport(ctx, id) })
			})
			if !may {
				return
			}
			ui.Button("Change").OnClick(func() { editing.Set(&i) })
			if h.Has("admin.settings") {
				ui.Button("Delete").OnClick(func() {
					gone.Set(&loss{name: i.Title, what: "Delete “" + i.Title + "”?", label: "Delete it", lost: "Its notes and tasks are deleted. The alerts stay.", do: func() {
						a.change("The incident is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteIncident(ctx, id) }, back)
					}})
				})
			}
			if i.Ended == nil {
				ui.PrimaryButton("Solved").OnClick(func() {
					do("The incident is solved", func(ctx context.Context, c *client.Client) error { return c.SolveIncident(ctx, id, true) })
				})
			} else {
				ui.Button("Open again").OnClick(func() {
					do("The incident is open again", func(ctx context.Context, c *client.Client) error { return c.SolveIncident(ctx, id, false) })
				})
			}
		})
		ui.ScrollView().Style(s.Grow(1)).Children(func() {
			ui.Column().Style(s.Padding(12), s.Gap(12)).Children(func() {
				ended := "It is still going on."
				if i.Ended != nil {
					ended = "It was solved at " + clock(*i.Ended) + "."
				}
				ui.Text(fmt.Sprintf("%s. Began at %s and lasted %s. %s", cmp.Or(severities[i.Severity], i.Severity), clock(i.Started), incidentLasted(i.Started, i.Ended), ended))
				beside(func() { told("Effect", i.Effect) }, func() { told("Cause", i.Cause) })
				headed("Alerts", func() {
					if may {
						ui.Button("Add an alert").OnClick(func() { taking.Set(true) })
					}
				})
				if len(r.Alerts) == 0 {
					ui.Text("No alerts belong to this incident.").Style(muted)
				}
				for _, one := range r.Alerts {
					noted(func() {
						ui.Text(cmp.Or(severities[one.Severity], one.Severity)).Style(s.Width(70))
						ui.Text(one.Message).Style(push).Selectable()
						ui.Text(clock(one.First)+" to "+clock(one.Last)).Style(muted, single)
						ui.Text(cmp.Or(alertStates[one.Status], one.Status)).Style(muted, s.Width(90))
						if may {
							ui.Button("Take out").OnClick(func() {
								do("The alert is taken out", func(ctx context.Context, c *client.Client) error { return c.TakeFromIncident(ctx, id, one.ID) })
							})
						}
					})
				}
				headed("Tasks", func() {
					if may {
						ui.Button("New task").OnClick(func() { writing.Set(&client.IncidentEntry{Kind: "task"}) })
					}
				})
				a.incidentTasks(id, r.Entries, may, writing, do, q)
				headed("Notes", func() {
					if may {
						ui.Button("New note").OnClick(func() { writing.Set(&client.IncidentEntry{Kind: "note"}) })
					}
				})
				me := ui.Untrack(a.user.Get).ID
				for _, e := range slices.Backward(r.Entries) {
					if e.Kind == "task" {
						continue
					}
					noted(func() {
						ui.Text(clock(e.At)).Style(muted, s.Width(115))
						text := e.Text
						if e.Edited != nil {
							text += " (changed at " + clock(*e.Edited) + ")"
						}
						ui.Text(text).Style(push).Selectable()
						ui.Text(e.Author).Style(muted, single)
						if e.Kind == "note" && may {
							a.entryButtons(id, e, e.AuthorID == me, e.AuthorID == me || h.Has("admin.settings"), writing, do, q)
						}
					})
				}
				a.whatElse(id)
			})
		})
	})
	a.incidentForm(editing, l.again)
	a.entryForm(id, writing, l.again)
	a.alertPicker(id, taking, l.again)
}

var alertStates = map[string]string{client.Active: "Open", client.Acknowledged: "Acknowledged", client.Resolved: "Resolved", "deleted": "Deleted"}

// headed starts a part of a page, with its buttons.
func headed(name string, actions func()) {
	ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Margin(8, 0, 0)).Children(func() {
		ui.Text(name).Style(s.FontWeight(s.Bold), push)
		actions()
	})
}

// noted is a line of an incident.
func noted(what func()) {
	ui.Row().Style(s.Gap(12), s.Align(s.Center), s.MinHeight(28)).Children(what)
}

func told(name, text string) {
	ui.Text(name).Style(s.FontWeight(s.Bold))
	if text == "" {
		ui.Text("Nothing is written down yet.").Style(muted)
		return
	}
	ui.Text(text).Selectable()
}

type doing = func(done string, f func(context.Context, *client.Client) error)

func (a *App) entryButtons(id string, e client.IncidentEntry, mayChange, mayDelete bool, writing *ui.Signal[*client.IncidentEntry], do doing, q *question) {
	if mayChange {
		ui.Button("Change").Label("Change “" + e.Text + "”").OnClick(func() { writing.Set(&e) })
	}
	if mayDelete {
		ui.Button("Delete").Label("Delete “" + e.Text + "”").OnClick(func() {
			q.ask("Delete this "+e.Kind+"?", e.Text, func() {
				do("It is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteEntry(ctx, id, e.ID) })
			})
		})
	}
}

func (a *App) incidentTasks(id string, all []client.IncidentEntry, may bool, writing *ui.Signal[*client.IncidentEntry], do doing, q *question) {
	none := true
	for _, e := range all {
		if e.Kind != "task" {
			continue
		}
		none = false
		noted(func() {
			on := ui.NewSignal(e.Done != nil)
			ui.Checkbox(on, e.Text).Disabled(!may).Style(push).OnChange(func() {
				done, text := on.Peek(), "The task is open again"
				if done {
					text = "The task is done"
				}
				do(text, func(ctx context.Context, c *client.Client) error { return c.TickEntry(ctx, id, e.ID, done) })
			})
			if e.Done != nil {
				ui.Text(e.DoneBy+", "+clock(*e.Done)).Style(muted, single)
			}
			if may {
				a.entryButtons(id, e, true, true, writing, do, q)
			}
		})
	}
	if none {
		ui.Text("There are no tasks.").Style(muted)
	}
}

// whatElse shows what was down and what was changed at that time.
func (a *App) whatElse(id string) {
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Around, error) {
		v, err := c.Around(ctx, id)
		return []client.Around{v}, err
	})
	headed("What else happened", func() {})
	ui.Text("From two hours before it began.").Style(muted)
	settled(l, func(v client.Around) {
		ui.Column().Style(s.Gap(4), wide).Children(func() {
			for _, o := range v.Outages {
				noted(func() {
					ui.Text(clock(o.From)).Style(muted, s.Width(115))
					what := map[string]string{"cluster": "The cluster ", "node": "The node ", "guest": "The guest "}[o.Kind] + o.Name + " was down for " + long(int64(o.To.Sub(o.From).Seconds()))
					if o.Still {
						what += " and still is"
					}
					ui.Text(what).Style(push)
					ui.Text(o.Cluster).Style(muted, single)
				})
			}
			for _, f := range v.Found {
				noted(func() {
					ui.Text(clock(f.At)).Style(muted, s.Width(115))
					ui.Text(kindName(f.Kind) + " " + subject(f) + ": " + inShort(f)).Style(push)
					ui.Text(cmp.Or(strings.Join(f.Who, ", "), f.Cluster)).Style(muted, single)
				})
			}
			for _, d := range v.Changes {
				noted(func() {
					ui.Text(clock(d.At)).Style(muted, s.Width(115))
					what := strings.TrimSpace(d.Action + " " + d.Kind + " " + d.Name)
					if d.Failed {
						what += " (failed)"
					}
					ui.Text(what).Style(push)
					ui.Text(d.Who).Style(muted, single)
				})
			}
			switch {
			case v.Hidden:
				ui.Text("What people did in this program shows only to those who may read the audit log.").Style(muted)
			case len(v.Outages)+len(v.Changes)+len(v.Found) == 0:
				ui.Text("Nothing was down and nobody changed anything.").Style(muted)
			}
		})
	})
}

func (a *App) incidentForm(opened *ui.Signal[*client.Incident], done func()) {
	ui.DialogFor(opened, func(v *client.Incident, panel ui.Element) {
		panel.Label("Change the incident").Style(s.Width(560))
		name, severity, cause, effect, began := ui.NewSignal(v.Title), ui.NewSignal(v.Severity), ui.NewSignal(v.Cause), ui.NewSignal(v.Effect), ui.NewSignal(v.Started.Local())
		ended := ui.NewSignal(time.Now().Truncate(time.Minute))
		if v.Ended != nil {
			ended.Set(v.Ended.Local())
		}
		problem := func() string {
			switch {
			case strings.TrimSpace(name.Get()) == "":
				return "Say what went wrong."
			case began.Get().After(time.Now()):
				return "It cannot begin later than now."
			case v.Ended != nil && (ended.Get().Before(began.Get()) || ended.Get().After(time.Now())):
				return "It ends after it began, and not later than now."
			}
			return ""
		}
		ui.Text("Change the incident").Style(title)
		beside(func() { ui.Field("What went wrong", func() { ui.TextInput(name).Focus() }) }, choice("Severity", severity, func() []client.Named {
			return []client.Named{{ID: "crit", Name: "Critical"}, {ID: "warn", Name: "Warning"}, {ID: "info", Name: "Notice"}}
		}))
		moments("Began", began)
		if v.Ended != nil {
			moments("Ended", ended)
		}
		ui.Field("Effect", func() { ui.TextArea(effect).Style(s.Height(90), wide) }).Description("Who noticed what, and for how long.")
		ui.Field("Cause", func() { ui.TextArea(cause).Style(s.Height(90), wide) })
		ui.Text(problem).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return problem() != "" }).OnClick(func() {
				out := *v
				out.Title, out.Severity, out.Cause, out.Effect, out.Started = strings.TrimSpace(name.Peek()), severity.Peek(), cause.Peek(), effect.Peek(), began.Peek()
				if v.Ended != nil {
					end := ended.Peek()
					out.Ended = &end
				}
				opened.Set(nil)
				a.change("The incident is changed", func(ctx context.Context, c *client.Client) error { return c.SaveIncident(ctx, out) }, done)
			})
		})
	})
}

// moments are the fields for a day and a time of that day.
func moments(label string, at *ui.Signal[time.Time]) {
	beside(func() { ui.Field(label, func() { ui.DateInput(at) }) }, func() { ui.Field(label+" at", func() { ui.TimeInput(at) }) })
}

func (a *App) entryForm(id string, opened *ui.Signal[*client.IncidentEntry], done func()) {
	ui.DialogFor(opened, func(v *client.IncidentEntry, panel ui.Element) {
		heading := map[bool]string{true: "New ", false: "Change the "}[v.ID == ""] + v.Kind
		panel.Label(heading).Style(s.Width(520))
		text := ui.NewSignal(v.Text)
		ui.Text(heading).Style(title)
		ui.Field(map[string]string{"task": "What is to be done", "note": "What you found or did"}[v.Kind], func() { ui.TextArea(text).Style(s.Height(120), wide).Focus() })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { return strings.TrimSpace(text.Get()) == "" }).OnClick(func() {
				out := client.IncidentEntry{ID: v.ID, Kind: v.Kind, Text: text.Peek()}
				opened.Set(nil)
				a.change("The "+v.Kind+" is saved", func(ctx context.Context, c *client.Client) error { return c.WriteEntry(ctx, id, out) }, done)
			})
		})
	})
}

// alertPicker adds an alert to an incident.
func (a *App) alertPicker(id string, opened *ui.Signal[bool], done func()) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Add an alert").Style(s.Width(640), s.Height(460))
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Alert, error) { return c.Alerts(ctx, "") })
		search, chosen := ui.NewSignal(""), ui.NewSignal("")
		shown := ui.NewMemoFunc(func() []client.Alert {
			return slices.DeleteFunc(slices.Clone(l.list.Get()), func(v client.Alert) bool { return !has(search.Get(), v.Message, v.Entity, v.Source) })
		}, nil)
		ui.Text("Add an alert").Style(title)
		ui.SearchField(search).Label("Search alerts").Focus()
		l.shows("No alerts.")
		ui.Table(shown, func(v client.Alert) string { return v.ID }, []ui.TableColumn{{Title: "Severity", Width: 80}, {Title: "Alert", MinWidth: 240}, {Title: "First seen", Width: 140}, {Title: "Last seen", Width: 140}}, func(v client.Alert, col int) {
			ui.Text([...]string{cmp.Or(severities[v.Severity], v.Severity), v.Message, clock(v.First), clock(v.Last)}[col]).Style(single)
		}).Select(chosen).RowLabel(func(v client.Alert) string { return v.Message }).Label("Alerts to choose from").Style(s.Grow(1))
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(false) })
			ui.PrimaryButton("Add it").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() {
				alert := chosen.Peek()
				opened.Set(false)
				a.change("The alert is added", func(ctx context.Context, c *client.Client) error { return c.AddToIncident(ctx, id, alert) }, done)
			})
		})
	})
}
