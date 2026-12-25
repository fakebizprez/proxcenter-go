package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// clock writes a time in the zone of the user.
func clock(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	return t.Local().Format("2006-01-02 15:04")
}

// has reports whether every word of a search is somewhere in some texts.
func has(search string, texts ...string) bool {
	all := strings.ToLower(strings.Join(texts, " "))
	return !slices.ContainsFunc(strings.Fields(strings.ToLower(search)), func(word string) bool { return !strings.Contains(all, word) })
}

var severities = map[string]string{"crit": "Critical", "warn": "Warning", "info": "Notice"}

func (a *App) alerts() {
	states := []string{client.Active, client.Acknowledged, client.Resolved}
	tab, chosen := ui.NewSignal(0), ui.NewSignal("")
	var state atomic.Pointer[string] // for the work in the background
	state.Store(&states[0])
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.Alert, error) {
		return c.Alerts(ctx, *state.Load())
	})
	ui.Watch(tab.Get, func(i, _ int) {
		state.Store(&states[i])
		l.again()
	})
	id := func(v client.Alert) string { return v.ID }
	current := ui.NewMemoFunc(func() *client.Alert { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Alerts").Style(title)
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	silencing := ui.NewSignal[*client.Alert](nil)
	adding, name, about := ui.NewSignal(false), ui.NewSignal(""), "" // about is the alert of a new incident
	ui.Tabs(tab, "Open", "Acknowledged", "Resolved").Style(s.Padding(0, 12))
	ui.Row().Style(bar).Children(func() {
		for _, one := range []struct{ label, action, done, not string }{
			{"Acknowledge", client.Acknowledge, "The alert is acknowledged", client.Acknowledged},
			{"Resolve", client.Resolve, "The alert is resolved", client.Resolved},
			{"Open again", client.Reopen, "The alert is open again", client.Active},
		} {
			ui.Button(one.label).Disabled(func() bool { v := current.Get(); return v == nil || v.Status == one.not }).OnClick(func() {
				if v := current.Peek(); v != nil {
					id := v.ID
					a.change(one.done, func(ctx context.Context, c *client.Client) error { return c.MarkAlert(ctx, id, one.action) }, l.again)
				}
			})
		}
		ui.Button("Silence").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if v := current.Peek(); v != nil {
				alert := *v
				silencing.Set(&alert)
			}
		})
		ui.Button("New incident").Disabled(func() bool { return current.Get() == nil }).OnClick(func() {
			if v := current.Peek(); v != nil {
				about = v.ID
				name.Set(v.Message)
				adding.Set(true)
			}
		})
	})
	a.openIncident(adding, name, func() string { return about }, func(string) {})
	l.shows("No alerts.")
	a.muting(silencing)
	table := ui.Table(l.list, id, []ui.TableColumn{{Title: "Severity", Width: 90}, {Title: "Alert", MinWidth: 260}, {Title: "On", Width: 140}, {Title: "Source", Width: 120}, {Title: "Last seen", Width: 150}, {Title: "Times", Width: 70, Align: s.End}}, func(v client.Alert, col int) {
		text := ui.Text([...]string{cmp.Or(severities[v.Severity], v.Severity), v.Message, v.Entity, v.Source, clock(v.Last), itoa(v.Times)}[col]).Style(single)
		if col == 0 && v.Severity == "crit" { // red cannot be read on a chosen row
			text.Style(s.FontWeight(s.Bold))
		}
	}).Select(chosen).RowLabel(func(v client.Alert) string { return v.Message }).Label("Alerts")
	table.Rows.KeepOffset(true)
	table.Style(s.Grow(1))
}

func (a *App) events() {
	l := load(a, readEvery, func(ctx context.Context, c *client.Client) ([]client.Entry, error) { return c.History(ctx) })
	search, failures := ui.NewSignal(""), ui.NewSignal(false)
	shown := ui.NewMemoFunc(func() []client.Entry {
		text, bad := search.Get(), failures.Get()
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(e client.Entry) bool {
			return bad && e.Level == "info" || !has(text, e.Message, e.Name, e.Entity, e.Node, e.ClusterName, e.Who())
		})
	}, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Events").Style(title)
		ui.Box().Style(push)
		ui.Checkbox(failures, "Only problems")
		ui.SearchField(search).Label("Search events").Style(s.Width(240))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No events.")
	ui.Show(func() bool { return len(l.list.Get()) > 0 && len(shown.Get()) == 0 }, func() { ui.Text("Nothing fits.").Style(muted, s.Padding(8, 12)) })
	opened := ui.NewSignal(taskRef{})
	table := ui.Table(shown, func(e client.Entry) string { return e.Cluster + "/" + e.ID }, []ui.TableColumn{{Title: "Time", Width: 150}, {Title: "Event", MinWidth: 280}, {Title: "Node", Width: 90}, {Title: "Cluster", Width: 110}, {Title: "Who", Width: 180}}, func(e client.Entry, col int) {
		text := ui.Text([...]string{clock(e.Time), e.Message, e.Node, e.ClusterName, e.Who()}[col]).Style(single)
		if col == 1 && e.Level == "error" {
			text.Style(warning)
		}
	}).OnActivate(func(e client.Entry) {
		if e.Category == "task" {
			opened.Set(taskRef{e.Cluster, e.Node, e.ID, e.Type})
		}
	}).RowLabel(func(e client.Entry) string { return e.Message }).Label("Events")
	table.Rows.KeepOffset(true)
	table.Style(s.Grow(1))
	a.taskDialog(opened)
}

// auditPage is how many rows of the audit log show at once.
const auditPage = 200

func (a *App) audit() {
	type question struct {
		search string
		offset int
	}
	search, offset, total := ui.NewSignal(""), ui.NewSignal(0), ui.NewSignal(0)
	var asked atomic.Pointer[question] // for the work in the background
	asked.Store(&question{})
	c := ui.Current()
	l := load(a, 0, func(ctx context.Context, on *client.Client) ([]client.Deed, error) {
		q := asked.Load()
		rows, n, err := on.Audit(ctx, q.search, auditPage, q.offset)
		c.Post(func() { total.Set(n) })
		return rows, err
	})
	ui.Watch(func() question { return question{search.Get(), offset.Get()} }, func(q, before question) {
		if q.search != before.search && q.offset != 0 {
			offset.Set(0) // and this runs again
			return
		}
		asked.Store(&q)
		l.again()
	})
	ui.Row().Style(bar).Children(func() {
		ui.Text("Audit log").Style(title)
		ui.Text(func() string {
			n, from := len(l.list.Get()), offset.Get()
			if n == 0 {
				return ""
			}
			return fmt.Sprintf("%d to %d of %d", from+1, from+n, total.Get())
		}).Style(muted)
		ui.Box().Style(push)
		ui.Button("Newer").Disabled(func() bool { return offset.Get() == 0 }).OnClick(func() { offset.Set(max(0, offset.Peek()-auditPage)) })
		ui.Button("Older").Disabled(func() bool { return offset.Get()+len(l.list.Get()) >= total.Get() }).OnClick(func() { offset.Set(offset.Peek() + auditPage) })
		ui.SearchField(search).Label("Search the audit log").Style(s.Width(240))
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nothing is recorded.")
	opened := ui.NewSignal(client.Deed{})
	ui.Table(l.list, func(d client.Deed) string { return d.ID }, []ui.TableColumn{{Title: "Time", Width: 150}, {Title: "Who", Width: 190}, {Title: "Action", Width: 150}, {Title: "Area", Width: 110}, {Title: "On", MinWidth: 180}, {Title: "Result", Width: 90}}, func(d client.Deed, col int) {
		text := ui.Text([...]string{clock(d.Time), actor(d), d.Action, d.Category, cmp.Or(d.Name, d.Target, d.Kind), d.Status}[col]).Style(single)
		if col == 5 && d.Status != "success" {
			text.Style(warning)
		}
	}).OnActivate(func(d client.Deed) { opened.Set(d) }).RowLabel(func(d client.Deed) string { return d.Action }).Label("Audit log").Style(s.Grow(1))

	ui.DialogFor(opened, func(d client.Deed, panel ui.Element) {
		panel.Label("Details").Style(s.Width(560), s.MaxWidth(560))
		ui.Text(d.Action).Style(title)
		ui.ScrollView().Style(s.Height(320), s.Width(s.Fill)).Children(func() {
			ui.Text(strings.Join(facts(d), "\n")).Selectable()
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(client.Deed{}) }) })
	})
}

func actor(d client.Deed) string { return cmp.Or(d.Account, d.Email, d.Token, "ProxCenter") }

// facts are the lines about a row of the audit log.
func facts(d client.Deed) (out []string) {
	add := func(name, value string) {
		if value != "" {
			out = append(out, name+": "+value)
		}
	}
	add("Time", clock(d.Time))
	add("Who", actor(d))
	add("API token", d.Token)
	add("From", d.IP)
	add("Kind", d.Kind)
	add("Name", d.Name)
	add("Id", d.Target)
	add("Result", d.Status)
	add("Error", d.Error)
	var details map[string]any
	if json.Unmarshal([]byte(d.Details), &details) != nil {
		add("Details", d.Details)
		return out
	}
	for _, name := range slices.Sorted(maps.Keys(details)) {
		value, isText := details[name].(string)
		if !isText {
			raw, _ := json.Marshal(details[name])
			value = string(raw)
		}
		add(name, value)
	}
	return out
}
