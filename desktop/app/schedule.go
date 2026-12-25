package app

import (
	"cmp"
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var dayNames = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// localZone is the time zone of this computer, such as "Europe/Vienna".
func localZone() string {
	if name := time.Local.String(); name != "Local" && name != "" {
		return name
	}
	if path, err := os.Readlink("/etc/localtime"); err == nil {
		if _, name, ok := strings.Cut(path, "zoneinfo/"); ok {
			return name
		}
	}
	return "UTC"
}

// rhythm is the part of a form that says when something happens.
type rhythm struct {
	kind        *ui.Signal[int]
	minutes, at *ui.Signal[string]
	days        *ui.Signal[[]string]
	zone        string
}

func newRhythm(v client.Timetable) *rhythm {
	r := &rhythm{kind: ui.NewSignal(0), minutes: ui.NewSignal(itoa(cmp.Or(v.Every, 60))), at: ui.NewSignal(cmp.Or(v.At, "02:30")), days: ui.NewSignalFunc([]string{}, slices.Equal[[]string]), zone: cmp.Or(v.Zone, localZone())}
	if v.At != "" {
		r.kind.Set(1)
	}
	var days []string
	for _, d := range v.Days {
		days = append(days, dayNames[d%7])
	}
	r.days.Set(days)
	return r
}

func (r *rhythm) fields() {
	ui.Segmented(r.kind, "Again and again", "At a time of day").Label("When it runs")
	ui.DynamicOn(r.kind.Get, func(kind int) {
		if kind == 0 {
			ui.Field("Minutes from one to the next", func() { ui.TextInput(r.minutes) })
			return
		}
		beside(
			func() { ui.Field("Time", func() { ui.TextInput(r.at) }).Description("In the zone " + r.zone + ".") },
			func() {
				ui.Field("Days", func() { ui.MultiSelect(r.days, dayNames).Placeholder("Every day").Style(wide) })
			},
		)
	})
}

// schedule returns what was chosen, and what is wrong with it.
func (r *rhythm) schedule() (v client.Timetable, problem string) {
	if r.kind.Get() == 0 {
		n, err := strconv.Atoi(strings.TrimSpace(r.minutes.Get()))
		if err != nil || n < 5 {
			return v, "The minutes must be a whole number from 5 up."
		}
		return client.Timetable{Every: n}, ""
	}
	at := strings.TrimSpace(r.at.Get())
	if t, err := time.Parse("15:04", at); err != nil || t.Format("15:04") != at {
		return v, "Write the time like 02:30."
	}
	v = client.Timetable{At: at, Zone: r.zone}
	for _, name := range r.days.Get() {
		v.Days = append(v.Days, slices.Index(dayNames, name))
	}
	slices.Sort(v.Days)
	return v, ""
}

// inWords says when something runs.
func inWords(v client.Timetable) string {
	switch {
	case v.At == "" && v.Every%60 == 0 && v.Every > 60:
		return "every " + itoa(v.Every/60) + " hours"
	case v.At == "" && v.Every == 60:
		return "every hour"
	case v.At == "":
		return "every " + itoa(v.Every) + " minutes"
	case len(v.Days) == 0 || len(v.Days) == 7:
		return "daily at " + v.At
	}
	var days []string
	for _, d := range v.Days {
		days = append(days, dayNames[d%7][:3])
	}
	return strings.Join(days, ", ") + " at " + v.At
}

// ago says how long ago something was.
func ago(at *time.Time) string {
	if at == nil {
		return "never"
	}
	d := time.Since(*at)
	if d < time.Minute {
		return "just now"
	}
	return since(d.Seconds()) + " ago"
}

func dated(at *time.Time) string {
	if at == nil {
		return "–"
	}
	return at.Local().Format("2006-01-02 15:04")
}

func reason(text *string) string {
	if text == nil {
		return ""
	}
	return *text
}

// stores reads the storages of all clusters for a form.
func (a *App) stores() *loaded[client.Storage] {
	return load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Storage, error) {
		all, _, err := c.Storages(ctx)
		return all, err
	})
}

// holding lists the storages of a cluster that take a kind of content. node is
// "" for any node.
func holding(all []client.Storage, cluster, node string, contents ...string) (out []string) {
	for _, v := range all {
		if v.Cluster == cluster && (node == "" || v.On(cluster, node)) && !slices.Contains(out, v.Name) && slices.ContainsFunc(contents, func(c string) bool { return slices.Contains(v.Content, c) }) {
			out = append(out, v.Name)
		}
	}
	slices.Sort(out)
	return out
}

// clusterNames lists the clusters for a choice.
func (a *App) clusterNames() (out []client.Named) {
	if inv := a.inventory.Get(); inv != nil {
		for _, c := range inv.Clusters {
			out = append(out, client.Named{ID: c.ID, Name: c.Name})
		}
	}
	return out
}

// nodesIn lists the nodes of a cluster that are up.
func (a *App) nodesIn(cluster string) (out []string) {
	if inv := a.inventory.Get(); inv != nil {
		for _, c := range inv.Clusters {
			for _, n := range c.Nodes {
				if c.ID == cluster && n.Status == "online" {
					out = append(out, n.Name)
				}
			}
		}
	}
	return out
}

// picks is a field that chooses one of some names. It takes the first one until
// somebody chooses.
func picks(label, help string, chosen *ui.Signal[string], all func() []string) func() {
	return func() {
		ui.Watch(func() string { return strings.Join(all(), "\n") }, func(now, _ string) {
			if have := strings.Split(now, "\n"); now != "" && !slices.Contains(have, chosen.Peek()) {
				chosen.Set(have[0])
			}
		})
		if have := ui.Untrack(all); chosen.Peek() == "" {
			chosen.Set(first(have))
		}
		f := ui.Field(label, func() { ui.Select(chosen, all).Style(wide) })
		if help != "" {
			f.Description(help)
		}
	}
}

// labelled names a guest as "100 web".
func labelled(vmid int, name string) string { return strings.TrimSpace(itoa(vmid) + " " + name) }

func numbersOf(labels []string) (out []int) {
	for _, l := range labels {
		out = append(out, number(l))
	}
	return out
}

// guestLabels names the guests of a cluster that are no templates.
func (a *App) guestLabels(cluster string) (out []string) {
	for _, r := range guestsOf(a.inventory.Get()) {
		if r.Cluster == cluster && !r.Template && !strings.Contains(r.Tags, "proxcenter-") {
			out = append(out, labelled(r.VMID, r.Name))
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(number(a), number(b)) })
	return out
}

// tallDialog is a dialog that may be higher than the window.
var tallDialog = s.Of(s.MaxHeight(620), s.Width(s.Fill))

// scrolled puts the fields of a long dialog into a view that scrolls.
func scrolled(fields func()) {
	ui.ScrollView().Style(tallDialog).Children(func() {
		ui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(2, 12, 2, 2)).Children(fields)
	})
}
