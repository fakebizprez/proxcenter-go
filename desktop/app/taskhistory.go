package app

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	taskSpans = []client.Named{{ID: "24h", Name: "Last day"}, {ID: "168h", Name: "Last week"}, {ID: "720h", Name: "Last 30 days"}, {ID: "2160h", Name: "Last 90 days"}, {ID: "17520h", Name: "Two years"}}
	taskKinds = []client.Named{{ID: "", Name: "All kinds"}, {ID: "power", Name: "Start and stop"}, {ID: "migration", Name: "Moves"}, {ID: "ha", Name: "High availability"}, {ID: "backup", Name: "Backups"}, {ID: "snapshot", Name: "Snapshots"}, {ID: "other", Name: "Other"}}
	taskEnds  = []client.Named{{ID: "", Name: "All results"}, {ID: "ok", Name: "Done"}, {ID: "warning", Name: "With warnings"}, {ID: "error", Name: "Failed"}, {ID: "running", Name: "Running"}}
)

// taskHistory lists the tasks of all clusters, also those a node has forgotten.
func (a *App) taskHistory() {
	start := client.TaskQuestion{For: 7 * 24 * time.Hour}
	span, kind, end, cluster, search, page := ui.NewSignal("168h"), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal(0)
	var asked atomic.Pointer[client.TaskQuestion] // for the work in the background
	asked.Store(&start)
	about, c := ui.NewSignal(&client.TaskPage{}), ui.Current()
	l := load(a, 0, func(ctx context.Context, on *client.Client) ([]client.PastTask, error) {
		got, err := on.PastTasks(ctx, *asked.Load())
		c.Post(func() { about.Set(&got) })
		return got.Tasks, err
	})
	ui.Watch(func() client.TaskQuestion {
		d, _ := time.ParseDuration(span.Get())
		return client.TaskQuestion{For: d, Family: kind.Get(), Class: end.Get(), Cluster: cluster.Get(), Search: search.Get(), Page: page.Get()}
	}, func(q, before client.TaskQuestion) {
		if q.Page == before.Page && q.Page != 0 {
			page.Set(0) // and this runs again
			return
		}
		if q == *asked.Load() {
			return
		}
		asked.Store(&q)
		l.again()
	})
	clusters := append([]client.Named{{Name: "All clusters"}}, a.clusters()...)
	list := func(chosen *ui.Signal[string], all []client.Named, label string, width float64) {
		var ids []string
		for _, v := range all {
			ids = append(ids, v.ID)
		}
		ui.SelectNamed(chosen, ids, func(id string) string {
			if v := pick(all, func(v client.Named) string { return v.ID }, id); v != nil {
				return v.Name
			}
			return id
		}).Label(label).Style(s.Width(width))
	}
	keeping := ui.NewSignal(false)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Task history").Style(title)
		ui.Text(func() string {
			n, from := len(l.list.Get()), page.Get()*client.TaskPageSize
			if n == 0 {
				return ""
			}
			return fmt.Sprintf("%d to %d of %d", from+1, from+n, about.Get().Total)
		}).Style(muted, push)
		ui.Button("Newer").Disabled(func() bool { return page.Get() == 0 }).OnClick(func() { page.Set(max(0, page.Peek()-1)) })
		ui.Button("Older").Disabled(func() bool { return (page.Get()+1)*client.TaskPageSize >= about.Get().Total }).OnClick(func() { page.Set(page.Peek() + 1) })
		ui.Button("How long to keep").OnClick(func() { keeping.Set(true) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		list(span, taskSpans, "Time", 130)
		list(kind, taskKinds, "Kind", 150)
		list(end, taskEnds, "Result", 140)
		if len(clusters) > 2 {
			list(cluster, clusters, "Cluster", 160)
		}
		ui.SearchField(search).Label("Search tasks").Style(s.Grow(1))
	})
	ui.Show(func() bool { return len(about.Get().Silent) > 0 }, func() {
		ui.Text(func() string {
			return "No answer from " + strings.Join(about.Get().Silent, ", ") + ". Their newest tasks may be missing."
		}).Style(warning, s.Padding(4, 12))
	})
	ui.Show(func() bool { return about.Get().Cut }, func() {
		ui.Text("There are more tasks than fit. Choose a shorter time.").Style(warning, s.Padding(4, 12))
	})
	l.shows("No task fits.")
	opened := ui.NewSignal(taskRef{})
	ui.Table(l.list, func(t client.PastTask) string { return t.Cluster + t.ID }, []ui.TableColumn{{Title: "Started", Width: 145}, {Title: "Task", Width: 105}, {Title: "On", MinWidth: 110}, {Title: "Node", Width: 80}, {Title: "Cluster", Width: 90}, {Title: "Who", Width: 130}, {Title: "Took", Width: 75}, {Title: "Result", Width: 135}}, func(t client.PastTask, col int) {
		on := t.Entity
		if t.GuestName != "" {
			on = t.GuestName + " (" + t.VMID + ")"
		}
		text := ui.Text([...]string{clock(t.Start), t.Type, on, t.Node, t.ClusterName, t.Who(), t.Duration, t.Status}[col]).Style(single)
		if col == 7 && t.Class == "error" {
			text.Style(warning)
		}
	}).OnActivate(func(t client.PastTask) { opened.Set(taskRef{t.Cluster, t.Node, t.ID, t.Type}) }).RowLabel(func(t client.PastTask) string { return t.Type }).Label("Task history").Style(s.Grow(1))
	a.taskDialog(opened)
	ui.Dialog(keeping, func(panel ui.Element) {
		panel.Label("How long to keep").Style(s.Width(440), s.MaxWidth(440))
		days := ui.NewSignal("")
		k := load(a, 0, func(ctx context.Context, on *client.Client) ([]int, error) {
			n, err := on.TaskDays(ctx)
			return []int{n}, err
		})
		ui.Text("How long to keep").Style(title)
		ui.Text("Nodes forget their tasks after a while. The server keeps a copy, without the logs.")
		k.shows("")
		settled(k, func(n int) {
			days.Set(itoa(n))
			ui.Field("Days", func() { ui.TextInput(days) }).Description("From 7 to 730. A smaller number deletes older tasks for good.")
		})
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { keeping.Set(false) })
			ui.PrimaryButton("Save").Disabled(func() bool { return days.Get() == "" }).OnClick(func() {
				n, err := strconv.Atoi(strings.TrimSpace(days.Peek()))
				if err != nil {
					a.notify("Enter a number of days")
					return
				}
				a.change("Tasks are kept for "+counted(n, "day", "days"), func(ctx context.Context, on *client.Client) error { return on.SetTaskDays(ctx, n) }, func() { keeping.Set(false) })
			})
		})
	})
}
