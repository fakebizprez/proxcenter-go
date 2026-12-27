package app

import (
	"cmp"
	"context"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// kubeRunStates are the states of a run and of its steps.
var kubeRunStates = map[string]string{"waiting": "Waits", "running": "At work", "done": "Done", "undone": "Undone", "failed": "Failed", "stopped": "Stopped", "interrupted": "Interrupted"}

func runState(r client.KubeRun) string {
	if r.Status == "running" && r.Undoing {
		return "Being undone"
	}
	return named(kubeRunStates, r.Status)
}

func runWent(status string) bool {
	return status == "failed" || status == "stopped" || status == "interrupted"
}

// lasted writes how long something took.
func lasted(from, to client.Moment) string {
	if from.IsZero() || to.IsZero() {
		return "–"
	}
	return to.Sub(from.Time).Round(time.Second).String()
}

// kubeRuns is the page with the runs of all clusters.
func (a *App) kubeRuns() {
	opened := ui.NewSignal("")
	ui.Row().Style(bar).Children(func() { ui.Text("Work on clusters").Style(title) })
	again := a.runs("", opened)
	a.following(opened, again)
}

// runs lists what was done to a cluster, or to all of them.
func (a *App) runs(cluster string, opened *ui.Signal[string]) (again func()) {
	l := load(a, 10*time.Second, func(ctx context.Context, c *client.Client) ([]client.KubeRun, error) { return c.KubeRuns(ctx, cluster) })
	id := func(r client.KubeRun) string { return r.ID }
	chosen := ui.NewSignal("")
	open := func(r client.KubeRun) { opened.Set(r.ID) }
	ui.Row().Style(bar).Children(func() {
		details(l.list, id, chosen, open)
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nothing was built, installed or upgraded yet.")
	ui.Table(l.list, id, []ui.TableColumn{{Title: "What", MinWidth: 215}, {Title: "Cluster", Width: 100}, {Title: "On", MinWidth: 100}, {Title: "State", Width: 105}, {Title: "Began", Width: 140}, {Title: "Took", Width: 65, Align: s.End}, {Title: "By", MinWidth: 140}}, func(r client.KubeRun, col int) {
		t := ui.Text([...]string{r.Title, r.ClusterName, r.Target, runState(r), clock(r.Created.Time), lasted(r.Created, r.Finished), r.By}[col]).Style(single)
		if col == 3 && runWent(r.Status) {
			t.Style(warning)
		}
	}).Select(chosen).OnActivate(open).RowLabel(func(r client.KubeRun) string { return r.Title }).Label("Work on clusters").Style(s.Grow(1))
	return l.again
}

// workLog shows the steps of a run beside its log.
func workLog(run func() client.KubeRun) {
	ui.Row().Style(s.Gap(16), s.Width(s.Fill), s.Height(330), s.Align(s.Stretch)).Children(func() {
		ui.ScrollView().Style(s.Width(270), s.Height(s.Fill)).Children(func() {
			ui.For(func() []client.Step { return run().Steps }, func(v client.Step) string { return v.Title + v.Status + lasted(v.Started, v.Finished) }, func(v client.Step) {
				ui.Row().Style(s.Gap(8), s.Padding(4, 0), s.Width(s.Fill)).Children(func() {
					ui.Text(v.Title).Style(push)
					t := ui.Text(named(kubeRunStates, v.Status)).Style(muted, single)
					if runWent(v.Status) {
						t.Style(warning)
					}
				})
			})
		})
		ui.List(func() []client.KubeRunLine { return run().Lines }, func(v client.KubeRunLine) int { return v.Number }, func(v client.KubeRunLine, _ ui.ListRow) {
			t := ui.Text(v.At.Local().Format("15:04:05")+"  "+strings.ReplaceAll(v.Text, "\n", " ")).Style(mono, s.Padding(2, 8), s.Width(s.Fill)).Selectable()
			switch v.Level {
			case "step":
				t.Style(s.FontWeight(s.Bold), s.Padding(8, 8, 2))
			case "warning", "error":
				t.Style(warning)
			}
		}).FollowEnd().Label("Log").Style(paper, s.Grow(1), s.Height(s.Fill))
	})
}

// following is the dialog that shows a run on a Kubernetes cluster as it goes on.
func (a *App) following(opened *ui.Signal[string], done func()) {
	a.followingBy(opened, (*client.Client).KubeRun, (*client.Client).ChangeRun, done)
}

// followingBy is that for runs with routes of their own. What opened holds names the run
// for read and tell. It may also name a place, whose last run shows then.
func (a *App) followingBy(opened *ui.Signal[string], read func(*client.Client, context.Context, string, int) (client.KubeRun, error), tell func(*client.Client, context.Context, string, string) error, done func()) {
	q := questions()
	ui.DialogFor(opened, func(id string, panel ui.Element) {
		panel.Label("Work").Style(s.Width(820), s.MaxWidth(820))
		var lines []client.KubeRunLine
		status, of := "", ""
		l := just(a, 2*time.Second, func(ctx context.Context, c *client.Client) (client.KubeRun, error) {
			last := 0
			if n := len(lines); n > 0 {
				last = lines[n-1].Number
			}
			r, err := read(c, ctx, id, last)
			if err == nil && r.ID != of { // the numbers of its lines begin anew
				if of, lines = r.ID, nil; last > 0 {
					r, err = read(c, ctx, id, 0)
				}
			}
			lines = append(lines, r.Lines...)
			r.Lines = lines[:len(lines):len(lines)]
			return r, err
		})
		ui.Watch(func() string { return l.now().Status }, func(now, _ string) {
			if status == "running" && now != "running" {
				done()
			}
			status = now
		})
		ui.Text(func() string { return cmp.Or(l.now().Title, "Reading…") }).Style(title)
		ui.Text(func() string {
			r := l.now()
			if r.ID == "" {
				return " "
			}
			text := runState(r) + ", began " + clock(r.Created.Time)
			if r.By != "" {
				text += " by " + r.By
			}
			return text
		}).Style(muted, single)
		l.failed()
		ui.Show(func() bool { return l.now().Problem != "" }, func() { ui.Text(func() string { return l.now().Problem }).Style(warning).Selectable() })
		ui.Show(func() bool { return l.now().Status == "interrupted" }, func() {
			ui.Text("The server stopped in the middle. Nothing goes on by itself.").Style(muted)
		})
		workLog(l.now)
		change := func(what, said string) func() {
			return func() {
				a.change(said, func(ctx context.Context, c *client.Client) error { return tell(c, ctx, id, what) }, func() { l.again(); done() })
			}
		}
		ui.Row().Style(buttons).Children(func() {
			ui.Show(func() bool { return l.now().CanStop }, func() { ui.Button("Stop").OnClick(change(client.StopRun, "It stops as soon as it can")) })
			ui.Show(func() bool { return l.now().CanUndo }, func() {
				ui.Button("Undo").OnClick(func() {
					q.ask("Undo “"+ui.Untrack(l.now).Title+"”?", "What this work made is destroyed again, such as new machines with their disks. What it cannot prove to be its own stays.", change(client.UndoRun, "It is being undone"))
				})
			})
			ui.Show(func() bool { return l.now().CanGoOn }, func() { ui.Button("Go on").OnClick(change(client.GoOnRun, "It goes on")) })
			ui.Text("You can close this. The server goes on.").Style(muted, push)
			ui.PrimaryButton("Close").OnClick(func() { opened.Set("") })
		})
	})
}

// starts asks the server for something that becomes a run, and opens it.
func (k *kubeView) starts(f func(context.Context, *client.Client) (string, error)) {
	k.a.startsRun(k.run, f, nil)
}

// follows reads something again when a run ended.
func (k *kubeView) follows(again func()) {
	ui.Watch(k.changed.Get, func(_, _ int) { again() })
}

// startsRun does that, and gives an error to refused when that wants it.
func (a *App) startsRun(opened *ui.Signal[string], f func(context.Context, *client.Client) (string, error), refused func(error) bool) {
	c := a.client
	var run string
	a.work(func(ctx context.Context) (err error) { run, err = f(ctx, c); return err }, func(err error) {
		switch {
		case client.SignedOut(err):
			a.leave(sessionOver)
		case err != nil && (refused == nil || !refused(err)):
			a.notify(err.Error())
		case err == nil:
			opened.Set(run)
		}
	})
}
