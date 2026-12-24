package app

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// taskRef names a task.
type taskRef struct{ cluster, node, id, label string }

// taskDialog shows how a task goes, with its log.
func (a *App) taskDialog(opened *ui.Signal[taskRef]) {
	ui.DialogFor(opened, func(t taskRef, panel ui.Element) {
		panel.Label(t.label).Style(s.Width(720), s.MaxWidth(720))
		l := load(a, 2*time.Second, func(ctx context.Context, c *client.Client) ([]*client.TaskDetail, error) {
			d, err := c.Task(ctx, t.cluster, t.node, t.id)
			if err != nil || d == nil {
				return nil, err
			}
			return []*client.TaskDetail{d}, nil
		})
		ui.Text(t.label).Style(title)
		ui.Text(func() string {
			for _, d := range l.list.Get() {
				return strings.Join(slices.DeleteFunc([]string{cmp.Or(d.Exit, d.Status), d.Reason, d.Duration}, func(s string) bool { return s == "" }), ", ")
			}
			return ""
		}).Style(muted)
		l.shows("The task is gone.")
		ui.ScrollView().Style(s.Height(320), s.Width(s.Fill), s.Background(s.Palette.Surface), s.Radius(6), s.Padding(8)).Children(func() {
			ui.Text(func() string {
				var lines []string
				for _, d := range l.list.Get() {
					for _, line := range d.Log {
						lines = append(lines, line.Text)
					}
				}
				return strings.Join(lines, "\n")
			}).Style(s.FontSize(12), s.Font("Menlo")).Selectable()
		})
		ui.Row().Style(buttons).Children(func() { ui.PrimaryButton("Close").OnClick(func() { opened.Set(taskRef{}) }) })
	})
}

func (a *App) tasks() {
	l := load(a, tasksEvery, func(ctx context.Context, c *client.Client) ([]client.Task, error) { return c.Running(ctx) })
	ui.Row().Style(bar).Children(func() {
		ui.Text("Running tasks").Style(title)
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("Nothing is running.")
	opened := ui.NewSignal(taskRef{})
	ui.Table(l.list, func(t client.Task) string { return t.ID }, []ui.TableColumn{{Title: "Started", Width: 150}, {Title: "Task", MinWidth: 140}, {Title: "On", Width: 110}, {Title: "Node", Width: 110}, {Title: "Cluster", Width: 120}, {Title: "User", Width: 170}}, func(t client.Task, col int) {
		ui.Text([...]string{when(t.Start.Unix()), t.Label, t.Entity, t.Node, t.ClusterName, t.User}[col]).Style(single)
	}).OnActivate(func(t client.Task) { opened.Set(taskRef{t.Cluster, t.Node, t.ID, t.Label}) }).RowLabel(func(t client.Task) string { return t.Label }).Label("Running tasks").Style(s.Grow(1))
	a.taskDialog(opened)
}

func (a *App) storage() {
	missing := ui.NewSignal("")
	c := ui.Current()
	l := load(a, time.Minute, func(ctx context.Context, on *client.Client) ([]client.Storage, error) {
		all, late, err := on.Storages(ctx)
		c.Post(func() { missing.Set(strings.Join(late, ", ")) })
		return all, err
	})
	ui.Row().Style(bar).Children(func() {
		ui.Text("Storage").Style(title)
		ui.Box().Style(push)
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Show(func() bool { return missing.Get() != "" }, func() {
		ui.Text(func() string { return "No answer from " + missing.Get() }).Style(warning, s.Padding(8, 12))
	})
	l.shows("No storage.")
	ui.Table(l.list, func(v client.Storage) string { return v.Cluster + "/" + v.Node + "/" + v.ID }, []ui.TableColumn{{Title: "Name", MinWidth: 130}, {Title: "Type", Width: 90}, {Title: "Cluster", Width: 110}, {Title: "Nodes", Width: 130}, {Title: "Used", Width: 150, Align: s.End}, {Title: "Full", Width: 110}, {Title: "Holds", Width: 180}}, func(v client.Storage, col int) {
		if col == 5 {
			ui.Meter(min(1, v.Percent/100), 0, 1, nil).Label(fmt.Sprintf("%.0f %%", v.Percent)).Style(s.Width(s.Fill))
			return
		}
		nodes := strings.Join(v.Nodes, ", ")
		if v.Shared {
			nodes = "shared"
		}
		ui.Text([...]string{v.Name, v.Type, v.ClusterName, cmp.Or(nodes, v.Node), size(v.Used) + " of " + size(v.Total), "", strings.Join(v.Content, ", ")}[col]).Style(single)
	}).RowLabel(func(v client.Storage) string { return v.Name }).Label("Storage").Style(s.Grow(1))
}

// openShell opens the shell of a node in its own window.
func (a *App) openShell(h host) {
	c := a.client
	var shell *client.Shell
	a.work(func(ctx context.Context) (err error) { shell, err = c.OpenShell(ctx, h.cluster, h.Name); return err }, func(err error) {
		if err == nil && a.client == c && a.stage.Peek() == Main {
			err = a.host.OpenShell(h.Name, shell)
		} else if shell != nil {
			go func() { _ = shell.Close() }()
		}
		if err != nil {
			a.notify(h.Name + ": " + err.Error())
		}
	})
}

// openScreen opens the screen of a guest in its own window.
func (a *App) openScreen(r Row) {
	c := a.client
	if err := a.host.OpenScreen(r.Name, func(ctx context.Context) (io.ReadWriteCloser, string, error) {
		s, err := c.OpenScreen(ctx, r.ref())
		if err != nil {
			return nil, "", err
		}
		return s, s.Password, nil
	}); err != nil {
		a.notify(r.Name + ": " + err.Error())
	}
}
