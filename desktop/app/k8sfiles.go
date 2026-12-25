package app

import (
	"context"
	"path"
	"strings"
	"sync/atomic"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// files shows the files in the containers of a pod. They can be saved, not
// changed.
func (k *kubeView) files(r client.KubeRef, about *loaded[*client.KubeDetail]) {
	containers := ui.NewMemo(func() string {
		for _, d := range about.list.Get() {
			return string(d.Summary["containers"])
		}
		return ""
	})
	ui.DynamicOn(containers.Get, func(all string) {
		if all == "" {
			return
		}
		names := strings.Split(all, ",")
		container := ui.NewSignal(names[0])
		ui.DynamicOn(container.Get, func(name string) {
			k.folder(client.Inside{Cluster: k.id, Namespace: r.Namespace, Pod: r.Name, Name: name}, names, container)
		})
	})
}

var fileTypes = map[string]string{"directory": "folder", "symlink": "link", "other": "other"}

func (k *kubeView) folder(t client.Inside, names []string, container *ui.Signal[string]) {
	a := k.a
	here, chosen, typed := ui.NewSignal("/"), ui.NewSignal(""), ui.NewSignal("/")
	var now atomic.Pointer[string]
	now.Store(new("/"))
	var cut atomic.Bool
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.PodFile, error) {
		all, more, err := c.PodFiles(ctx, t, *now.Load())
		cut.Store(more)
		return all, err
	})
	enter := func(folder string) {
		folder = path.Clean("/" + folder)
		now.Store(&folder)
		here.Set(folder)
		typed.Set(folder)
		chosen.Set("")
		l.again()
	}
	id := func(f client.PodFile) string { return f.Name }
	current := ui.NewMemoFunc(func() *client.PodFile { return pick(l.list.Get(), id, chosen.Get()) }, nil)
	open := func(f client.PodFile) {
		if f.Type == "directory" || f.Type == "symlink" { // a link may lead to a folder
			enter(path.Join(here.Peek(), f.Name))
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Button("Up").Disabled(func() bool { return here.Get() == "/" }).OnClick(func() { enter(path.Dir(here.Peek())) })
		ui.TextInput(typed).OnSubmit(func() { enter(typed.Peek()) }).Label("Folder").Style(push)
		if len(names) > 1 {
			ui.Select(container, names).Label("Container").Style(s.MaxWidth(200))
		}
		ui.Button("Open").Disabled(func() bool { f := current.Get(); return f == nil || f.Type != "directory" && f.Type != "symlink" }).OnClick(func() { open(*current.Peek()) })
		ui.Button("Save a copy").Disabled(func() bool { f := current.Get(); return f == nil || f.Type != "file" && f.Type != "symlink" }).OnClick(func() {
			f := *current.Peek()
			from := path.Join(here.Peek(), f.Name)
			a.saveAs(f.Name, func(ctx context.Context, c *client.Client) ([]byte, error) { return c.PodFile(ctx, t, from) })
		})
		ui.Button("Refresh").Label("Read the folder again").OnClick(l.again)
	})
	ui.Text("The audit log notes which folders and files you open.").Style(muted, s.Padding(0, 12, 4))
	l.shows("The folder is empty.")
	ui.Show(func() bool { return len(l.list.Get()) > 0 && cut.Load() }, func() { ui.Text("Only the first 1000 are shown.").Style(warning, s.Padding(0, 12, 4)) })
	ui.Table(l.list, id, []ui.TableColumn{{Title: "Name", MinWidth: 240}, {Title: "Size", Width: 100, Align: s.End}, {Title: "Changed", Width: 150}, {Title: "Rights", Width: 110}}, func(f client.PodFile, col int) {
		much, changed := fileTypes[f.Type], "–"
		if f.Type == "file" {
			much = size(float64(f.Size))
		}
		if !f.Changed.IsZero() {
			changed = clock(f.Changed.Time)
		}
		ui.Text([...]string{f.Name, much, changed, f.Mode}[col]).Style(single)
	}).Select(chosen).OnActivate(open).RowLabel(id).Label("Files").Style(s.Grow(1))
}

// forEveryKube is the button for what holds for all Kubernetes clusters of the
// server. Only its provider sees it.
func (a *App) forEveryKube() {
	if !ui.Untrack(a.ours) {
		return
	}
	held := just(a, 0, func(ctx context.Context, c *client.Client) (client.Held, error) { return c.Held(ctx) })
	open := ui.NewSignal(false)
	ui.Show(func() bool { return held.now().Has("admin.settings") }, func() {
		ui.Button("For all clusters").OnClick(func() { open.Set(true) })
	})
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("For all clusters").Style(s.Width(480))
		type state struct{ pods, node bool }
		l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
			pods, err := c.PodAccess(ctx)
			if err != nil {
				return nil, err
			}
			node, err := c.ActsAsNode(ctx)
			return []state{{pods, node}}, err
		})
		ui.Text("For all Kubernetes clusters").Style(title)
		settled(l, func(v state) {
			pods, node := ui.NewSignal(v.pods), ui.NewSignal(v.node)
			ui.Checkbox(pods, "Terminals and files of pods can be opened")
			ui.Text("Without it nobody can, whatever their roles say. Personal kubectl access follows.").Style(muted)
			ui.Checkbox(node, "A check of a cluster may act as one of its nodes")
			ui.Text("It tries whether a node could change what belongs to another one. It changes nothing, but in the logs of the cluster it can look like an intrusion.").Style(muted)
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Cancel").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Save").OnClick(func() {
					next := state{pods.Peek(), node.Peek()}
					a.change("Saved for all clusters", func(ctx context.Context, c *client.Client) error {
						if next.pods != v.pods {
							if err := c.SetPodAccess(ctx, next.pods); err != nil {
								return err
							}
						}
						if next.node != v.node {
							return c.SetActsAsNode(ctx, next.node)
						}
						return nil
					}, func() { open.Set(false) })
				})
			})
		})
	})
}
