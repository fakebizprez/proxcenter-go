package app

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// troubles say what a problem is.
var troubles = map[string]string{
	"nodeNotReady": "The node is down", "nodePressure": "The node runs short", "nodeCordoned": "The node takes no new pods",
	"crashLoop": "It crashes again and again", "imagePull": "Its image cannot be fetched", "oomKilled": "It ran out of memory", "configError": "Its settings are wrong",
	"podFailed": "It failed", "evicted": "It was evicted", "unschedulable": "No node has room for it", "pending": "It does not start", "restarting": "It restarts often",
	"workloadDown": "Nothing of it runs", "workloadDegraded": "Not all of it runs", "jobFailed": "The job failed", "pvcPending": "The volume is not there",
}

func troubleText(p client.FleetProblem) string {
	text := named(troubles, p.Reason)
	if p.Detail != "" {
		text += " (" + p.Detail + ")"
	}
	if p.Pods > 1 {
		text += ", " + many(p.Pods, "pod")
	}
	return text
}

// fleet shows what is broken in all clusters, and finds objects in them.
func (a *App) fleet() {
	opened := ui.NewSignal(client.KubeRef{})
	names := map[string]string{}
	ui.DynamicOn(opened.Get, func(r client.KubeRef) {
		if r.Cluster != "" {
			a.kubeAt(kubeRef{r.Cluster, names[r.Cluster]}, r, func() { opened.Set(client.KubeRef{}) })
			return
		}
		a.allKubes(func(r client.KubeRef, name string) {
			names[r.Cluster] = name
			opened.Set(r)
		})
	})
}

// opener is the button that opens the chosen row of a table.
func opener[T any, K comparable](rows func() []T, key func(T) K, chosen *ui.Signal[K], open func(T)) {
	current := func() *T { return pick(rows(), key, chosen.Get()) }
	ui.Button("Open").Disabled(func() bool { return current() == nil }).OnClick(func() {
		if v := ui.Untrack(current); v != nil {
			open(*v)
		}
	})
}

func (a *App) allKubes(open func(client.KubeRef, string)) {
	l := just(a, 30*time.Second, func(ctx context.Context, c *client.Client) (client.Fleet, error) { return c.Fleet(ctx) })
	part, search := ui.NewSignal(0), ui.NewSignal("")
	ui.Row().Style(bar).Children(func() {
		ui.Text("Problems in all clusters").Style(title, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.Row().Style(bar).Children(func() {
		ui.Segmented(part, "Problems", "Clusters", "Search")
		ui.Text(func() string {
			critical, warnings := 0, 0
			for _, c := range l.now().Clusters {
				critical, warnings = critical+c.Critical, warnings+c.Warning
			}
			switch {
			case len(l.list.Get()) == 0:
				return "Reading…"
			case critical+warnings == 0:
				return "Nothing is broken."
			}
			return fmt.Sprintf("%d critical, %s", critical, many(warnings, "warning"))
		}).Style(muted)
	})
	ui.TabPanels(part, func() {
		type row struct {
			client.FleetProblem
			n int
		}
		rows := ui.NewMemoFunc(func() (out []row) {
			for i, p := range l.now().Problems {
				out = append(out, row{p, i})
			}
			return out
		}, nil)
		chosen, key := ui.NewSignal(-1), func(r row) int { return r.n }
		show := func(r row) {
			open(client.KubeRef{Cluster: r.Cluster, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name}, r.ClusterName)
		}
		ui.Row().Style(bar).Children(func() { opener(rows.Get, key, chosen, show) })
		ui.Table(rows, key, []ui.TableColumn{{Title: "Cluster", Width: 120}, {Title: "What", MinWidth: 220}, {Title: "Object", MinWidth: 170}, {Title: "Namespace", Width: 130}, {Title: "Severity", Width: 85}}, func(r row, col int) {
			t := ui.Text([...]string{r.ClusterName, troubleText(r.FleetProblem), kindOf(r.Kind) + " " + r.Name, r.Namespace, map[string]string{"critical": "Critical", "warning": "Warning"}[r.Severity]}[col]).Style(single)
			if col == 4 && r.Severity == "critical" {
				t.Style(warning)
			}
		}).Select(chosen).OnActivate(show).RowLabel(func(r row) string { return r.ClusterName + " " + r.Name }).Label("Problems").Style(s.Grow(1))
		ui.Show(func() bool { return l.now().More }, func() { ui.Text("There are more than these.").Style(muted, s.Padding(4, 12)) })
	}, func() {
		rows := ui.NewMemoFunc(func() []client.FleetCluster { return l.now().Clusters }, nil)
		chosen, key := ui.NewSignal(""), func(c client.FleetCluster) string { return c.ID }
		show := func(c client.FleetCluster) { open(client.KubeRef{Cluster: c.ID}, c.Name) }
		ui.Row().Style(bar).Children(func() { opener(rows.Get, key, chosen, show) })
		ui.Table(rows, key, []ui.TableColumn{{Title: "Cluster", MinWidth: 130}, {Title: "Critical", Width: 80, Align: s.End}, {Title: "Warnings", Width: 80, Align: s.End}, {Title: "Nodes", Width: 70, Align: s.End}, {Title: "Pods", Width: 70, Align: s.End}, {Title: "Remarks", MinWidth: 220}}, func(c client.FleetCluster, col int) {
			remark := c.Problem
			if remark == "" && len(c.Missing) > 0 {
				remark = "Not all could be read: " + strings.Join(c.Missing, ", ")
			}
			t := ui.Text([...]string{c.Name, itoa(c.Critical), itoa(c.Warning), itoa(c.Counts["node"]), itoa(c.Counts["pod"]), remark}[col]).Style(single)
			if col == 5 {
				t.Style(warning)
			}
		}).Select(chosen).OnActivate(show).RowLabel(func(c client.FleetCluster) string { return c.Name }).Label("Clusters").Style(s.Grow(1))
	}, func() {
		type answer struct {
			found  []client.FleetObject
			more   bool
			unread []string
		}
		asked := ui.NewSignal("")
		ui.Row().Style(bar).Children(func() {
			ui.TextInput(search).Placeholder("A part of a name").OnSubmit(func() { asked.Set(strings.TrimSpace(search.Peek())) }).Label("Name").Style(push)
			ui.Button("Find it").Disabled(func() bool { return len(strings.TrimSpace(search.Get())) < 2 }).OnClick(func() { asked.Set(strings.TrimSpace(search.Peek())) })
		})
		ui.DynamicOn(asked.Get, func(text string) {
			if len(text) < 2 {
				ui.Text("It looks for nodes, workloads, pods, Services, ingresses and volumes. Secrets and config maps are not searched.").Style(muted, s.Padding(4, 12))
				return
			}
			l := just(a, 0, func(ctx context.Context, c *client.Client) (r answer, err error) {
				r.found, r.more, r.unread, err = c.FleetSearch(ctx, text)
				return r, err
			})
			l.failed()
			ui.Text(func() string {
				r := l.now()
				said := []string{}
				if len(l.list.Get()) > 0 && len(r.found) == 0 {
					said = append(said, "Nothing has this in its name.")
				}
				if r.more {
					said = append(said, "There are more. Type more of the name.")
				}
				if len(r.unread) > 0 {
					said = append(said, "Not searched in full: "+strings.Join(r.unread, ", ")+".")
				}
				return strings.Join(said, " ")
			}).Style(muted, s.Padding(4, 12))
			rows := ui.NewMemoFunc(func() []client.FleetObject { return l.now().found }, nil)
			chosen, key := ui.NewSignal(client.FleetObject{}), func(o client.FleetObject) client.FleetObject { return o }
			show := func(o client.FleetObject) {
				open(client.KubeRef{Cluster: o.Cluster, Kind: o.Kind, Namespace: o.Namespace, Name: o.Name}, o.ClusterName)
			}
			ui.Row().Style(bar).Children(func() { opener(rows.Get, key, chosen, show) })
			ui.Table(rows, key, []ui.TableColumn{{Title: "Cluster", Width: 130}, {Title: "Kind", Width: 120}, {Title: "Name", MinWidth: 200}, {Title: "Namespace", Width: 140}, {Title: "State", Width: 130}}, func(o client.FleetObject, col int) {
				ui.Text([...]string{o.ClusterName, kindOf(o.Kind), o.Name, o.Namespace, o.Status}[col]).Style(single)
			}).Select(chosen).OnActivate(show).RowLabel(func(o client.FleetObject) string { return o.ClusterName + " " + o.Name }).Label("Found objects").Style(s.Grow(1))
		})
	}).Style(s.Grow(1), s.Align(s.Stretch))
}

// kindOf names a kind of object.
func kindOf(kind string) string { return cmp.Or(kubeKinds[kind].one, kind) }
