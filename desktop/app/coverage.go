package app

import (
	"context"
	"slices"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var uncoveredWhy = map[string]string{"excluded": "a job leaves it out", "other_node": "the job is for another node", "disabled_job": "its job is off", "not_selected": "no job names it", "no_job": "the cluster has no job"}

// uncovered is the page of the guests that no backup job takes.
func (a *App) uncovered() {
	type state struct {
		client.Coverage
		held client.Held
	}
	l := load(a, 0, func(ctx context.Context, c *client.Client) ([]state, error) {
		v, err := c.Coverage(ctx)
		if err != nil {
			return nil, err
		}
		h, err := c.Held(ctx)
		return []state{{v, h}}, err
	})
	ruling, adding, chosen := ui.NewSignal(false), ui.NewSignal[*client.Uncovered](nil), ui.NewSignal("")
	id := func(v client.Uncovered) string { return v.Cluster + "/" + v.VMID }
	rows := ui.NewMemoFunc(func() []client.Uncovered {
		if all := l.list.Get(); len(all) > 0 {
			return all[0].Guests
		}
		return nil
	}, nil)
	may := func(right string) bool { all := l.list.Get(); return len(all) > 0 && all[0].held.Has(right) }
	ui.Row().Style(bar).Children(func() {
		ui.Text("Without a backup").Style(title)
		ui.Text(func() string {
			if all := l.list.Get(); len(all) > 0 {
				return itoa(all[0].Summary.Covered) + " of " + itoa(all[0].Summary.Total) + " guests are in a backup job."
			}
			return ""
		}).Style(muted, push)
		ui.Show(func() bool { return may("admin.settings") }, func() { ui.Button("Which need none").OnClick(func() { ruling.Set(true) }) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Add to a job").Disabled(func() bool { return !may("backup.job.edit") || pick(rows.Get(), id, chosen.Get()) == nil }).OnClick(func() { adding.Set(pick(rows.Peek(), id, chosen.Peek())) })
		ui.Text(func() string {
			all := l.list.Get()
			if len(all) == 0 {
				return ""
			}
			var not []string
			for _, k := range []struct{ id, name string }{{"template", "template"}, {"grace", "new guest"}, {"tag", "guest with the tag"}} {
				if n := all[0].Summary.Ignored[k.id]; n > 0 {
					not = append(not, strings.Replace(plural(n, k.name), "tags", "tag", 1))
				}
			}
			if len(not) == 0 {
				return ""
			}
			return "Not shown: " + strings.Join(not, ", ") + "."
		}).Style(muted)
	})
	l.shows("")
	ui.Dynamic(func() {
		if all := l.list.Get(); len(all) > 0 {
			for _, e := range all[0].Errors {
				ui.Text(e.Name+" could not be read: "+e.Error).Style(warning, s.Padding(4, 12))
			}
			if len(all[0].Guests) == 0 {
				ui.Text("Every guest that needs one is in a backup job.").Style(muted, s.Padding(8, 12))
			}
		}
	})
	ui.Table(rows, id, []ui.TableColumn{{Title: "Guest", MinWidth: 160}, {Title: "Number", Width: 80, Align: s.End}, {Title: "Cluster", MinWidth: 120}, {Title: "Node", Width: 120}, {Title: "Why", MinWidth: 180}}, func(v client.Uncovered, col int) {
		why := uncoveredWhy[v.Reason]
		if why == "" {
			why = v.Reason
		}
		ui.Text([...]string{v.Name, v.VMID, v.ClusterName, v.Node, why}[col]).Style(single)
	}).Select(chosen).RowLabel(func(v client.Uncovered) string { return v.Name }).Label("Guests without a backup").Style(s.Grow(1))

	ui.DialogFor(adding, func(v *client.Uncovered, panel ui.Element) {
		panel.Label("Add to a job").Style(s.Width(440))
		job := ui.NewSignal("")
		ui.Text("Add “" + v.Name + "” to a job").Style(title)
		jobs := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Job, error) {
			all, _, err := c.Jobs(ctx)
			return slices.DeleteFunc(all, func(j client.Job) bool {
				return j.Cluster != v.Cluster || j.Selects == "pool" || j.Node != "" && j.Node != v.Node || j.Selects == "all" && !slices.Contains(j.Excluded, v.VMID)
			}), err
		})
		jobs.shows("No job of the cluster can take it. Make one under “Backup jobs”.")
		choice("Job", job, func() (out []client.Named) {
			for _, j := range jobs.list.Get() {
				name := j.Schedule + " to " + j.Storage + ", " + what(j)
				if !j.Enabled {
					name += " (off)"
				}
				out = append(out, client.Named{ID: j.ID, Name: name})
			}
			return out
		})()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { adding.Set(nil) })
			ui.PrimaryButton("Add").Disabled(func() bool { return job.Get() == "" }).OnClick(func() {
				j := *pick(jobs.list.Peek(), func(j client.Job) string { return j.ID }, job.Peek())
				a.change("“"+v.Name+"” is in the job", func(ctx context.Context, c *client.Client) error { return c.TakeInto(ctx, j, v.VMID) }, func() { adding.Set(nil); l.again() })
			})
		})
	})
	ui.Dialog(ruling, func(panel ui.Element) {
		panel.Label("Which guests need no backup").Style(s.Width(420))
		var r client.CoverageRules
		if all := l.list.Peek(); len(all) > 0 {
			r = all[0].Rules
		}
		hours, tag := ui.NewSignal(plainNumber(r.Grace)), ui.NewSignal(r.Tag)
		ui.Text("Which guests need no backup").Style(title)
		entry("New ones, for so many hours", hours)()
		entry("Those with the tag", tag)()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { ruling.Set(false) })
			ui.PrimaryButton("Save").OnClick(func() {
				n, ok := whole(hours.Peek())
				if !ok || n == nil || *n < 0 || *n > 8760 {
					a.notify("The hours are a number from 0 to 8760.")
					return
				}
				next := client.CoverageRules{Grace: float64(*n), Tag: strings.ToLower(strings.TrimSpace(tag.Peek()))}
				a.change("Saved which guests need no backup", func(ctx context.Context, c *client.Client) error { return c.SetCoverage(ctx, next) }, func() { ruling.Set(false); l.again() })
			})
		})
	})
}
