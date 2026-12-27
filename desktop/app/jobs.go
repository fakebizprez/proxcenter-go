package app

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var (
	selections = []string{"all", "pool", "include"}
	modes      = []string{"snapshot", "suspend", "stop"}
	modeNames  = map[string]string{"snapshot": "It keeps running", "suspend": "It is paused", "stop": "It is stopped"}
	outcomes   = map[string]string{"ok": "good", "warning": "with warnings", "partial": "partly failed", "failed": "failed", "post_step_failed": "good, clean-up failed", "running": "running"}
)

func (a *App) jobs() {
	missing := ui.NewSignal("")
	c := ui.Current()
	l := load(a, readEvery, func(ctx context.Context, on *client.Client) ([]client.Job, error) {
		all, late, err := on.Jobs(ctx)
		c.Post(func() { missing.Set(strings.Join(late, ", ")) })
		return all, err
	})
	q := questions()
	chosen, editing := ui.NewSignal(""), ui.NewSignal[*client.Job](nil)
	key := func(j client.Job) string { return j.Cluster + "/" + j.ID }
	current := ui.NewMemoFunc(func() *client.Job { return pick(l.list.Get(), key, chosen.Get()) }, nil)
	none := func() bool { return current.Get() == nil }
	// with does something with the chosen job.
	with := func(f func(client.Job)) func() {
		return func() {
			if j := current.Peek(); j != nil {
				f(*j)
			}
		}
	}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Backup jobs").Style(title)
		ui.Box().Style(push)
		ui.Button("New job").OnClick(func() { editing.Set(&client.Job{Enabled: true, Schedule: "02:30", Mode: "snapshot", Selects: "all"}) })
		ui.Button("Refresh").OnClick(l.again)
	})
	ui.Row().Style(bar).Children(func() {
		ui.Button("Change").Disabled(none).OnClick(with(func(j client.Job) { editing.Set(&j) }))
		ui.Button("Run now").Disabled(none).OnClick(with(func(j client.Job) {
			a.change("The job is started", func(ctx context.Context, c *client.Client) error { return c.RunJob(ctx, j) }, l.again)
		}))
		ui.Button(func() string {
			if j := current.Get(); j != nil && !j.Enabled {
				return "Turn on"
			}
			return "Turn off"
		}).Disabled(none).OnClick(with(func(j client.Job) {
			done := "The job is off"
			if !j.Enabled {
				done = "The job is on"
			}
			a.change(done, func(ctx context.Context, c *client.Client) error {
				return c.ChangeJob(ctx, j, map[string]any{"enabled": !j.Enabled})
			}, l.again)
		}))
		ui.Button("Delete").Disabled(none).OnClick(with(func(j client.Job) {
			q.ask("Delete this backup job?", "It backs up "+what(j)+" to "+j.Storage+". The backups it made stay.", func() {
				a.change("The job is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteJob(ctx, j) }, l.again)
			})
		}))
	})
	ui.Show(func() bool { return missing.Get() != "" }, func() {
		ui.Text(func() string { return "Not everything could be read: " + missing.Get() }).Style(warning, s.Padding(8, 12))
	})
	l.shows("No backup jobs.")
	ui.Table(l.list, key, []ui.TableColumn{{Title: "On", Width: 50}, {Title: "Guests", MinWidth: 150}, {Title: "Storage", Width: 110}, {Title: "When", Width: 110}, {Title: "Next", Width: 140}, {Title: "Last run", Width: 140}, {Title: "Cluster", Width: 90}, {Title: "Comment", MinWidth: 100}}, func(j client.Job, col int) {
		on := "yes"
		if !j.Enabled {
			on = "no"
		}
		next := when(j.Next)
		if !j.Enabled {
			next = "–"
		}
		text := ui.Text([...]string{on, what(j), j.Storage, j.Schedule, next, lastRun(j), j.ClusterName, j.Comment}[col]).Style(single)
		if col == 5 && j.Last != nil && (j.Last.Status == "failed" || j.Last.Status == "partial") {
			text.Style(s.FontWeight(s.Bold))
		}
	}).Select(chosen).RowLabel(func(j client.Job) string { return j.ID }).Label("Backup jobs").Style(s.Grow(1))
	ui.Show(func() bool { j := current.Get(); return j != nil && j.Last != nil && j.Last.Detail.Reason != "" }, func() {
		ui.Text(func() string {
			if j := current.Get(); j != nil && j.Last != nil {
				return fmt.Sprintf("Last run on %s: %d of %d failed. %s", when(j.Last.Start), j.Last.Detail.Failed, j.Last.Detail.Total, j.Last.Detail.Reason)
			}
			return ""
		}).Style(warning, s.Padding(8, 12))
	})
	a.editing(editing, l.again)
}

func lastRun(j client.Job) string {
	if j.Last == nil {
		return "–"
	}
	return cmp.Or(outcomes[j.Last.Status], j.Last.Status)
}

// what says which guests a job backs up.
func what(j client.Job) string {
	switch j.Selects {
	case "pool":
		return "pool " + j.Pool
	case "include":
		return strings.Join(j.Guests, ", ")
	}
	if len(j.Excluded) > 0 {
		return "all except " + strings.Join(j.Excluded, ", ")
	}
	return "all"
}

// editing is the dialog that makes or changes a job. One without an id is new.
func (a *App) editing(opened *ui.Signal[*client.Job], done func()) {
	ui.DialogFor(opened, func(j *client.Job, panel ui.Element) {
		fresh, once := j.ID == "", a.once()
		panel.Label("Backup job").Style(s.Width(560), s.MaxWidth(560))
		clusters, names := []string{}, map[string]string{}
		if inv := a.inventory.Peek(); inv != nil {
			for _, c := range inv.Clusters {
				clusters, names[c.ID] = append(clusters, c.ID), c.Name
			}
		}
		if !fresh {
			clusters, names = []string{j.Cluster}, map[string]string{j.Cluster: j.ClusterName}
		}
		heading := "Change the backup job"
		if fresh {
			heading = "New backup job"
		}
		ui.Text(heading).Style(title)
		if len(clusters) == 0 {
			ui.Text("There is no cluster.").Style(warning)
			ui.Row().Style(buttons).Children(func() { ui.Button("Close").OnClick(func() { opened.Set(nil) }) })
			return
		}

		on, storage, schedule, mode := ui.NewSignal(clusters[0]), ui.NewSignal(j.Storage), ui.NewSignal(j.Schedule), ui.NewSignal(cmp.Or(j.Mode, "snapshot"))
		kind, pool, comment, enabled := ui.NewSignal(max(slices.Index(selections, j.Selects), 0)), ui.NewSignal(j.Pool), ui.NewSignal(j.Comment), ui.NewSignal(j.Enabled)
		guests, except := ui.NewSignalFunc([]string{}, slices.Equal[[]string]), ui.NewSignalFunc([]string{}, slices.Equal[[]string])
		keep := map[string]*ui.Signal[string]{}
		for _, p := range client.Periods {
			keep[p] = ui.NewSignal(j.Keep[p])
		}

		// The guests are chosen by "100 web". A job can name some that are gone.
		label := func(cluster, id string) string {
			for _, r := range guestsOf(a.inventory.Peek()) {
				if r.Cluster == cluster && itoa(r.VMID) == id {
					return id + " " + r.Name
				}
			}
			return id
		}
		labels := func(ids []string) (out []string) {
			for _, id := range ids {
				out = append(out, label(j.Cluster, id))
			}
			return out
		}
		guests.Set(labels(j.Guests))
		except.Set(labels(j.Excluded))

		body := func() (out map[string]any, problem string) {
			out = map[string]any{"storage": storage.Get(), "schedule": strings.TrimSpace(schedule.Get()), "mode": mode.Get(), "comment": strings.TrimSpace(comment.Get()), "enabled": enabled.Get(), "selectionMode": selections[kind.Get()]}
			switch selections[kind.Get()] {
			case "all":
				out["excludedVmids"] = numbers(except.Get())
			case "pool":
				if out["pool"] = pool.Get(); pool.Get() == "" {
					problem = "Choose a pool."
				}
			case "include":
				if out["vmids"] = numbers(guests.Get()); len(guests.Get()) == 0 {
					problem = "Choose at least one guest."
				}
			}
			kept := client.Keep{}
			for p, text := range keep {
				v := strings.TrimSpace(text.Get())
				if n, err := strconv.Atoi(v); v != "" && (err != nil || n < 0) {
					problem = "How many backups stay must be whole numbers."
				}
				if v != "" {
					kept[p] = v
				}
			}
			if len(kept) == 0 && j.Keep["all"] != "" {
				kept["all"] = j.Keep["all"] // the job keeps every backup, and goes on doing so
			}
			kept.Set(out)
			switch {
			case len(kept) == 0 && len(j.Keep) > 0:
				problem = "Say how many backups stay."
			case out["schedule"] == "":
				problem = "Say when it runs."
			case out["storage"] == "":
				problem = "Choose a storage."
			}
			if !fresh {
				unchanged(out, j, kept)
			}
			return out, problem
		}

		ui.DynamicOn(on.Get, func(cluster string) {
			l := load(a, 0, func(ctx context.Context, c *client.Client) ([]string, error) { return c.JobStorages(ctx, cluster) })
			ui.Watch(func() string { return first(l.list.Get()) }, func(name, _ string) {
				if fresh {
					storage.Set(name)
				}
			})
			ui.Show(func() bool { return l.problem.Get() != "" }, func() { ui.Text(l.problem).Style(warning) })
			beside(func() {
				ui.Field("Cluster", func() {
					ui.SelectNamed(on, clusters, func(id string) string { return names[id] }).Disabled(!fresh).Style(s.Width(s.Fill))
				})
			}, func() {
				ui.Field("Storage", func() { ui.Select(storage, func() []string { return l.list.Get() }).Style(s.Width(s.Fill)) })
			})
			ui.Segmented(kind, "All guests", "A pool", "Chosen guests")
			rows, pools := []string{}, []string{}
			for _, r := range guestsOf(a.inventory.Peek()) {
				if r.Cluster == cluster {
					rows = append(rows, label(cluster, itoa(r.VMID)))
					if r.Pool != "" && !slices.Contains(pools, r.Pool) {
						pools = append(pools, r.Pool)
					}
				}
			}
			slices.SortFunc(rows, func(a, b string) int { return cmp.Compare(number(a), number(b)) })
			slices.Sort(pools)
			ui.DynamicOn(kind.Get, func(at int) {
				switch selections[at] {
				case "all":
					ui.Field("Except", func() { ui.MultiSelect(except, rows).Placeholder("Nothing").Style(s.Width(s.Fill), s.MaxWidth(520)) })
				case "pool":
					ui.Field("Pool", func() { ui.Select(pool, pools).Style(s.Width(s.Fill)) })
				case "include":
					ui.Field("Guests", func() { ui.MultiSelect(guests, rows).Placeholder("Choose").Style(s.Width(s.Fill), s.MaxWidth(520)) })
				}
			})
		})
		beside(func() {
			ui.Field("When", func() { ui.TextInput(schedule) }).Description("Such as 02:30, or sat 03:00.")
		}, func() {
			ui.Field("A running guest", func() {
				ui.SelectNamed(mode, modes, func(v string) string { return modeNames[v] }).Style(s.Width(s.Fill))
			})
		})
		ui.Text("How many backups stay. Without any, the storage decides.").Style(muted)
		ui.Row().Style(s.Gap(8)).Children(func() {
			for _, p := range client.Periods {
				ui.Column().Style(s.Grow(1), s.Basis(0)).Children(func() {
					ui.Field(strings.ToUpper(p[:1])+p[1:], func() { ui.TextInput(keep[p]) })
				})
			}
		})
		ui.Field("Comment", func() { ui.TextInput(comment) })
		ui.Checkbox(enabled, "The job is on")
		ui.Text(func() string { _, problem := body(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { out, problem := body(); return problem != "" || len(out) == 0 }).OnClick(func() {
				out := ui.Untrack(func() map[string]any { out, _ := body(); return out })
				cluster, job := on.Peek(), *j
				opened.Set(nil)
				a.change("The backup job is saved", func(ctx context.Context, c *client.Client) error {
					if fresh {
						return c.AddJob(ctx, once, cluster, out)
					}
					return c.ChangeJob(ctx, job, out)
				}, done)
			})
		})
	})
}

// number is the id a label such as "100 web" starts with.
func number(label string) int {
	id, _, _ := strings.Cut(label, " ")
	n, _ := strconv.Atoi(id)
	return n
}

func numbers(labels []string) []string {
	out := []string{}
	for _, l := range labels {
		id, _, _ := strings.Cut(l, " ")
		out = append(out, id)
	}
	return out
}

// unchanged takes out of a body what a job has already, so that saving does not
// touch it.
func unchanged(body map[string]any, j *client.Job, kept client.Keep) {
	for name, v := range map[string]any{"storage": j.Storage, "schedule": j.Schedule, "mode": j.Mode, "comment": j.Comment, "enabled": j.Enabled} {
		if body[name] == v {
			delete(body, name)
		}
	}
	same := func(a any, b []string) bool {
		x, _ := a.([]string)
		return slices.Equal(slices.Sorted(slices.Values(x)), slices.Sorted(slices.Values(b)))
	}
	if body["selectionMode"] == j.Selects && (j.Selects == "all" && same(body["excludedVmids"], j.Excluded) || j.Selects == "include" && same(body["vmids"], j.Guests) || j.Selects == "pool" && body["pool"] == j.Pool) {
		for _, name := range []string{"selectionMode", "excludedVmids", "vmids", "pool"} {
			delete(body, name)
		}
	}
	if maps.Equal(kept, j.Keep) {
		maps.DeleteFunc(body, func(name string, _ any) bool { return strings.HasPrefix(name, "keep") })
	}
}
