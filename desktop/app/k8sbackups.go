package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// phases are the states of Velero.
var phases = map[string]string{"New": "Waits", "InProgress": "At work", "Completed": "Done", "PartiallyFailed": "Partly failed", "Failed": "Failed", "FailedValidation": "Not possible", "Deleting": "Being deleted",
	"WaitingForPluginOperations": "At work", "Finalizing": "At work", "WaitingForPluginOperationsPartiallyFailed": "At work", "FinalizingPartiallyFailed": "At work"}

func spaces(all []string) string { return cmp.Or(strings.Join(all, ", "), "all") }

// saved shows the backups of applications.
func (k *kubeView) saved() {
	l := just(k.a, objectsEvery, func(ctx context.Context, c *client.Client) (client.Velero, error) { return c.Velero(ctx, k.id) })
	part := ui.NewSignal(0)
	l.failed()
	ui.DynamicOn(func() string { return l.now().Present }, func(present string) {
		switch present {
		case "":
			return
		case "absent":
			ui.Text("Velero, which backs up applications, is not in this cluster.").Style(muted, s.Padding(8, 12))
			return
		case "foreign":
			ui.Text("This Velero was not installed by ProxCenter, so ProxCenter leaves its backups alone.").Style(muted, s.Padding(8, 12))
			return
		}
		ui.Row().Style(bar).Children(func() {
			ui.Segmented(part, "Backups", "Schedules", "Restores")
			ui.Text(func() string {
				v := l.now()
				switch {
				case !v.Ready:
					return "Velero does not run."
				case v.Location == nil:
					return "Velero has no storage."
				case v.Location.Phase != "Available":
					return "The storage of the backups does not answer. " + v.Location.Message
				}
				return ""
			}).Style(warning, push)
			ui.Button("Refresh").OnClick(l.again)
		})
		ui.TabPanels(part, func() { k.backups(l) }, func() { k.schedules(l) }, func() { k.restores(l) }).Style(s.Grow(1), s.Align(s.Stretch))
	})
}

func (k *kubeView) backups(l *loaded[client.Velero]) {
	rows := ui.NewMemoFunc(func() []client.VeleroBackup { return l.now().Backups }, nil)
	name := func(b client.VeleroBackup) string { return b.Name }
	chosen, making, restoring, sure := ui.NewSignal(""), ui.NewSignal(false), ui.NewSignal[*client.VeleroBackup](nil), ui.NewSignal[*typed](nil)
	current := ui.NewMemoFunc(func() *client.VeleroBackup { return pick(rows.Get(), name, chosen.Get()) }, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Button("Back up now").Disabled(func() bool { return !l.now().CanManage }).OnClick(func() { making.Set(true) })
		ui.Button("Restore").Disabled(func() bool {
			b := current.Get()
			return b == nil || !l.now().CanRestore || b.Phase != "Completed" && b.Phase != "PartiallyFailed"
		}).OnClick(func() {
			if b := current.Peek(); b != nil {
				one := *b
				restoring.Set(&one)
			}
		})
		ui.Button("Delete the backup").Disabled(func() bool { return current.Get() == nil || !l.now().CanDelete }).OnClick(func() {
			if b := current.Peek(); b != nil {
				name := b.Name
				sure.Set(&typed{"Delete the backup “" + name + "”?", "What it holds is gone for good, also the copies of its volumes.", name, "Delete it", func() {
					k.do("“"+name+"” will be deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteKubeBackup(ctx, k.id, name) }, l.again)
				}})
			}
		})
	})
	ui.Table(rows, name, []ui.TableColumn{{Title: "Backup", MinWidth: 230}, {Title: "State", Width: 110}, {Title: "Namespaces", MinWidth: 150}, {Title: "Began", Width: 140}, {Title: "Kept until", Width: 140}, {Title: "Problems", Width: 90, Align: s.End}}, func(b client.VeleroBackup, col int) {
		state := named(phases, b.Phase)
		if state == "At work" && b.Total > 0 {
			state = fmt.Sprintf("%d of %d", b.Done, b.Total)
		}
		problems := "–"
		if n := b.Errors + b.Warnings; n > 0 {
			problems = itoa(n)
		}
		t := ui.Text([...]string{b.Name, state, spaces(b.Namespaces), clock(b.Started.Time), clock(b.Expires.Time), problems}[col]).Style(single)
		if col == 1 && strings.Contains(b.Phase, "Fail") {
			t.Style(warning)
		}
	}).Select(chosen).RowLabel(name).Label("Backups").Style(s.Grow(1))
	k.a.typing(sure)
	ui.Dialog(making, func(panel ui.Element) {
		panel.Label("Back up now").Style(s.Width(440))
		what, days := ui.NewSignalFunc([]string(nil), slices.Equal), ui.NewSignal("30")
		ui.Text("Back up now").Style(title)
		k.what(l, what)
		keeping(days)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { making.Set(false) })
			ui.PrimaryButton("Start").Disabled(func() bool { return len(what.Get()) == 0 || daysOf(days.Get()) == 0 }).OnClick(func() {
				namespaces, n := what.Peek(), daysOf(days.Peek())
				making.Set(false)
				k.do("The backup has started", func(ctx context.Context, c *client.Client) error { return c.BackUpKube(ctx, k.id, namespaces, n) }, l.again)
			})
		})
	})
	ui.DialogFor(restoring, func(b *client.VeleroBackup, panel ui.Element) {
		panel.Label("Restore").Style(s.Width(500))
		all := b.Namespaces
		if len(all) == 0 { // it holds every namespace
			all = ui.Untrack(l.now).Namespaces
		}
		what, into, name := ui.NewSignalFunc(slices.Clone(all[:min(len(all), 1)]), slices.Equal), ui.NewSignal(""), ui.NewSignal("")
		ui.Text("Restore from “" + b.Name + "”").Style(title)
		ui.Text("What is in the cluster already stays as it is. Only what is missing comes back, with its volumes.")
		ui.Field("Namespaces", func() { ui.MultiSelect(what, all).Placeholder("Choose some").Style(s.Width(s.Fill), s.MaxWidth(460)) })
		ui.Show(func() bool { return len(what.Get()) == 1 }, func() {
			ui.Field("Into another namespace", func() { ui.TextInput(into).Placeholder("the same one") }).Description("Such as a copy beside the one that runs.")
		})
		ui.Field("Type the name of the backup to go on", func() { ui.TextInput(name).Placeholder(b.Name) })
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { restoring.Set(nil) })
			ui.PrimaryButton("Restore it").Disabled(func() bool { return len(what.Get()) == 0 || name.Get() != b.Name }).OnClick(func() {
				namespaces, names := what.Peek(), map[string]string{}
				if to := strings.TrimSpace(into.Peek()); len(namespaces) == 1 && to != "" {
					names[namespaces[0]] = to
				}
				restoring.Set(nil)
				k.do("The restore has started", func(ctx context.Context, c *client.Client) error {
					return c.RestoreKubeBackup(ctx, k.id, b.Name, namespaces, names)
				}, l.again)
			})
		})
	})
}

// what asks for the namespaces of a backup.
func (k *kubeView) what(l *loaded[client.Velero], what *ui.Signal[[]string]) {
	ui.Field("Namespaces", func() {
		ui.MultiSelect(what, func() []string { return l.now().Namespaces }).Placeholder("Choose some").Style(s.Width(s.Fill), s.MaxWidth(460))
	})
}

func keeping(days *ui.Signal[string]) {
	ui.Field("Days to keep it", func() { ui.TextInput(days) }).Description("From 1 to 365.")
}

// keptFor reads a number of days, or 0.
func daysOf(text string) int {
	n, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil || n < 1 || n > 365 {
		return 0
	}
	return n
}

// crons are the times to choose from. The last one is for others.
var crons = []struct{ cron, name string }{{"0 3 * * *", "Every night at 3:00"}, {"0 */6 * * *", "Every 6 hours"}, {"0 * * * *", "Every hour"}, {"0 3 * * 0", "Every Sunday at 3:00"}, {"0 3 1 * *", "On the first of each month at 3:00"}, {"", "Another time"}}

// cronName writes a time in words where it can.
func cronName(cron string) string {
	for _, c := range crons {
		if c.cron == cron && cron != "" {
			return c.name
		}
	}
	return cron
}

func (k *kubeView) schedules(l *loaded[client.Velero]) {
	rows := ui.NewMemoFunc(func() []client.VeleroSchedule { return l.now().Schedules }, nil)
	name := func(v client.VeleroSchedule) string { return v.Name }
	chosen, editing, q := ui.NewSignal(""), ui.NewSignal[*client.VeleroSchedule](nil), questions()
	current := ui.NewMemoFunc(func() *client.VeleroSchedule { return pick(rows.Get(), name, chosen.Get()) }, nil)
	fixed := func() bool { return current.Get() == nil || !l.now().CanManage }
	days := func(v client.VeleroSchedule) int { return min(max(1, v.Hours/24), 365) }
	ui.Row().Style(bar).Children(func() {
		ui.Button("New schedule").Disabled(func() bool { return !l.now().CanManage }).OnClick(func() { editing.Set(&client.VeleroSchedule{Cron: crons[0].cron, Hours: 30 * 24}) })
		ui.Button("Change").Disabled(fixed).OnClick(func() {
			if v := current.Peek(); v != nil {
				one := *v
				editing.Set(&one)
			}
		})
		ui.Button(func() string {
			if v := current.Get(); v != nil && v.Paused {
				return "Resume"
			}
			return "Pause"
		}).Disabled(fixed).OnClick(func() {
			if v := current.Peek(); v != nil {
				one := *v
				one.Paused = !one.Paused
				done := map[bool]string{true: "is paused", false: "goes on"}[one.Paused]
				k.do("“"+one.Name+"” "+done, func(ctx context.Context, c *client.Client) error {
					return c.SaveKubeSchedule(ctx, k.id, false, one, days(one))
				}, l.again)
			}
		})
		ui.Button("Delete the schedule").Disabled(func() bool { return current.Get() == nil || !l.now().CanDelete }).OnClick(func() {
			if v := current.Peek(); v != nil {
				name := v.Name
				q.ask("Delete the schedule “"+name+"”?", "No more backups are made by it. Those it made stay until their time is over.", func() {
					k.do("“"+name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteKubeSchedule(ctx, k.id, name) }, l.again)
				})
			}
		})
	})
	ui.Table(rows, name, []ui.TableColumn{{Title: "Schedule", MinWidth: 170}, {Title: "When", MinWidth: 180}, {Title: "Namespaces", MinWidth: 150}, {Title: "Kept for", Width: 90}, {Title: "State", Width: 80}, {Title: "Last backup", Width: 140}}, func(v client.VeleroSchedule, col int) {
		ui.Text([...]string{v.Name, cronName(v.Cron), spaces(v.Namespaces), many(days(v), "day"), map[bool]string{true: "Paused", false: "On"}[v.Paused], clock(v.Last.Time)}[col]).Style(single)
	}).Select(chosen).RowLabel(name).Label("Schedules").Style(s.Grow(1))

	ui.DialogFor(editing, func(v *client.VeleroSchedule, panel ui.Element) {
		panel.Label("Schedule").Style(s.Width(460))
		isNew := v.Name == ""
		heading := "New schedule"
		if !isNew {
			heading = "Change “" + v.Name + "”"
		}
		label, cron, what, keep := ui.NewSignal(v.Name), ui.NewSignal(v.Cron), ui.NewSignalFunc(slices.Clone(v.Namespaces), slices.Equal), ui.NewSignal(itoa(days(*v)))
		var names []string
		for _, c := range crons {
			names = append(names, c.name)
		}
		at := ui.NewSignal(cmp.Or(first(slices.DeleteFunc([]string{cronName(v.Cron)}, func(n string) bool { return n == v.Cron })), names[len(names)-1]))
		ui.Watch(at.Get, func(name, before string) {
			if i := slices.Index(names, name); before != "" && crons[i].cron != "" {
				cron.Set(crons[i].cron)
			}
		})
		ui.Text(heading).Style(title)
		if isNew {
			ui.Field("Name", func() { ui.TextInput(label).Focus() })
		}
		ui.Field("When", func() { ui.Select(at, names).Style(s.Width(s.Fill)) }).Description("In the time of the cluster, which is usually UTC.")
		ui.Show(func() bool { return at.Get() == names[len(names)-1] }, func() {
			ui.Field("Time", func() { ui.TextInput(cron) }).Description("Minute, hour, day, month and weekday, as cron writes them.")
		})
		k.what(l, what)
		keeping(keep)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { editing.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool {
				return strings.TrimSpace(label.Get()) == "" || len(strings.Fields(cron.Get())) != 5 || len(what.Get()) == 0 || daysOf(keep.Get()) == 0
			}).OnClick(func() {
				next := *v
				next.Name, next.Cron, next.Namespaces = strings.TrimSpace(label.Peek()), cron.Peek(), what.Peek()
				n := daysOf(keep.Peek())
				editing.Set(nil)
				k.do("The schedule is saved", func(ctx context.Context, c *client.Client) error {
					return c.SaveKubeSchedule(ctx, k.id, isNew, next, n)
				}, l.again)
			})
		})
	})
}

func (k *kubeView) restores(l *loaded[client.Velero]) {
	rows := ui.NewMemoFunc(func() []client.VeleroRestore { return l.now().Restores }, nil)
	name := func(v client.VeleroRestore) string { return v.Name }
	ui.Table(rows, name, []ui.TableColumn{{Title: "Restore", MinWidth: 245}, {Title: "From", MinWidth: 140}, {Title: "State", Width: 100}, {Title: "Namespaces", MinWidth: 140}, {Title: "Began", Width: 140}, {Title: "Problems", Width: 90, Align: s.End}}, func(v client.VeleroRestore, col int) {
		var into []string
		for _, n := range v.Namespaces {
			if to := v.Mapping[n]; to != "" {
				n += " as " + to
			}
			into = append(into, n)
		}
		problems := "–"
		if n := v.Errors + v.Warnings; n > 0 {
			problems = itoa(n)
		}
		t := ui.Text([...]string{v.Name, v.Backup, named(phases, v.Phase), spaces(into), clock(v.Started.Time), problems}[col]).Style(single)
		if col == 2 && strings.Contains(v.Phase, "Fail") {
			t.Style(warning)
		}
	}).RowLabel(name).Label("Restores").Style(s.Grow(1))
}

// database shows the copies of etcd, the database of a cluster.
func (k *kubeView) database() {
	l := just(k.a, 0, func(ctx context.Context, c *client.Client) (client.Etcd, error) { return c.Etcd(ctx, k.id) })
	rows := ui.NewMemoFunc(func() []client.EtcdSnapshot {
		v := l.now()
		return append(slices.Clone(v.Snapshots), v.InBucket...)
	}, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Text("Copies of etcd, in which a cluster keeps all its objects.").Style(muted, push)
		ui.Button("Refresh").OnClick(l.again)
	})
	l.failed()
	ui.DynamicOn(func() [2]string {
		v := l.now()
		switch {
		case len(l.list.Get()) == 0:
			return [2]string{}
		case v.Reason == "imported":
			return [2]string{"ProxCenter did not make this cluster, so it does not know about copies of its database."}
		case !v.Supported:
			return [2]string{"ProxCenter knows about these copies only for k3s and RKE2."}
		}
		plan := "No schedule is set here."
		if t := v.Settings; t != nil {
			plan = fmt.Sprintf("Made on the schedule %s. %d stay on the servers", cronName(t.Cron), t.Kept)
			if t.Target != nil {
				plan += fmt.Sprintf(", and %d in “%s”", t.KeptS3, t.Target.Name)
			}
			plan += "."
		}
		if v.Failed != "" {
			return [2]string{plan, v.Failed + " These are the copies in the bucket."}
		}
		return [2]string{plan, ""}
	}, func(text [2]string) {
		if text[0] != "" {
			ui.Text(text[0]).Style(s.Padding(0, 12, 8))
		}
		if text[1] != "" {
			ui.Text(text[1]).Style(warning, s.Padding(0, 12, 8))
		}
	})
	ui.Table(rows, func(v client.EtcdSnapshot) string { return v.ID }, []ui.TableColumn{{Title: "Copy", MinWidth: 260}, {Title: "Made", Width: 150}, {Title: "Where", Width: 130}, {Title: "Size", Width: 90, Align: s.End}, {Title: "Problem", MinWidth: 160}}, func(v client.EtcdSnapshot, col int) {
		where, problem := cmp.Or(v.Node, "server"), v.Error
		if v.Location == "s3" {
			where = "bucket"
		}
		if !v.Ready {
			problem = cmp.Or(problem, "It cannot be used.")
		}
		t := ui.Text([...]string{v.Name, clock(v.Created.Time), where, size(v.Size), problem}[col]).Style(single)
		if col == 4 {
			t.Style(warning)
		}
	}).RowLabel(func(v client.EtcdSnapshot) string { return v.Name }).Label("Copies of the database").Style(s.Grow(1))
}
