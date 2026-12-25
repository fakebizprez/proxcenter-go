package app

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

const (
	movesEvery = 5 * time.Second
	moveEvery  = 2 * time.Second
)

var movePhases = map[string]string{
	"queued": "Waits for its turn", "pending": "Begins", "preflight": "Checks", "planning": "Checks", "creating_vm": "Makes the machine", "transferring": "Copies the disks", "configuring": "Finishes",
	"converting_disks": "Rewrites its disks", "enabling_cbt": "Prepares the source", "preparing_disks": "Makes the disks", "full_copy": "Makes the first copy", "delta_sync": "Follows the changes",
	"awaiting_cutover": "Waits for you", "cutover": "Cuts over", "verify": "Checks the copy", "completed": "Done", "failed": "Failed", "cancelled": "Cancelled",
	// These steps say more than the phase they are in.
	"awaiting_power_off": "Waits until the source is off", "awaiting_root_choice": "Waits for you", "guest_conversion": "Converts the guest", "catch_up": "Copies the last changes", "source_shutdown": "Shuts the source down",
	"drive_mirror": "Moves the disks while it runs",
}

var ofDisk = regexp.MustCompile(`^(downloading|streaming|converting|importing|cloning)_disk_(\d+)$`)

// phase says what a migration does now.
func phase(m client.Migration) string {
	if d := ofDisk.FindStringSubmatch(m.Step); d != nil && !m.Over() {
		verb := map[string]string{"downloading": "Downloads", "streaming": "Copies", "converting": "Converts", "importing": "Takes in", "cloning": "Copies at the source"}[d[1]]
		n, _ := strconv.Atoi(d[2])
		return verb + " disk " + itoa(n+1)
	}
	if text := movePhases[m.Step]; text != "" && !m.Over() {
		return text
	}
	return named(movePhases, m.Status)
}

// progressOf adds how far it is.
func progressOf(m client.Migration) string {
	if m.Over() || m.Progress == 0 || m.Status == "delta_sync" {
		return phase(m)
	}
	return fmt.Sprintf("%s, %d %%", phase(m), m.Progress)
}

func took(m client.Migration) string {
	if m.Started == nil {
		return "–"
	}
	end := time.Now()
	if m.Completed != nil {
		end = *m.Completed
	}
	return lasting(int(end.Sub(*m.Started).Seconds()))
}

// lasting writes a length of time.
func lasting(seconds int) string {
	switch {
	case seconds < 60:
		return itoa(max(seconds, 0)) + " s"
	case seconds < 3600:
		return itoa((seconds+30)/60) + " min"
	case seconds%3600 < 60:
		return itoa(seconds/3600) + " h"
	}
	return fmt.Sprintf("%d h %d min", seconds/3600, seconds%3600/60)
}

func moment(t *time.Time) string {
	if t == nil {
		return "–"
	}
	return clock(*t)
}

// connected lists the connections by name, for what only knows their ids.
func (a *App) connected() (l *loaded[client.Connection], name func(id string) string) {
	l = load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Connection, error) { return c.Connections(ctx) })
	return l, func(id string) string {
		if v := pick(l.list.Get(), func(v client.Connection) string { return v.ID }, id); v != nil {
			return v.Name
		}
		return "?"
	}
}

// migrations is the page with the migrations at work and those before.
func (a *App) migrations() {
	a.guarded("Migrations", false, []string{mayMigrate}, func(client.Held) {
		// Another page may have started one to show.
		opened := ui.NewSignal(a.followed)
		a.followed = ""
		ui.DynamicOn(opened.Get, func(id string) {
			if id != "" {
				a.migration(id, func() { opened.Set("") }, opened.Set)
				return
			}
			ui.Row().Style(bar).Children(func() { ui.Text("Migrations").Style(title) })
			tab := ui.NewSignal(0)
			ui.Tabs(tab, "Newest", "Numbers").Style(s.Padding(0, 12))
			ui.TabPanels(tab, func() { a.migrationList(opened.Set) }, a.migrationNumbers).Style(s.Grow(1), s.Align(s.Stretch))
		})
	})
}

func (a *App) migrationList(open func(string)) {
	l := load(a, movesEvery, func(ctx context.Context, c *client.Client) ([]client.Migration, error) {
		return c.Migrations(ctx, "", "")
	})
	_, name := a.connected()
	id := func(m client.Migration) string { return m.ID }
	which, search, chosen := ui.NewSignal(0), ui.NewSignal(""), ui.NewSignal("")
	shown := ui.NewMemoFunc(func() []client.Migration {
		return slices.DeleteFunc(slices.Clone(l.list.Get()), func(m client.Migration) bool {
			return which.Get() == 1 && m.Over() || which.Get() == 2 && !m.Over() || !has(search.Get(), m.Name, m.Machine, m.Node, name(m.Source), itoa(m.VMID))
		})
	}, nil)
	ui.Row().Style(bar).Children(func() {
		ui.Segmented(which, "All", "At work", "Over").Label("Which")
		ui.Text("The newest 50").Style(muted, push)
		ui.SearchField(search).Label("Search these").Style(s.Width(200))
		ui.Button("Open").Disabled(func() bool { return pick(shown.Get(), id, chosen.Get()) == nil }).OnClick(func() { open(chosen.Peek()) })
		ui.Button("Refresh").OnClick(l.again)
	})
	l.shows("No machine has come over yet. Begin on the page Other machines.")
	ui.Table(shown, id, migrationColumns, func(m client.Migration, col int) { migrationCell(m, col, name) }).
		Select(chosen).OnActivate(func(m client.Migration) { open(m.ID) }).RowLabel(migrated).Label("Migrations").Style(s.Grow(1))
}

func migrated(m client.Migration) string { return cmp.Or(m.Name, m.Machine) }

var migrationColumns = []ui.TableColumn{{Title: "Machine", MinWidth: 110}, {Title: "State", MinWidth: 175}, {Title: "Progress", Width: 90}, {Title: "From", MinWidth: 90}, {Title: "To", MinWidth: 130}, {Title: "Way", Width: 75}, {Title: "Begun", Width: 140}, {Title: "Took", Width: 80}}

func migrationCell(m client.Migration, col int, name func(string) string) {
	if col == 2 {
		if !m.Over() {
			ui.ProgressBar(float64(m.Progress) / 100).Label(itoa(m.Progress) + " %").Style(wide)
		}
		return
	}
	cell := ui.Text(func() string {
		switch col {
		case 0:
			return migrated(m)
		case 1:
			return phase(m)
		case 3:
			return name(m.Source)
		case 4:
			to := name(m.Target) + ", " + m.Node
			if m.VMID != 0 {
				to += ", " + itoa(m.VMID)
			}
			return to
		}
		return [...]string{5: wayName(cmp.Or(m.Chosen.Way, client.Offline)), 6: moment(m.Started), 7: took(m)}[col]
	}).Style(single)
	if col == 1 && m.Status == "failed" {
		cell.Style(warning).Tooltip(m.Error)
	}
	if col == 1 && slices.Contains([]string{"root", "gate", "off"}, asks(m)) { // it does not go on by itself
		cell.Style(s.FontWeight(s.Bold))
	}
}

// migrationNumbers shows how many machines came over, and from where.
func (a *App) migrationNumbers() {
	type line struct {
		id, name string
		client.Tally
	}
	total := ui.NewSignalFunc(client.Tally{}, nil)
	l := load(a, time.Minute, func(ctx context.Context, c *client.Client) (out []line, err error) {
		all, err := c.Connections(ctx)
		if err != nil {
			return nil, err
		}
		bySource, _, err := c.MigrationTally(ctx)
		var sum client.Tally
		for id, n := range bySource {
			name := "a source that was removed"
			if v := pick(all, func(v client.Connection) string { return v.ID }, id); v != nil {
				name = v.Name + ", " + platform(*v)
			}
			out = append(out, line{id, name, n})
			sum.Completed += n.Completed
			sum.Failed += n.Failed
			sum.Cancelled += n.Cancelled
			sum.InProgress += n.InProgress + n.Queued
			sum.Sent += n.Sent
		}
		slices.SortFunc(out, func(a, b line) int { return strings.Compare(a.name, b.name) })
		a.post(func() { total.Set(sum) })
		return out, err
	})
	ui.Row().Style(cards).Children(func() {
		for _, n := range []struct {
			label string
			value func(client.Tally) string
		}{
			{"Came over", func(t client.Tally) string { return itoa(t.Completed) }}, {"At work", func(t client.Tally) string { return itoa(t.InProgress) }}, {"Failed", func(t client.Tally) string { return itoa(t.Failed) }},
			{"Cancelled", func(t client.Tally) string { return itoa(t.Cancelled) }}, {"Copied", func(t client.Tally) string { return size(t.Sent) }},
		} {
			ui.Column().Style(tile).Children(func() {
				ui.Text(func() string { return n.value(total.Get()) }).Style(big).Label(n.label)
				ui.Text(n.label).Style(muted)
			})
		}
	})
	l.shows("No machine has come over yet.")
	ui.Table(l.list, func(v line) string { return v.id }, []ui.TableColumn{{Title: "From", MinWidth: 220}, {Title: "Came over", Width: 100, Align: s.End}, {Title: "At work", Width: 100, Align: s.End}, {Title: "Failed", Width: 100, Align: s.End}, {Title: "Cancelled", Width: 100, Align: s.End}, {Title: "Copied", Width: 120, Align: s.End}}, func(v line, col int) {
		ui.Text([...]string{v.name, itoa(v.Completed), itoa(v.InProgress + v.Queued), itoa(v.Failed), itoa(v.Cancelled), size(v.Sent)}[col]).Style(single)
	}).RowLabel(func(v line) string { return v.name }).Label("By source").Style(s.Grow(1))
}

// asks names the decision that a migration waits for, or can take.
func asks(m client.Migration) string {
	switch {
	case m.Status == "failed" || m.Status == "cancelled":
		return "again"
	case m.Over():
		return ""
	case m.Step == "awaiting_root_choice" && m.RootChoice == "":
		return "root"
	case m.Step == "awaiting_power_off" && m.PowerOff == nil:
		return "off"
	case m.Step == "awaiting_power_off":
		return "forced"
	case m.Test.On():
		return "test"
	case m.CutOver != nil && (m.Status == "delta_sync" || m.Status == "awaiting_cutover"):
		return "asked"
	case m.Status == "awaiting_cutover":
		return "gate"
	case m.Status == "delta_sync" && m.Chosen.Cutover == "manual":
		return "follow"
	case m.Status == "delta_sync":
		return "alone"
	}
	return ""
}

var (
	warmSteps = []struct{ name, phases string }{{"Check", "queued pending preflight planning"}, {"Prepare", "enabling_cbt preparing_disks"}, {"First copy", "full_copy"}, {"Follow the changes", "delta_sync awaiting_cutover"}, {"Cut over", "cutover"}, {"Check the copy", "verify converting_disks"}, {"Done", "completed"}}
	coldSteps = []struct{ name, phases string }{{"Check", "queued pending preflight"}, {"Copy", "creating_vm transferring"}, {"Finish", "configuring converting_disks"}, {"Done", "completed"}}
)

// migration shows one migration with its log and its decisions. open goes to
// another one.
func (a *App) migration(id string, back func(), open func(string)) {
	var log []client.LogLine // only the work in the background has it
	l := just(a, moveEvery, func(ctx context.Context, c *client.Client) (client.Migration, error) {
		m, err := c.Migration(ctx, id, len(log))
		if err == nil {
			log = append(slices.Clip(log[:min(m.First, len(log))]), m.Log...)
			m.Log = log
		}
		return m, err
	})
	_, name := a.connected()
	q, cancelling, testing, pacing, spacing := questions(), ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(false), ui.NewSignal(false)
	m := l.now
	there := func() bool { return m().ID != "" }
	warm := func() bool { return m().Chosen.Way == client.Warm }

	ui.Row().Style(bar).Children(func() {
		ui.Button("Back").OnClick(back)
		ui.Text(func() string { return migrated(m()) }).Style(title)
		ui.Text(func() string {
			if v := m(); v.ID != "" {
				return "from " + name(v.Source) + " to " + v.Node + " of " + name(v.Target)
			}
			return ""
		}).Style(muted, push, single)
		ui.Show(func() bool { v := m(); return warm() && !v.Over() }, func() { ui.Button("Speed").OnClick(func() { pacing.Set(true) }) })
		ui.Show(func() bool { v := m(); return warm() && !v.Over() && v.Chosen.Cutover == "manual" && v.CutOver == nil }, func() {
			ui.Button("How often").OnClick(func() { spacing.Set(true) })
		})
		ui.Show(func() bool { return there() && !m().Over() }, func() { ui.Button("Cancel it").OnClick(func() { cancelling.Set(true) }) })
	})
	l.failed()
	ui.Column().Style(s.Padding(4, 12, 8), s.Gap(10), s.Align(s.Stretch), wide).Children(func() {
		ui.DynamicOn(func() [2]string { v := m(); return [2]string{v.Chosen.Way, v.Status} }, func(at [2]string) {
			if at[1] == "" {
				return
			}
			steps := coldSteps
			if at[0] == client.Warm {
				steps = warmSteps
			}
			ui.Row().Style(s.Gap(14), s.Wrap(true)).Label("Steps").Children(func() {
				for i, step := range steps {
					t := ui.Text(itoa(i+1) + ". " + step.name).Style(single)
					if slices.Contains(strings.Fields(step.phases), at[1]) {
						t.Style(s.FontWeight(s.Bold))
					} else {
						t.Style(muted)
					}
				}
			})
		})
		ui.Show(func() bool { return there() && !m().Over() }, func() {
			ui.ProgressBar(func() float64 { return float64(m().Progress) / 100 }).Label(func() string { return itoa(m().Progress) + " %" }).Style(wide)
		})
		ui.Text(func() string { return copied(m()) })
		ui.Show(func() bool { return m().Error != "" }, func() { ui.Text(func() string { return m().Error }).Style(warning).Selectable() })
	})
	ui.DynamicOn(func() string { return asks(m()) }, func(what string) {
		if what != "" {
			ui.Column().Style(s.Margin(0, 12), s.Padding(12), s.Gap(8), s.Radius(10), s.Background(s.Palette.Surface), s.Align(s.Stretch)).Label("Your turn").Children(func() {
				a.deciding(what, m, q, func() { testing.Set(true) }, l.again, open)
			})
		}
	})
	ui.DynamicOn(func() string {
		v := m()
		return strings.Join([]string{itoa(v.VMID), moment(v.Started), moment(v.Completed), v.Storage}, "\n")
	}, func(string) {
		v := ui.Untrack(m)
		if v.ID == "" {
			return
		}
		ui.Column().Style(s.Padding(8, 12, 0), s.Gap(3), s.Align(s.Stretch)).Children(func() {
			fact("Way", wayName(cmp.Or(v.Chosen.Way, client.Offline)))
			if v.VMID != 0 {
				fact("New machine", itoa(v.VMID)+" on "+v.Node+", disks on "+v.Storage)
			}
			fact("Begun", moment(v.Started))
			if v.Completed != nil {
				fact("Over", moment(v.Completed)+", after "+took(v))
			}
		})
	})
	ui.Text("Log").Style(section, s.Padding(8, 12, 2))
	type line struct {
		at int
		client.LogLine
	}
	lines := ui.NewMemoFunc(func() []line {
		log := m().Log
		out := make([]line, len(log))
		for i, v := range log {
			out[i] = line{i, v}
		}
		return out
	}, func(a, b []line) bool { return len(a) == len(b) })
	ui.List(lines, func(v line) int { return v.at }, func(v line, _ ui.ListRow) {
		ui.Row().Style(s.Gap(10), s.Padding(1, 12), s.Align(s.Start), wide).Children(func() {
			at, _ := time.Parse(time.RFC3339, v.At)
			ui.Text(at.Local().Format("15:04:05")).Style(muted, s.FontSize(12), s.Width(56), s.Shrink(0), single)
			t := ui.Text(v.Text).Style(s.FontSize(12), s.Grow(1), s.Basis(0), s.BreakAll(true)).Selectable()
			switch v.Level {
			case "warn", "error":
				t.Style(warning)
			case "step":
				t.Style(s.FontWeight(s.Bold))
			}
		})
	}).FollowEnd().Label("Log").Style(s.Grow(1), s.MinHeight(120))

	a.cancelling(cancelling, m, l.again)
	a.testing(testing, m, l.again)
	a.pacing(pacing, func(ctx context.Context, c *client.Client) (client.CopyRate, error) { return c.CopyRate(ctx, id) }, func(ctx context.Context, c *client.Client, v *client.CopyLimit) error {
		return c.SetCopyRate(ctx, id, v)
	})
	a.spacing(spacing, func(ctx context.Context, c *client.Client) (client.SyncInterval, error) {
		return c.SyncInterval(ctx, id)
	}, func(ctx context.Context, c *client.Client, seconds int) error {
		return c.SetSyncInterval(ctx, id, seconds)
	})
}

// copied says what a migration does and how much it has copied.
func copied(m client.Migration) string {
	if m.ID == "" {
		return ""
	}
	parts := []string{progressOf(m)}
	if m.Disks > 1 && !m.Over() && ofDisk.MatchString(m.Step) {
		parts = append(parts, fmt.Sprintf("disk %d of %d", m.Disk+1, m.Disks))
	}
	if m.Total > 0 && m.Sent > 0 {
		parts = append(parts, size(m.Sent)+" of "+size(m.Total))
	}
	if m.Speed != "" && !m.Over() && m.Status != "delta_sync" {
		parts = append(parts, m.Speed)
	}
	if m.Error == "" && m.Status == "completed" {
		parts = append(parts, "after "+took(m))
		return strings.Join(parts, ", ") + ". Keep the source until you have seen the new machine work, and never run both at once."
	}
	return strings.Join(parts, ", ") + "."
}

// deciding is the part of a migration that asks the user for something.
func (a *App) deciding(what string, m func() client.Migration, q *question, test, again func(), open func(string)) {
	id, name := ui.Untrack(m).ID, migrated(ui.Untrack(m))
	cut := func() {
		v := ui.Untrack(m)
		text := "The source is shut down, the last changes are copied, and the new machine takes its place."
		if v.Chosen.Start {
			text += " It starts by itself."
		} else {
			text += " You start it yourself then."
		}
		if v.Downtime > 0 {
			text += " The machine is off for about " + lasting(v.Downtime) + "."
		}
		q.ask("Cut “"+name+"” over now?", text, func() {
			a.change("“"+name+"” is being cut over", func(ctx context.Context, c *client.Client) error { return c.CutOver(ctx, id) }, again)
		})
	}
	row := func(f func()) { ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(f) }
	last := func() { // how the test before went
		ui.Show(func() bool { t := m().Test; return t != nil && !t.On() }, func() {
			ui.Text(func() string {
				t := m().Test
				if t == nil {
					return ""
				}
				return map[bool]string{true: "The last test failed: ", false: "The last test ended: "}[t.Phase == "failed"] + cmp.Or(t.Reason, "no reason told") + "."
			}).Style(muted)
		})
	}
	switch what {
	case "again":
		ui.Text("The end of the log says why, whether the source is off now, and what was left at the target. You can try once more with the same choices.")
		row(func() {
			ui.Button("Try again").OnClick(func() {
				next := ""
				a.change("“"+name+"” begins once more", func(ctx context.Context, c *client.Client) (err error) { next, err = c.TryAgain(ctx, id); return err }, func() { open(next) })
			})
		})
	case "root":
		roots := ui.Untrack(m).Chosen.Roots
		chosen := ui.NewSignal("")
		ui.Text("Several disks hold a system. Which one does the machine start from?").Style(s.FontWeight(s.Bold))
		ui.RadioGroup(func() {
			for _, r := range roots {
				ui.Radio(chosen, r.Device, strings.TrimSuffix(r.About+", "+r.Device, ", "))
			}
		}).Label("System")
		row(func() {
			ui.PrimaryButton("Start from this one").Disabled(func() bool { return chosen.Get() == "" }).OnClick(func() {
				device := chosen.Peek()
				a.change("The choice is made", func(ctx context.Context, c *client.Client) error { return c.ChooseRoot(ctx, id, device) }, again)
			})
		})
	case "off":
		ui.Text("The source was asked to shut down and still runs.").Style(s.FontWeight(s.Bold))
		ui.Text("Shut it down from within, and the migration goes on by itself. It gives up after half an hour.").Style(muted)
		row(func() {
			ui.Button("Turn it off by force").OnClick(func() {
				q.ask("Turn “"+name+"” off by force?", "It is as if its power went: what it has not written to its disks yet is lost, and a database may need a repair. The copy is of that state.", func() {
					a.change("“"+name+"” is being turned off", func(ctx context.Context, c *client.Client) error { return c.ForceOff(ctx, id) }, again)
				})
			})
		})
	case "forced":
		ui.Text("The source is being turned off by force.")
	case "asked":
		ui.Text("The cutover begins as soon as the copy at work is done.")
	case "test":
		ui.Text(func() string { return tested(m().Test) }).Style(s.FontWeight(s.Bold))
		ui.Text("Nothing is copied from the source meanwhile. What the test machine writes is gone when it ends.").Style(muted)
		row(func() {
			ui.Button("End the test").Disabled(func() bool { v := m(); return v.TestStop != nil || v.Test != nil && v.Test.Phase == "stopping" }).OnClick(func() {
				q.ask("End the test?", "The test machine is removed with all it wrote. The source and its copy stay, and the copying goes on.", func() {
					a.change("The test ends", func(ctx context.Context, c *client.Client) error { return c.EndTest(ctx, id) }, again)
				})
			})
		})
	case "gate":
		ui.Text("The source changes faster than its changes can be copied.").Style(s.FontWeight(s.Bold))
		ui.Text(func() string {
			return "Cut over now, and the machine is off for about " + lasting(m().Downtime) + ". Or cancel, and bring it over while it is off. Without an answer it gives up after two hours."
		}).Style(muted)
		row(func() { ui.PrimaryButton("Cut over now").OnClick(cut) })
	case "follow", "alone":
		ui.Text("The copy is whole.").Style(s.FontWeight(s.Bold))
		ui.Text(func() string {
			v := m()
			text := "The source runs on, and what changes in it is copied again and again. Cut over when it suits you."
			if what == "alone" {
				text = "What changes at the source is copied again and again. Once little is left, it cuts over by itself."
			}
			if v.Idle != nil {
				text += " It waits for the next copy since " + v.Idle.Local().Format("15:04") + "."
			}
			if v.Downtime > 0 {
				text += " A cutover now would take about " + lasting(v.Downtime) + "."
			}
			return text
		}).Style(muted)
		last()
		row(func() {
			ui.PrimaryButton("Cut over now").OnClick(cut)
			if what == "follow" {
				ui.Button("Start a test machine").OnClick(test)
			}
		})
	}
}

func tested(t *client.Testing) string {
	if t == nil {
		return ""
	}
	switch t.Phase {
	case "running":
		text := "The test machine " + itoa(t.VMID) + " runs"
		if t.Ends != nil {
			text += " until " + t.Ends.Local().Format("15:04")
		}
		if t.Written > 0 {
			text += " and has written " + size(t.Written)
		}
		return text + "."
	case "stopping":
		return "The test machine is being removed."
	}
	return "A test machine is being made from the copy."
}

// cancelling asks how to end a migration.
func (a *App) cancelling(open *ui.Signal[bool], m func() client.Migration, again func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Cancel the migration").Style(s.Width(460))
		v, remove := ui.Untrack(m), ui.NewSignal(false)
		ui.Text("Cancel the migration of “" + migrated(v) + "”?").Style(title)
		ui.Text("It stops at once. If the source is off by now, start it again there once the new machine is gone.")
		switch v.Chosen.Way {
		case client.Warm:
			ui.Text(func() string {
				if remove.Get() {
					return "The new machine is deleted with all that was copied. To bring the source over, everything is copied again."
				}
				return "A disk that was copied in full stays on the storage, and you delete it yourself. Any other is deleted."
			}).Style(muted)
			ui.Checkbox(remove, "Also delete what was copied in full")
		case client.BootOver:
			ui.Text("The new machine is deleted, unless it runs on its new disks already. What it wrote so far is on the disks of the source.").Style(muted)
		default:
			ui.Text("What was copied so far is deleted.").Style(muted)
		}
		ui.Row().Style(buttons).Children(func() {
			ui.PrimaryButton("Let it go on").OnClick(func() { open.Set(false) }).Focus()
			ui.Button("Cancel the migration").OnClick(func() {
				remove := remove.Peek()
				open.Set(false)
				a.change("The migration of “"+migrated(v)+"” is cancelled", func(ctx context.Context, c *client.Client) error { return c.CancelMigration(ctx, v.ID, remove) }, again)
			})
		})
	})
}

// testing is the dialog that starts a test machine.
func (a *App) testing(open *ui.Signal[bool], m func() client.Migration, again func()) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Start a test machine").Style(s.Width(480))
		v := ui.Untrack(m)
		l := just(a, 0, func(ctx context.Context, c *client.Client) (client.TestOffer, error) { return c.TestOffer(ctx, v.ID) })
		ui.Text("Start a test machine").Style(title)
		ui.Text("It starts from the copy so far, so you see whether “" + migrated(v) + "” works in Proxmox. The source runs on. The copying waits until the test ends.")
		settled(l, func(o client.TestOffer) {
			storage, bridge, vlan, lasts := ui.NewSignal(""), ui.NewSignal(nothing), ui.NewSignal(""), ui.NewSignal(itoa(o.Usual))
			var places, times []client.Named
			for _, p := range o.Storages {
				places = append(places, client.Named{ID: p.Name, Name: p.Name + ", " + size(p.Free) + " free"})
			}
			for _, n := range o.Times {
				times = append(times, client.Named{ID: itoa(n), Name: lasting(n)})
			}
			if len(places) > 0 {
				storage.Set(places[0].ID)
			}
			beside(choice("What it writes goes to", storage, func() []client.Named { return places }), choice("It ends after", lasts, func() []client.Named { return times }))
			beside(func() {
				ui.Field("Network", func() { ui.Select(bridge, append([]string{nothing}, o.Bridges...)).Style(wide) })
			}, func() {
				ui.Field("VLAN", func() {
					ui.TextInput(vlan).Placeholder("none").Disabled(func() bool { return bridge.Get() == nothing })
				})
			})
			ui.Text(func() string {
				if bridge.Get() == nothing {
					return ""
				}
				return "It has the addresses of the source, which still runs. On the same network both would answer, so choose one that is apart."
			}).Style(warning)
			tag := func() (int, bool) {
				n, ok := whole(vlan.Get())
				if n == nil {
					return 0, ok
				}
				return *n, ok && *n >= 1 && *n <= 4094
			}
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Not now").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Start it").Disabled(func() bool { _, ok := tag(); return storage.Get() == "" || !ok }).OnClick(func() {
					n := ui.Untrack(func() int { n, _ := tag(); return n })
					on, at := bridge.Peek(), storage.Peek()
					seconds, _ := strconv.Atoi(lasts.Peek())
					if on == nothing {
						on = ""
					}
					open.Set(false)
					a.change("The test machine is being made", func(ctx context.Context, c *client.Client) error {
						return c.StartTest(ctx, v.ID, at, on, n, seconds)
					}, again)
				})
			})
		})
	})
}

// ownZone is the name of the time zone of this computer, or "UTC".
func ownZone() string {
	if name := time.Local.String(); strings.Contains(name, "/") {
		return name
	}
	at, _ := os.Readlink("/etc/localtime")
	if _, name, ok := strings.Cut(at, "/zoneinfo/"); ok {
		return name
	}
	return "UTC"
}

var clockTime = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

// pace is the part of a form that limits how fast disks are copied.
type pace struct {
	rate, from, to, rest *ui.Signal[string]
	hours                *ui.Signal[bool]
	zone                 string
}

func newPace(was *client.CopyLimit) *pace {
	p := &pace{ui.NewSignal(""), ui.NewSignal("08:00"), ui.NewSignal("18:00"), ui.NewSignal(""), ui.NewSignal(false), ownZone()}
	if was == nil {
		return p
	}
	unless0 := func(n int) string {
		if n == 0 {
			return ""
		}
		return itoa(n)
	}
	p.rate.Set(unless0(was.Rate))
	if h := was.Schedule; h != nil {
		p.hours.Set(true)
		p.from.Set(h.From)
		p.to.Set(h.To)
		p.rest.Set(unless0(h.Rest))
		p.zone = h.Zone
	}
	return p
}

// value returns the limit, nil for none.
func (p *pace) value() (v *client.CopyLimit, problem string) {
	read := func(text string) (int, bool) {
		n, ok := whole(text)
		if n == nil {
			return 0, ok
		}
		return *n, ok && *n >= 0 && *n <= 100_000
	}
	rate, ok := read(p.rate.Get())
	if !p.hours.Get() {
		if !ok {
			problem = "The speed is a whole number of MB a second."
		}
		if rate == 0 {
			return nil, problem
		}
		return &client.CopyLimit{Rate: rate}, problem
	}
	rest, fits := read(p.rest.Get())
	from, to := strings.TrimSpace(p.from.Get()), strings.TrimSpace(p.to.Get())
	switch {
	case !ok || !fits:
		problem = "The speeds are whole numbers of MB a second."
	case !clockTime.MatchString(from) || !clockTime.MatchString(to) || from == to:
		problem = "Write the hours like 08:00 and 18:00."
	}
	return &client.CopyLimit{Rate: rate, Schedule: &client.Schedule{From: from, To: to, Zone: p.zone, Rest: rest}}, problem
}

func (p *pace) view() {
	ui.Field("Not faster than, in MB a second", func() { ui.TextInput(p.rate).Placeholder("no limit") })
	ui.Checkbox(p.hours, "Only at some hours")
	ui.Show(p.hours.Get, func() {
		beside(entry("From", p.from), entry("To", p.to), func() {
			ui.Field("At other hours", func() { ui.TextInput(p.rest).Placeholder("no limit") })
		})
		ui.Text("In the time of " + p.zone + ".").Style(muted)
	})
}

// pacing is the dialog that changes how fast a migration or a batch copies.
func (a *App) pacing(open *ui.Signal[bool], read func(context.Context, *client.Client) (client.CopyRate, error), save func(context.Context, *client.Client, *client.CopyLimit) error) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("Speed of the copy").Style(s.Width(460))
		ui.Text("Speed of the copy").Style(title)
		l := just(a, 0, read)
		settled(l, func(was client.CopyRate) {
			p := newPace(was.Limit)
			if was.Now != nil {
				ui.Text("It may copy at " + speedNow(*was.Now) + " now.").Style(muted)
			}
			if was.PerHost != nil {
				ui.Text("All copies from one host of the source share " + speedNow(*was.PerHost) + ", whatever is set here.").Style(muted)
			}
			ours := was.Scope != "batch"
			if ours {
				p.view()
				ui.Text(func() string { _, problem := p.value(); return problem }).Style(muted)
			} else {
				ui.Text("This migration belongs to a batch, whose copies share one limit. Change it on the page Batches.")
			}
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Close").OnClick(func() { open.Set(false) })
				if ours {
					ui.PrimaryButton("Save").Disabled(func() bool { _, problem := p.value(); return problem != "" }).OnClick(func() {
						v := ui.Untrack(func() *client.CopyLimit { v, _ := p.value(); return v })
						open.Set(false)
						a.change("The speed is changed", func(ctx context.Context, c *client.Client) error { return save(ctx, c, v) }, nil)
					})
				}
			})
		})
	})
}

func speedNow(rate int) string {
	if rate == 0 {
		return "any speed"
	}
	return itoa(rate) + " MB a second"
}

// spacing is the dialog that changes how often changes are copied.
func (a *App) spacing(open *ui.Signal[bool], read func(context.Context, *client.Client) (client.SyncInterval, error), save func(context.Context, *client.Client, int) error) {
	ui.Dialog(open, func(panel ui.Element) {
		panel.Label("How often changes are copied").Style(s.Width(460))
		ui.Text("How often changes are copied").Style(title)
		settled(just(a, 0, read), func(was client.SyncInterval) {
			minutes := ui.NewSignal("")
			if was.Own {
				minutes.Set(itoa(was.Seconds / 60))
			}
			ui.Text("More often makes the pause at the end shorter, and gives the source more to do.").Style(muted)
			ui.Field("Minutes between two copies", func() {
				ui.TextInput(minutes).Placeholder(itoa(was.Usual/60) + ", as set for the source").Focus()
			})
			if n := was.Suggested; n != nil {
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Text("From what changes in it, "+lasting(*n)+" would fit.").Style(muted, push)
					ui.Button("Take that").OnClick(func() { minutes.Set(itoa(max(*n/60, 1))) })
				})
			}
			value := func() (seconds int, ok bool) {
				n, ok := whole(minutes.Get())
				if n == nil {
					return 0, ok
				}
				return *n * 60, ok && *n >= 1 && *n <= 1440
			}
			ui.Row().Style(buttons).Children(func() {
				ui.Button("Close").OnClick(func() { open.Set(false) })
				ui.PrimaryButton("Save").Disabled(func() bool { _, ok := value(); return !ok }).OnClick(func() {
					seconds := ui.Untrack(func() int { n, _ := value(); return n })
					open.Set(false)
					a.change("It is changed", func(ctx context.Context, c *client.Client) error { return save(ctx, c, seconds) }, nil)
				})
			})
		})
	})
}
