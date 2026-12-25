package app

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

var reportParts = []client.Named{{ID: "clusters", Name: "Clusters and nodes"}, {ID: "availability", Name: "Availability"}, {ID: "load", Name: "Busiest guests"}, {ID: "backups", Name: "Guests without backup"}, {ID: "alerts", Name: "Alerts and incidents"}}

var weekdays = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}

// here is the name of the user's time zone, such as America/Chicago.
func here() string {
	to, err := os.Readlink("/etc/localtime")
	if _, name, ok := strings.Cut(to, "zoneinfo/"); err == nil && ok {
		if _, err := time.LoadLocation(name); err == nil {
			return name
		}
	}
	return "UTC"
}

// choices are check boxes for the parts of a report, and what is chosen.
type choices struct {
	all []*ui.Signal[bool]
}

func chosenParts(on []string) (c choices) {
	for _, p := range reportParts {
		c.all = append(c.all, ui.NewSignal(slices.Contains(on, p.ID)))
	}
	return c
}

func (c choices) show() {
	ui.Column().Style(s.Gap(6)).Children(func() {
		for i, p := range reportParts {
			ui.Checkbox(c.all[i], p.Name)
		}
	})
}

func (c choices) get() (out []string) {
	for i, p := range reportParts {
		if c.all[i].Get() {
			out = append(out, p.ID)
		}
	}
	return out
}

func (a *App) reports() {
	a.guarded("Reports", false, []string{"reports.view"}, func(h client.Held) {
		l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.Mailing, error) { return c.Mailings(ctx) })
		id := func(m client.Mailing) string { return m.ID }
		making, editing, chosen, q := ui.NewSignal(false), ui.NewSignal[*client.Mailing](nil), ui.NewSignal(""), questions()
		current := ui.NewMemoFunc(func() *client.Mailing { return pick(l.list.Get(), id, chosen.Get()) }, nil)
		none := func() bool { return current.Get() == nil }
		ui.Row().Style(bar).Children(func() {
			ui.Text("Reports").Style(title, push)
			ui.PrimaryButton("Make a report").OnClick(func() { making.Set(true) })
		})
		ui.Row().Style(bar).Children(func() {
			ui.Text("Reports that are sent by e-mail").Style(muted, push, single)
			if h.Has("reports.manage") {
				ui.Button("New").Label("New report by e-mail").OnClick(func() {
					editing.Set(&client.Mailing{Parts: []string{"clusters", "availability", "load", "backups", "alerts"}, Every: "week", Day: 1, Hour: 7, Zone: here(), On: true})
				})
				ui.Button("Change").Disabled(none).OnClick(func() { editing.Set(current.Peek()) })
				ui.Button("Send now").Disabled(none).OnClick(func() {
					m := *current.Peek()
					q.ask("Send “"+m.Name+"” now?", "It goes to "+strings.Join(m.Recipients, ", ")+".", func() {
						a.change("“"+m.Name+"” is sent", func(ctx context.Context, c *client.Client) error { return c.SendMailing(ctx, m.ID) }, l.again)
					})
				})
				ui.Button("Delete").Disabled(none).OnClick(func() {
					m := *current.Peek()
					q.ask("Delete “"+m.Name+"”?", "It is not sent any more.", func() {
						a.change("“"+m.Name+"” is deleted", func(ctx context.Context, c *client.Client) error { return c.DeleteMailing(ctx, m.ID) }, l.again)
					})
				})
			}
			ui.Button("Refresh").OnClick(l.again)
		})
		l.shows("No report is sent.")
		ui.Table(l.list, id, []ui.TableColumn{{Title: "Report", MinWidth: 130}, {Title: "When", Width: 185}, {Title: "Next time", Width: 140}, {Title: "To", MinWidth: 130}, {Title: "With the rights of", Width: 125}, {Title: "Last time", MinWidth: 140}}, func(m client.Mailing, col int) {
			next, last := "off", "never"
			if m.On && m.Next != nil {
				next = clock(*m.Next)
			}
			if m.Last != nil {
				last = clock(*m.Last)
			}
			if m.Error != "" {
				last += ": " + m.Error
			}
			text := ui.Text([...]string{m.Name, whenSent(m), next, strings.Join(m.Recipients, ", "), m.Owner, last}[col]).Style(single)
			if col == 5 && m.Error != "" {
				text.Style(warning).Tooltip(m.Error)
			}
		}).Select(chosen).RowLabel(func(m client.Mailing) string { return m.Name }).Label("Reports by e-mail").Style(s.Grow(1))
		a.makeReport(making)
		a.mailingForm(editing, l.again)
	})
}

func whenSent(m client.Mailing) string {
	at := fmt.Sprintf(" at %02d:00", m.Hour)
	if m.Zone != here() {
		at += " (" + m.Zone + ")"
	}
	switch m.Every {
	case "week":
		return "Every " + weekdays[max(0, min(6, m.Day-1))] + at
	case "month":
		return fmt.Sprintf("Day %d of the month%s", m.Day, at)
	}
	return "Every day" + at
}

func (a *App) makeReport(opened *ui.Signal[bool]) {
	ui.Dialog(opened, func(panel ui.Element) {
		panel.Label("Make a report").Style(s.Width(420))
		parts, period := chosenParts([]string{"clusters", "availability", "load", "backups", "alerts"}), ui.NewSignal(1)
		periods := []string{"day", "week", "month"}
		ui.Text("Make a report").Style(title)
		ui.Field("Over the last", func() { ui.Segmented(period, "Day", "Week", "Month") })
		parts.show()
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(false) })
			ui.PrimaryButton("Make it").Disabled(func() bool { return len(parts.get()) == 0 }).OnClick(func() {
				wanted, long := ui.Untrack(parts.get), periods[period.Peek()]
				opened.Set(false)
				a.notify("The report is being made")
				c, put, name, saved := a.client, a.host.SaveFile, "", false
				a.work(func(ctx context.Context) error {
					n, raw, err := c.InfrastructureReport(ctx, wanted, long, here())
					if err == nil {
						name = n
						saved, err = put(name, raw)
					}
					return err
				}, func(err error) {
					switch {
					case client.SignedOut(err):
						a.leave(sessionOver)
					case err != nil:
						a.notify(err.Error())
					case saved:
						a.notify("“" + name + "” is saved")
					}
				})
			})
		})
	})
}

func (a *App) mailingForm(opened *ui.Signal[*client.Mailing], done func()) {
	ui.DialogFor(opened, func(m *client.Mailing, panel ui.Element) {
		heading := "Change “" + m.Name + "”"
		if m.ID == "" {
			heading = "New report by e-mail"
		}
		panel.Label("Report by e-mail").Style(s.Width(520))
		periods := []string{"day", "week", "month"}
		name, to, zone, on, every := ui.NewSignal(m.Name), ui.NewSignal(strings.Join(m.Recipients, ", ")), ui.NewSignal(m.Zone), ui.NewSignal(m.On), ui.NewSignal(max(0, slices.Index(periods, m.Every)))
		weekday, day, hour, parts := ui.NewSignal("1"), ui.NewSignal("1"), ui.NewSignal(itoa(m.Hour)), chosenParts(m.Parts)
		switch m.Every {
		case "week":
			weekday.Set(itoa(m.Day))
		case "month":
			day.Set(itoa(m.Day))
		}
		wanted := func() (out client.Mailing, problem string) {
			out = client.Mailing{ID: m.ID, Name: strings.TrimSpace(name.Get()), Parts: parts.get(), Recipients: typedList(to.Get()), Every: periods[every.Get()], Zone: strings.TrimSpace(zone.Get()), On: on.Get(), Day: 1}
			out.Hour, _ = strconv.Atoi(hour.Get())
			switch out.Every {
			case "week":
				out.Day, _ = strconv.Atoi(weekday.Get())
			case "month":
				out.Day, _ = strconv.Atoi(day.Get())
			}
			_, err := time.LoadLocation(out.Zone)
			switch {
			case out.Name == "":
				problem = "Give the report a name."
			case len(out.Parts) == 0:
				problem = "Choose what is in the report."
			case len(out.Recipients) == 0 || slices.ContainsFunc(out.Recipients, func(a string) bool { return !strings.Contains(a, "@") }):
				problem = "Name the e-mail addresses that get it."
			case err != nil || out.Zone == "":
				problem = "The time zone is not known."
			}
			return out, problem
		}
		numbers := func(from, to int, write func(int) string) func() []client.Named {
			var out []client.Named
			for n := from; n <= to; n++ {
				out = append(out, client.Named{ID: itoa(n), Name: write(n)})
			}
			return func() []client.Named { return out }
		}
		ui.Text(heading).Style(title)
		ui.Field("Name", func() { ui.TextInput(name).Focus() })
		ui.Field("Send it", func() { ui.Segmented(every, "Every day", "Every week", "Every month") }).Description("It covers the day, the week or the month before.")
		ui.DynamicOn(every.Get, func(i int) {
			at := choice("At", hour, numbers(0, 23, func(n int) string { return fmt.Sprintf("%02d:00", n) }))
			switch i {
			case 1:
				beside(choice("On", weekday, numbers(1, 7, func(n int) string { return weekdays[n-1] })), at)
			case 2:
				beside(choice("On day", day, numbers(1, 28, itoa)), at)
			default:
				at()
			}
		})
		entry("Time zone", zone)()
		ui.Field("To", func() { ui.TextInput(to) }).Description("Addresses with commas between them. Whoever gets the report reads it without signing in.")
		parts.show()
		ui.Checkbox(on, "Send it at these times")
		ui.Text("It is made with your rights, also later.").Style(muted)
		ui.Text(func() string { _, problem := wanted(); return problem }).Style(muted)
		ui.Row().Style(buttons).Children(func() {
			ui.Button("Cancel").OnClick(func() { opened.Set(nil) })
			ui.PrimaryButton("Save").Disabled(func() bool { _, problem := wanted(); return problem != "" }).OnClick(func() {
				out := ui.Untrack(func() client.Mailing { out, _ := wanted(); return out })
				opened.Set(nil)
				a.change("“"+out.Name+"” is saved", func(ctx context.Context, c *client.Client) error { return c.SaveMailing(ctx, out) }, done)
			})
		})
	})
}
