package incidents

import (
	"fmt"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/printer"
)

var severityNames = map[string]printer.Cell{"crit": {Text: "Critical", Level: printer.Bad}, "warn": {Text: "Warning", Level: printer.Warn}, "info": {Text: "Notice"}}

func when(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") }

func lasted(d time.Duration) string {
	m := int(d.Round(time.Minute).Minutes())
	if m < 60 {
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%d h %d min", m/60, m%60)
}

// report answers with a PDF of an incident, for people who have no account.
func report(c *api.Call) error {
	i, err := find(c, view)
	if err != nil {
		return err
	}
	alerts, entries, err := details(c, i.ID)
	if err != nil {
		return err
	}
	looks, err := branding.ForReport(c)
	if err != nil {
		return err
	}
	page := sheet(i, alerts, entries, time.Now())
	page.Color, page.Logo = looks.Color, looks.Logo
	pdf, err := printer.Print(c.Context(), c.Getenv("PROXCENTER_REPORTING_URL"), page.HTML())
	if err != nil {
		c.Log.Error("cannot make the report of an incident", "error", err)
		return api.Refuse(http.StatusServiceUnavailable, err.Error())
	}
	printer.Send(c.W, printer.FileName("incident-"+i.Title+"-"+i.Started.Format(time.DateOnly))+".pdf", pdf)
	return nil
}

// sheet writes the page. now is the end of an incident that is open.
func sheet(i incident, alerts []alert, entries []entry, now time.Time) *printer.Sheet {
	state, end := printer.Cell{Text: "Open", Level: printer.Bad}, now
	ended := "–"
	if i.Ended != nil {
		state, end, ended = printer.Cell{Text: "Solved", Level: printer.Fine}, i.Ended.Time, when(i.Ended.Time)
	}
	s := &printer.Sheet{Title: i.Title, Meta: "Incident · all times in UTC · made " + when(now)}
	s.Boxes(printer.Box{Label: "State", Cell: state}, printer.Box{Label: "Severity", Cell: severityNames[i.Severity]}, printer.Box{Label: "Lasted", Cell: printer.Cell{Text: lasted(end.Sub(i.Started.Time))}})
	s.Table("", []string{"Began", "Ended", "Opened by"}, [][]printer.Cell{{{Text: when(i.Started.Time)}, {Text: ended}, {Text: i.By}}})
	for _, part := range []struct{ title, text string }{{"Effect", i.Effect}, {"Cause", i.Cause}} {
		s.Heading(part.title)
		if part.text == "" {
			part.text = "Nothing is written down yet."
		}
		s.Text(part.text)
	}
	var rows, tasks [][]printer.Cell
	for _, a := range alerts {
		rows = append(rows, []printer.Cell{severityNames[a.Severity], {Text: a.Message}, {Text: when(a.First.Time)}, {Text: when(a.Last.Time)}})
	}
	s.Heading("Alerts")
	s.Table("No alerts belong to this incident.", []string{"Severity", "Alert", "First seen", "Last seen"}, rows)
	rows = nil
	for _, e := range entries {
		if e.Kind == "task" {
			done := printer.Cell{Text: "Open", Level: printer.Warn}
			if e.Done != nil {
				done = printer.Cell{Text: "Done by " + e.DoneBy + ", " + when(e.Done.Time), Level: printer.Fine}
			}
			tasks = append(tasks, []printer.Cell{{Text: e.Text}, done})
			continue
		}
		rows = append(rows, []printer.Cell{{Text: when(e.At.Time)}, {Text: e.Author}, {Text: e.Text}})
	}
	s.Heading("What happened")
	s.Table("Nothing was noted.", []string{"Time", "Who", "Note"}, rows)
	s.Heading("Tasks")
	s.Table("There are no tasks.", []string{"Task", "State"}, tasks)
	return s
}
