package portal

import (
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

var machineAsks = []string{
	"GET " + guestRoute + "/status", "GET " + guestRoute + "/guest", "GET " + keyRoute + "/notes", "GET " + keyRoute + "/tasks", "GET /api/v1/tasks/running",
}

// about is what a machine does right now.
type about struct {
	Status string
	Uptime float64
	Paused bool
	System struct{ Name string } `json:"osInfo"`
	IP     string
}

// machineParts are the parts of the page of a machine that have a route of their
// own, each with what to say when it could not be read.
type machineParts struct {
	about   about
	notes   notes
	noNotes *problem
	tasks   []work
	noTasks *problem
}

func showMachine(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	v.title = m.Name
	var (
		p    machineParts
		says data[about]
	)
	atOnce(
		func() {
			// Without an answer, the state is that of the list.
			now, _ := ask[data[about]](v, get(m.path("/status")...))
			p.about = now.Data
		},
		func() { says, _ = ask[data[about]](v, get(m.path("/guest")...)) },
		func() { p.notes, p.noNotes = v.notes(m) },
		func() { p.tasks, p.noTasks = v.tasks(m) },
	)
	if p.about.Status != "" {
		m.Status = p.about.Status
	}
	p.about.System, p.about.IP = says.Data.System, says.Data.IP
	return machinePage(v, m, p)
}

func (a about) since() templ.Component {
	return ui.Time(time.Now().Add(-time.Duration(a.Uptime) * time.Second).Truncate(time.Minute))
}

// facts are the line below the name of a machine.
func facts(m machine, a about) []templ.Component {
	out := []templ.Component{m.state(a.Paused)}
	if m.Status == "running" && a.Uptime > 0 {
		out = append(out, sinceTime(a.since()))
	}
	if a.System.Name != "" {
		out = append(out, ui.Text(a.System.Name))
	}
	addresses := m.addresses()
	if len(addresses) == 0 && a.IP != "" {
		addresses = []string{a.IP}
	}
	for _, address := range addresses[:min(len(addresses), 4)] {
		out = append(out, ui.Mono(address))
	}
	return out
}
