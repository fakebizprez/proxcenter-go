package portal

import (
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

var machineAsks = []string{"GET " + guestRoute + "/status", "GET " + guestRoute + "/guest"}

// about is what the page of a machine says besides its configuration.
type about struct {
	Uptime float64
	Paused bool
	System struct{ Name string } `json:"osInfo"`
	IP     string
}

func showMachine(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	v.title = m.Name
	var (
		now data[struct {
			about
			Status string
		}]
		says  data[about]
		noNow *problem
	)
	atOnce(
		func() {
			now, noNow = ask[data[struct {
				about
				Status string
			}]](v, get(m.path("/status")...))
		},
		func() { says, _ = ask[data[about]](v, get(m.path("/guest")...)) },
	)
	if noNow == nil && now.Data.Status != "" {
		m.Status = now.Data.Status
	}
	a := now.Data.about
	a.System, a.IP = says.Data.System, says.Data.IP
	return machinePage(v, m, a)
}

func (a about) since() templ.Component {
	if a.Uptime <= 0 {
		return nil
	}
	return ui.Time(time.Now().Add(-time.Duration(a.Uptime) * time.Second).Truncate(time.Minute))
}

// facts are the line below the name of a machine.
func facts(m machine, a about) []templ.Component {
	out := []templ.Component{m.state(a.Paused)}
	if since := a.since(); m.Status == "running" && since != nil {
		out = append(out, sinceTime(since))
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
