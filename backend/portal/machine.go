package portal

import (
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

var machineAsks = []string{
	"GET " + guestRoute + "/guest", "GET " + keyRoute + "/notes", "GET " + keyRoute + "/tasks", "GET /api/v1/tasks/running", "GET " + snapshotRoute, backupsRoute, loadRoute, "GET " + firewallRoute, "GET " + wallRoute,
}

// about is what a machine does right now.
type about struct {
	Status string
	Uptime float64
	Paused bool
}

// machineParts are the parts of the page of a machine that have a route of their
// own, each with what to say when it could not be read.
type machineParts struct {
	system, address string // as the agent inside says

	notes   notes
	noNotes *problem
	tasks   []work
	noTasks *problem

	snapshots   []snapshot
	noSnapshots *problem
	backups     []backup
	noBackups   *problem
	load        load
	noLoad      *problem

	firewall   firewall
	noFirewall *problem
	wall       wall
	noWall     *problem
}

func showMachine(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	v.title = m.Name
	var p machineParts
	parts := []func(){
		func() { p.tasks, p.noTasks = v.tasks(m) },
		func() { p.snapshots, p.noSnapshots = v.snapshots(m) },
		func() {
			says, _ := ask[data[struct {
				System struct{ Name string } `json:"osInfo"`
				IP     string
			}]](v, get(m.path("/guest")...))
			p.system, p.address = says.Data.System.Name, says.Data.IP
		},
	}
	if !v.live() {
		parts = append(parts,
			func() { p.notes, p.noNotes = v.notes(m) },
			func() { p.backups, p.noBackups = v.backups(m) },
			func() { p.load, p.noLoad = v.load(m) },
			func() { p.wall, p.noWall = v.wall(m, "") })
		if v.seesFirewall(m) {
			parts = append(parts, func() { p.firewall, p.noFirewall = v.firewall(m) })
		}
	}
	atOnce(parts...)
	return machinePage(v, m, p)
}

func (a about) since() templ.Component {
	return ui.Time(time.Now().Add(-time.Duration(a.Uptime) * time.Second).Truncate(time.Minute))
}

// facts are the line below the name of a machine.
func facts(m machine, p machineParts) []templ.Component {
	out := []templ.Component{m.state()}
	if m.Status == "running" && m.about.Uptime > 0 {
		out = append(out, sinceTime(m.about.since()))
	}
	if p.system != "" {
		out = append(out, ui.Text(p.system))
	}
	addresses := m.addresses()
	if len(addresses) == 0 && p.address != "" {
		addresses = []string{p.address}
	}
	for _, address := range addresses[:min(len(addresses), 4)] {
		out = append(out, ui.Mono(address))
	}
	return out
}
