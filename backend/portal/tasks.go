package portal

import (
	"cmp"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// work is something that Proxmox did or does.
type work struct {
	Type   string
	Status string  // running, success, warning or error
	Text   string  `json:"statusText"`
	Start  float64 `json:"starttime"`
	End    float64 `json:"endtime"`
}

func (w work) runs() bool { return w.Status == "running" }

// deeds are the kinds of work in words. The names of Proxmox begin with qm for a
// machine and with vz for a container.
var deeds = map[string]string{
	"start": "Start", "stop": "Switch off at once", "shutdown": "Shut down", "reboot": "Restart", "reset": "Reset", "suspend": "Pause", "resume": "Go on",
	"snapshot": "Make a snapshot", "delsnapshot": "Delete a snapshot", "rollback": "Go back to a snapshot", "clone": "Copy", "create": "Make it", "destroy": "Delete it",
	"config": "Change it", "resize": "Make a disk larger", "move": "Move a disk", "migrate": "Move to another host", "restore": "Restore", "template": "Make a template of it",
	"vzdump": "Back up", "vncproxy": "Open the screen", "spiceproxy": "Open the screen", "imgdel": "Delete a disk",
}

func (w work) deed() string {
	kind := w.Type
	if deeds[kind] == "" {
		kind = strings.TrimPrefix(strings.TrimPrefix(kind, "qm"), "vz")
	}
	return cmp.Or(deeds[kind], w.Type)
}

func (w work) state() templ.Component {
	switch w.Status {
	case "running":
		return ui.State(ui.Busy, "Runs")
	case "success":
		return ui.State(ui.On, "Done")
	case "warning":
		return ui.State(ui.Care, "Done, with warnings")
	}
	return ui.State(ui.Wrong, "Did not work")
}

// mostWork is how much of it the page of a machine shows.
const mostWork = 8

// running is work that goes on right now, of any machine that somebody may see.
type running struct {
	Type       string
	Entity     string    // the number of the machine, mostly
	Connection string    `json:"connectionId"`
	Start      time.Time `json:"startTime"`
}

// tasks are what is being done with a machine and what was done lately. Proxmox
// has two lists for that.
func (v *visit) tasks(m machine) (list []work, no *problem) {
	var (
		now  data[[]running]
		past data[struct{ Tasks []work }]
	)
	atOnce(
		func() { now, _ = ask[data[[]running]](v, get("/api/v1/tasks/running")) },
		func() { past, no = ask[data[struct{ Tasks []work }]](v, get(m.keyed("/tasks")...)) },
	)
	for _, r := range now.Data {
		if r.Connection == m.Connection && r.Entity == m.ID {
			list = append(list, work{Type: r.Type, Status: "running", Start: float64(r.Start.Unix())})
		}
	}
	for _, w := range past.Data.Tasks {
		if !w.runs() && w.Type != "vncproxy" { // every look at the screen is one
			list = append(list, w)
		}
	}
	return list, no
}

func workRows(list []work) (rows []ui.Row) {
	for _, w := range list[:min(len(list), mostWork)] {
		why := ""
		if w.Status == "error" || w.Status == "warning" {
			why = w.Text
		}
		took := templ.Component(nil)
		if w.End > w.Start {
			took = ui.Text(span(time.Duration(w.End-w.Start) * time.Second))
		}
		rows = append(rows, ui.Row{Cells: []templ.Component{ui.Name("", w.deed(), why), w.state(), ui.Time(time.Unix(int64(w.Start), 0)), took}})
	}
	return rows
}
