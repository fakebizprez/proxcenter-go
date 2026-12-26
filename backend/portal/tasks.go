package portal

import (
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// work is something that Proxmox did or does.
type work struct {
	ID     string `json:"upid"`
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
	"start": "Start", "stop": "Switch off at once", "shutdown": "Shut down", "reboot": "Restart", "reset": "Reset", "suspend": "Pause", "pause": "Pause", "resume": "Go on after a pause",
	"create": "Make", "clone": "Copy", "restore": "Restore", "destroy": "Delete", "template": "Turn into a template", "config": "Change the settings", "resize": "Make a disk larger",
	"move_volume": "Move a disk", "move": "Move a disk", "igrate": "Move to another host", "migrate": "Move to another host",
	"snapshot": "Make a snapshot", "delsnapshot": "Delete a snapshot", "rollback": "Go back to a snapshot",
	"dump": "Back up", "imgdel": "Delete a disk", "imgcopy": "Copy a disk", "download": "Download an image",
	"hastart": "Start", "hastop": "Shut down", "hamigrate": "Move to another host", "harelocate": "Move to another host",
	"vncproxy": "Open the screen", "spiceproxy": "Open the screen", "termproxy": "Open the screen",
}

// deed returns the words for a kind of work, or the kind itself.
func deed(kind string) string {
	for _, prefix := range []string{"", "qm", "vz"} {
		if below, ok := strings.CutPrefix(kind, prefix); ok && deeds[below] != "" {
			return deeds[below]
		}
	}
	return kind
}

// outcome says how a piece of work went. Some routes write ok for success.
func outcome(status string) templ.Component {
	switch status {
	case "running":
		return ui.State(ui.Busy, "Runs")
	case "success", "ok":
		return ui.State(ui.On, "Done")
	case "warning":
		return ui.State(ui.Care, "Done, with warnings")
	}
	return ui.State(ui.Wrong, "Failed")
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

// running asks for the work that goes on. partly says that a cluster did not tell all
// of it.
func (v *visit) running() (list []running, partly bool, no *problem) {
	answer, no := ask[struct {
		Data []running
		Meta struct{ Unavailable []struct{} }
	}](v, get("/api/v1/tasks/running"))
	return answer.Data, len(answer.Meta.Unavailable) > 0, no
}

// tasks are what is being done with a machine and what was done lately. Proxmox
// has two lists for that.
func (v *visit) tasks(m machine) (list []work, no *problem) {
	var (
		now  []running
		past data[struct{ Tasks []work }]
	)
	atOnce(
		func() { now, _, _ = v.running() },
		func() { past, no = ask[data[struct{ Tasks []work }]](v, get(m.keyed("/tasks")...)) },
	)
	for _, r := range now {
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

func workRows(v *visit, list []work) (rows []ui.Row) {
	for _, w := range list[:min(len(list), mostWork)] {
		why := ""
		if w.Status == "error" {
			why = v.whyFailed(w.ID, w.Text)
		}
		took := templ.Component(nil)
		if w.End > w.Start {
			took = ui.Text(lasted(int64(w.End - w.Start)))
		}
		rows = append(rows, ui.Row{Cells: []templ.Component{ui.Name("", deed(w.Type), why), outcome(w.Status), ui.Time(time.Unix(int64(w.Start), 0)), took}})
	}
	return rows
}
