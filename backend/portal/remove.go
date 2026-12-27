package portal

import (
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

var removePages = []page{
	onMachine(page{at: "delete", show: askDelete, send: remove, asks: []string{"GET " + snapshotRoute, "DELETE " + guestRoute}}),
	onMachine(page{at: "protection", send: protect, asks: changesConfig}),
}

func (m machine) protected() bool { return m.config.text("protection") == "1" }

func askDelete(v *visit) templ.Component {
	return v.forRight("Delete a machine", deleteRight, func(m machine) templ.Component {
		snapshots, no := v.snapshots(m)
		return deletePage(v, m, goes(m, snapshots, no))
	})
}

// goes says what a deletion takes along.
func goes(m machine, snapshots []snapshot, no *problem) string {
	var sizes []string
	for _, d := range m.disks() {
		if d.Size != "" {
			sizes = append(sizes, d.words())
		}
	}
	out := m.Name + " is deleted, with "
	switch len(sizes) {
	case 0:
		out += "all its disks"
	case 1:
		out += "its disk of " + sizes[0]
	default:
		out += "its " + strconv.Itoa(len(sizes)) + " disks (" + strings.Join(sizes, ", ") + ")"
	}
	switch {
	case no != nil:
		out += " and all its snapshots"
	case len(snapshots) > 0:
		out += " and " + count(len(snapshots), "snapshot")
	}
	return out + "."
}

// remove deletes the machine that was shown: with its number, the name that was
// typed, and what tells it from another one.
func remove(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	if instead := v.stays(m, deleteRight); instead != nil {
		return instead
	}
	if !v.named(m.Name) {
		return v.page.show(v)
	}
	answer, no := ask[struct{ PublicAddress string }](v, del(m.path()...))
	if no != nil {
		return v.again(no)
	}
	more := "It is in the list until that is done."
	if ip := answer.PublicAddress; ip != "" {
		more += " You still have its public address " + ip + ", and it costs until you give it back."
	}
	return v.done(address("machines"), m.Name+" is being deleted.", more)
}

// protect keeps a machine from being deleted, by anybody, until the same button
// takes that back.
func protect(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	if v.typed("to") == "on" {
		return v.change(m, map[string]any{"protection": 1}, saying{done: m.Name + " is protected against deletion now.", going: m.Name + " is being protected against deletion.",
			later: m.Name + " is protected against deletion from its next start."})
	}
	return v.change(m, map[string]any{"protection": 0}, saying{done: m.Name + " can be deleted again.", going: "The protection of " + m.Name + " is being taken off.",
		later: m.Name + " can be deleted again after its next start."})
}

func protection(v *visit, m machine) ui.Button {
	word, to := "Protect it", "on"
	if m.protected() {
		word, to = "Take the protection off", "off"
	}
	b := ui.Button{Word: word, Post: v.seen(m, m.page("protection"), ui.Value{Name: "to", Value: to})}
	return b
}
