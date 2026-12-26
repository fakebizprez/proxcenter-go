package portal

import (
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// configure is the right to change what a machine is made of.
const configure = "vm.config"

// changesConfig is the route of every change to a configuration.
var changesConfig = []string{"PUT " + guestRoute + "/config"}

var sizePages = []page{onMachine(page{at: "size", show: askSize, send: changeSize, asks: changesConfig})}

// changed is what a page says when somebody else was faster. The form comes back
// with the values of now beside those that were typed.
func changed() *problem {
	w := common[unlikeSeen]
	return &problem{status: http.StatusConflict, kind: w.kind, say: w.say, do: w.do, sure: w.sure}
}

// saying is what the page of a machine says after a change of its configuration. It
// must not claim more than what has come of it.
type saying struct {
	done, more string // it is done, and what else to know then
	going      string // its task still runs
	// The machine runs and takes it only at its next start, and what holds until then.
	later, until string
}

// change sends a change of the configuration, bound to the one the form was made
// from. Every form about a configuration has its digest.
func (v *visit) change(m machine, values map[string]any, says saying) templ.Component {
	seen := v.typed("digest")
	if seen == "" {
		seen = m.config.text("digest")
	}
	values["seen"] = seen
	answer, no := ask[struct{ Pending bool }](v, put(m.path("/config")...).with(values))
	if no != nil {
		return v.again(no)
	}
	if answer.Pending {
		return v.done(m.page(), says.going, follows)
	}
	if m.Status != "stopped" {
		now, no := ask[data[config]](v, get(m.path("/config")...))
		switch {
		case no != nil: // nobody knows more than that it was started
			return v.done(m.page(), says.going, follows)
		case now.Data.waits(slices.Concat(slices.Collect(maps.Keys(values)), strings.Split(loose.Text(values["delete"]), ","))...):
			v.note(ui.Note{Kind: ui.Care, Title: says.later, Text: says.until}) // it is not so yet
			return v.goTo(m.page())
		}
	}
	return v.done(m.page(), says.done, says.more)
}

// next ends a sentence about what a machine does not take while it runs.
func (m machine) next() string { return " at the next start of " + m.Name + "." }

// seen makes the hidden values of a form about the configuration.
func (v *visit) seen(m machine, to string, more ...ui.Value) ui.Post {
	return v.sends(to, append([]ui.Value{{Name: "digest", Value: m.config.text("digest")}}, more...)...)
}

// reaches opens a page about the hardware of a machine: only for who may change it.
func (v *visit) reaches(title string, show func(machine) templ.Component) templ.Component {
	return v.forRight(title, configure, show)
}

func (m machine) memory() float64 {
	if now := m.config.options("memory")["current"]; now != "" {
		n, _ := strconv.ParseFloat(now, 64)
		return n
	}
	n, ok := m.config.number("memory")
	if !ok {
		return 512
	}
	return n
}

// cpus are the cores of one processor, and how many of these there are. Without a
// number a machine has one core. A container has all of the host then, which is 0 here.
func (m machine) cpus() (cores, sockets float64) {
	if cores, _ = m.config.number("cores"); cores == 0 && !m.container() {
		cores = 1
	}
	sockets, _ = m.config.number("sockets")
	return cores, max(1, sockets)
}

// sizeFacts say what a machine is made of. What it does not use yet says so.
func sizeFacts(m machine) ui.Facts {
	later := func(text string, keys ...string) templ.Component {
		if m.config.waits(keys...) {
			text += ", from the next start"
		}
		return ui.Text(text)
	}
	n, sockets := m.cpus()
	processors := cores(n * sockets)
	if n == 0 {
		processors = "All of the host"
	}
	out := ui.Facts{{Name: "Processors", Is: later(processors, "cores", "sockets")}, {Name: "Memory", Is: later(memory(m.memory()), "memory")}}
	if swap, ok := m.config.number("swap"); ok && m.container() && swap > 0 {
		out = append(out, ui.Fact{Name: "Swap", Is: ui.Text(memory(swap))})
	}
	return out
}

func askSize(v *visit) templ.Component {
	return v.reaches("Change the size", func(m machine) templ.Component { return sizePage(v, m) })
}

// sized reads a number that somebody typed.
func (v *visit) sized(name string) (float64, *problem) {
	n, err := strconv.ParseFloat(strings.Replace(strings.TrimSpace(v.typed(name)), ",", ".", 1), 64)
	if err != nil || n <= 0 || math.IsInf(n, 0) || n > 1e9 {
		return 0, wrongField(name, "Type a number, such as 4 or 0.5.")
	}
	return n, nil
}

func changeSize(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	cores, sockets := m.cpus()
	now := map[string]float64{"cores": cores, "memory": m.memory()}
	if sockets > 1 {
		now["sockets"] = sockets
	}
	values := map[string]any{}
	for _, name := range []string{"cores", "sockets", "memory"} {
		was, asked := now[name]
		if !asked || was == 0 && v.typed(name) == "" { // it had no number, and gets none
			continue
		}
		n, no := v.sized(name)
		if no != nil {
			return v.again(no)
		}
		if name == "memory" { // people think in GiB, and Proxmox in MiB
			n = loose.Round(n*1024, 0)
		}
		if n != was {
			values[name] = n
		}
	}
	if len(values) == 0 {
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This is the size it has.", sure: true})
	}
	return v.change(m, values, saying{done: m.Name + " has another size now.", going: m.Name + " gets another size.",
		later: m.Name + " gets another size at its next start.", until: "This page says what it does not use yet."})
}

// onlyWhole reads a number of GiB for a disk.
func (v *visit) onlyWhole(name string) (int, *problem) {
	n, err := strconv.Atoi(strings.TrimSpace(v.typed(name)))
	if err != nil || n < 1 || n > 1<<20 {
		return 0, wrongField(name, "Type a whole number, such as 40.")
	}
	return n, nil
}

// storages are the ones where a disk can lie. Those for backups are none of them.
func (d vdc) storages() (out []string) {
	for _, name := range d.Storages {
		if !slices.Contains(d.vaults(), name) {
			out = append(out, name)
		}
	}
	return out
}

// vaults are the storages for backups that the provider has set up.
func (d vdc) vaults() (out []string) {
	for _, b := range d.Backups {
		for _, s := range b.Storages {
			if s.Connection == d.Connection {
				out = append(out, s.Name)
			}
		}
	}
	return out
}
