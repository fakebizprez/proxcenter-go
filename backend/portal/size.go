package portal

import (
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

// change sends a change of the configuration, bound to the one the form was made
// from. Every form about a configuration has its digest.
func (v *visit) change(m machine, values map[string]any) *problem {
	seen := v.typed("digest")
	if seen == "" {
		seen = m.config.text("digest")
	}
	values["seen"] = seen
	_, no := ask[none](v, put(m.path("/config")...).with(values))
	return no
}

// seen makes the hidden values of a form about the configuration.
func (v *visit) seen(m machine, to string, more ...ui.Value) ui.Post {
	return v.sends(to, append([]ui.Value{{Name: "digest", Value: m.config.text("digest")}}, more...)...)
}

// reaches opens a page about the hardware of a machine: only for who may change it.
func (v *visit) reaches(title string, show func(machine) templ.Component) templ.Component {
	m, no := v.machine()
	switch {
	case no != nil:
		return v.failed(no)
	case !v.mayTo(m, configure):
		return v.without(configure)
	}
	v.title = title
	return show(m)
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

// cpus are the cores of one processor, and how many of these there are.
func (m machine) cpus() (cores, sockets float64) {
	cores, _ = m.config.number("cores")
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
	if n == 0 { // a container without a number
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
		if !asked {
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
	if no := v.change(m, values); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), m.Name+" has another size now.", "If it does not take it while it runs, this page says so.")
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
