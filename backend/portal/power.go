package portal

import (
	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// action is something that switches a machine. The right of each is that of the
// route.
type action struct {
	name, right string
	word        string // of its button
	said        string // what is happening then, after the name of the machine
	loses       string // what makes it a question first
	asks        string // the question, with the name of the machine
}

const follows = "This page follows it."

var (
	start    = action{name: "start", right: "vm.start", word: "Start", said: " is being started."}
	shutdown = action{name: "shutdown", right: "vm.stop", word: "Shut down", said: " is being shut down."}
	reboot   = action{name: "reboot", right: "vm.restart", word: "Restart", said: " is being restarted."}
	suspend  = action{name: "suspend", right: "vm.suspend", word: "Pause it", said: " is being paused."}
	resume   = action{name: "resume", right: "vm.suspend", word: "Go on", said: " goes on."}
	stop     = action{name: "stop", right: "vm.stop", word: "Switch it off at once", said: " is being switched off.", asks: "Switch %s off at once?", loses: "It stops as if somebody pulled the plug. What it has not written to its disk is lost."}
	reset    = action{name: "reset", right: "vm.restart", word: "Reset it", said: " is being reset.", asks: "Reset %s?", loses: "It starts anew as if somebody pressed the button at the front. What it has not written to its disk is lost."}
)

var powerPages = powerPagesOf(start, shutdown, reboot, suspend, resume, stop, reset)

func powerPagesOf(all ...action) (pages []page) {
	for _, a := range all {
		g := page{at: a.name, send: a.send, asks: []string{"POST " + guestRoute + "/{action}"}}
		if a.loses != "" {
			g.show = a.ask
		}
		pages = append(pages, onMachine(g))
	}
	return pages
}

func (a action) ask(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	if !v.mayTo(m, a.right) {
		return v.failed(v.lacks(a.right))
	}
	v.title = a.word
	return powerPage(v, m, a)
}

func (a action) send(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	if a.loses != "" { // what is lost must be that of the machine in the question
		if instead := v.stays(m, a.right); instead != nil {
			return instead
		}
	}
	if _, no := ask[none](v, post(m.path("/", a.name)...)); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), m.Name+a.said, follows)
}

// button does it, or leads to the question.
func (a action) button(v *visit, m machine) ui.Button {
	if a.loses != "" {
		return ui.Button{Word: a.word, To: m.page(a.name), Asks: true}
	}
	return ui.Button{Word: a.word, Post: v.sends(m.page(a.name))}
}

// offered are the actions that make sense now and that somebody may use: those for
// the top of the page, and those that stand further down.
func offered(v *visit, m machine) (usual, seldom []ui.Button) {
	add := func(to *[]ui.Button, all ...action) {
		for _, a := range all {
			if v.mayTo(m, a.right) {
				*to = append(*to, a.button(v, m))
			}
		}
	}
	if b, may := v.screenButton(m); may {
		usual = append(usual, b)
	}
	switch {
	case m.Template:
	case m.about.Paused:
		add(&usual, resume)
		add(&seldom, stop, reset)
	case m.Status == "running":
		add(&usual, reboot, shutdown)
		if !m.container() { // a container has neither
			add(&seldom, suspend)
		}
		add(&seldom, stop)
		if !m.container() {
			add(&seldom, reset)
		}
	case m.Status == "stopped" && !m.held():
		add(&usual, start)
	}
	return usual, seldom
}
