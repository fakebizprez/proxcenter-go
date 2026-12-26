package portal

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// This file has what people do with a public address: take it, put it on a machine, open
// something, take it off, and give it back.

// mostOpenings are for an address, and moreOpenings the empty lines of the form.
const (
	mostOpenings = 20
	moreOpenings = 2
)

func askPublicIP(v *visit) templ.Component {
	if no := v.lacksIPs(); no != nil {
		return v.failed(no)
	}
	v.title = "Take an address"
	all, no := v.publicIPs()
	if no != nil {
		return v.failed(no)
	}
	return newPublicIPPage(v, all)
}

func takePublicIP(v *visit) templ.Component {
	body := map[string]string{"pool": v.typed("pool"), "address": strings.TrimSpace(v.typed("address")), "note": strings.TrimSpace(v.typed("note"))}
	return v.take(body, v.typed("for"))
}

// take gets an address. machine is empty, or the one it is meant for, as the choice of
// machines names it.
func (v *visit) take(body map[string]string, machine string) templ.Component {
	answer, no := ask[data[publicIP]](v, post("/api/v1/vdcs/", v.vdc.ID, "/public-ips").with(body).once())
	if no != nil {
		return v.again(no.worded(v, toPublicIPs))
	}
	a := answer.Data
	to := a.at(v)
	if kind, number, named := strings.Cut(machine, "/"); named {
		to = a.planAt(v, kind, number, "")
	}
	return v.done(to, a.Address+" is yours.", "It costs from now on, until you give it back.")
}

// takeAgain gets an address back that rests.
func takeAgain(v *visit) templ.Component {
	a, no := v.publicIP()
	if no != nil {
		return v.failed(no)
	}
	return v.take(map[string]string{"pool": a.Pool, "address": a.Address, "note": a.Note}, "")
}

// onPublicIP opens a page that changes something about an address, for who may.
func (v *visit) onPublicIP(title string, show func(publicIP, *machine) templ.Component) templ.Component {
	if !v.may(changeIPs) {
		return v.failed(v.lacks(changeIPs))
	}
	a, m, no := v.withMachine()
	if no != nil {
		return v.failed(no)
	}
	v.title = title + " " + a.Address
	return show(a, m)
}

// ipToChange is publicIP for who may change it.
func (v *visit) ipToChange() (publicIP, *problem) {
	if !v.may(changeIPs) {
		return publicIP{}, v.lacks(changeIPs)
	}
	return v.publicIP()
}

func askIPNote(v *visit) templ.Component {
	a, no := v.ipToChange()
	if no != nil {
		return v.failed(no)
	}
	v.title = "What " + a.Address + " is for"
	return ipNotePage(v, a)
}

func changeIPNote(v *visit) templ.Component {
	a := publicIP{ID: v.param("ip")}
	if _, no := ask[none](v, put(a.route(v)...).with(map[string]string{"note": strings.TrimSpace(v.typed("note"))})); no != nil {
		return v.again(no.worded(v, toPublicIPs))
	}
	return v.done(a.at(v), "The note is changed.", "")
}

func askOpenings(v *visit) templ.Component {
	return v.onPublicIP("What is open at", func(a publicIP, m *machine) templ.Component { return openingsPage(v, a) })
}

const openList = "open"

var openingNames = []string{"proto", "ports", "from", "note"}

// openings reads the lines of the form. One without a protocol is closed, and one that
// nobody has filled in does not count.
func (v *visit) openings() ([]opening, *problem) {
	out := []opening{}
	lines := v.several(openList, mostOpenings, openingNames, func(line map[string]string) bool {
		return line["proto"] == "icmp" || line["proto"] != "" && line["ports"]+line["from"]+line["note"] != ""
	})
	// When the form comes back, a port in an empty line must count.
	for i := len(lines); i < min(len(lines)+moreOpenings, mostOpenings); i++ {
		v.form.Set(numbered(openList, i, "proto"), "tcp")
	}
	for i, line := range lines {
		if line["proto"] != "icmp" && line["ports"] == "" {
			return nil, wrongField(numbered(openList, i, "ports"), "Name the ports, such as 80,443 or 8000:8100. To close this, choose “Nothing” as the protocol.")
		}
		out = append(out, opening{line["proto"], line["ports"], line["from"], line["note"]})
	}
	return out, nil
}

func changeOpenings(v *visit) templ.Component {
	a, m, no := v.withMachine()
	if no != nil {
		return v.failed(no)
	}
	open, no := v.openings()
	if no != nil {
		return v.again(no)
	}
	if was := v.typed("was"); was != "" && was != a.openMark() {
		return v.again(changed())
	}
	if q := a.exposes(v, open); q != nil && v.typed("seen") != a.openMark() {
		no := &problem{status: http.StatusConflict, kind: asQuestion, sure: true, do: "If only some should get in, name their address or network."}
		v.status, v.title = no.status, "Look at this first"
		return askedPage(v, *q, no)
	}
	answer, no := ask[data[publicIP]](v, put(a.route(v)...).with(map[string]any{"open": open}))
	if no != nil {
		return v.again(no.worded(v, a.link(v)))
	}
	now := answer.Data // how it is after the change, with what others let in
	now.tidy()
	now.gone = a.gone
	more := ""
	switch {
	case now.On == nil:
		more = "It counts as soon as a machine has the address."
	case len(now.AlsoOpen) > 0:
		more = "Rules that somebody made at " + a.nameOf(m) + " still let something in. They stand below."
	case len(open) == 0 && now.isKnown():
		more = "Nobody reaches " + a.nameOf(m) + " by this address."
	}
	return v.done(a.at(v), "What is open is changed.", more)
}

func (a publicIP) nameOf(m *machine) string {
	if m != nil {
		return m.Name
	}
	return a.guestName()
}

// exposes asks before something is opened to the whole internet that mostly should not
// be. It is nil when there is nothing to ask.
func (a publicIP) exposes(v *visit, open []opening) *ui.Question {
	var changes ui.Changes
	for _, o := range open {
		before := slices.ContainsFunc(a.Open, func(was opening) bool { return was.Proto == o.Proto && was.Ports == o.Ports && was.From == o.From })
		if o.asksBack() && !before {
			o.From = ""
			changes = append(changes, ui.Change{Is: ui.Text(o.reaches(cmp.Or(a.guestName(), "the machine with this address"))), Sign: ui.Wakes})
		}
	}
	if changes == nil {
		return nil
	}
	changes = append(changes, ui.Change{Is: ui.Text("Programs try every address of the internet for this all the time, with passwords that people often take."), Sign: ui.Wakes})
	return &ui.Question{Title: "Open this to the whole internet?", Back: a.link(v), Changes: changes, Answer: "What now", Post: v.same(ui.Value{Name: "seen", Value: a.openMark()}),
		Do: ui.Button{Word: "Open it to everybody"}, Leave: ui.Link{Word: "Limit it", To: a.at(v, "open")}}
}

// candidates are the machines that can get an address, as far as anybody knows here.
func (v *visit) candidates() (out []machine, partial bool, no *problem) {
	var (
		all   []machine
		ips   allIPs
		noIPs *problem
	)
	atOnce(func() { all, partial, no = v.list() }, func() { ips, noIPs = v.publicIPs() })
	if no = cmp.Or(no, noIPs); no != nil {
		return nil, false, no
	}
	mine := 0
	for _, m := range all {
		if !v.mayTo(m, changeCards) {
			continue
		}
		if mine++; !m.Template && !slices.ContainsFunc(ips.Addresses, func(a publicIP) bool { return a.isOn(m.Kind, m.ID) }) {
			out = append(out, m)
		}
	}
	if mine == 0 && (len(all) > 0 || !v.may(changeCards)) {
		return nil, false, v.lacks(changeCards)
	}
	slices.SortStableFunc(out, func(a, b machine) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, partial, nil
}

func askMachineFor(v *visit) templ.Component {
	return v.onPublicIP("Choose a machine for", func(a publicIP, m *machine) templ.Component {
		if a.State != "held" || a.Holder != nil || a.isResting() {
			return ipInUsePage(v, a, m)
		}
		list, partial, no := v.candidates()
		if no != nil {
			return v.failed(no)
		}
		return machineForPage(v, a, list, partial)
	})
}

func chooseMachineFor(v *visit) templ.Component {
	kind, number, named := strings.Cut(v.typed("machine"), "/")
	if !named {
		return v.again(wrongField("machine", "Choose a machine."))
	}
	return v.goTo(publicIP{ID: v.param("ip")}.planAt(v, kind, number, v.typed("way")))
}

// forMachine opens a page about an address for the machine of the page.
func (v *visit) forMachine(show func(machine) templ.Component) templ.Component {
	if no := v.lacksIPs(); no != nil {
		return v.failed(no)
	}
	return v.forRight("A public address", changeCards, show)
}

// askIPFor is askMachineFor from the other side: the machine is known, and somebody
// chooses one of the addresses that no machine has.
func askIPFor(v *visit) templ.Component {
	return v.forMachine(func(m machine) templ.Component {
		all, no := v.publicIPs()
		if no != nil {
			return v.failed(no)
		}
		if a := v.ipOn(m); a != nil {
			return ipInUsePage(v, *a, &m)
		}
		return ipForPage(v, m, all)
	})
}

func chooseIPFor(v *visit) templ.Component {
	if v.typed("address") == "" {
		return v.again(wrongField("address", "Choose an address."))
	}
	return v.goTo(publicIP{ID: v.typed("address")}.planAt(v, v.param("kind"), v.param("number"), v.typed("way")))
}

// ipPlan is what the route says would happen.
type ipPlan struct {
	Effects, Wakes []string
	Seen           string
}

// askPutOn shows what happens when the address is put on a machine, before it does.
func askPutOn(v *visit) templ.Component {
	return v.forMachine(func(m machine) templ.Component {
		a, no := v.publicIP()
		if no != nil {
			return v.failed(no)
		}
		way := cmp.Or(v.typed("way"), v.query("way"), "public")
		if a.On != nil && a.Way != nil && a.isOn(m.Kind, m.ID) {
			way = *a.Way // it goes on in the way it began
		}
		plan, no := ask[data[ipPlan]](v, get(a.route(v, "/plan")...).where("type", m.Kind, "vmid", m.ID, "way", way))
		if no != nil {
			return v.failed(no.worded(v, a.link(v)))
		}
		v.title = "Put " + a.Address + " on " + m.Name
		return putOnPage(v, a, m, plan.Data, way)
	})
}

func putOn(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	a, no := v.publicIP()
	if no != nil {
		return v.failed(no)
	}
	if v.typed("was") != a.openMark() { // what is open is a part of what somebody agreed to
		w := v.area.words["LOOK_FIRST"]
		return v.again(&problem{status: http.StatusConflict, say: w.say, do: w.do, sure: true})
	}
	number, _ := strconv.Atoi(m.ID) // the list has it, so it is one
	body := map[string]any{"type": m.Kind, "vmid": number, "way": v.typed("way"), "seen": v.typed("seen")}
	if _, no := ask[none](v, post(a.route(v, "/attach")...).with(body)); no != nil {
		return v.again(no.worded(v, a.link(v)))
	}
	return v.done(a.at(v), a.Address+" is being put on "+m.Name+".", "That takes about half a minute. "+follows)
}

// changes are what a plan says, for the page before.
func (p ipPlan) changes(a publicIP, m machine, way string) ui.Changes {
	out := ui.Changes{{Is: ui.Text(m.Name + " gets another network card, with " + a.Address + ".")}}
	if a.isOn(m.Kind, m.ID) {
		out = ui.Changes{{Is: ui.Text("What is missing of " + a.Address + " at " + m.Name + " is put back, such as its card and its rules.")}}
	}
	add := func(sign ui.Sign, text string) { out = append(out, ui.Change{Is: ui.Text(text), Sign: sign}) }
	for _, effect := range p.Effects {
		switch effect {
		case "NOW":
			add("", "It uses the address at once.")
		case "RESTART":
			add("", "It uses the address after a restart from here. A restart from inside is not enough.")
		case "NEW_HOST_KEYS":
			add(ui.Goes, "At its next start its system takes itself for a new one: it makes new SSH host keys, and sets its user, password and keys again. Whoever signs in with SSH is warned once.")
		case "BY_HAND":
			add("", m.Name+" has no cloud-init drive, so it does not take the address by itself. The page of the address then shows what to type inside it.")
		case "PRIVATE_WAY_GOES":
			add(ui.Goes, "Its private card gives up its way out. What is behind the private gateway, such as other subnets or a VPN, needs routes that you add inside the machine.")
		case "PRIVATE_DHCP":
			add(ui.Goes, "Its private card asks for a way out by DHCP. That cannot be changed from here, so tell the system inside to leave by the new card.")
		case "FIREWALL_GOES_ON":
			add(ui.Wakes, "The firewall of "+m.Name+" is switched on.")
		default:
			add(ui.Wakes, sentence(strings.ToLower(strings.ReplaceAll(effect, "_", " "))))
		}
	}
	if way == "own" {
		add("", "It keeps its private way out. Nothing works by this address until somebody has pasted a few lines inside "+m.Name+". The page of the address then shows them.")
	}
	for _, line := range p.Wakes {
		add(ui.Wakes, m.calls(line))
	}
	return append(out, a.opens(m.Name)...)
}

func askTakeOff(v *visit) templ.Component {
	return v.onPublicIP("Take off", func(a publicIP, m *machine) templ.Component {
		if !v.mayTakeOff(m) {
			return v.failed(v.lacks(changeCards))
		}
		return takeOffPage(v, a, m)
	})
}

func takeOff(v *visit) templ.Component {
	a, m, no := v.withMachine()
	if no != nil {
		return v.failed(no)
	}
	if a.On == nil && a.Holder == nil {
		return v.done(a.at(v), a.Address+" is on no machine.", "")
	}
	// Another machine can have it since the page was made.
	if on := v.typed("on"); on != "" && on != a.whose() {
		return v.again(changed())
	}
	if _, no := ask[none](v, post(a.route(v, "/detach")...)); no != nil {
		return v.again(no.worded(v, a.link(v)))
	}
	return v.done(a.at(v), a.Address+" is being taken off "+a.nameOf(m)+".", strings.TrimSpace(a.wayLost(a.nameOf(m))+" "+follows))
}

// whose names the machine with the address, for a form.
func (a publicIP) whose() string {
	if a.On == nil {
		return "none"
	}
	return a.On.Type + "/" + strconv.Itoa(a.On.VMID)
}

func askGiveBack(v *visit) templ.Component {
	return v.onPublicIP("Give back", func(a publicIP, m *machine) templ.Component {
		if a.State != "held" || a.Holder != nil || a.isResting() {
			return ipInUsePage(v, a, m)
		}
		return giveBackPage(v, a)
	})
}

func giveBack(v *visit) templ.Component {
	a, no := v.ipToChange()
	if no != nil {
		return v.failed(no)
	}
	if !v.named(a.Address) {
		return v.page.show(v)
	}
	answer, no := ask[data[publicIP]](v, del(a.route(v)...))
	if no != nil {
		return v.again(no.worded(v, a.link(v)))
	}
	more := "It costs nothing any more."
	if until := answer.Data.Rests; until != nil && until.After(time.Now()) {
		more += " Until its rest is over you can take it back."
	}
	return v.done(toPublicIPs.To, a.Address+" is given back.", more)
}

// meantFor is what a new thing is for, in the page that makes one: the machine of a public
// address, or the service account of a token. It is "" for none.
func (v *visit) meantFor() string {
	if v.form != nil {
		return v.typed("for")
	}
	return v.query("for")
}

func newIPFor(v *visit, m machine) string {
	return address("public-ips", v.vdc.ID, "new") + "?for=" + url.QueryEscape(m.Kind+"/"+m.ID)
}
