package portal

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// wallRight is the right to put a wall up, to change it, and to block what goes out.
// Everybody who sees a machine sees its wall.
const wallRight = "vm.walls"

const wallRoute = guestRoute + "/walls"

var changesWall = []string{"GET " + wallRoute, "PUT " + wallRoute}

var wallPages = []page{
	{at: "walls", show: showWalls, asks: []string{"GET /api/v1/vdcs/{id}/walls"}},
	onMachine(page{at: "walls/hold", show: askHold, send: hold, asks: changesWall}),
	onMachine(page{at: "walls/extra", show: askExtra, send: setExtra, asks: changesWall}),
	onMachine(page{at: "walls/outbound", show: askOutbound, send: blockOutbound, asks: changesWall}),
	onMachine(page{at: "walls/open", show: askOpen, send: openOutbound, asks: changesWall}),
}

// wall is what protects others from a machine, and the switch for what it opens
// itself, see docs/guest-walls.md.
type wall struct {
	Spoofing struct {
		On    bool
		State string
		Extra []extra
	}
	Outbound struct {
		Blocked bool
		State   string
		DNS     []string // typed in, and nil for those of the machine
		Servers []string // that it may ask now
		Allowed []way
		Others  int
	}
	State           string
	ClusterFirewall string // on or off, or empty when nobody could ask
	Problems        []string
	Cards           []wallCard
	Changes, Wakes  []string
	Seen            string
	MayChange       bool
}

// extra is an address that a card may use besides its own, and way a destination that
// stays open.
type (
	extra struct {
		Card    string `json:"card"`
		Address string `json:"address"`
		Note    string `json:"note"`
	}
	way struct {
		To    string `json:"to"`
		Proto string `json:"proto"`
		Ports string `json:"ports"`
		Note  string `json:"note"`
	}
	wallCard struct {
		Card, Network, How string
		Listed, InEffect   bool
		Uses               []struct{ Address, Why string }
	}
)

// mostExtras are for a card, and mostWays for a machine.
const (
	mostExtras = 32
	mostWays   = 30
)

// wall asks for the wall of a machine. outbound is empty, or what to ask about: what
// would change if outbound traffic were "blocked" or "open".
func (v *visit) wall(m machine, outbound string) (wall, *problem) {
	q := get(m.path("/walls")...)
	if outbound != "" {
		q = q.where("outbound", outbound)
	}
	answer, no := ask[data[wall]](v, q)
	return answer.Data, no
}

// setWall sends a change of the wall. seen is the digest of what somebody has looked
// at, or "". Then the route asks back when anything else takes effect.
func (v *visit) setWall(m machine, values map[string]any, seen string) (wall, *problem) {
	if seen != "" {
		values["seen"] = seen
	}
	answer, no := ask[data[wall]](v, put(m.path("/walls")...).with(values))
	return answer.Data, no.lost(m.link("Walls"))
}

var cardFirst = regexp.MustCompile(`^Net([0-9])`)

// calls puts the name of a machine into a sentence of the route, and writes that of a
// card as everywhere else.
func (m machine) calls(text string) string {
	text = cardFirst.ReplaceAllString(text, "net$1")
	return asMachines(strings.NewReplacer("The guest ", m.Name+" ", "the guest ", m.Name+" ", "the guest.", m.Name+".", "Take it away in Proxmox first.", "Only the provider can take it away.").Replace(text))
}

// wrong is what the route says is wrong after a change, for the line on the next page.
func (w wall) wrong(m machine) string { return m.calls(strings.Join(w.Problems, " ")) }

// changes is what a page shows before somebody presses its button.
func (w wall) changes(m machine) (out ui.Changes) {
	for _, line := range w.Changes {
		out = append(out, ui.Change{Is: ui.Text(m.calls(line))})
	}
	for _, line := range w.Wakes {
		out = append(out, ui.Change{Is: ui.Text(m.calls(line)), Sign: ui.Wakes})
	}
	return out
}

// onWall opens a page about the wall of a machine for who may change it.
func (v *visit) onWall(outbound string, show func(machine, wall, *problem) templ.Component) templ.Component {
	return v.forRight("Walls", wallRight, func(m machine) templ.Component {
		w, no := v.wall(m, outbound)
		if no != nil && no.kind != asForm {
			return v.failed(no)
		}
		return show(m, w, no)
	})
}

func (m machine) holds() ui.Question {
	return ui.Question{Title: "Hold " + m.Name + " to its own addresses?", Back: m.link(m.Name), Do: ui.Button{Word: "Hold it to its addresses"}, Leave: m.link("Leave it as it is")}
}

func askHold(v *visit) templ.Component {
	return v.onWall("", func(m machine, w wall, no *problem) templ.Component {
		if no != nil {
			return v.failed(no)
		}
		q := m.holds()
		if w.Spoofing.On {
			q.Title, q.Do.Word = "Put the wall of "+m.Name+" right?", "Put it right"
		}
		q.Changes, q.Post, q.Wrong = w.changes(m), v.sends("", ui.Value{Name: "seen", Value: w.Seen}), v.wrong()
		if len(q.Changes) == 0 {
			q.Changes = ui.Changes{{Is: ui.Text("Nothing. All of it is as it should be.")}}
		}
		return holdPage(q, w)
	})
}

func hold(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	w, no := v.setWall(m, map[string]any{"spoofing": map[string]any{"on": true}}, v.typed("seen"))
	if no != nil {
		return v.asksBack(m, m.holds(), no)
	}
	said := m.Name + " is held to its addresses now."
	if state := w.Spoofing.State; state != "held" && state != "wide" {
		said = "The wall of " + m.Name + " is set, and is not in effect yet."
	}
	return v.done(m.page(), said, w.wrong(m))
}

// asksBack is again for a form whose question is worded as the page that led there.
func (v *visit) asksBack(m machine, q ui.Question, no *problem) templ.Component {
	if no.kind != asQuestion {
		return v.again(no)
	}
	for _, c := range no.changes {
		if text, plain := c.Is.(ui.Text); plain {
			c.Is = ui.Text(m.calls(string(text)))
		}
		q.Changes = append(q.Changes, c)
	}
	v.status, v.title = no.status, "Look at this first"
	q.Answer, q.Post = "What now", v.same(ui.Value{Name: "seen", Value: no.seen})
	return askedPage(v, q, no)
}

// several reads the lines of a form that has more than one of a kind, such as those
// with "outbound.allowed.0.to". One that does not count is left out, and the others
// close up in the form too, so that the route and the form number them alike.
func (v *visit) several(list string, most int, names []string, counts func(line map[string]string) bool) (out []map[string]string) {
	for i := range most {
		line := map[string]string{}
		for _, name := range names {
			line[name] = strings.TrimSpace(v.typed(numbered(list, i, name)))
			v.form.Del(numbered(list, i, name))
		}
		if counts(line) {
			for _, name := range names {
				v.form.Set(numbered(list, len(out), name), line[name])
			}
			out = append(out, line)
		}
	}
	return out
}

func numbered(list string, i int, name string) string {
	return list + "." + strconv.Itoa(i) + "." + name
}

// room is how many lines a form shows: those that are filled, and a few more.
func (v *visit) room(list, name string, now, more, most int) int {
	if v.form != nil {
		for now = 0; v.form.Has(numbered(list, now, name)); now++ {
		}
	}
	return min(now+more, most)
}

const (
	allowedList = "outbound.allowed"
	extraList   = "spoofing.extra"
	dnsField    = "outbound.dns"
)

var (
	wayNames   = []string{"to", "proto", "ports", "note"}
	extraNames = []string{"card", "address", "note"}
)

func (m machine) blocks() ui.Question {
	return ui.Question{Title: "Block outbound traffic of " + m.Name + "?", Back: m.link(m.Name), Do: ui.Button{Word: "Block outbound traffic"}, Leave: m.link("Leave it open")}
}

func askOutbound(v *visit) templ.Component {
	return v.onWall("blocked", func(m machine, w wall, no *problem) templ.Component { return outboundPage(v, m, w, no) })
}

// blockOutbound blocks what goes out, or says anew what stays open.
func blockOutbound(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	var dns any // null, which is those of the machine
	typed := strings.FieldsFunc(v.typed(dnsField), func(r rune) bool { return strings.ContainsRune(" ,;\t\r\n", r) })
	switch v.typed("servers") {
	case "typed":
		if dns = typed; len(typed) == 0 {
			return v.again(wrongField(dnsField, "Type at least one address, or choose something else above."))
		}
	case "none":
		dns = []string{}
	}
	if len(typed) > 0 && v.typed("servers") != "typed" {
		return v.again(wrongField(dnsField, "Choose “These” as well, or empty this."))
	}
	allowed := []way{}
	for i, line := range v.several(allowedList, mostWays, wayNames, func(line map[string]string) bool { return line["to"]+line["ports"]+line["note"] != "" }) {
		if line["to"] == "" {
			return v.again(wrongField(numbered(allowedList, i, "to"), "Type where it may go, or empty the whole line."))
		}
		allowed = append(allowed, way{line["to"], line["proto"], line["ports"], line["note"]})
	}
	// What the page showed is all that changes, unless something was typed.
	seen := v.typed("seen")
	if seen == "" && dns == nil && len(allowed) == 0 {
		seen = v.typed("look")
	}
	w, no := v.setWall(m, map[string]any{"outbound": map[string]any{"blocked": true, "dns": dns, "allowed": allowed}}, seen)
	if no != nil {
		return v.asksBack(m, m.blocks(), no)
	}
	said := "Outbound traffic of " + m.Name + " is blocked."
	if v.typed("change") != "" {
		said = "What " + m.Name + " may reach is changed."
	}
	if w.Outbound.State != "blocked" {
		said = "What " + m.Name + " may reach is set, and is not in effect yet."
	}
	return v.done(m.page(), said, w.wrong(m))
}

func (m machine) opens() ui.Question {
	return ui.Question{Title: "Open outbound traffic of " + m.Name + "?", Back: m.link(m.Name), Do: ui.Button{Word: "Open outbound traffic"}, Leave: m.link("Leave it blocked")}
}

func askOpen(v *visit) templ.Component {
	return v.onWall("open", func(m machine, w wall, no *problem) templ.Component {
		if no != nil {
			return v.failed(no)
		}
		q := m.opens()
		q.Changes, q.Post, q.Wrong = w.changes(m), v.sends("", ui.Value{Name: "seen", Value: w.Seen}), v.wrong()
		if len(w.Outbound.Allowed) > 0 || w.Outbound.DNS != nil {
			q.Changes = append(q.Changes, ui.Change{Is: ui.Text("What you allowed, and the name servers that somebody typed in, are forgotten."), Sign: ui.Goes})
		}
		return q.With()
	})
}

func openOutbound(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	w, no := v.setWall(m, map[string]any{"outbound": map[string]any{"blocked": false}}, v.typed("seen"))
	if no != nil {
		return v.asksBack(m, m.opens(), no)
	}
	return v.done(m.page(), "The block on outbound traffic of "+m.Name+" is gone.", w.wrong(m))
}

func askExtra(v *visit) templ.Component {
	return v.onWall("", func(m machine, w wall, no *problem) templ.Component {
		if no != nil {
			return v.failed(no)
		}
		return extraPage(v, m, w)
	})
}

func setExtra(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	all := []extra{}
	for _, line := range v.several(extraList, mostExtras*mostCards, extraNames, func(line map[string]string) bool { return line["address"] != "" }) {
		all = append(all, extra{line["card"], line["address"], line["note"]})
	}
	w, no := v.setWall(m, map[string]any{"spoofing": map[string]any{"extra": all}}, v.typed("seen"))
	if no != nil {
		return v.asksBack(m, ui.Question{Title: "Change the extra addresses of " + m.Name + "?", Back: m.link(m.Name), Do: ui.Button{Word: "Change them"}, Leave: m.link("Leave them as they are")}, no)
	}
	return v.done(m.page(), "The extra addresses of "+m.Name+" are changed.", w.wrong(m))
}

// held are the cards that may have extra addresses: those that are held to some.
func (w wall) held() (out []wallCard) {
	return slices.DeleteFunc(slices.Clone(w.Cards), func(c wallCard) bool { return c.How != "held" && c.How != "wide" })
}

// ofVDC are the walls of a virtual datacenter.
type ofVDC struct {
	Automatic bool
	Guests    []struct {
		VMID                        int
		Type, Name                  string
		AddressState, OutboundState string
		Spoofing                    bool
		Problems                    []string
		MayChange                   bool
	}
}

func showWalls(v *visit) templ.Component {
	v.title = "Walls"
	list, no := ask[data[ofVDC]](v, get("/api/v1/vdcs/", v.vdc.ID, "/walls"))
	if no != nil {
		return v.failed(no)
	}
	return wallsPage(v, list.Data)
}

// broken are the states in which neither of the two protections can be relied on.
var broken = map[string]templ.Component{
	"waiting": ui.State(ui.Busy, "Not all in effect yet"), "paused": ui.State(ui.Care, "Rests since an import"), "changed": ui.State(ui.Wrong, "Changed by hand"),
}

// addressState is how a machine is held to its addresses, and outboundState whether it
// may open connections. Each has a state of its own, because somebody can break one and
// not the other.
func addressState(state string) templ.Component {
	switch state {
	case "held":
		return ui.State(ui.On, "Held to its own addresses")
	case "wide":
		return ui.State(ui.Care, "Held to its network")
	}
	if is, known := broken[state]; known {
		return is
	}
	return ui.State(ui.Off, "May send from every address")
}

func outboundState(state string) templ.Component {
	if state == "blocked" {
		return ui.State(ui.On, "Blocked")
	}
	if is, known := broken[state]; known {
		return is
	}
	return ui.State(ui.Off, "Not blocked")
}

// cardState says whether the list of a card is what the nodes go by, and not only what
// they should.
func (w wall) cardState(c wallCard) templ.Component {
	kind := ui.Wrong
	if w.State == "waiting" || w.State == "paused" {
		kind = ui.Busy
	}
	switch {
	case c.How == "open":
		return ui.State(ui.Off, "Open")
	case c.How == "stopped" && !c.InEffect:
		return ui.State(kind, "Should be stopped")
	case c.How == "stopped":
		return ui.State(ui.Wrong, "Stopped")
	case !c.InEffect:
		return ui.State(kind, "Should be held")
	case c.How == "wide":
		return ui.State(ui.Care, "Wide")
	}
	return ui.State(ui.On, "Held")
}

// whence says where an address of a card comes from.
var whence = map[string]string{
	"given-out": "given to it", "configuration": "from its configuration", "container": "from its configuration", "network": "without what others have",
	"lease": "to ask for an address", "link-local": "made by the card itself", "person": "an extra one", "public-address": "its public address",
	"balancer": "of its load balancer", "until-restart": "until its next start",
}
