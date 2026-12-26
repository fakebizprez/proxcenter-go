package portal

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

var cardPages = []page{
	onMachine(page{at: "cards/new", show: askNewCard, send: addCard, asks: changesConfig}),
	onMachine(page{at: "cards/{card}", show: askCard, send: moveCard, asks: changesConfig}),
	onMachine(page{at: "cards/{card}/off", send: plug(false), asks: changesConfig}),
	onMachine(page{at: "cards/{card}/on", send: plug(true), asks: changesConfig}),
	onMachine(page{at: "cards/{card}/delete", show: askCardGone, send: cardGone, asks: changesConfig}),
}

var cardKey = regexp.MustCompile(`^net[0-9]+$`)

const mostCards = 32

// card connects a machine to a network.
type card struct {
	Key, Network, Address string
	Unplugged             bool
	line                  string
}

func (m machine) cards() []card { return m.cardsIn(m.config) }

// cardsIn are the cards of a part of the configuration.
func (m machine) cardsIn(c config) (out []card) {
	for _, key := range c.keys(cardKey) {
		o := c.options(key)
		address := o["ip"]
		if given := m.config.options("ipconfig" + strings.TrimPrefix(key, "net"))["ip"]; given != "" {
			address = given
		}
		if address, _, _ = strings.Cut(address, "/"); address == "dhcp" || address == "manual" {
			address = ""
		}
		out = append(out, card{Key: key, Network: o["bridge"], Address: address, Unplugged: o["link_down"] == "1", line: c.text(key)})
	}
	return out
}

// with returns the line of a card with an option set, or without it when the value
// is empty. The rest stays, above all its hardware address.
func (c card) with(name, value string) string {
	var out []string
	done := false
	for part := range strings.SplitSeq(c.line, ",") {
		if !strings.HasPrefix(part, name+"=") {
			out = append(out, part)
		} else if value != "" && !done {
			out, done = append(out, name+"="+value), true
		}
	}
	if value != "" && !done {
		out = append(out, name+"="+value)
	}
	return strings.Join(out, ",")
}

// networks are those a card can be in.
func (d vdc) networks() (out []ui.Option) {
	for _, n := range d.Networks {
		word := n.Name
		if n.Subnet != nil {
			word += " (" + n.Subnet.CIDR + ")"
		}
		out = append(out, ui.Option{Value: n.Key, Word: word})
	}
	for _, s := range d.Shared {
		word := s.Label
		if word == "" {
			word = s.Bridge
		}
		out = append(out, ui.Option{Value: s.Bridge, Word: word})
	}
	return out
}

// network is what a network is called, or its key when nobody here knows it.
func (d vdc) network(key string) string {
	for _, n := range d.Networks {
		if n.Key == key {
			return n.Name
		}
	}
	for _, s := range d.Shared {
		if s.Bridge == key && s.Label != "" {
			return s.Label
		}
	}
	return key
}

func (v *visit) card(m machine) (card, *problem) {
	all := m.cards()
	i := slices.IndexFunc(all, func(c card) bool { return c.Key == v.param("card") })
	if i < 0 {
		return card{}, &problem{status: http.StatusNotFound, kind: asPage, say: "There is no such card.", link: m.link(m.Name)}
	}
	return all[i], nil
}

func (v *visit) onCard(title string, show func(machine, card) templ.Component) templ.Component {
	return v.reaches(title, func(m machine) templ.Component {
		c, no := v.card(m)
		if no != nil {
			return v.failed(no)
		}
		return show(m, c)
	})
}

func (v *visit) theCard() (m machine, c card, no *problem) {
	if m, no = v.machine(); no == nil {
		c, no = v.card(m)
	}
	return m, c, no
}

func askNewCard(v *visit) templ.Component {
	return v.reaches("Add a card", func(m machine) templ.Component { return newCardPage(v, m) })
}

func addCard(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	key, network := m.config.free("net", mostCards), v.typed("network")
	switch {
	case key == "":
		return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This machine has no place for another card.", sure: true})
	case network == "" || strings.ContainsAny(network, ",="):
		return v.again(wrongField("network", "Choose one of the list."))
	}
	line := "virtio,bridge=" + network
	if m.container() {
		line = "name=eth" + strings.TrimPrefix(key, "net") + ",bridge=" + network + ",ip=dhcp"
	}
	return v.change(m, map[string]any{key: line}, saying{done: "The card " + key + " is added.", more: "The system of the machine has to ask for an address on it, or be given one.",
		going: "The card " + key + " is being added.", later: "The card " + key + " is added" + m.next()})
}

func askCard(v *visit) templ.Component {
	return v.onCard("Move a card", func(m machine, c card) templ.Component { return cardPage(v, m, c) })
}

func moveCard(v *visit) templ.Component {
	m, c, no := v.theCard()
	if no != nil {
		return v.failed(no)
	}
	network := v.typed("network")
	switch {
	case network == c.Network:
		return v.again(wrongField("network", "It is in this network already."))
	case network == "" || strings.ContainsAny(network, ",="):
		return v.again(wrongField("network", "Choose one of the list."))
	}
	name, there := "The card "+c.Key, v.vdc.network(network)
	return v.change(m, map[string]any{c.Key: c.with("bridge", network)}, saying{done: name + " is in " + there + " now.", more: "The machine may need another address there.",
		going: name + " is being moved to " + there + ".", later: name + " comes into " + there + m.next(), until: "Until then it stays in " + v.vdc.network(c.Network) + "."})
}

// plug puts the cable of a card in or out.
func plug(in bool) func(*visit) templ.Component {
	return func(v *visit) templ.Component {
		m, c, no := v.theCard()
		if no != nil {
			return v.failed(no)
		}
		down, state, until := "1", "unplugged", "Until then it stays connected."
		if in {
			down, state, until = "", "plugged in", "Until then it stays unplugged."
		}
		name := "The card " + c.Key
		return v.change(m, map[string]any{c.Key: c.with("link_down", down)}, saying{done: name + " is " + state + ".", going: name + " is being " + state + ".", later: name + " is " + state + m.next(), until: until})
	}
}

func askCardGone(v *visit) templ.Component {
	return v.onCard("Remove a card", func(m machine, c card) templ.Component { return cardGonePage(v, m, c) })
}

func cardGone(v *visit) templ.Component {
	m, c, no := v.theCard()
	if no != nil {
		return v.failed(no)
	}
	name := "The card " + c.Key
	return v.change(m, map[string]any{"delete": c.Key}, saying{done: name + " is removed.", going: name + " is being removed.",
		later: name + " is removed" + m.next(), until: "Until then " + m.Name + " stays connected with it."})
}
