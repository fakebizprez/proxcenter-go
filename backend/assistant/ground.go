package assistant

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// permitted is what the model may propose in this conversation. The two texts
// are in lower case.
type permitted struct {
	kinds []string
	most  int // actions of one conversation
	bind  binding
	seen  string // what the user and the assistant wrote
	typed string // what the user wrote
}

// inWords reports whether a text has a term as a word of its own: 10 is not in
// "104", and db-01 is not in "db-01-old".
func inWords(text, term string) bool {
	term = lower(term)
	if term == "" {
		return false
	}
	joins := func(r rune) bool {
		return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || r == '-')
	}
	for from := 0; ; {
		i := strings.Index(text[from:], term)
		if i < 0 {
			return false
		}
		at := from + i
		before, _ := utf8.DecodeLastRuneInString(text[:at])
		after, _ := utf8.DecodeRuneInString(text[at+len(term):])
		if !joins(before) && !joins(after) {
			return true
		}
		_, size := utf8.DecodeRuneInString(text[at:])
		from = at + size
	}
}

// grounds refuses a target nobody named. What a tool found does not count: who
// may write a note or a name in Proxmox could else have the model propose
// something about any guest. A bare number counts only when the user wrote it,
// and so does the name for an action that interrupts something. byHost lets
// the node of a guest name it too: "move everything off pve1".
func (p *permitted) grounds(t target, typedOnly, byHost bool) error {
	text := p.seen
	if typedOnly {
		text = p.typed
	}
	if inWords(text, t.Name) || t.VMID != nil && (inWords(p.typed, fmt.Sprint(*t.VMID)) || byHost && inWords(text, t.Node)) {
		return nil
	}
	return outOfScope("The user named neither this guest nor the host it runs on: ask them which guest or host to act on, do not explain how to do it by hand.")
}

// groundsCluster refuses a cluster nobody named: it decides which of two guests
// with the same name is meant.
func (q *question) groundsCluster(ref string) error {
	if ref == "" {
		return nil
	}
	c, err := q.seen.findCluster(ref)
	if err != nil {
		return err
	}
	if inWords(q.can.seen, c.name) || inWords(q.can.seen, c.id) {
		return nil
	}
	return outOfScope("Name the cluster you want me to act on.")
}

func (g guest) target() target {
	n := int(numberOr(g.vmid, 0))
	return target{Conn: g.conn, Cluster: g.cluster, Node: g.node, VMID: &n, GuestKind: g.kind, Name: g.name}
}

func (h host) target() target {
	return target{Conn: h.conn, Cluster: h.cluster, Node: h.name, Name: h.name}
}

// guest finds the guest of a target by its number.
func (s snapshot) guest(t target) *guest {
	if t.VMID == nil {
		return nil
	}
	for i, g := range s.guests {
		if g.conn == t.Conn && g.vmid == fmt.Sprint(*t.VMID) {
			return &s.guests[i]
		}
	}
	return nil
}

// pick finds the one guest among some of the same name that the user's own
// words point at: by where it should go, since it moves only within its
// cluster, or by where it is.
func (q *question) pick(same []guest, to string) *guest {
	if to != "" && inWords(q.can.typed, to) {
		if same = q.seen.movable(same, to); len(same) == 1 {
			return &same[0]
		}
	}
	there := keep(same, func(g guest) bool { return inWords(q.can.typed, g.node) })
	if len(there) == 1 {
		return &there[0]
	}
	return nil
}

// findTarget finds what the model named.
func (q *question) findTarget(kind string, a args, to string) (target, error) {
	in := a.text("cluster")
	if kind == hostKind {
		if a.text("host") == "" {
			return target{}, outOfScope("Name the host to act on.")
		}
		_, h, err := q.seen.findHost(a.text("host"), in)
		return h.target(), err
	}
	seen := q.seen
	if in != "" {
		c, err := seen.findCluster(in)
		if err != nil {
			return target{}, err
		}
		seen.guests = keep(seen.guests, func(g guest) bool { return g.conn == c.id })
	}
	g, err := seen.findGuest(a.text("guest"))
	var no *refusal
	if errors.As(err, &no) && len(no.choices) > 0 {
		if one := q.pick(seen.named(a.text("guest")), to); one != nil {
			return one.target(), nil
		}
	}
	if err != nil {
		return target{}, err
	}
	return g.target(), nil
}

// oneOnly refuses one of several targets with the same name unless the user told
// which. The choice of the model never counts.
func (q *question) oneOnly(t target, to string) error {
	const which = "The user picks one from the list shown under your answer: ask which one, do not pick one yourself."
	cluster := inWords(q.can.typed, t.Cluster) || inWords(q.can.typed, t.Conn)
	if t.VMID == nil {
		same := keep(q.seen.hosts, func(h host) bool { return is(h.name, lower(t.Name)) })
		if len(same) < 2 || cluster {
			return nil
		}
		return ambiguous(fmt.Sprintf(`Several clusters have a host named "%s": %s. %s`, t.Name, names(same, func(h host) string { return h.cluster }, ""), which), list(same, hostChoice))
	}
	same := q.seen.named(t.Name)
	if len(same) < 2 {
		return nil
	}
	id := fmt.Sprint(*t.VMID)
	if inWords(q.can.typed, id) && (cluster || len(keep(same, func(g guest) bool { return g.vmid == id })) < 2) {
		return nil
	}
	if one := q.pick(same, to); one != nil && one.conn == t.Conn && one.vmid == id {
		return nil
	}
	return ambiguous(fmt.Sprintf(`Several guests are named "%s": %s. %s`, t.Name,
		names(same, func(g guest) string { return fmt.Sprintf("%s (%s on %s, %s)", g.name, g.vmid, g.node, g.cluster) }, ""), which), list(same, guestChoice))
}
