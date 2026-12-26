package netguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// note says that ProxCenter itself put something aside. Its times are counted
// and not measured, so that they have an order. They are 0 until it is so.
type note struct {
	kind, in, id string
	does         string // isNew, isChanged or isDeleted
	fields       []written
	again        bool // it is made anew, before an apply took its deletion by us
	done         int  // when the write was answered
	doubt        bool // whether that answer was none
	gone         int  // when it stopped to count for looks that begin later
}

// written is a field with the value that we wrote, or nil when it goes away.
type written struct {
	name  string
	value *string
	gone  int // when a later write of ours replaced it
}

// is reports whether a change of a field is what we wrote. Some lists come back in
// another order.
func (w written) is(f Field) bool {
	if w.value == nil || f.To == nil {
		return w.value == nil && f.To == nil
	}
	return sorted(w.name, *w.value) == sorted(w.name, *f.To)
}

// sorted brings a value that is a list into one form.
func sorted(field, v string) string {
	if field != "nodes" && field != "exitnodes" && field != "peers" {
		return v
	}
	parts := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(", ;\t\n", r) })
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), ",")
}

// site is what the guard remembers of one cluster.
type site struct {
	mu    sync.Mutex
	now   int
	notes []*note
	looks []int // when the looks began that still go on

	refused map[string]refusal // firewalls that could not be turned on, by network
}

// at returns the memory of a cluster. Connections with the same address share it.
func (g *Guard) at(conn proxmox.Connection) *site {
	s, _ := g.sites.LoadOrStore(conn.BaseURL, &site{})
	return s.(*site)
}

func (s *site) tick() int { s.now++; return s.now }

// sweep forgets notes that no look can need any more.
func (s *site) sweep() {
	s.notes = slices.DeleteFunc(s.notes, func(n *note) bool {
		return n.gone != 0 && !slices.ContainsFunc(s.looks, func(began int) bool { return began < n.gone })
	})
}

var (
	sdnPath  = regexp.MustCompile(`^/cluster/sdn/(zone|vnet|controller)s(?:/([^/]+))?$`)
	inVNet   = regexp.MustCompile(`^/cluster/sdn/vnets/([^/]+)/subnets/([^/]+)$`)
	firewall = regexp.MustCompile(`^/cluster/sdn/vnets/[^/]+/firewall/`)
	anySDN   = regexp.MustCompile(`^/cluster/sdn(/|$)`)
)

// noteOf reads what a write is about to put aside. It is nil for one that Proxmox
// does at once.
func noteOf(method, path string, form proxmox.Form) (*note, error) {
	n := note{does: map[string]string{"POST": isNew, "PUT": isChanged, "DELETE": isDeleted}[method]}
	if m := sdnPath.FindStringSubmatch(path); m != nil && (m[2] == "") == (method == "POST") {
		n.kind, n.id = m[1], m[2]
	} else if m := inVNet.FindStringSubmatch(path); m != nil && method != "POST" {
		n.kind, n.in, n.id = Subnet, m[1], m[2]
	} else if firewall.MatchString(path) || !anySDN.MatchString(path) {
		return nil, nil
	} else {
		return nil, fmt.Errorf("netguard: nobody can tell what %s %s puts aside", method, path)
	}
	for _, field := range form {
		switch name, v := field[0], field[1]; name {
		case n.kind:
			n.id = v
		case "delete":
			for one := range strings.SplitSeq(v, ",") {
				n.fields = append(n.fields, written{name: one})
			}
		default:
			n.fields = append(n.fields, written{name: name, value: &v})
		}
	}
	var wrong error
	for _, name := range []*string{&n.in, &n.id} {
		if method != "POST" {
			var err error
			*name, err = url.PathUnescape(*name)
			wrong = errors.Join(wrong, err)
		}
	}
	return &n, wrong
}

// Send makes a change for a vDC, an EVPN zone or a stretched network, and
// remembers that it is ours. The guard must have looked before the first one.
func (g *Guard) Send(ctx context.Context, conn proxmox.Connection, method, path string, form proxmox.Form) (json.RawMessage, error) {
	n, err := noteOf(method, path, form)
	if err != nil {
		return nil, err
	}
	s := g.at(conn)
	if n != nil {
		// Before the write, so that no look finds the change without its note.
		s.add(n)
	}
	r := proxmox.Request{Method: method, Path: path}
	if form != nil {
		r.Body = form
	}
	raw, err := g.kit.Proxmox.PVE(ctx, conn, r)
	if n != nil {
		s.settle(n, err)
	}
	return raw, err
}

func (s *site) add(n *note) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n.again = n.does == isNew && slices.ContainsFunc(s.notes, func(old *note) bool {
		return old.does == isDeleted && old.gone == 0 && old.about(n.kind, n.in, n.id)
	})
	s.notes = append(s.notes, n)
}

func (n *note) about(kind, in, id string) bool { return n.kind == kind && n.in == in && n.id == id }

// settle writes down how a write ended.
func (s *site) settle(n *note, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && !proxmox.MaybeDone(err) {
		s.notes = slices.DeleteFunc(s.notes, func(other *note) bool { return other == n })
		return
	}
	n.done, n.doubt = s.tick(), err != nil
	for _, old := range s.notes {
		if err == nil && old != n && old.done != 0 && old.gone == 0 && old.about(n.kind, n.in, n.id) {
			old.replaced(n)
		}
	}
	s.sweep()
}

// replaced forgets what a later write of ours took the place of.
func (n *note) replaced(by *note) {
	if by.does != isChanged {
		n.gone = by.done // the object of before is not there any more
		return
	}
	for i := range n.fields {
		// One without an answer may still come after the later write.
		if w := &n.fields[i]; !n.doubt && w.gone == 0 && slices.ContainsFunc(by.fields, func(o written) bool { return o.name == w.name }) {
			w.gone = by.done
		}
	}
}

// Claim counts values that wait already as ours, because ProxCenter compared them
// with what the database wants, or is about to write over them. They are as
// Proxmox gives them in "pending". drop takes that back.
func (g *Guard) Claim(conn proxmox.Connection, kind, id string, pending map[string]any) (drop func()) {
	s, n := g.at(conn), &note{kind: kind, id: id, does: isChanged}
	for name, v := range pending {
		w := written{name: name}
		if v != isDeleted {
			w.value = value(name, v)
		}
		n.fields = append(n.fields, w)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n.done = s.tick()
	s.notes = append(s.notes, n)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.notes = slices.DeleteFunc(s.notes, func(other *note) bool { return other == n })
	}
}

// Loading counts what waits on a node as ours, while ProxCenter writes an
// interface there and makes the node load it. Nothing may have waited there
// before. After done, what still waits needs a person.
func (g *Guard) Loading(conn proxmox.Connection, name string) (done func()) {
	s, n := g.at(conn), &note{kind: node, id: name, does: isChanged}
	s.add(n)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		n.done = s.tick()
		n.gone = n.done
		s.sweep()
	}
}

// begin and end stand around a look.
func (s *site) begin() (began int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	began = s.tick()
	s.looks = append(s.looks, began)
	return began
}

// end sorts what a look found into ours and the rest. A note goes away when what
// it is about waits no more.
func (s *site) end(began int, all []Change, err error) (ours, rest []Change) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		for _, c := range all {
			if s.mine(c, began) {
				ours = append(ours, c)
				continue
			}
			c.noted = slices.ContainsFunc(s.notes, func(n *note) bool { return n.does == isNew && n.about(c.Kind, c.within(), c.ID) })
			rest = append(rest, c)
		}
		moment := s.tick()
		for _, n := range s.notes {
			if n.done != 0 && n.done < began && n.gone == 0 && !slices.ContainsFunc(all, n.explains) {
				n.gone = moment
			}
		}
	}
	s.looks = slices.DeleteFunc(s.looks, func(at int) bool { return at == began })
	s.sweep()
	return ours, rest
}

// explains reports whether a change may be what the note is about.
func (n *note) explains(c Change) bool {
	return n.about(c.Kind, c.within(), c.ID) && (c.State == isDeleted) == (n.does == isDeleted)
}

// mine reports whether all of a change is ours, for a look that began at a time.
func (s *site) mine(c Change, began int) bool {
	var known, made, again, deleted bool
	var ours []written
	past := func(gone int) bool { return gone != 0 && gone < began }
	for _, n := range s.notes {
		if past(n.gone) {
			continue
		}
		if n.about(c.Kind, c.within(), c.ID) {
			known, made, again, deleted = true, made || n.does == isNew, again || n.again, deleted || n.does == isDeleted
			for _, w := range n.fields {
				if !past(w.gone) {
					ours = append(ours, w)
				}
			}
		}
		if c.Kind == Subnet && n.does == isDeleted && n.about(VNet, "", c.within()) {
			deleted = true // it goes with its network
		}
	}
	switch {
	case c.Kind == node:
		return known
	case c.State == isDeleted:
		return deleted
	case c.State == isNew && !made, len(c.Fields) == 0:
		return false
	}
	for _, f := range c.Fields {
		wrote, same := false, false
		for _, w := range ours {
			if w.name == f.Name {
				wrote, same = true, same || w.is(f)
			}
		}
		switch {
		case same:
		case again && !wrote && f.To == nil: // it went with the object that we deleted
		case f.Name == "mac" && c.next["type"] == "evpn" && !wrote && (c.State == isNew || again): // Proxmox gives one to each new zone
		default:
			return false
		}
	}
	return true
}

// makes are the fields that a new object of ours has, by its kind and type.
var makes = map[string][]string{
	"zone vxlan": {"type", "peers", "mtu"}, "zone vlan": {"type", "bridge"}, "zone evpn": {"type", "controller", "vrf-vxlan", "mtu", "mac"},
	"controller evpn": {"type", "asn", "peers"}, "vnet vnet": {"type", "zone", "tag", "alias"},
}

// known reports whether the database has a new object on this connection. So it
// is still ours after a restart, when all notes are gone. While there is a note,
// that says more.
func (g *Guard) known(ctx context.Context, connection string, c Change) (known bool, err error) {
	what := c.Kind + " " + c.next["type"]
	if c.State != isNew || c.noted || slices.ContainsFunc(c.Fields, func(f Field) bool { return !slices.Contains(makes[what], f.Name) }) {
		return false, nil
	}
	number := func(key string) int {
		if n, ok := loose.Whole(c.next[key]); ok && c.next[key] != "" {
			return n
		}
		return -1
	}
	find := func(sql string, args ...any) error {
		return g.kit.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM `+sql+`)`, append([]any{connection, c.ID}, args...)...).Scan(&known)
	}
	switch what {
	case "zone vxlan":
		err = find(`vdcs WHERE connection_id = $1 AND sdn_zone_name = $2`)
	case "zone vlan":
		err = find(`sdn_vlan_zones WHERE connection_id = $1 AND zone_name = $2 AND bridge = $3`, c.next["bridge"])
	case "zone evpn":
		err = find(`sdn_evpn_zone_members m JOIN sdn_evpn_zones z ON z.id = m.zone_id WHERE m.connection_id = $1 AND z.zone_name = $2 AND z.vrf_vxlan = $3`, number("vrf-vxlan"))
	case "controller evpn":
		err = find(`sdn_evpn_zone_members WHERE connection_id = $1 AND controller = $2 AND controller_created`)
	case "vnet vnet":
		err = find(`vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.connection_id = $1 AND n.pve_name = $2 AND coalesce(n.zone_name, v.sdn_zone_name) = $3 AND n.vxlan_tag = $4`, c.next[Zone], number("tag"))
	}
	return known, err
}
