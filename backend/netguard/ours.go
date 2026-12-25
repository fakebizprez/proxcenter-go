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
	does         string   // isNew, isChanged or isDeleted
	fields       []string // that were written
	done         int      // when the write was answered
	doubt        bool     // whether that answer was none
	gone         int      // when it stopped to count for looks that begin later
}

// site is what the guard remembers of one cluster.
type site struct {
	mu    sync.Mutex
	now   int
	notes []*note
	looks []int // when the looks began that still go on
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
			n.fields = append(n.fields, strings.Split(v, ",")...)
		default:
			n.fields = append(n.fields, name)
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
	if err == nil && n.does != isChanged {
		// What was written before is not there any more.
		for _, old := range s.notes {
			if old != n && old.done != 0 && old.gone == 0 && old.about(n.kind, n.in, n.id) {
				old.gone = n.done
			}
		}
	}
	s.sweep()
}

// Claim counts fields of an object that waits already as ours, because ProxCenter
// compared them with what the database wants, or is about to write them. drop
// takes that back.
func (g *Guard) Claim(conn proxmox.Connection, kind, id string, fields ...string) (drop func()) {
	s, n := g.at(conn), &note{kind: kind, id: id, does: isChanged, fields: fields}
	s.add(n)
	s.settle(n, nil)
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
			} else {
				rest = append(rest, c)
			}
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
	var known, made, deleted bool
	var fields []string
	for _, n := range s.notes {
		if n.gone != 0 && n.gone < began {
			continue
		}
		if n.about(c.Kind, c.within(), c.ID) {
			known, made, deleted, fields = true, made || n.does == isNew, deleted || n.does == isDeleted, append(fields, n.fields...)
		}
		if c.Kind == Subnet && n.does == isDeleted && n.about(VNet, "", c.within()) {
			deleted = true // it goes with its network
		}
	}
	if c.Kind == node {
		return known
	}
	switch c.State {
	case isNew:
		return made
	case isDeleted:
		return deleted
	}
	return len(c.Fields) > 0 && !slices.ContainsFunc(c.Fields, func(f Field) bool { return !slices.Contains(fields, f.Name) })
}

// known reports whether the database has a new object on this connection. So it
// is still ours after a restart, when all notes are gone.
func (g *Guard) known(ctx context.Context, connection string, c Change) (known bool, err error) {
	if c.State != isNew {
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
	switch c.Kind + " " + c.next["type"] {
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
