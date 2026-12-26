package dnstest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// World is the internet of a test: name servers that answer over TCP and
// delegate to each other, and what the resolver of the installation says. The
// servers are on this machine. Their addresses are only names for them.
type World struct {
	t *testing.T

	mu       sync.Mutex
	servers  map[netip.Addr]*NameServer
	hosts    map[string][]netip.Addr
	suffixes map[string][]string
	dialed   []string
}

// NameServer answers for some zones.
type NameServer struct {
	listener net.Listener

	mu     sync.Mutex
	zones  map[string][]entry
	lie    func(*dnsmessage.Message)
	silent bool
}

type entry struct{ name, kind, data string }

// ErrNobody says that no name server has this address.
var ErrNobody = errors.New("connection refused")

// NewWorld returns an internet without servers.
func NewWorld(t *testing.T) *World {
	return &World{t: t, servers: map[netip.Addr]*NameServer{}, hosts: map[string][]netip.Addr{}, suffixes: map[string][]string{}}
}

// Serve puts a zone on the name server at an address, and starts it when it is
// new. Each record is a name, a type and its data.
func (w *World) Serve(address, zone string, records ...string) *NameServer {
	w.t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	at := netip.MustParseAddr(address)
	s := w.servers[at]
	if s == nil {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			w.t.Fatal(err)
		}
		w.t.Cleanup(func() { _ = l.Close() })
		s = &NameServer{listener: l, zones: map[string][]entry{}}
		w.servers[at] = s
		go s.serve()
	}
	s.Zone(zone, records...)
	return s
}

// Zone replaces the records of a zone.
func (s *NameServer) Zone(zone string, records ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := []entry{}
	for _, r := range records {
		f := strings.SplitN(r, " ", 3)
		all = append(all, entry{f[0], f[1], f[2]})
	}
	s.zones[zone] = all
}

// Lie changes the answers of a server before they go out.
func (s *NameServer) Lie(how func(*dnsmessage.Message)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lie = how
}

// Silence has a server close every connection without an answer.
func (s *NameServer) Silence() { s.mu.Lock(); defer s.mu.Unlock(); s.silent = true }

// Host says what the resolver knows about a name.
func (w *World) Host(name string, addresses ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hosts[name] = nil
	for _, a := range addresses {
		w.hosts[name] = append(w.hosts[name], netip.MustParseAddr(a))
	}
}

// Suffix says which name servers a public suffix has.
func (w *World) Suffix(name string, hosts ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.suffixes[name] = hosts
}

// Dialed returns the addresses that somebody tried to reach.
func (w *World) Dialed() []string { w.mu.Lock(); defer w.mu.Unlock(); return slices.Clone(w.dialed) }

// Dial connects to a name server.
func (w *World) Dial(ctx context.Context, at netip.AddrPort) (net.Conn, error) {
	w.mu.Lock()
	w.dialed = append(w.dialed, at.String())
	s := w.servers[at.Addr()]
	w.mu.Unlock()
	if s == nil || at.Port() != 53 {
		return nil, ErrNobody
	}
	return new(net.Dialer).DialContext(ctx, "tcp", s.listener.Addr().String())
}

// LookupHost is the resolver.
func (w *World) LookupHost(_ context.Context, name string) ([]netip.Addr, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if found := w.hosts[name]; len(found) > 0 {
		return found, nil
	}
	return nil, fmt.Errorf("no such host %s", name)
}

// LookupNS is the resolver, for the name servers of a zone.
func (w *World) LookupNS(_ context.Context, zone string) ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if found := w.suffixes[zone]; len(found) > 0 {
		return found, nil
	}
	return nil, fmt.Errorf("no name servers of %s", zone)
}

func (s *NameServer) serve() {
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for s.exchange(c) == nil {
			}
		}()
	}
}

func (s *NameServer) exchange(c net.Conn) error {
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return err
	}
	raw := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, raw); err != nil {
		return err
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return err
	}
	s.mu.Lock()
	silent, lie := s.silent, s.lie
	s.answer(&m)
	s.mu.Unlock()
	if silent {
		return io.EOF
	}
	if lie != nil {
		lie(&m)
	}
	raw, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...))
	return err
}

func inside(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

// answer does what a server does that is asked without recursion.
func (s *NameServer) answer(m *dnsmessage.Message) {
	m.Response = true
	q := m.Questions[0]
	name, kind := strings.ToLower(strings.TrimSuffix(q.Name.String(), ".")), strings.TrimPrefix(q.Type.String(), "Type")
	zone, known := "", false
	for z := range s.zones {
		if inside(name, z) && (!known || len(z) > len(zone)) {
			zone, known = z, true
		}
	}
	if !known {
		m.RCode = dnsmessage.RCodeRefused
		return
	}
	all := s.zones[zone]
	at := func(name, kind string) (out []entry) {
		for _, e := range all {
			if e.name == name && e.kind == kind {
				out = append(out, e)
			}
		}
		return out
	}
	glue := func(to []entry) {
		for _, ns := range to {
			for _, kind := range []string{"A", "AAAA"} {
				for _, e := range at(ns.data, kind) {
					m.Additionals = append(m.Additionals, Resource(e.name, e.kind, e.data))
				}
			}
		}
	}
	// The delegation next to the zone counts.
	labels := strings.Split(strings.TrimSuffix(name, zone), ".")
	for i := len(labels) - 2; i >= 0; i-- {
		cut := strings.Join(labels[i:len(labels)-1], ".") + "." + zone
		if to := at(cut, "NS"); len(to) > 0 {
			for _, e := range to {
				m.Authorities = append(m.Authorities, Resource(e.name, e.kind, e.data))
			}
			glue(to)
			return
		}
	}
	m.Authoritative = true
	there := slices.ContainsFunc(all, func(e entry) bool { return inside(e.name, name) }) || name == zone
	from := name
	if _, parent, ok := strings.Cut(name, "."); !there && ok {
		from = "*." + parent
		there = slices.ContainsFunc(all, func(e entry) bool { return e.name == from })
	}
	found := at(from, "CNAME")
	if len(found) == 0 {
		found = at(from, kind)
	}
	for _, e := range found {
		m.Answers = append(m.Answers, Resource(name, e.kind, e.data))
	}
	if kind == "NS" {
		glue(found)
	}
	if len(found) == 0 {
		m.Authorities = append(m.Authorities, Resource(zone, "SOA", "ns."+zone))
	}
	if !there {
		m.RCode = dnsmessage.RCodeNameError
	}
}

// Resource makes a record, also for a server that lies.
func Resource(name, kind, data string) dnsmessage.Resource {
	h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Class: dnsmessage.ClassINET, TTL: 300}
	target := func() dnsmessage.Name { return dnsmessage.MustNewName(data + ".") }
	switch kind {
	case "A":
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: netip.MustParseAddr(data).As4()}}
	case "AAAA":
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(data).As16()}}
	case "NS":
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.NSResource{NS: target()}}
	case "CNAME":
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.CNAMEResource{CNAME: target()}}
	case "TXT":
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{data}}}
	case "SOA":
		return dnsmessage.Resource{Header: h, Body: &dnsmessage.SOAResource{NS: target(), MBox: target(), Serial: 1}}
	}
	panic("dnstest: no record of the type " + kind)
}
