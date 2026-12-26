package tenantdns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/modelhost"
	"github.com/fakebizprez/proxcenter-go/backend/outside"
)

// The proof that somebody has a domain is a TXT record that only the holder can
// publish. What makes it hard is that a tenant chooses the name servers, and that
// one of them may be in the hands of somebody else. So:
//
//   - The zone above says which name servers count, and not the domain. We go down
//     from the public suffix, whose name servers our own resolver knows.
//   - From the registered domain on, more than half of the servers of a zone must
//     answer, and all that answer must say the same, also about addresses.
//   - Every server that answers must show the record, and more than half of them
//     must answer.
//   - All questions go over TCP to the servers themselves. An answer over UDP can
//     be forged by who knows when the question goes out.
//   - Only public addresses are asked, and nobody learns which one was not.
//   - No zone on the way down has more than a few servers, or the tenant could have
//     this server call a crowd. That is checked before one of them is looked up.

const (
	// challenge is where the record stands, before the domain.
	challenge = "_proxcenter-challenge."

	mostServers = 8
	mostTime    = 5 * time.Second
	oneQuestion = 1500 * time.Millisecond
)

// Names is how the server asks about domains. A test puts a stand-in there.
type Names struct {
	// LookupNS and LookupHost ask the resolver of the installation, for the name
	// servers of a zone and the addresses of a host.
	LookupNS   func(ctx context.Context, zone string) ([]string, error)
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects to a name server over TCP.
	Dial func(ctx context.Context, at netip.AddrPort) (net.Conn, error)
}

// NamesOf returns the one of a server.
func NamesOf(k *api.Kit) *Names {
	return api.Shared(k, func() *Names {
		return &Names{
			LookupNS: func(ctx context.Context, zone string) (out []string, err error) {
				found, err := net.DefaultResolver.LookupNS(ctx, zone+".")
				for _, ns := range found {
					out = append(out, canon(ns.Host))
				}
				return out, err
			},
			LookupHost: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
			},
			Dial: func(ctx context.Context, at netip.AddrPort) (net.Conn, error) {
				return modelhost.Dialer(nil).DialContext(ctx, "tcp", at.String())
			},
		}
	})
}

var errNoAnswer = errors.New("no answer")

const (
	notFound = "Nobody could be asked for sure which name servers the domain has. Look whether it is registered, and try again later."
	tooMany  = "The domain, or a zone above it, has more than eight name servers. That is more than are asked here."
)

// Why the name servers of a domain are not known.
var (
	errNotFound = errors.New(notFound)
	errTooMany  = errors.New(tooMany)
)

// ask sends one question to an address and returns the answer to it.
func (n *Names) ask(ctx context.Context, at netip.Addr, name string, kind dnsmessage.Type) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, oneQuestion)
	defer cancel()
	asked, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.Uint32())}, Questions: []dnsmessage.Question{{Name: asked, Type: kind, Class: dnsmessage.ClassINET}}}
	raw, err := q.Pack()
	if err != nil {
		return nil, err
	}
	c, err := n.Dial(ctx, netip.AddrPortFrom(at, 53))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if end, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(end)
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	raw = make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, raw); err != nil {
		return nil, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return nil, err
	}
	if m.ID != q.ID || !m.Response || m.Truncated || len(m.Questions) != 1 || m.Questions[0].Type != kind || hostOf(m.Questions[0].Name) != name {
		return nil, errNoAnswer
	}
	return &m, nil
}

// hostOf returns a name out of an answer. Whoever wrote the answer can put any
// byte there, and none of them belongs into a page.
func hostOf(name dnsmessage.Name) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r) {
			return r
		}
		return '?'
	}, strings.TrimSuffix(strings.ToLower(name.String()), "."))
}

// nameServer is a server of a zone and where it is. Without an address it counts
// as one that is silent.
type nameServer struct {
	host string
	at   []netip.Addr
}

// delegation is a zone, and the servers that the zone above names for it.
type delegation struct {
	zone    string
	servers []nameServer
}

func (d delegation) hosts() (out []string) {
	for _, s := range d.servers {
		out = append(out, s.host)
	}
	return out
}

// same is a text that two delegations share only when they say the same.
func (d *delegation) same() string {
	if d == nil {
		return ""
	}
	var out strings.Builder
	out.WriteString(d.zone)
	for _, s := range d.servers {
		out.WriteString(" " + s.host)
		for _, at := range s.at {
			out.WriteString("=" + at.String())
		}
	}
	return out.String()
}

// search is one look at a domain. A server that was silent once is not asked
// again.
type search struct {
	*Names
	ctx    context.Context
	domain string // the registered one

	mu     sync.Mutex
	silent map[string]bool
}

// at asks a name server at the first of its addresses that answers, or returns
// nil.
func (s *search) at(ns nameServer, name string, kind dnsmessage.Type) *dnsmessage.Message {
	const mostAddresses = 2
	s.mu.Lock()
	gone := s.silent[ns.host]
	s.mu.Unlock()
	if gone {
		return nil
	}
	asked := 0
	for _, at := range ns.at {
		if !outside.Public(at) || asked == mostAddresses {
			continue
		}
		asked++
		if m, err := s.ask(s.ctx, at, name, kind); err == nil {
			return m
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent[ns.host] = true
	return nil
}

// locate asks the resolver where the servers are of which no address is known. It
// leaves out those in one domain, or none when that is empty.
func (s *search) locate(servers []nameServer, but string) {
	var wg sync.WaitGroup
	for i, ns := range servers {
		if len(ns.at) > 0 || but != "" && within(ns.host, but) {
			continue
		}
		wg.Go(func() {
			if found, err := s.LookupHost(s.ctx, ns.host); err == nil {
				servers[i].at = ordered(found)
			}
		})
	}
	wg.Wait()
}

// ordered puts IPv4 first, because not every installation has IPv6.
func ordered(all []netip.Addr) []netip.Addr {
	out := []netip.Addr{}
	for _, at := range all {
		if at = at.Unmap(); !slices.Contains(out, at) {
			out = append(out, at)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// start returns the zone that has the public suffix, with its name servers. A
// suffix need not be a zone.
func (s *search) start() (delegation, bool) {
	suffix, _ := suffixOf(s.domain)
	for zone := suffix; zone != ""; _, zone, _ = strings.Cut(zone, ".") {
		hosts, err := s.LookupNS(s.ctx, zone)
		if err != nil || len(hosts) == 0 {
			continue
		}
		d := delegation{zone: zone}
		for _, host := range hosts[:min(len(hosts), mostServers)] {
			d.servers = append(d.servers, nameServer{host: host})
		}
		s.locate(d.servers, "")
		return d, true
	}
	return delegation{}, false
}

// find goes down from the public suffix to the last delegation above or at a
// name. It fails when the domain is not delegated, or when that cannot be known
// for sure.
func (s *search) find(name string) (delegation, error) {
	d, ok := s.start()
	if !ok {
		return d, errNotFound
	}
	below := strings.Split(strings.TrimSuffix(name, "."+d.zone), ".")
	for i := len(below) - 1; i >= 0; i-- {
		next, err := s.cut(d, strings.Join(below[i:], ".")+"."+d.zone, within(d.zone, s.domain))
		if err != nil {
			return d, err
		}
		if next != nil {
			d, below = *next, below[:i]
		}
	}
	if !within(d.zone, s.domain) {
		return d, errNotFound
	}
	return d, nil
}

// cut asks the servers of a zone whether a name right below it is a zone of its
// own. next is nil when it is none. Of the servers of a suffix one answer is
// enough, because a tenant has no say there. Otherwise all are asked.
func (s *search) cut(d delegation, name string, all bool) (next *delegation, err error) {
	type answer struct {
		next  *delegation
		valid bool
	}
	answers := make(chan answer, len(d.servers))
	for _, ns := range d.servers {
		go func() {
			next, valid := referral(s.at(ns, name, dnsmessage.TypeNS), d.zone, name)
			answers <- answer{next, valid}
		}()
	}
	count := 0
	for range d.servers {
		a := <-answers
		switch {
		case !a.valid:
			continue
		case count > 0 && a.next.same() != next.same():
			return nil, errNotFound
		}
		next = a.next
		if count++; !all {
			break
		}
	}
	if count == 0 || all && count*2 <= len(d.servers) {
		return nil, errNotFound
	}
	if next != nil && len(next.servers) > mostServers {
		return nil, errTooMany
	}
	if next != nil {
		// The domain itself is never asked for an address that did not come with the
		// delegation: a server of it could name its own for the others.
		s.locate(next.servers, s.domain)
	}
	return next, nil
}

// referral reads what a server of a zone says about the servers of a name. valid
// is false when it does not answer for the zone. Of too many servers it returns
// one more than there may be.
func referral(m *dnsmessage.Message, zone, name string) (next *delegation, valid bool) {
	if m == nil || m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
		return nil, false
	}
	from := m.Authorities
	if m.Authoritative {
		from = m.Answers // it has the zone below too, or there is none
	}
	next = &delegation{zone: name}
	hosts := nameServersIn(from, name)
	for _, host := range hosts[:min(len(hosts), mostServers+1)] {
		var glue []netip.Addr
		// Only about names of its own zone does it speak for sure.
		if within(host, zone) {
			glue = addressesIn(m.Additionals, host)
		}
		next.servers = append(next.servers, nameServer{host, ordered(glue)})
	}
	if len(next.servers) == 0 {
		return nil, m.Authoritative
	}
	return next, true
}

// nameServersIn returns the hosts of the NS records of a name, in order.
func nameServersIn(records []dnsmessage.Resource, name string) (out []string) {
	for _, r := range records {
		if ns, ok := r.Body.(*dnsmessage.NSResource); ok && hostOf(r.Header.Name) == name {
			out = append(out, hostOf(ns.NS))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func addressesIn(records []dnsmessage.Resource, host string) (out []netip.Addr) {
	for _, r := range records {
		if hostOf(r.Header.Name) != host {
			continue
		}
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA))
		}
	}
	return out
}

// shows reports what a server says about the record: whether it answers for the
// name at all, and whether the value is there. An alias is an answer without the
// value. A customer of a hoster could otherwise prove each domain with a wildcard
// that leads there.
func shows(m *dnsmessage.Message, name, value string) (answers, shown bool) {
	if m == nil || !m.Authoritative || m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
		return false, false
	}
	for _, r := range m.Answers {
		if hostOf(r.Header.Name) != name {
			return true, false
		}
		text, ok := r.Body.(*dnsmessage.TXTResource)
		if !ok {
			return true, false
		}
		shown = shown || strings.Join(text.TXT, "") == value
	}
	return true, shown
}

// asked is what one name server did.
type asked struct {
	Server string `json:"server"`
	Text   string `json:"text"`
}

const (
	saysNothing = "gives no answer that counts"
	hasIt       = "shows the record"
	hasItNot    = "does not show the record"
	leavesOut   = "names other servers for the domain than the zone above it"
)

// verdict is the end of a proof.
type verdict struct {
	ok    bool
	here  bool // the domain points to our name servers already
	text  string
	asked []asked
}

func (n *Names) search(ctx context.Context, name string) (*search, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, mostTime)
	return &search{Names: n, ctx: ctx, domain: registered(name), silent: map[string]bool{}}, cancel
}

// prove looks whether all name servers of a domain show a value. ours are the name
// servers of the provider.
func (n *Names) prove(ctx context.Context, name, value string, ours []string) verdict {
	s, end := n.search(ctx, name)
	defer end()
	d, err := s.find(name)
	if err != nil {
		return verdict{text: err.Error()}
	}
	if slices.ContainsFunc(d.servers, func(ns nameServer) bool { return slices.Contains(ours, ns.host) }) {
		return verdict{here: true, text: "The domain points to the name servers here already, so nobody can publish the record."}
	}

	record := challenge + name
	lists, texts := make([][]string, len(d.servers)), make([]*dnsmessage.Message, len(d.servers))
	var wg sync.WaitGroup
	for i, ns := range d.servers {
		wg.Go(func() {
			if m := s.at(ns, d.zone, dnsmessage.TypeNS); m != nil && m.Authoritative && m.RCode == dnsmessage.RCodeSuccess {
				lists[i] = nameServersIn(m.Answers, d.zone)
			}
			texts[i] = s.at(ns, record, dnsmessage.TypeTXT)
		})
	}
	wg.Wait()

	out := verdict{ok: true}
	count, more := 0, delegation{}
	for i, ns := range d.servers {
		answers, shown := shows(texts[i], record, value)
		listed := lists[i] != nil
		line := asked{ns.host, hasIt}
		// Each of the two answers can say no alone. For a yes it takes both.
		switch {
		case listed && slices.ContainsFunc(d.hosts(), func(host string) bool { return !slices.Contains(lists[i], host) }):
			line.Text, out.ok = leavesOut, false
		case answers && !shown:
			line.Text, out.ok = hasItNot, false
		case answers && listed:
			count++
		default:
			line.Text = saysNothing
		}
		out.asked = append(out.asked, line)
		for _, host := range lists[i] {
			if slices.Contains(d.hosts(), host) || slices.Contains(more.hosts(), host) {
				continue
			}
			if more.servers = append(more.servers, nameServer{host: host}); len(d.servers)+len(more.servers) > mostServers {
				return verdict{text: tooMany}
			}
		}
	}
	// One that only the domain names must not contradict.
	s.locate(more.servers, "")
	texts = make([]*dnsmessage.Message, len(more.servers))
	for i, ns := range more.servers {
		wg.Go(func() { texts[i] = s.at(ns, record, dnsmessage.TypeTXT) })
	}
	wg.Wait()
	for i, ns := range more.servers {
		line := asked{ns.host, hasIt}
		if answers, shown := shows(texts[i], record, value); !answers {
			line.Text = saysNothing
		} else if !shown {
			line.Text, out.ok = hasItNot, false
		}
		out.asked = append(out.asked, line)
	}
	if count*2 <= len(d.servers) {
		out.ok = false
	}
	if !out.ok {
		out.text = "Not all name servers of the domain show the record yet. More than half of them must answer, and all that answer must show it."
	}
	return out
}

// look returns the name servers that answer for a name, as the zone above says,
// and whether all of them are ours. That can also be those of a domain above it:
// ours then answer from the zone of the name.
func (n *Names) look(ctx context.Context, name string, ours []string) (here bool, found []string, err error) {
	s, end := n.search(ctx, name)
	defer end()
	d, err := s.find(name)
	if err != nil {
		return false, nil, err
	}
	found = d.hosts()
	return !slices.ContainsFunc(found, func(host string) bool { return !slices.Contains(ours, host) }), found, nil
}
