package tenantdns

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

const value = "proxcenter-verification=0123"

// domain is example.org in a world of its own: three name servers that the zone
// org names, that name each other, and that show the value.
type domain struct {
	*dnstest.World
	above  *dnstest.NameServer
	server [4]*dnstest.NameServer // from 1
	names  *Names
}

func records(zone string, servers []int, more ...string) []string {
	var out []string
	for _, n := range servers {
		out = append(out, fmt.Sprintf("%s NS ns%d.example.org", zone, n), fmt.Sprintf("ns%d.example.org A 51.0.0.%d", n, n))
	}
	return append(out, more...)
}

func newDomain(t *testing.T) *domain {
	d := &domain{World: dnstest.NewWorld(t)}
	d.names = &Names{LookupNS: d.LookupNS, LookupHost: d.LookupHost, Dial: d.Dial}
	d.Suffix("org", "a.nic.org")
	d.Host("a.nic.org", "50.0.0.1")
	d.above = d.Serve("50.0.0.1", "org", records("example.org", []int{1, 2, 3})...)
	for n := 1; n <= 3; n++ {
		d.server[n] = d.Serve(fmt.Sprintf("51.0.0.%d", n), "example.org", records("example.org", []int{1, 2, 3}, challenge+"example.org TXT "+value)...)
	}
	return d
}

// without takes the value from some servers.
func (d *domain) without(servers ...int) {
	for _, n := range servers {
		d.server[n].Zone("example.org", records("example.org", []int{1, 2, 3})...)
	}
}

func (d *domain) silence(servers ...int) {
	for _, n := range servers {
		d.server[n].Silence()
	}
}

func TestProof(t *testing.T) {
	all := []int{1, 2, 3}
	text := challenge + "example.org TXT " + value
	for _, tt := range []struct {
		what   string
		change func(*domain)
		ok     bool
	}{
		{"all three show it", func(*domain) {}, true},
		{"one does not", func(d *domain) { d.without(2) }, false},
		{"nobody does", func(d *domain) { d.without(1, 2, 3) }, false},
		{"one shows another value", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, text+"4")...)
		}, false},
		{"beside another value", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, challenge+"example.org TXT other", text)...)
		}, true},
		{"one is silent", func(d *domain) { d.silence(3) }, true},
		{"two are silent", func(d *domain) { d.silence(2, 3) }, false},
		{"one of two is silent", func(d *domain) {
			d.above.Zone("org", records("example.org", []int{1, 2})...)
			d.silence(2)
		}, false},
		{"one has a private address", func(d *domain) {
			d.above.Zone("org", "example.org NS ns1.example.org", "example.org NS ns2.example.org", "example.org NS ns3.example.org", "ns1.example.org A 51.0.0.1", "ns2.example.org A 51.0.0.2", "ns3.example.org A 10.0.0.3")
		}, true},
		{"two have private addresses", func(d *domain) {
			d.above.Zone("org", "example.org NS ns1.example.org", "example.org NS ns2.example.org", "example.org NS ns3.example.org", "ns1.example.org A 51.0.0.1", "ns2.example.org A 10.0.0.2", "ns3.example.org AAAA fd00::3")
		}, false},
		{"one has a second address", func(d *domain) {
			d.above.Zone("org", records("example.org", all, "ns1.example.org AAAA 2606:4700::9")...)
		}, true},

		{"one is not authoritative", func(d *domain) { d.server[1].Lie(func(m *dnsmessage.Message) { m.Authoritative = false }) }, true},
		{"two are not authoritative", func(d *domain) {
			for _, n := range []int{1, 2} {
				d.server[n].Lie(func(m *dnsmessage.Message) { m.Authoritative = false })
			}
		}, false},
		{"two are not authoritative about the record", func(d *domain) {
			for _, n := range []int{1, 2} {
				d.server[n].Lie(func(m *dnsmessage.Message) {
					if m.Questions[0].Type == dnsmessage.TypeTXT {
						m.Authoritative = false
					}
				})
			}
		}, false},
		{"a no counts, whatever happens to the list of servers", func(d *domain) {
			d.without(1)
			d.server[1].Lie(func(m *dnsmessage.Message) {
				if m.Questions[0].Type == dnsmessage.TypeNS {
					m.RCode, m.Answers = dnsmessage.RCodeServerFailure, nil
				}
			})
		}, false},
		{"a no counts, also from a zone without a list of servers", func(d *domain) {
			d.server[1].Zone("example.org", "www.example.org A 50.0.0.9")
		}, false},
		{"a yes without a list of servers is no yes", func(d *domain) {
			for _, n := range []int{1, 2} {
				d.server[n].Zone("example.org", text)
			}
		}, false},
		{"a list without a delegated server counts, whatever happens to the record", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", []int{1, 2}, text)...)
			d.server[1].Lie(func(m *dnsmessage.Message) {
				if m.Questions[0].Type == dnsmessage.TypeTXT {
					m.RCode, m.Answers = dnsmessage.RCodeServerFailure, nil
				}
			})
		}, false},
		{"one gives no answer about the record", func(d *domain) {
			d.server[1].Lie(func(m *dnsmessage.Message) {
				if m.Questions[0].Type == dnsmessage.TypeTXT {
					m.RCode, m.Answers = dnsmessage.RCodeServerFailure, nil
				}
			})
		}, true},
		{"answers to another question", func(d *domain) {
			for _, n := range all {
				d.server[n].Lie(func(m *dnsmessage.Message) { m.ID++ })
			}
		}, false},
		{"answers about another name", func(d *domain) {
			for _, n := range all {
				d.server[n].Lie(func(m *dnsmessage.Message) { m.Questions[0].Name = dnsmessage.MustNewName("other.org.") })
			}
		}, false},
		{"an alias", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, challenge+"example.org CNAME proof.hoster.net")...)
		}, false},
		{"an alias that brings the value along", func(d *domain) {
			d.server[1].Lie(func(m *dnsmessage.Message) {
				if m.Questions[0].Type == dnsmessage.TypeTXT {
					m.Answers = []dnsmessage.Resource{dnstest.Resource(challenge+"example.org", "CNAME", "proof.hoster.net"), dnstest.Resource("proof.hoster.net", "TXT", value)}
				}
			})
		}, false},
		{"an alias beside the value", func(d *domain) {
			d.server[1].Lie(func(m *dnsmessage.Message) {
				if m.Questions[0].Type == dnsmessage.TypeTXT {
					m.Answers = append(m.Answers, dnstest.Resource(challenge+"example.org", "CNAME", "proof.hoster.net"))
				}
			})
		}, false},
		{"a value for another name", func(d *domain) {
			d.server[1].Lie(func(m *dnsmessage.Message) {
				if m.Questions[0].Type == dnsmessage.TypeTXT {
					m.Answers = []dnsmessage.Resource{dnstest.Resource("example.org", "TXT", value)}
				}
			})
		}, false},
		{"a wildcard that is an alias", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, "*.example.org CNAME proof.hoster.net")...)
		}, false},

		{"the list leaves out a delegated server", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", []int{1, 2}, text)...)
		}, false},
		{"the list names one more, which shows it", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, text, "example.org NS ns.fourth.net")...)
			d.Host("ns.fourth.net", "52.0.0.4")
			d.Serve("52.0.0.4", "example.org", text)
		}, true},
		{"the list names one more, which does not", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, text, "example.org NS ns.fourth.net")...)
			d.Host("ns.fourth.net", "52.0.0.4")
			d.Serve("52.0.0.4", "example.org")
		}, false},
		{"the list names one more, which is silent", func(d *domain) {
			d.server[1].Zone("example.org", records("example.org", all, text, "example.org NS ns.fourth.net")...)
			d.Host("ns.fourth.net", "52.0.0.4")
		}, true},

		{"a liar names only itself", func(d *domain) {
			d.without(1, 2)
			d.server[3].Zone("example.org", records("example.org", []int{3}, text)...)
		}, false},
		{"a liar names only itself, and the others are silent", func(d *domain) {
			d.silence(1, 2)
			d.server[3].Zone("example.org", records("example.org", []int{3}, text)...)
		}, false},
		{"a liar names more of its own while the others are silent", func(d *domain) {
			d.silence(1, 2)
			d.server[3].Zone("example.org", records("example.org", all, text, "example.org NS ns.liar.net", "example.org NS ns.liar.com")...)
			for n, host := range []string{"ns.liar.net", "ns.liar.com"} {
				at := fmt.Sprintf("53.0.0.%d", n+1)
				d.Host(host, at)
				d.Serve(at, "example.org", text)
			}
		}, false},
		{"a liar gives its own address for the others", func(d *domain) {
			d.silence(1, 2)
			d.server[3].Zone("example.org", "example.org NS ns1.example.org", "example.org NS ns2.example.org", "example.org NS ns3.example.org", "ns1.example.org A 51.0.0.3", "ns2.example.org A 51.0.0.3", "ns3.example.org A 51.0.0.3", text)
			d.Host("ns1.example.org", "51.0.0.3") // the resolver asked the liar
			d.Host("ns2.example.org", "51.0.0.3")
		}, false},
		{"an address is missing, and the resolver would ask the domain", func(d *domain) {
			d.above.Zone("org", "example.org NS ns1.example.org", "example.org NS ns2.example.org", "ns1.example.org A 51.0.0.1")
			d.Host("ns2.example.org", "51.0.0.1")
		}, false},

		{"the domain is not registered", func(d *domain) { d.above.Zone("org") }, false},
		{"nobody answers for the suffix", func(d *domain) { d.above.Silence() }, false},
		{"one of the suffix answers", func(d *domain) {
			d.Suffix("org", "b.nic.org", "c.nic.org", "a.nic.org")
			d.Host("c.nic.org", "50.0.0.9")
		}, true},
		{"the resolver knows no suffix", func(d *domain) { d.Suffix("org") }, false},
		{"nine name servers", func(d *domain) {
			var many []string
			for n := range 9 {
				many = append(many, fmt.Sprintf("example.org NS ns%d.example.org", n+1), fmt.Sprintf("ns%d.example.org A 51.0.0.%d", n+1, n%3+1))
			}
			d.above.Zone("org", many...)
			for _, n := range all {
				d.server[n].Zone("example.org", append(many, text)...)
			}
		}, false},
		{"the servers of the suffix have the domain too", func(d *domain) {
			d.Serve("50.0.0.1", "example.org", records("example.org", all, text)...)
		}, true},
	} {
		t.Run(tt.what, func(t *testing.T) {
			d := newDomain(t)
			tt.change(d)
			got := d.names.prove(t.Context(), "example.org", value, nil)
			if got.ok != tt.ok || got.here {
				t.Errorf("%+v", got)
			}
			for _, at := range d.Dialed() {
				if ip := netip.MustParseAddrPort(at).Addr(); ip.IsPrivate() {
					t.Errorf("%s was dialed", at)
				}
			}
			if !got.ok && got.text == "" || got.ok && len(got.asked) == 0 {
				t.Errorf("nobody learns why: %+v", got)
			}
		})
	}
}

// A name below a domain is proven where it is served.
func TestProofBelow(t *testing.T) {
	const name = "eu.example.org"
	text := challenge + name + " TXT " + value
	all := []int{1, 2, 3}
	for _, tt := range []struct {
		what   string
		change func(*domain)
		ok     bool
	}{
		{"in the zone of the domain", func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, text)...)
			}
		}, true},
		{"the proof of the domain itself is another one", func(*domain) {}, false},
		{"in a zone of its own", func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, name+" NS ns.eu.example.org", "ns.eu.example.org A 52.0.0.1")...)
			}
			d.Serve("52.0.0.1", name, name+" NS ns.eu.example.org", text)
		}, true},
		{"a liar delegates it to itself", func(d *domain) {
			d.server[3].Zone("example.org", records("example.org", all, name+" NS ns.liar.net")...)
			d.Host("ns.liar.net", "53.0.0.1")
			d.Serve("53.0.0.1", name, name+" NS ns.liar.net", text)
		}, false},
		{"a liar delegates it to itself, and one other is silent", func(d *domain) {
			d.silence(2)
			d.server[3].Zone("example.org", records("example.org", all, name+" NS ns.liar.net")...)
			d.Host("ns.liar.net", "53.0.0.1")
			d.Serve("53.0.0.1", name, name+" NS ns.liar.net", text)
		}, false},
		{"a liar delegates it to itself, and the others are silent", func(d *domain) {
			d.silence(1, 2)
			d.server[3].Zone("example.org", records("example.org", all, name+" NS ns.liar.net")...)
			d.Host("ns.liar.net", "53.0.0.1")
			d.Serve("53.0.0.1", name, name+" NS ns.liar.net", text)
		}, false},
		{"a liar gives another address for the server of the name", func(d *domain) {
			for _, n := range all {
				at := "52.0.0.1"
				if n == 3 {
					at = "53.0.0.1"
				}
				d.server[n].Zone("example.org", records("example.org", all, name+" NS ns.eu.example.org", "ns.eu.example.org A "+at)...)
			}
			d.Serve("53.0.0.1", name, name+" NS ns.eu.example.org", text)
		}, false},
		{"one that is silent about the delegation", func(d *domain) {
			d.silence(1)
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, name+" NS ns.eu.example.org", "ns.eu.example.org A 52.0.0.1")...)
			}
			d.Serve("52.0.0.1", name, name+" NS ns.eu.example.org", text)
		}, true},
	} {
		t.Run(tt.what, func(t *testing.T) {
			d := newDomain(t)
			tt.change(d)
			for range 10 { // whoever answers first
				if got := d.names.prove(t.Context(), name, value, nil); got.ok != tt.ok {
					t.Fatalf("%+v", got)
				}
			}
		})
	}
}

// A tenant chooses the name servers of each zone on the way down, so none of them
// has the server call a crowd.
func TestTooManyNameServers(t *testing.T) {
	const zone, name = "b.example.org", "a.b.example.org"
	crowd := func(of string, n int) (out []string) {
		for i := range n {
			host := fmt.Sprintf("n%d.%s", i, of)
			out = append(out, of+" NS "+host, fmt.Sprintf("%s A 53.0.%d.%d", host, i/250, i%250+1))
		}
		return out
	}
	elsewhere := func(of string, n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("%s NS n%d.crowd.net", of, i))
		}
		return out
	}
	all := []int{1, 2, 3}
	for _, tt := range []struct {
		what   string
		name   string
		change func(*domain)
		many   bool
	}{
		{"a zone in between", name, func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, crowd(zone, 400)...)...)
			}
		}, true},
		{"a zone in between, with servers elsewhere", name, func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, elsewhere(zone, 400)...)...)
			}
		}, true},
		{"the domain itself", "example.org", func(d *domain) { d.above.Zone("org", crowd("example.org", 400)...) }, true},
		{"one more than eight", name, func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, crowd(zone, 9)...)...)
			}
		}, true},
		{"one server names many, and the others few", name, func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, crowd(zone, n*n*n)...)...)
			}
		}, false},
		{"only the domain names many", "example.org", func(d *domain) {
			for _, n := range all {
				d.server[n].Zone("example.org", records("example.org", all, append(crowd("example.org", 400), challenge+"example.org TXT "+value)...)...)
			}
		}, true},
	} {
		t.Run(tt.what, func(t *testing.T) {
			d := newDomain(t)
			tt.change(d)
			var lookups atomic.Int32
			lookup := d.names.LookupHost
			d.names.LookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
				lookups.Add(1)
				return lookup(ctx, host)
			}
			quiet := func(what string) {
				t.Helper()
				for _, at := range d.Dialed() {
					if strings.HasPrefix(at, "53.") {
						t.Errorf("%s: one of the crowd was dialed", what)
						break
					}
				}
				if n := lookups.Load(); n > 10 {
					t.Errorf("%s: %d names were looked up", what, n)
				}
			}
			got := d.names.prove(t.Context(), tt.name, value, nil)
			if quiet("prove"); got.ok || (got.text == tooMany) != tt.many {
				t.Errorf("%+v", got)
			}
			if tt.what == "only the domain names many" {
				return // look does not ask the domain itself
			}
			if _, found, err := d.names.look(t.Context(), tt.name, nil); err == nil || (err.Error() == tooMany) != tt.many {
				t.Errorf("look: %q, %v", found, err)
			}
			quiet("look")
		})
	}
	t.Run("eight are fine", func(t *testing.T) {
		d := newDomain(t)
		for _, n := range all {
			d.server[n].Zone("example.org", records("example.org", all, crowd(zone, 8)...)...)
		}
		if _, found, err := d.names.look(t.Context(), zone, nil); err != nil || len(found) != 8 {
			t.Errorf("%q, %v", found, err)
		}
	})
}

// Not every public suffix is a zone.
func TestSuffixWithoutAZone(t *testing.T) {
	d := newDomain(t)
	d.Suffix("uk", "a.nic.uk")
	d.Host("a.nic.uk", "50.0.0.2")
	d.Serve("50.0.0.2", "uk", "example.co.uk NS ns1.example.org")
	d.Host("ns1.example.org", "51.0.0.1")
	d.server[1].Zone("example.co.uk", "example.co.uk NS ns1.example.org", challenge+"example.co.uk TXT "+value)
	if got := d.names.prove(t.Context(), "example.co.uk", value, nil); !got.ok {
		t.Errorf("%+v", got)
	}
	d.Serve("50.0.0.2", "uk", "co.uk NS b.nic.uk", "b.nic.uk A 50.0.0.3")
	d.Serve("50.0.0.3", "co.uk", "example.co.uk NS ns1.example.org")
	if got := d.names.prove(t.Context(), "example.co.uk", value, nil); !got.ok {
		t.Errorf("a zone between: %+v", got)
	}
}

func TestPointsHere(t *testing.T) {
	d := newDomain(t)
	for _, tt := range []struct {
		ours      []string
		here, all bool
	}{
		{[]string{"ns1.example.org", "ns2.example.org", "ns3.example.org", "ns4.example.org"}, true, true},
		{[]string{"ns2.example.org"}, true, false},
		{[]string{"ns2.other.org"}, false, false},
	} {
		if got := d.names.prove(t.Context(), "example.org", value, tt.ours); got.here != tt.here || got.ok == tt.here {
			t.Errorf("%v: %+v", tt.ours, got)
		}
		here, found, err := d.names.look(t.Context(), "example.org", tt.ours)
		if err != nil || here != tt.all || !slices.Equal(found, []string{"ns1.example.org", "ns2.example.org", "ns3.example.org"}) {
			t.Errorf("%v: %v %v %v", tt.ours, here, found, err)
		}
	}
	if _, _, err := d.names.look(t.Context(), "none.org", nil); err == nil {
		t.Error("a domain that is not registered points somewhere")
	}
}

// A tenant could otherwise find out which names there are in the network of the
// provider.
func TestProofTellsNothing(t *testing.T) {
	said := map[string]string{}
	for what, hosts := range map[string][]string{"private": {"10.0.0.7"}, "this machine": {"127.0.0.1"}, "unknown": nil, "silent": {"54.0.0.1"}} {
		d := newDomain(t)
		d.Host("db.intern.provider.com", hosts...)
		d.above.Zone("org", "example.org NS db.intern.provider.com")
		if what == "silent" {
			d.Serve("54.0.0.1", "example.org").Silence()
		}
		got := d.names.prove(t.Context(), "example.org", value, nil)
		if got.ok || len(got.asked) != 1 {
			t.Fatalf("%s: %+v", what, got)
		}
		said[what] = fmt.Sprintf("%+v", got)
		if dialed := strings.Join(d.Dialed(), " "); strings.Contains(dialed, "10.0.0.7") || strings.Contains(dialed, "127.0.0.1") {
			t.Errorf("%s: dialed %s", what, dialed)
		}
	}
	for what, text := range said {
		if text != said["silent"] {
			t.Errorf("%s: %s\nsilent: %s", what, text, said["silent"])
		}
	}
}

// A name server that never answers does not take longer than a person waits.
func TestProofEnds(t *testing.T) {
	d := newDomain(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := d.names.prove(ctx, "example.org", value, nil); got.ok || got.text == "" {
		t.Errorf("%+v", got)
	}
}
