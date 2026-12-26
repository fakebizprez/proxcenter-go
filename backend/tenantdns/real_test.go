package tenantdns

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// TestRealFollow has a record follow an address and names that address, on a real server
// when one is installed. The server answers questions about both, and has neither when the
// address is gone.
func TestRealFollow(t *testing.T) {
	real := dnstest.Real(t)
	real.Util("create-zone", net113, "ns1.provider.com")
	s := newStage(t)
	s.server(object{"apiUrl": real.URL, "apiKey": real.Key, "reverseZones": []string{net113}})
	b := s.follows()
	b.at["v1 a"] = "50.0.0.1"
	s.world.Host("www.shop.cust.net", "203.0.113.10")
	r := s.records("v1", s.zone("ann", "v1", "shop.cust.net"))
	direct := &Names{Dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", real.DNS.String())
	}}
	is := func(name string, kind dnsmessage.Type, want string) {
		t.Helper()
		m, err := direct.ask(t.Context(), real.DNS.Addr(), name, kind)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, a := range m.Answers {
			switch body := a.Body.(type) {
			case *dnsmessage.AResource:
				got += netip.AddrFrom4(body.A).String()
			case *dnsmessage.PTRResource:
				got += body.PTR.String()
			}
		}
		if got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}

	if got := r.follow("www", "A", PublicIP, "ten"); got.follows() != "ok public-ip ten 203.0.113.10" {
		t.Fatalf("%d %s", got.Code, got.Body)
	}
	if got := s.names("ann", "v1", "203.0.113.10", "www.shop.cust.net"); got.Code != 200 || got.text("state") != "ok" {
		t.Fatalf("%d %s", got.Code, got.Body)
	}
	r.follow("box", "A", "box", "a")
	is("www.shop.cust.net", dnsmessage.TypeA, "203.0.113.10")
	is("10."+net113, dnsmessage.TypePTR, "www.shop.cust.net.")
	is("box.shop.cust.net", dnsmessage.TypeA, "50.0.0.1")

	b.at["v1 a"] = "50.0.0.2"
	s.moved("box", "a")
	s.moved(PublicIP, "ten", givesBack+`'ten'`)
	s.tends()
	real.Control("purge") // it keeps answers for some seconds
	is("www.shop.cust.net", dnsmessage.TypeA, "")
	is("10."+net113, dnsmessage.TypePTR, "")
	is("box.shop.cust.net", dnsmessage.TypeA, "50.0.0.2")
	if n := one[int](s, `SELECT count(*) FROM dns_links`); n != 1 {
		t.Errorf("%d rows", n)
	}
}
