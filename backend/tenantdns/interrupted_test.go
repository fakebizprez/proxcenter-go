package tenantdns

import (
	"slices"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// stops has the server stop after its next write, before it can store that it wrote.
const (
	stops = `CREATE FUNCTION stops() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'the server stopped'; END $$`
	stop  = `CREATE TRIGGER stop BEFORE UPDATE OF done ON dns_links FOR EACH ROW WHEN (NEW.done > OLD.done) EXECUTE FUNCTION stops()`
	goOn  = `DROP TRIGGER stop ON dns_links`
)

// What ProxCenter wrote is ours, also when nobody heard that it was written before the
// address went back. Otherwise the record would lead to whoever has the address next.
func TestAddressGoesWhileUnsure(t *testing.T) {
	s := newStage(t)
	s.server(object{"reverseZones": []string{net113}})
	b := s.follows()
	s.dns.Put(net113, "")
	r := s.records("v1", s.zone("ann", "v1", "shop.cust.net"))
	s.exec(stops)
	is := func(t *testing.T, zone, name, kind string, want ...string) {
		t.Helper()
		if got := s.dns.Contents(zone, name+"."+zone, kind); !slices.Equal(got, want) {
			t.Errorf("%s %s is %q, want %q", name, kind, got, want)
		}
	}
	// arrives writes what a request had that was on its way for long.
	arrives := func(zone, name, kind, content string) {
		s.dns.Alter(zone, func(z *dnstest.Zone) {
			z.Sets = slices.DeleteFunc(z.Sets, func(x dnstest.Set) bool { return x.Name == name+"."+zone+"." && x.Type == kind })
			z.Sets = append(z.Sets, dnstest.Set{Name: name + "." + zone + ".", Type: kind, TTL: 3600, Records: []dnstest.Record{{Content: content}}})
		})
	}
	left := func(t *testing.T, name string) {
		t.Helper()
		if n := one[int](s, `SELECT count(*) FROM dns_links WHERE name = $1`, name); n != 0 {
			t.Errorf("%d rows are left", n)
		}
	}
	const shop = "shop.cust.net"

	for i, how := range []string{"the request arrives late", "the server stops after the write"} {
		last := []string{"14", "15"}[i]
		address, id := "203.0.113."+last, "ip"+last
		s.holds(id, address, "v1", "acme")
		s.world.Host("mail.shop.org", address)
		begin, over := s.dns.LoseRequest, func(zone, name, kind, content string) { arrives(zone, name, kind, content) }
		if i == 1 {
			begin, over = func() { s.exec(stop) }, func(string, string, string, string) { s.exec(goOn) }
		}
		t.Run("a record: "+how, func(t *testing.T) {
			begin()
			if got := r.follow("www", "A", PublicIP, id); got.Code < 500 {
				t.Errorf("%d %s", got.Code, got.Body)
			}
			over(shop, "www", "A", address)
			is(t, shop, "www", "A", address)
			s.moved(PublicIP, id, givesBack+`'`+id+`'`)
			clear(workshopOf(s.Kit).unsure)
			s.tends()
			is(t, shop, "www", "A")
			left(t, "www."+shop)
			s.exec(`UPDATE public_ips SET given_back_at = NULL, rest_until = NULL WHERE id = '` + id + `'`)
		})
		t.Run("a reverse name: "+how, func(t *testing.T) {
			begin()
			if got := s.names("ann", "v1", address, "mail.shop.org"); got.Code < 500 {
				t.Errorf("%d %s", got.Code, got.Body)
			}
			over(net113, last, "PTR", "mail.shop.org.")
			is(t, net113, last, "PTR", "mail.shop.org.")
			s.moved(PublicIP, id, givesBack+`'`+id+`'`)
			clear(workshopOf(s.Kit).unsure)
			s.tends()
			is(t, net113, last, "PTR")
			left(t, last+"."+net113)
		})
		t.Run("the job: "+how, func(t *testing.T) {
			b.at["v1 a"] = "50.0.0.1"
			r.follow("box", "A", "box", "a")
			b.at["v1 a"] = "50.0.0.2"
			s.moved("box", "a")
			begin()
			s.tends()
			over(shop, "box", "A", "50.0.0.2")
			is(t, shop, "box", "A", "50.0.0.2")
			delete(b.at, "v1 a")
			s.moved("box", "a")
			clear(workshopOf(s.Kit).unsure)
			s.tends()
			is(t, shop, "box", "A")
			left(t, "box."+shop)
		})
	}

	t.Run("somebody else wrote meanwhile", func(t *testing.T) {
		b.at["v1 b"] = "50.0.1.1"
		s.dns.LoseRequest()
		r.follow("hand", "A", "box", "b")
		arrives(shop, "hand", "A", "50.0.7.7")
		delete(b.at, "v1 b")
		s.moved("box", "b")
		clear(workshopOf(s.Kit).unsure)
		s.tends()
		is(t, shop, "hand", "A", "50.0.7.7")
		if got := r.get("hand", "A"); got.follows() != "changed box b" {
			t.Errorf("%s", got.Body)
		}
	})
}

// A name that is refused leaves the one of the holder before due to go.
func TestRefusedNameOfNextHolder(t *testing.T) {
	s := newStage(t)
	s.server(object{"reverseZones": []string{net113}})
	s.follows()
	s.dns.Put(net113, "")
	s.world.Host("mail.shop.org", "203.0.113.10")
	s.world.Host("new.shop.org", "203.0.113.10")
	if got := s.names("ann", "v1", "203.0.113.10", "mail.shop.org"); got.Code != 200 {
		t.Fatalf("%d %s", got.Code, got.Body)
	}
	s.moved(PublicIP, "ten", givesBack+`'ten'`, `UPDATE public_ips SET busy = false WHERE id = 'ten'`)
	s.holds("again", "203.0.113.10", "v2", "beta")
	s.dns.Refuse(401, `no`)
	if got := s.names("bob", "v2", "203.0.113.10", "new.shop.org"); got.Code != 502 || code(got) != "DNS_NO_ANSWER" {
		t.Errorf("%d %s", got.Code, got.Body)
	}
	if got := s.dns.Contents(net113, "10."+net113, "PTR"); !slices.Equal(got, []string{"mail.shop.org."}) {
		t.Errorf("the name is %q", got)
	}
	s.tends()
	if got, n := s.dns.Contents(net113, "10."+net113, "PTR"), one[int](s, `SELECT count(*) FROM dns_links`); got != nil || n != 0 {
		t.Errorf("the name of the holder before is %q, with %d rows", got, n)
	}
}

// After an import an address can be missing without anybody having said so. A person
// decides about a record. The name of an address goes, because nobody else could decide.
func TestAddressMissingAfterImport(t *testing.T) {
	s := newStage(t)
	s.server(object{"reverseZones": []string{net113}})
	s.follows()
	s.dns.Put(net113, "")
	s.world.Host("mail.shop.org", "203.0.113.10")
	r := s.records("v1", s.zone("ann", "v1", "shop.cust.net"))
	r.follow("www", "A", PublicIP, "ten")
	s.names("ann", "v1", "203.0.113.10", "mail.shop.org")
	s.exec(`UPDATE dns_servers SET paused = true`, `DELETE FROM public_ips WHERE id = 'ten'`)
	s.holds("again", "203.0.113.10", "v2", "beta")
	name := func() []string { return s.dns.Contents(net113, "10."+net113, "PTR") }
	if s.tends(); !slices.Equal(name(), []string{"mail.shop.org."}) {
		t.Errorf("while the server is paused the name became %q", name())
	}
	s.exec(`UPDATE dns_servers SET paused = false`)
	s.tends()
	if name() != nil {
		t.Errorf("the name of the holder before is %q", name())
	}
	if got := r.get("www", "A"); got.follows() != "gone public-ip ten" || !slices.Equal(texts(got.body["records"]), []string{"203.0.113.10"}) || got.text("warning") == "" {
		t.Errorf("%s", got.Body)
	}
	if got := r.letGo("www", "A"); got.Code != 200 || got.body["writable"] != true {
		t.Errorf("%d %s", got.Code, got.Body)
	}
	if n := one[int](s, `SELECT count(*) FROM dns_links`); n != 0 {
		t.Errorf("%d rows are left", n)
	}
}

// The provider pauses a server while the job writes to it.
func TestPausedDuringARound(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	b := s.follows()
	r := s.records("v1", s.zone("ann", "v1", "shop.cust.net"))
	b.at["v1 x"] = "50.0.0.1"
	r.follow("a", "A", "box", "x")
	r.follow("b", "A", "box", "x")
	b.at["v1 x"] = "50.0.0.2"
	s.moved("box", "x")
	set := func(paused bool) {
		body := s.settings()
		body["paused"] = paused
		s.want(200, "root", "PUT", "/admin/dns-servers/"+server, body)
	}
	is := func(when, first, second string) {
		t.Helper()
		if a, b := s.dns.Contents("shop.cust.net", "a.shop.cust.net", "A"), s.dns.Contents("shop.cust.net", "b.shop.cust.net", "A"); !slices.Equal(a, []string{first}) || !slices.Equal(b, []string{second}) {
			t.Errorf("%s: %q and %q", when, a, b)
		}
	}
	b.after = func() { set(true) }
	s.tends()
	is("paused while the first was written", "50.0.0.2", "50.0.0.1")
	set(false)
	s.tends()
	is("afterwards", "50.0.0.2", "50.0.0.2")
}
