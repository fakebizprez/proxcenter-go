package portal_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

const domains = "/portal/dns"

// nameServers is the DNS server of the provider, with the internet around it. There
// example.org and all below org are served by ns.hoster.net.
type nameServers struct {
	*dnstest.Server
	s     *portaltest.Stage
	id    string
	world *dnstest.World
	names []string // what the zone org says
}

// openDNS has a DNS server that nobody may use yet, see lets.
func openDNS(s *portaltest.Stage) *nameServers {
	s.Helper()
	d := &nameServers{Server: dnstest.New(s.T), s: s, world: dnstest.NewWorld(s.T)}
	*tenantdns.NamesOf(s.Kit) = tenantdns.Names{LookupNS: d.world.LookupNS, LookupHost: d.world.LookupHost, Dial: d.world.Dial}
	d.world.Suffix("org", "a.nic.org")
	d.world.Host("a.nic.org", "50.0.0.1")
	d.world.Host("ns.hoster.net", "51.0.0.1")
	d.world.Host("ns1.provider.com", "60.0.0.1")
	d.world.Serve("50.0.0.1", "org")
	d.id = d.admin("POST", "/admin/dns-servers", map[string]any{"name": "Box 7", "apiUrl": d.URL, "apiKey": d.Key, "nameServers": []string{"ns1.provider.com", "ns2.provider.com"},
		"soa": map[string]string{"contact": "hostmaster@provider.com"}, "parents": []string{"cust.net"}})["id"].(string)
	return d
}

// admin sends a request as the provider.
func (d *nameServers) admin(method, path string, body any) (out map[string]any) {
	d.s.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		d.s.Fatal(err)
	}
	w := apitest.Ask(d.s.T, d.s.Kit, portaltest.Root, method, "/api/v1"+path, string(raw))
	if w.Code > 299 {
		d.s.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

// lets a virtual datacenter have some domains.
func (d *nameServers) lets(vdc string, most int) {
	d.s.Helper()
	d.admin("PUT", "/admin/dns-servers/"+d.id+"/grants/"+vdc, map[string]any{"most": most, "parents": []string{"cust.net"}})
}

func (d *nameServers) pause(is bool) {
	d.s.Helper()
	d.admin("PUT", "/admin/dns-servers/"+d.id, map[string]any{"name": "Box 7", "apiUrl": d.URL, "nameServers": []string{"ns1.provider.com", "ns2.provider.com"},
		"soa": map[string]string{"contact": "hostmaster@provider.com"}, "paused": is})
}

// delegate says which name server a domain below org has, and what that one says.
func (d *nameServers) delegate(name, to string, records ...string) {
	d.names = append(slices.DeleteFunc(d.names, func(r string) bool { return strings.HasPrefix(r, name+" ") }), name+" NS "+to)
	d.world.Serve("50.0.0.1", "org", d.names...)
	d.world.Serve(map[string]string{"ns.hoster.net": "51.0.0.1", "ns1.provider.com": "60.0.0.1"}[to], name, append([]string{name + " NS " + to}, records...)...)
}

// has puts a domain with a known id there, also on the DNS server.
func (d *nameServers) has(vdc, id, name string, sets ...dnstest.Set) {
	d.s.Helper()
	mark := "pxc-" + strings.Repeat("0", 24-len(id)) + id
	d.s.Exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES ('` + id + `', '` + d.id + `', '` + vdc + `', '` + name + `', '` + mark + `', 'active', 'parent', now(), '2026-12-01 08:30:00')`)
	d.Put(name, mark, append([]dnstest.Set{{Name: name, Type: "NS", TTL: 3600, Records: []dnstest.Record{{Content: "ns1.provider.com."}, {Content: "ns2.provider.com."}}}}, sets...)...)
	d.Alter(name, func(z *dnstest.Zone) { z.SOAEdit = "DEFAULT" })
}

// later moves the last look and all requests into the past, so that nobody has to wait.
func (d *nameServers) later(by string) {
	d.s.Helper()
	d.s.Exec(`UPDATE dns_zones SET looked_at = looked_at - interval '`+by+`', sent_at = sent_at - interval '`+by+`', until = until - interval '`+by+`'`, `UPDATE dns_freed SET until = until - interval '`+by+`'`)
}

func (d *nameServers) state(name string) (state string) {
	d.s.Helper()
	if err := d.s.Kit.DB.QueryRow(d.s.Context(), `SELECT coalesce((SELECT state FROM dns_zones WHERE name = $1), 'gone')`, name).Scan(&state); err != nil {
		d.s.Fatal(err)
	}
	return state
}

// flat puts what a form sends into turns of names and values.
func flat(form url.Values) (out []string) {
	for name, values := range form {
		for _, value := range values {
			out = append(out, name, value)
		}
	}
	return out
}

// changed reports whether the DNS server was told to change something since the last time.
func (d *nameServers) changed() bool {
	return slices.ContainsFunc(d.Calls(), func(call string) bool { return !strings.HasPrefix(call, "GET ") })
}

func TestDNSPage(t *testing.T) {
	s := portaltest.New(t)
	d := openDNS(s)
	part := func(name string, f func(*portaltest.Stage)) {
		d.changed() // by the part before
		s.Run(name, func(s *portaltest.Stage) { d.s = s; f(s) })
		d.s = s
	}
	var example string // the page of example.org

	part("nobody has it", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		if slices.Contains(b.Open("/portal").Menu(), "DNS") {
			s.Error("the menu has what the provider does not offer")
		}
		b.Open(domains).Is(200).Has("The provider has not opened DNS for Production").Lacks("New domain")
		b.Open(domains+"/production/new").Is(409).Has("The provider has not opened DNS for this virtual datacenter", "Ask the provider")
		b.Post(domains+"/production/new", "tenant", "acme", "key", "k0", "name", "example.org").Is(409).Has("has not opened DNS")
	})

	d.lets(portaltest.Production, 2)
	d.lets(portaltest.Beta, 5)

	part("who sees what", func(s *portaltest.Stage) {
		d.has(portaltest.Beta, "theirs", "secret.cust.net")
		for who, may := range map[string]bool{portaltest.Admin: true, portaltest.Operator: false, portaltest.Viewer: false, portaltest.OneVDC: true} {
			page := s.As(who).Open("/portal").Follow("DNS").Is(200).At(domains).Has("0 of 2 domains in Production", "There is no domain yet").Lacks("secret.cust.net", d.URL, "Box 7")
			if can := strings.Contains(page.Text, "New domain"); can != may {
				s.Errorf("%s may add a domain: %t", who, can)
			}
		}
		b := s.As(portaltest.Admin)
		if slices.Contains(b.Open("/portal").Press("Go", "vdc", portaltest.Staging).Menu(), "DNS") {
			s.Error("the menu of Staging has it")
		}
		b.Open("/portal").Press("Go", "vdc", portaltest.Production)
		s.As(portaltest.Neighbor).Open(domains).Is(200).Has("1 of 5 domains", "secret.cust.net", "Ready").Lacks("Acme")
		s.As(portaltest.Owner).Open(domains).At("/portal")
		for _, path := range []string{"", "/delete", "/file"} {
			b.Open(domains + "/production/theirs" + path).Is(404).Lacks("secret")
			b.Open(domains + "/beta/theirs" + path).Is(404).Lacks("secret")
		}
		b.Post(domains+"/production/theirs", "tenant", "acme", "do", "look").Is(404)
		b.Post(domains+"/production/theirs/delete", "tenant", "acme", "name", "secret.cust.net").Is(404)
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			b := s.As(who)
			b.Open(domains + "/production/new").Is(403).Has("dns.manage")
			b.Post(domains+"/production/new", "tenant", "acme", "key", "k1", "name", "shop.cust.net").Is(403).Has("Your role does not allow this", "Nothing was changed.")
		}
		if d.changed() || s.Count(`SELECT count(*) FROM dns_zones`) != 1 {
			s.Error("somebody changed something who may not")
		}
	})

	part("a name below a domain of the provider", func(s *portaltest.Stage) {
		page := s.As(portaltest.Admin).Open(domains).Follow("New domain").Is(200).At(domains+"/production/new").Has("New domain in Production", "below cust.net")
		page = page.Press("Add it", "name", "no domain").Is(400).Has("That is not the name of a domain, such as example.org.")
		if form := page.Form("Add it"); form.Get("name") != "no domain" {
			s.Errorf("the form forgot what was typed: %v", form)
		}
		page = page.Press("Add it", "name", "x.cust.net").Is(400).Has("A name below a domain of the provider has three letters or more.")
		page = page.Press("Add it", "name", "login.cust.net").Is(409).Has("This name cannot be used here.", "Look whether it is typed right.")
		if strings.Count(page.Text, "Look whether it is typed right.") != 1 {
			s.Errorf("the page says it twice: %s", page.Text)
		}
		page = page.Press("Add it", "name", "secret.cust.net").Is(409).Has("This name cannot be used here.").Lacks("Beta", "Secret plans")
		if d.changed() {
			s.Error("a refused form changed the DNS server")
		}
		sent := page.Form("Add it")
		page = page.Press("Add it", "name", "Shop.cust.net").Is(200).Has("shop.cust.net", "The domain shop.cust.net is there.", "Ready").Lacks("registrar names them")
		if d.Zone("shop.cust.net") == nil {
			s.Fatal("the DNS server has no such zone")
		}
		// The same form once more makes no second one, and leads there too.
		d.Calls()
		sent.Set("name", "Shop.cust.net")
		if again := s.As(portaltest.Admin).Post(domains+"/production/new", flat(sent)...).Is(200); again.Address != page.Address || d.changed() {
			s.Errorf("the form that was sent twice leads to %s", again)
		}
		s.As(portaltest.Viewer).Open(domains).Has("1 of 2 domains", "shop.cust.net", "Ready")
	})

	part("the answer of the DNS server is lost", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		// It is there, as the server finds out by itself.
		d.LoseRequest()
		page := b.Open(domains+"/production/new").Press("Add it", "name", "lost.cust.net").Is(200).Has("lost.cust.net", "Being made", "Nobody knows").Lacks("The domain lost.cust.net is there")
		if live := page.Refresh(); !strings.Contains(live.HTML, `data-live="3"`) {
			s.Errorf("the page does not stay fresh: %s", live.HTML)
		}
		b.Open(domains).Has("Being made")
		b.Open(page.Address+"/delete").Press("Delete lost.cust.net", "name", "lost.cust.net").Is(409).Has("Work on this domain still goes on")
		s.Exec(`UPDATE dns_zones SET state = 'waiting', problem = 'DNS_NOT_MADE' WHERE name = 'lost.cust.net'`) // as the job does
		page = b.Open(page.Address).Has("Not made", "Try again").Lacks("proxcenter-verification")
		page.Press("Try again").Is(200).At(page.Address).Has("The domain lost.cust.net is there.", "Ready")
		// PowerDNS refuses, and the domain waits.
		b.Open(page.Address+"/delete").Press("Delete lost.cust.net", "name", "lost.cust.net").Is(200).At(domains)
		s.Exec(`DELETE FROM dns_freed`)
		d.Refuse(422, `{"error":"pve1: no disk"}`)
		b.Open(domains+"/production/new").Press("Add it", "name", "odd.cust.net").Is(200).Has("odd.cust.net", "Not made").Lacks("pve1", "The domain odd.cust.net is there")
		d.Down(true)
		b.Open(domains+"/production/new").Press("Add it", "name", "off.cust.net").Is(502).Has("Not possible at the moment", "The DNS server does not answer.", "Nothing was changed")
		d.Down(false)
		s.Exec(`DELETE FROM dns_zones WHERE name = 'odd.cust.net'`)
	})

	part("a domain of one's own", func(s *portaltest.Stage) {
		d.delegate("example.org", "ns.hoster.net")
		b := s.As(portaltest.Admin)
		page := b.Open(domains+"/production/new").Press("Add it", "name", "example.org.").Is(200).Has("example.org", "Waits for the proof", "_proxcenter-challenge.example.org", "TXT", "proxcenter-verification=",
			"only _proxcenter-challenge", "ns1.provider.com", "ns2.provider.com").Offers("Check and create")
		example = page.Address
		var value string
		if err := s.Kit.DB.QueryRow(s.Context(), `SELECT proof FROM dns_zones WHERE name = 'example.org'`).Scan(&value); err != nil {
			s.Fatal(err)
		}
		for _, copied := range []string{"_proxcenter-challenge.example.org", value, `_proxcenter-challenge.example.org. 300 IN TXT &#34;` + value + `&#34;`} {
			if !strings.Contains(page.HTML, `data-copy="`+copied+`"`) {
				s.Errorf("nobody can copy %q: %s", copied, page.HTML)
			}
		}
		b.Open(domains).Has("example.org", "Waits for the proof", "1 of 2 domains", "1 domain waits and does not count yet")
		// Others see what is missing, and cannot do it.
		s.As(portaltest.Viewer).Open(example).Has("_proxcenter-challenge.example.org").Withholds("Check and create", "Give it up")
		s.As(portaltest.Viewer).Post(example, "tenant", "acme", "do", "prove").Is(403)

		page = page.Press("Check and create").Is(409).At(example).Has("Not all name servers of the domain show the record yet.", "ns.hoster.net", "Does not show the record").Lacks("Nobody knows")
		page.Press("Check and create").Is(429).Has("This was too often.", "Wait 10 seconds").Lacks("Does not show the record")
		// A server that names others, and one that is silent.
		d.later("20 seconds")
		d.world.Serve("51.0.0.1", "example.org", "example.org NS ns7.elsewhere.net", "_proxcenter-challenge.example.org TXT "+value)
		b.Open(example).Press("Check and create").Is(409).Has("ns.hoster.net", "Names other servers for the domain than the zone above it")
		d.later("20 seconds")
		d.world.Serve("51.0.0.1", "example.org", "example.org NS ns.hoster.net", "_proxcenter-challenge.example.org TXT "+value).Lie(func(m *dnsmessage.Message) { m.Authoritative = false })
		b.Open(example).Press("Check and create").Is(409).Has("Gives no answer that counts")
		if d.changed() || d.state("example.org") != "waiting" {
			s.Fatal("a domain was made without a proof")
		}
		// Nobody can publish it where the domain points here already.
		d.later("20 seconds")
		d.delegate("example.org", "ns1.provider.com")
		b.Open(example).Press("Check and create").Is(409).Has("points to the name servers here already", "Ask the provider")
		d.later("20 seconds")
		d.names = nil
		d.delegate("other.org", "ns.hoster.net")
		b.Open(example).Press("Check and create").Is(409).Has("Look whether it is registered")

		d.later("20 seconds")
		d.world.Serve("51.0.0.1", "example.org").Lie(nil)
		d.delegate("example.org", "ns.hoster.net", "_proxcenter-challenge.example.org TXT "+value)
		page = b.Open(example).Press("Check and create").Is(200).At(example).Has("The domain example.org is there.", "Ready", "ns1.provider.com").Lacks("proxcenter-verification")
		if d.Zone("example.org") == nil || d.state("example.org") != "active" {
			s.Fatal("the domain is not there")
		}
		// Moving it now would take everything off the net.
		page.Has("There is no record of yours yet.")
		page.Follow("New record").Press("Write it", "name", "@", "A", "203.0.113.10").Is(200).At(example).Lacks("There is no record of yours yet.")
		// The button of a page that is still open somewhere.
		b.Post(example, "tenant", "acme", "do", "prove").Is(200).Has("Ready")
	})

	part("whether it points here", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer) // looking changes nothing
		d.later("20 seconds")
		page := b.Open(example).Has("Enter these at the registrar").Press("Look where it points").Is(200).At(example).Has("It does not point here", "ns.hoster.net")
		page.Press("Look where it points").Is(429).Has("This was too often.")
		d.later("20 seconds")
		d.delegate("example.org", "ns1.provider.com")
		b.Open(example).Press("Look where it points").Is(200).Has("It points here").Lacks("ns.hoster.net")
		d.later("20 seconds")
		d.names = nil
		d.delegate("other.org", "ns.hoster.net")
		b.Open(example).Press("Look where it points").Is(409).Has("Nobody could be asked for sure which name servers the domain has", "Ready")
		if d.changed() {
			s.Error("a look changed something")
		}
		// Below a domain of the provider nothing is left to do.
		b.Open(domains).Follow("shop.cust.net").Has("It is below a domain of the provider").Lacks("Enter these at the registrar").Withholds("Look where it points").Lacks("There is no record of yours yet.")
	})

	part("the limit", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		d.lets(portaltest.Production, 2)
		b.Open(domains).Has("2 of 2 domains")
		b.Open(domains+"/production/new").Press("Add it", "name", "third.cust.net").Is(409).Has("You have as many domains as you may have here.", "ask the provider for more")
		s.Exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, proof, until, created_at) SELECT 'w' || n, '` + d.id + `', 'production', 'w' || n || '.org', 'w' || n, 'waiting', 'proof', 'x', now() + interval '1 day', now() FROM generate_series(1, 10) n`)
		d.lets(portaltest.Production, 5)
		b.Open(domains+"/production/new").Press("Add it", "name", "eleven.org").Is(409).Has("10 names wait already. Finish or delete one of them first.")
		s.Exec(`DELETE FROM dns_zones WHERE mark LIKE 'w%'`)
	})

	part("a proof that ran out", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open(domains+"/production/new").Press("Add it", "name", "late.org").Has("Waits for the proof")
		s.Exec(`UPDATE dns_zones SET until = now() - interval '1 hour' WHERE name = 'late.org'`)
		b.Open(domains).Has("late.org", "Its time is over")
		page.Press("Check and create").Is(409).Has("Its time is over", "Ask for the domain again")
		page = b.Open(page.Address).Has("Its time is over").Withholds("Check and create").Lacks("proxcenter-verification")
		page = page.Follow("Ask for it again").At(domains + "/production/new?name=late.org")
		if form := page.Form("Add it"); form.Get("name") != "late.org" {
			s.Errorf("the form does not have the name: %v", form)
		}
		page = page.Press("Add it").Is(200).Has("Waits for the proof", "proxcenter-verification=")
		// It is given up as it was asked for: nothing is on the DNS server.
		gone := page.Follow("Give it up").Has("Give up late.org?", "Nothing of it is on the name servers.").Lacks("mail")
		d.changed()
		gone.Press("Give it up", "name", "late").Is(422).Has("This is another name. Nothing was changed.")
		// Somebody else finished it meanwhile. That is another question.
		s.Exec(`UPDATE dns_zones SET state = 'active' WHERE name = 'late.org'`)
		gone.Press("Give it up", "name", "late.org").Is(409).Has("Somebody changed this meanwhile.", "Delete late.org?")
		s.Exec(`UPDATE dns_zones SET state = 'waiting' WHERE name = 'late.org'`)
		gone.Press("Give it up", "name", "late.org").Is(200).At(domains).Has("late.org is given up.")
		if d.changed() || d.state("late.org") != "gone" {
			s.Error("it is still there, or the DNS server was changed")
		}
	})

	part("one in another alphabet", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		for _, typed := range []string{"xn--bcher-kva.org", "bücher.org"} {
			d.has(portaltest.Production, "books", "xn--bcher-kva.org")
			b.Open(domains).Has("bücher.org", "xn--bcher-kva.org").Follow("bücher.org").Has("xn--bcher-kva.org").
				Follow("Delete bücher.org").Has("Type bücher.org to go on.").Press("Delete bücher.org", "name", typed).Is(200).At(domains).Has("The domain bücher.org is deleted.")
			s.Exec(`DELETE FROM dns_freed`)
		}
	})

	part("the file", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer)
		file := b.Open(example).Follow("Download the zone").Is(200)
		if got := file.Header.Get("Content-Disposition"); got != `attachment; filename="example.org.zone"` || file.Header.Get("Content-Type") != "text/plain; charset=utf-8" || file.Header.Get("Cache-Control") != "no-store" ||
			!strings.Contains(file.HTML, "example.org.\t3600\tIN\tNS\tns1.provider.com.") {
			s.Errorf("the file is %q: %s", got, file.HTML)
		}
		d.Down(true)
		b.Open(example + "/file").Is(502).Has("The DNS server does not answer.")
		d.Down(false)
	})

	part("the DNS server is away or paused", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		d.Down(true)
		b.Open(domains).Is(200).Has("example.org", "Ready")
		page := b.Open(example).Is(200).Has("example.org", "The DNS server does not answer.", "Try again", "ns1.provider.com").Lacks("There is no record")
		b.Open(example+"/delete").Press("Delete example.org", "name", "example.org").Is(502).Has("Not possible at the moment", "Nothing was changed.")
		d.Down(false)
		waits := b.Open(domains+"/production/new").Press("Add it", "name", "waits.org").Is(200).Offers("Check and create").Address
		d.pause(true)
		b.Open(waits).Is(200).Has("The provider has paused the DNS server.", "Waits for the proof").Lacks("Somebody who may change DNS here").Withholds("Check and create").Offers("Give it up")
		b.Open(waits+"/delete").Press("Give it up", "name", "waits.org").Is(200).At(domains).Has("waits.org is given up.")
		b.Open(domains).Is(200).Has("The provider has paused the DNS server.", "example.org").Withholds("New domain")
		b.Open(domains+"/production/new").Press("Add it", "name", "later.cust.net").Is(409).Has("Not possible at the moment", "The provider has paused the DNS server", "Nothing was changed")
		b.Open(example).Is(200).Has("The provider has paused the DNS server.", "Nothing can be changed at the moment.", "Ready").Withholds("New record", "Change of @ A", "Delete example.org").Offers("Download the zone")
		held := b.Open(example+"/delete").Press("Delete example.org", "name", "example.org").Is(409).Has("Not possible at the moment")
		if d.changed() {
			s.Error("a paused server was changed")
		}
		d.pause(false)
		held.Press("Try again").Is(200).At(domains).Has("The domain example.org is deleted.")
		page.Follow("Try again").Is(404)
	})

	part("what does not fit", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		d.has(portaltest.Production, "away", "away.cust.net")
		d.has(portaltest.Production, "swapped", "swapped.cust.net")
		d.Drop("away.cust.net")
		d.Alter("swapped.cust.net", func(z *dnstest.Zone) { z.Account = "intruder" })
		b.Open(domains+"/production/swapped").Is(200).Has("Somebody replaced this domain on the DNS server", "Ask the provider").Withholds("New record", "Delete swapped.cust.net", "Download the zone").Lacks("intruder")
		b.Open(domains+"/production/swapped/delete").Press("Delete swapped.cust.net", "name", "swapped.cust.net").Is(409).Has("Somebody replaced this domain on the DNS server")
		page := b.Open(domains+"/production/away").Is(200).Has("The domain is not on the DNS server any more", "Deleting it here takes only the entry away").Withholds("New record", "Download the zone")
		b.Open(domains).Has("Not on the DNS server", "Replaced by another one")
		// What is known stays so while nobody can read the records.
		d.Down(true)
		b.Open(domains+"/production/swapped").Is(200).Has("Replaced by another one", "The DNS server does not answer.").Lacks("Ready", "nothing is left to do", "It takes the domain off the net").Withholds("New record", "Delete swapped.cust.net")
		b.Open(domains+"/production/away").Is(200).Has("Not on the DNS server", "Only the entry here goes.").Lacks("Ready")
		d.Down(false)
		// It fits again, and the page says so before the next look of the server does.
		d.Alter("swapped.cust.net", func(z *dnstest.Zone) { z.Account = "pxc-00000000000000000swapped" })
		b.Open(domains + "/production/swapped").Has("Ready").Offers("New record")
		d.Alter("swapped.cust.net", func(z *dnstest.Zone) { z.Account = "intruder" })
		d.changed()
		page.Follow("Delete away.cust.net").Has("It is not on the DNS server any more").Press("Delete away.cust.net", "name", "away.cust.net").Is(200).At(domains).Has("The domain away.cust.net is deleted.")
		if d.changed() || d.Zone("swapped.cust.net") == nil {
			s.Error("a zone of somebody else was changed")
		}
		s.Exec(`DELETE FROM dns_zones WHERE id = 'swapped'`)
	})

	part("deleting one", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		s.Exec(`DELETE FROM dns_freed`)
		d.changed()
		at := b.Open(domains).Follow("shop.cust.net").Address
		for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
			s.As(who).Open(at).Is(200).Withholds("Delete shop.cust.net", "New record").Offers("Download the zone")
			s.As(who).Open(at + "/delete").Is(403)
			s.As(who).Post(at+"/delete", "tenant", "acme", "name", "shop.cust.net", "was", "active").Is(403)
		}
		page := b.Open(at).Follow("Delete shop.cust.net").At(at+"/delete").Has("Delete shop.cust.net?", "Type shop.cust.net to go on.", "mail", "is held for you").Offers("Download the zone")
		page.Press("Delete shop.cust.net", "name", "Shop").Is(422).Has("This is another name. Nothing was changed.")
		if d.changed() || d.Zone("shop.cust.net") == nil {
			s.Fatal("the domain is gone")
		}
		d.Refuse(422, "pve1")
		page.Press("Delete shop.cust.net", "name", "shop.cust.net").Is(502).Has("The domain was not deleted.").Lacks("pve1")
		b.Open(at).Has("The last attempt to delete it failed.", "Ready")
		d.LoseRequest()
		page.Press("Delete shop.cust.net", "name", "shop.cust.net").Is(502).Has("Nobody knows yet whether this was done", "Look again in two minutes.").Follow("shop.cust.net").At(at).Has("Being deleted")
		b.Open(domains).Has("Being deleted")
		d.later("3 minutes")
		b.Open(at+"/delete").Press("Delete shop.cust.net", "name", "shop.cust.net").Is(200).At(domains).Has("The domain shop.cust.net is deleted.", "Names that are held for you", "shop.cust.net", "1 of 5 domains")
		if d.Zone("shop.cust.net") != nil || d.state("shop.cust.net") != "gone" {
			s.Error("the domain is still there")
		}
		b.Open(at).Is(404)
		b.Open(domains).Follow("Take it again of shop.cust.net").Press("Add it").Is(200).Has("The domain shop.cust.net is there.")
	})
}
