package portal_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// records makes a set of the DNS server. One that is off starts with "off ".
func records(name, of string, contents ...string) dnstest.Set {
	set := dnstest.Set{Name: name, Type: of, TTL: 3600}
	for _, c := range contents {
		content, off := strings.CutPrefix(c, "off ")
		set.Records = append(set.Records, dnstest.Record{Content: content, Disabled: off})
	}
	return set
}

func TestDNSRecordsPage(t *testing.T) {
	const zone = "shop.cust.net"
	s := portaltest.New(t)
	d := openDNS(s)
	d.lets(portaltest.Production, 5)
	d.lets(portaltest.Beta, 5)
	d.has(portaltest.Beta, "theirs", "secret.cust.net", records("secret.cust.net", "A", "198.51.100.9"))
	d.has(portaltest.Production, "shop", zone,
		records(zone, "A", "203.0.113.10"), records(zone, "MX", "20 mx2.example.com.", "10 mx1.example.com."),
		records(zone, "TXT", `"v=spf1 mx -all"`, `"said \"yes\""`, `""`), records("www."+zone, "CNAME", zone+"."),
		records("*."+zone, "A", "203.0.113.11", "off 203.0.113.12"), records("ftp."+zone, "A", "off 203.0.113.13"),
		records("odd."+zone, "TXT", `"one\010two"`), records("old."+zone, "PTR", "x.example.com."), records("0/25."+zone, "A", "203.0.113.14"))
	const page = domains + "/production/shop"
	part := func(name string, f func(*portaltest.Stage)) {
		d.changed()
		s.Run(name, func(s *portaltest.Stage) { d.s = s; f(s) })
		d.s = s
	}
	is := func(name, of string, want ...string) {
		d.s.Helper()
		if got := d.Contents(zone, name, of); !slices.Equal(got, want) {
			d.s.Errorf("%s %s: %q, want %q", name, of, got, want)
		}
	}
	unchanged := func() {
		d.s.Helper()
		if d.changed() {
			d.s.Error("something was changed")
		}
	}

	part("who sees what", func(s *portaltest.Stage) {
		for who, may := range map[string]bool{portaltest.Admin: true, portaltest.Operator: false, portaltest.Viewer: false, portaltest.OneVDC: true} {
			b := s.As(who)
			list := b.Open(page).Is(200).Has("Records", "@ is the domain itself", "@ A address 203.0.113.10 3600", "@ MX mail 10 mx1.example.com 20 mx2.example.com 3600", "v=spf1 mx -all", `said "yes"`,
				"www CNAME alias shop.cust.net 3600", "* A address 203.0.113.11 Switched off: 203.0.113.12", "ftp A address Switched off: 203.0.113.13",
				"SOA the domain", "@ NS name servers ns1.provider.com ns2.provider.com The provider looks after this record.",
				"old PTR", "Records of this type cannot be changed here.", "0/25 A", "One of these texts has a line break").Lacks("198.51.100.9")
			for _, act := range []string{"New record", "Change of www CNAME", "Delete of www CNAME", "Delete of odd TXT"} {
				if may {
					list.Offers(act)
				} else {
					list.Withholds(act)
				}
			}
			list.Withholds("Change of @ SOA", "Delete of @ SOA", "Change of @ NS", "Delete of old PTR", "Change of 0/25 A", "Delete of 0/25 A", "Change of odd TXT")
			if may {
				continue
			}
			for _, path := range []string{"/records/new", "/records/A/@", "/records/A/@/delete"} {
				b.Open(page + path).Is(403).Has("dns.manage")
			}
			b.Post(page+"/records/new", "tenant", "acme", "type", "A", "name", "mine", "A", "198.51.100.1").Is(403)
			b.Post(page+"/records/A/@", "tenant", "acme", "records", "198.51.100.1").Is(403)
			b.Post(page+"/records/A/@/delete", "tenant", "acme").Is(403)
		}
		// What is not theirs, from both sides.
		for _, at := range []string{domains + "/production/theirs", domains + "/beta/theirs"} {
			for _, path := range []string{"/records/new", "/records/A/@", "/records/A/@/delete"} {
				s.As(portaltest.Admin).Open(at+path).Is(404).Lacks("198.51.100.9", "secret.cust.net")
			}
			s.As(portaltest.Admin).Post(at+"/records/A/@", "tenant", "acme", "records", "198.51.100.1").Is(404)
		}
		s.As(portaltest.Neighbor).Open(page).Is(404).Lacks("203.0.113.10")
		s.As(portaltest.Neighbor).Post(domains+"/beta/shop/records/A/@/delete", "tenant", "beta").Is(404)
		unchanged()
	})

	part("a new one", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(page).Follow("New record").Is(200).At(page+"/records/new").Has("New record for shop.cust.net", "What stands before .shop.cust.net", "The IPv4 address of a machine.", "Who takes the mail.", "More types (3)")
		for _, wrong := range []struct{ of, name, text, says string }{
			{"A", "", "203.0.113.20", "Write a name such as www, or @ for the domain itself."},
			{"A", "..", "203.0.113.20", "Write a name such as www, or @ for the domain itself."},
			{"A", "api.shop.cust.net", "203.0.113.20", "Write the name without the domain at its end"},
			{"A", "a b", "203.0.113.20", `"a b" is no name for a record of the type A.`},
			{"A", "a/b", "203.0.113.20", `"a/b" is no name for a record of the type A.`},
			{"A", "api", "", "Write at least one."},
			{"A", "api", "203.0.113", `"203.0.113" is not an IPv4 address, such as 203.0.113.10.`},
			{"A", "api", "0.0.0.0", "0.0.0.0 is not the address of a machine."},
			{"A", "api", "203.0.113.20\r\n203.0.113.20", `"203.0.113.20" is there twice.`},
			{"MX", "api", "mail.example.com", "is not a number and a mail server, such as 10 mail.example.org."},
			{"CNAME", "@", "example.com", "The domain itself cannot be an alias."},
			{"CNAME", "api", "example", `"example" is not the whole name of a server`},
			{"TXT", "api", `"v=spf1 -all"`, "Write the text without the quotes around it."},
			{"TXT", "api", strings.Repeat("x", 5000), "A text has 4096 bytes at most."},
			{"NS", "@", "ns1.example.com", "The provider looks after this record."},
			{"A", "www", "203.0.113.20", "An alias is the only record at its name, and there is a set of the type CNAME."},
			{"SOA", "api", "x", "Choose one."},
		} {
			got := b.Post(page+"/records/new", "tenant", "acme", "name", wrong.name, "type", wrong.of, wrong.of, wrong.text)
			if got.Has(wrong.says); got.Status < 400 || got.Status > 499 || got.Title() != "New record for shop.cust.net" {
				s.Errorf("%s %q %q: %s", wrong.of, wrong.name, wrong.text, got)
			}
			if again := got.Form("Write it"); wrong.of != "SOA" && (again.Get("name") != wrong.name || again.Get("type") != wrong.of || again.Get(wrong.of) != strings.ReplaceAll(wrong.text, "\r\n", "\n") && again.Get(wrong.of) != wrong.text) {
				s.Errorf("the form forgot what was typed: %v", again)
			}
		}
		for _, ttl := range []string{"soon", "0", "-5", "3.5"} {
			form.Press("Write it", "name", "api", "A", "203.0.113.20", "ttl", ttl).Is(422).Has("Write a whole number of seconds, such as 3600.")
		}
		form.Press("Write it", "name", "api", "A", "203.0.113.20", "ttl", "5").Is(400).Has("The TTL is between 60 and 86400 seconds.")
		unchanged()

		form.Press("Write it", "name", "API", "A", " 203.0.113.20 \r\n\r\n203.0.113.21\r\n", "ttl", "300").Is(200).At(page).Has("The A records of api.shop.cust.net are written.", "api A address 203.0.113.20 203.0.113.21 300").Lacks("old answer")
		is("api."+zone, "A", "203.0.113.20", "203.0.113.21")
		form.Press("Write it", "name", "_dmarc", "type", "TXT", "TXT", "v=DMARC1; p=none").Is(200).Has("_dmarc TXT text v=DMARC1; p=none 3600")
		is("_dmarc."+zone, "TXT", `"v=DMARC1; p=none"`)
		form.Press("Write it", "name", "_sip._tcp", "type", "SRV", "SRV", "10 5 5060 sip.example.com").Is(200)
		form.Press("Write it", "name", "@", "type", "CAA", "CAA", `0 issue "letsencrypt.org"`).Is(200)
		form.Press("Write it", "name", "branch", "type", "NS", "NS", "ns1.example.com").Is(200)
		form.Press("Write it", "name", "blog", "type", "CNAME", "CNAME", "pages.example.com").Is(200).Has("The alias blog.shop.cust.net is written.")
		form.Press("Write it", "name", "@", "type", "AAAA", "AAAA", "2001:db8::10").Is(200).Has("@ AAAA address 2001:db8::10")
		is("_sip._tcp."+zone, "SRV", "10 5 5060 sip.example.com.")
		is(zone, "CAA", `0 issue "letsencrypt.org"`)
		is("branch."+zone, "NS", "ns1.example.com.")
		is("blog."+zone, "CNAME", "pages.example.com.")
	})

	part("one more where there are some", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(page + "/records/new")
		add := form.Press("Write it", "name", "api", "A", "203.0.113.22").Is(409).Has("There are such records already.", "Yours stand below them. Nothing is written yet.", "203.0.113.22 comes").Lacks("goes")
		unchanged()
		if got := add.Form("Write them").Get("records"); got != "203.0.113.20\n203.0.113.21\n203.0.113.22" {
			s.Errorf("the form has %q", got)
		}
		add.Press("Write them").Is(200).At(page).Has("Others may have the old answer for up to 5 minutes.")
		is("api."+zone, "A", "203.0.113.20", "203.0.113.21", "203.0.113.22")
		// A name stands for one other name.
		add = form.Press("Write it", "name", "blog", "type", "CNAME", "CNAME", "other.example.com").Is(409).
			Has("There is an alias already.", "Yours would take its place. Nothing is written yet.", "pages.example.com goes", "other.example.com comes").Lacks("Yours stand below them")
		if got := add.Form("Write them").Get("records"); got != "other.example.com" {
			s.Errorf("the form has %q", got)
		}
		add.Press("Write them").Is(200)
		is("blog."+zone, "CNAME", "other.example.com.")
	})

	part("changing them", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(page).Follow("Change of @ TXT").At(page+"/records/TXT/@").Has("Change the TXT records of shop.cust.net", "One in each line")
		if got := form.Form("Write them"); got.Get("records") != "\"\"\nsaid \"yes\"\nv=spf1 mx -all" || got.Get("ttl") != "3600" {
			s.Errorf("the form does not have what is there: %q", got)
		}
		// Sent as it is, it changes nothing, also not the text that is empty.
		form.Press("Write them").Is(200).At(page).Has("This is how it was already.")
		unchanged()
		form.Press("Write them", "ttl", "600").Is(200).Has("The TXT records of shop.cust.net are written.", "Others may have the old answer for up to 60 minutes.")
		is(zone, "TXT", `""`, `"said \"yes\""`, `"v=spf1 mx -all"`)
		form = b.Open(page + "/records/TXT/@")
		form.Press("Write them", "records", "v=spf1 -all\r\n\"\"").Is(200)
		is(zone, "TXT", `""`, `"v=spf1 -all"`)
		page2 := b.Open(page+"/records/A/@").Press("Write them", "records", "").Is(422).Has("Write at least one.")
		page2.Press("Write them", "records", "203.0.113.999").Is(400).Has(`"203.0.113.999" is not an IPv4 address`)
		unchangedBut := b.Open(page+"/records/A/*").Has("switched off on the DNS server", "203.0.113.12")
		unchangedBut.Press("Write them", "records", "203.0.113.15").Is(200)
		is("*."+zone, "A", "203.0.113.15", "off 203.0.113.12")
		b.Open(page+"/records/A/*").Press("Write them", "records", "203.0.113.15\r\n203.0.113.12").Is(200).Has("* A address 203.0.113.12 203.0.113.15")
		is("*."+zone, "A", "203.0.113.12", "203.0.113.15")
		// What nobody changes here, and what is not there.
		d.changed()
		for path, says := range map[string]string{"SOA/@": "The provider looks after this record", "NS/@": "The provider looks after this record", "PTR/old": "Records of this type cannot be changed here", "TXT/odd": "One of these texts has a line break"} {
			b.Open(page + "/records/" + path).Is(403).Has(says).Follow("shop.cust.net").At(page)
			b.Post(page+"/records/"+path, "tenant", "acme", "records", "x").Is(403)
		}
		b.Open(page + "/records/A/nothing").Is(404).Has("There are no such records")
		b.Open(page + "/records/A/nothing/delete").Is(404)
		unchanged()
	})

	part("somebody else changed them meanwhile", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(page + "/records/MX/@")
		d.Change(zone, zone, "MX", "10 mx1.example.com.", "30 backup.example.com.")
		asks := form.Press("Write them", "records", "10 mx1.example.com\r\n5 fast.example.com", "ttl", "600").Is(409).
			Has("Somebody changed these records meanwhile.", "What it would change now", "30 backup.example.com goes", "5 fast.example.com comes", "Others keep it for 600 seconds and not 300").Lacks("mx1.example.com goes", "mx1.example.com comes", "Now it is “10")
		unchanged()
		if got := asks.Form("Write them"); got.Get("records") != "10 mx1.example.com\n5 fast.example.com" {
			s.Errorf("the form forgot what was typed: %q", got)
		}
		begin := asks.Follow("Begin again with what is there now").Is(200)
		if got := begin.Form("Write them").Get("records"); got != "10 mx1.example.com\n30 backup.example.com" {
			s.Errorf("the form has %q", got)
		}
		asks.Press("Write them").Is(200).At(page).Has("5 fast.example.com")
		is(zone, "MX", "10 mx1.example.com.", "5 fast.example.com.")
		// The same after a mistake that the page itself finds: it says so before anything goes.
		for name, wrong := range map[string][]string{"ttl": {"records", "10 mx1.example.com\r\n5 fast.example.com", "ttl", "soon"}, "records": {"records", ""}, "the route": {"records", "10 203.0.113.1"}} {
			d.Change(zone, zone, "MX", "10 mx1.example.com.")
			form := b.Open(page + "/records/MX/@")
			if name == "the route" {
				form = form.Press("Write them", wrong...).Is(400)
			}
			d.Change(zone, zone, "MX", "10 mx1.example.com.", "30 backup.example.com.")
			if name != "the route" {
				form = form.Press("Write them", wrong...).Is(422)
			}
			d.changed()
			form = form.Press("Write them", "records", "10 mx1.example.com\r\n5 fast.example.com", "ttl", "600").Is(409).Has("Somebody changed these records meanwhile.", "30 backup.example.com goes")
			unchanged()
			form.Press("Write them").Is(200).At(page)
			is(zone, "MX", "10 mx1.example.com.", "5 fast.example.com.")
		}
		// They are all gone.
		form = b.Open(page + "/records/A/api")
		d.Change(zone, "api."+zone, "A")
		form.Press("Write them", "records", "203.0.113.20").Is(409).Has("Somebody changed these records meanwhile.", "203.0.113.20 comes").Press("Write them").Is(200).At(page)
		is("api."+zone, "A", "203.0.113.20")
		// Nothing goes that the question did not name.
		d.changed()
		question := b.Open(page + "/records/A/api/delete").Has("203.0.113.20")
		d.Change(zone, "api."+zone, "A", "203.0.113.20", "203.0.113.30")
		question = question.Press("Delete it").Is(409).Has("Somebody changed these records meanwhile.", "203.0.113.20", "203.0.113.30")
		unchanged()
		question.Press("Delete it").Is(200).At(page).Has("The A records of api.shop.cust.net are deleted.")
		is("api."+zone, "A")
	})

	part("deleting them", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		b.Open(page).Follow("Delete of ftp A").At(page+"/records/A/ftp/delete").Has("Delete the A records of ftp.shop.cust.net?", "203.0.113.13 (switched off)").Press("Delete it").Is(200).At(page).Has("Others may have the old answer")
		is("ftp."+zone, "A")
		b.Open(page).Follow("Delete of odd TXT").Is(200).Press("Delete it").Is(200)
		is("odd."+zone, "TXT")
		b.Open(page + "/records/SOA/@/delete").Is(403)
		b.Post(page+"/records/NS/@/delete", "tenant", "acme").Is(403)
		if d.Contents(zone, zone, "NS") == nil {
			s.Error("the records of the provider are gone")
		}
		// Without a digest nothing goes.
		d.changed()
		b.Post(page+"/records/A/@/delete", "tenant", "acme").Is(409)
		unchanged()
	})

	part("the DNS server", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		form := b.Open(page + "/records/A/@")
		d.Refuse(422, `{"error":"RRset shop.cust.net. IN A: Conflicts with pre-existing RRset"}`)
		form.Press("Write them", "records", "203.0.113.50").Is(400).Has("The DNS server refuses this: RRset shop.cust.net. IN A: Conflicts with pre-existing RRset.")
		form = b.Open(page + "/records/A/*")
		d.LoseRequest()
		form.Press("Write them", "records", "203.0.113.50").Is(502).Has("Nobody knows yet whether this was done", "Look again in two minutes.").Lacks("Nothing was changed").Follow("shop.cust.net").At(page)
		form.Press("Write them", "records", "203.0.113.50").Is(409).Has("Work on this domain still goes on.")
		mail := b.Open(page + "/records/MX/@")
		d.LoseAnswer() // it was done, and the server finds that out itself
		mail.Press("Write them", "records", "10 mx9.example.com").Is(200).Has("The MX records of shop.cust.net are written.")
		mail = b.Open(page + "/records/MX/@")
		d.pause(true)
		paused := mail.Press("Write them", "records", "10 mx1.example.com").Is(409).Has("Not possible at the moment", "The provider has paused the DNS server", "Nothing was changed.")
		d.pause(false)
		paused.Press("Try again").Is(200).At(page)
		is(zone, "MX", "10 mx1.example.com.")
		d.Down(true)
		b.Open(page + "/records/MX/@").Is(502).Has("The DNS server does not answer.").Follow("Try again").Is(502)
		mail.Press("Write them", "records", "10 mx2.example.com").Is(502).Has("The DNS server does not answer.")
		d.Down(false)
		d.Alter(zone, func(z *dnstest.Zone) { z.Account = "intruder" })
		b.Open(page + "/records/MX/@").Is(409).Has("Somebody replaced this domain on the DNS server").Lacks("mx1")
		b.Open(page).Withholds("New record").Lacks("mx1", "intruder")
	})

	part("many", func(s *portaltest.Stage) {
		var sets []dnstest.Set
		for i := range 130 {
			sets = append(sets, records(fmt.Sprintf("host%03d.big.cust.net", i), "A", fmt.Sprintf("203.0.113.%d", i)))
		}
		d.has(portaltest.Production, "big", "big.cust.net", sets...)
		b := s.As(portaltest.Viewer)
		list := b.Open(domains+"/production/big").Has("host000", "host097", "1 to 100 of 132").Lacks("host098", "host129")
		b.Open(domains+"/production/big?page=2").Has("host098", "host129", "101 to 132 of 132").Lacks("host097")
		b.Open(domains + "/production/big?page=99").Has("host129")
		b.Open(domains + "/production/big?page=-1").Has("host000")
		found := list.Press("Show", "q", "HOST012").Is(200).At(domains+"/production/big?q=HOST012").Has("host012", "203.0.113.12").Lacks("host013")
		found.Press("Show", "q", "113.77").Has("host077").Lacks("host012")
		found.Press("Show", "q", "nothing").Has("No record fits")
		b.Open(page).Withholds("Show")
	})
}

// TestDNSPagesOnPowerDNS uses the pages with a real server, when one is installed.
func TestDNSPagesOnPowerDNS(t *testing.T) {
	real := dnstest.Real(t)
	s := portaltest.New(t)
	d := &nameServers{s: s}
	d.id = d.admin("POST", "/admin/dns-servers", map[string]any{"name": "Box 7", "apiUrl": real.URL, "apiKey": real.Key, "nameServers": []string{"ns1.provider.com", "ns2.provider.com"},
		"soa": map[string]string{"contact": "hostmaster@provider.com"}, "parents": []string{"cust.net"}})["id"].(string)
	d.lets(portaltest.Production, 5)
	b := s.As(portaltest.Admin)
	page := b.Open(domains+"/production/new").Press("Add it", "name", "shop.cust.net").Is(200).Has("The domain shop.cust.net is there.", "SOA the domain", "@ NS name servers ns1.provider.com ns2.provider.com").Address
	form := b.Open(page + "/records/new")
	for _, one := range [][3]string{{"@", "A", "203.0.113.10"}, {"@", "AAAA", "2001:db8::10"}, {"www", "CNAME", "shop.cust.net"}, {"@", "MX", "10 mx1.example.com\r\n20 mx2.example.com"},
		{"@", "TXT", "v=spf1 mx -all\r\nsaid \"yes\"\r\n\"\""}, {"_sip._tcp", "SRV", "10 5 5060 sip.example.com"}, {"@", "CAA", `0 issue "letsencrypt.org"`}, {"branch", "NS", "ns1.example.com"}} {
		form.Press("Write it", "name", one[0], "type", one[1], one[1], one[2]).Is(200).At(page).Has(" written.")
	}
	b.Open(page).Has("@ A address 203.0.113.10 3600", "@ AAAA address 2001:db8::10", "www CNAME alias shop.cust.net", "10 mx1.example.com 20 mx2.example.com", `said "yes"`, "v=spf1 mx -all", "10 5 5060 sip.example.com", `0 issue "letsencrypt.org"`, "branch NS")
	b.Open(page + "/records/TXT/@").Press("Write them").Is(200).Has("This is how it was already.")
	form.Press("Write it", "name", "www", "type", "A", "A", "203.0.113.20").Is(400).Has("An alias is the only record at its name")
	old := b.Open(page + "/records/MX/@")
	real.Util("replace-rrset", "shop.cust.net", "@", "MX", "300", "30 backup.example.com")
	old = old.Press("Write them", "ttl", "soon").Is(422).Press("Write them", "ttl", "600").Is(409).Has("Somebody changed these records meanwhile.", "30 backup.example.com goes")
	old.Press("Write them").Is(200).Has("10 mx1.example.com 20 mx2.example.com 600")
	b.Open(page + "/records/A/@/delete").Press("Delete it").Is(200).At(page).Has("The A records of shop.cust.net are deleted.").Lacks("203.0.113.10")
	if file := b.Open(page).Follow("Download the zone").Is(200); !strings.Contains(file.HTML, "www.shop.cust.net.") {
		s.Errorf("the file is %s", file.HTML)
	}
	b.Open(page+"/delete").Press("Delete shop.cust.net", "name", "shop.cust.net").Is(200).At(domains).Has("The domain shop.cust.net is deleted.", "Names that are held for you")
}
