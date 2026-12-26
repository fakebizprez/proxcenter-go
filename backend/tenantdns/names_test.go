package tenantdns

import (
	"strings"
	"testing"
)

func TestReadName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.ORG": "example.org", " example.org. ": "example.org", "münchen.example": "xn--mnchen-3ya.example", "example。org": "example.org", "a-b.example.org": "a-b.example.org",
		"xn--mnchen-3ya.example": "xn--mnchen-3ya.example", strings.Repeat("a", 63) + ".org": strings.Repeat("a", 63) + ".org",
		"": "", ".": "", "org": "", "example..org": "", ".example.org": "", "example.org..": "", "exa mple.org": "", "_dmarc.example.org": "", "-a.org": "", "a-.org": "", "*.example.org": "", "50.0.0.1": "", "::1": "", `a\.b.org`: "", "a/b.org": "",
		"example.org\x00": "", "https://example.org": "", "a@example.org": "", strings.Repeat("a", 64) + ".org": "", strings.Repeat("a.", 127) + "org": "", "xn--a.org": "", "\u202eexample.org": "",
	} {
		if got, err := ascii(in); got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
}

func testBook() book {
	return book{
		own:      []string{"provider.com"},
		reserved: []string{"ns1.provider.net", "ns2.hosted.cust.net", "company.net", "intra"},
		parents:  []string{"cust.net", "deep.cust.net", "wide.org"},
		zones: []remote{
			{Name: "cust.net"}, {Name: "wide.org", Account: "pxc-wide"}, {Name: "example.org", Account: "pxc-1"}, {Name: "sub.big.org"}, {Name: "mine.org", Account: "pxc-mine"}, {Name: "variant.org"}, {Name: "taken.cust.net"},
		},
		rows: []holding{{"example.org", "beta", "r1"}, {"gone.org", "beta", "r2"}, {"wide.org", "beta", "r3"}, {"myself.org", "acme", "own"}},
		held: []holding{{"held.cust.net", "acme", ""}, {"other.cust.net", "beta", ""}, {"ended.cust.net", "gone", ""}},
	}
}

func TestNames(t *testing.T) {
	b := testBook()
	for _, tt := range []struct {
		name, parent string
		why          string // part of the reason, "" when it can be had
	}{
		{"free.org", "", ""},
		{"free.co.uk", "", ""},
		{"a.b.free.org", "", ""},
		{"shop.github.io", "", ""}, // a domain somebody has below a private suffix

		{"org", "", "suffix"}, {"co.uk", "", "suffix"}, {"github.io", "", "suffix"},
		{"example.lan", "", "ending"}, {"host.internal", "", "ending"}, {"x.localhost", "", "ending"}, {"example.local", "", "ending"},
		{"2.0.192.in-addr.arpa", "", "arpa"}, {"x.home.arpa", "", "arpa"}, {"arpa", "", "arpa"},

		{"provider.com", "", "ProxCenter"}, {"panel.provider.com", "", "ProxCenter"}, {"a.panel.provider.com", "", "ProxCenter"},
		{"provider.net", "", "reserved"}, {"ns1.provider.net", "", "reserved"}, {"a.ns1.provider.net", "", "reserved"}, {"ns2.provider.net", "", ""},
		{"company.net", "", "reserved"}, {"x.company.net", "", "reserved"}, {"notcompany.net", "", ""},

		{"example.org", "", "zone"}, {"eu.example.org", "", "zone"}, {"big.org", "", "zone"}, {"a.sub.big.org", "", "zone"}, {"other.big.org", "", ""}, {"variant.org", "", "zone"},
		{"gone.org", "", "zone"}, {"www.gone.org", "", "zone"}, {"notexample.org", "", ""},
		{"mine.org", "", ""}, {"a.mine.org", "", "zone"}, // the mark of this attempt
		{"myself.org", "", "zone"}, {"below.myself.org", "", "zone"}, // also a zone of its own

		{"wide.org", "", "parent"}, {"shop.cust.net", "", "parent"},
		{"shop.cust.net", "cust.net", ""}, {"a-1.cust.net", "cust.net", ""},
		{"taken.cust.net", "cust.net", "zone"},
		{"ns2.cust.net", "cust.net", "label"}, {"www.cust.net", "cust.net", "label"}, {"mta-sts.cust.net", "cust.net", "label"}, {"wpad.cust.net", "cust.net", "label"}, {"autodiscover.cust.net", "cust.net", "label"},
		{"intra.cust.net", "cust.net", "label"}, {"intra.org", "", ""},
		{"hosted.cust.net", "cust.net", "reserved"}, // a name server is below it
		{"deep.cust.net", "cust.net", "parent"},
		{"shop.deep.cust.net", "deep.cust.net", ""},
		{"shop.wide.org", "wide.org", "zone"}, // the parent domain is the zone of a tenant

		{"held.cust.net", "cust.net", ""}, {"other.cust.net", "cust.net", "held"}, {"ended.cust.net", "cust.net", "held"},
	} {
		got := b.refuse(claim{name: tt.name, parent: tt.parent, tenant: "acme", mark: "pxc-mine", row: "mine"})
		if (got == "") != (tt.why == "") || !strings.Contains(got, tt.why) {
			t.Errorf("%s below %q: %q, want %q", tt.name, tt.parent, got, tt.why)
		}
	}
	if got := b.refuse(claim{name: "myself.org", tenant: "acme", row: "own"}); got != "" {
		t.Errorf("a zone stands in its own way: %s", got)
	}
	if got := b.refuse(claim{name: "other.cust.net", parent: "cust.net", tenant: "gone"}); got == "" {
		t.Error("another tenant got a held name")
	}
	if got := b.refuse(claim{name: "ns2.cust.net", parent: "cust.net", tenant: "acme", vouched: true}); got != "" {
		t.Errorf("the provider cannot give a label of the list: %s", got)
	}
	if got := b.refuse(claim{name: "eu.example.org", tenant: "acme", vouched: true}); got == "" {
		t.Error("the provider gave a name below the zone of somebody else")
	}
}

// What stands at or below a name in a zone of the provider counts, also when it
// is switched off.
func TestOccupied(t *testing.T) {
	z := remote{Name: "cust.net", Sets: []rrset{{Name: "cust.net.", Type: "SOA"}, {Name: "*.cust.net.", Type: "A"}, {Name: "a.Used.cust.net.", Type: "A"}, {Name: "off.cust.net.", Type: "TXT", Records: []record{{Disabled: true}}}}}
	for name, want := range map[string]bool{"used.cust.net": true, "off.cust.net": true, "free.cust.net": false, "sed.cust.net": false} {
		if got := z.occupied(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestLabel(t *testing.T) {
	for label, ok := range map[string]bool{"shop": true, "abc": true, "ab": false, "a": false, "xn--mnchen-3ya": false, "a--b": true} {
		if err := checkLabel(label); (err == nil) != ok {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// The book has what the database knows, of every server.
func TestBook(t *testing.T) {
	s := newStage(t)
	first := s.server(object{"reserved": []string{"company.net", "intra"}})
	s.want(201, "root", "POST", "/admin/dns-servers", object{"name": "Second", "apiUrl": s.dns.URL, "apiKey": "k", "nameServers": []string{"dns.second.net"}, "soa": object{"contact": "a@second.net"}, "parents": []string{"more.net"}, "reserved": []string{"secret.org"}})
	s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES
			('a', '`+first+`', 'v1', 'waits.org', 'pxc-a', 'waiting', 'proof', now(), now()), ('b', '`+first+`', 'v1', 'made.org', 'pxc-b', 'making', 'proof', now(), now()),
			('c', '`+first+`', 'v2', 'there.org', 'pxc-c', 'active', 'proof', now(), now()), ('d', '`+first+`', 'v2', 'going.org', 'pxc-d', 'removing', 'proof', now(), now())`,
		`INSERT INTO dns_freed (name, server_id, tenant_id, vdc_id, until, created_at) VALUES ('held.cust.net', '`+first+`', 'gone', 'gone', now() + interval '1 day', now()), ('over.cust.net', '`+first+`', 'gone', 'gone', now() - interval '1 day', now())`)
	b, err := readBook(t.Context(), s.Kit, s.DB)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"waits.org": "", "made.org": "zone", "there.org": "zone", "going.org": "zone", "secret.org": "reserved", "company.net": "reserved", "second.net": "reserved", "dns.second.net": "reserved", "a.more.net": "parent",
		"held.cust.net": "parent", "panel.provider.com": "ProxCenter",
	} {
		if got := b.refuse(claim{name: name, tenant: "acme"}); (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	for host, own := range map[string]string{"panel.münchen.org": "xn--mnchen-3ya.org", "PANEL.xn--mnchen-3ya.org.": "xn--mnchen-3ya.org", "panel_1.company.org": "company.org", "50.0.0.1": "", "[::1]": "", "localhost": ""} {
		s.env["APP_URL"], s.env["NEXTAUTH_URL"] = "https://"+host+":8443/x", ""
		if got := strings.Join(ownDomains(s.Kit), " "); got != own {
			t.Errorf("%s is in %q, want %q", host, got, own)
		}
	}
	s.env["APP_URL"] = "https://panel.münchen.org"
	if b, err := readBook(t.Context(), s.Kit, s.DB); err != nil || b.refuse(claim{name: "xn--mnchen-3ya.org", tenant: "acme"}) == "" {
		t.Errorf("a tenant can have the domain of ProxCenter, %v", err)
	}
	for name, free := range map[string]bool{"held.cust.net": false, "over.cust.net": true, "intra.cust.net": false} {
		if got := b.refuse(claim{name: name, parent: "cust.net", tenant: "acme"}); (got == "") != free {
			t.Errorf("%s: %q", name, got)
		}
	}
}
