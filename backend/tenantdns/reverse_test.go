package tenantdns

import (
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

const (
	reverseOf = "/vdcs/v1/dns/reverse/"
	net113    = "113.0.203.in-addr.arpa"
)

// names sets the name of an address, as somebody who has just looked at it.
func (s *stage) names(user, vdc, address, name string) reply {
	s.Helper()
	at := "/vdcs/" + vdc + "/dns/reverse/" + address
	return s.ask(user, "PUT", at, object{"name": name, "seen": s.want(200, user, "GET", at, nil).text("seen")})
}

func TestReverse(t *testing.T) {
	s := newStage(t)
	server := s.server(object{"reverseZones": []string{"113.0.203.IN-ADDR.arpa."}})
	s.follows()
	s.dns.Put(net113, "", dnstest.Set{Name: "11." + net113, Type: "PTR", TTL: 300, Records: []dnstest.Record{{Content: "host-11.provider.com."}}})
	s.world.Host("mail.shop.org", "203.0.113.10", "50.0.0.9")
	s.world.Host("new.shop.org", "203.0.113.10")
	s.world.Host("eleven.shop.org", "203.0.113.11")
	s.world.Host("twelve.shop.org", "203.0.113.12")
	s.world.Host("www.bank.org", "50.0.0.66")
	is := func(t *testing.T, last string, want ...string) {
		t.Helper()
		if got := s.dns.Contents(net113, last+"."+net113, "PTR"); !slices.Equal(got, want) {
			t.Errorf("the name of .%s is %q, want %q", last, got, want)
		}
	}
	wrote := func() bool {
		return slices.ContainsFunc(s.dns.Calls(), func(c string) bool { return !strings.HasPrefix(c, "GET ") })
	}

	t.Run("one that is set, changed and deleted", func(t *testing.T) {
		if got := s.want(200, "vic", "GET", reverseOf+"203.0.113.10", nil); got.text("address") != "203.0.113.10" || len(texts(got.body["names"])) != 0 || got.text("state") != "" || got.text("record") != "10."+net113 {
			t.Errorf("before: %s", got.Body)
		}
		got := s.names("ann", "v1", "203.0.113.10", "Mail.shop.org.")
		if got.Code != 200 || !slices.Equal(texts(got.body["names"]), []string{"mail.shop.org"}) || got.text("state") != "ok" {
			t.Fatalf("%d %s", got.Code, got.Body)
		}
		is(t, "10", "mail.shop.org.")
		if again := s.want(200, "ann", "GET", reverseOf+"203.0.113.10", nil); again.Body.String() != got.Body.String() {
			t.Errorf("%s\nand %s", got.Body, again.Body)
		}
		s.names("ann", "v1", "203.0.113.10", "new.shop.org")
		is(t, "10", "new.shop.org.")
		if got := s.want(409, "ann", "DELETE", reverseOf+"203.0.113.10", nil); code(got) != "LOOK_FIRST" {
			t.Errorf("without a look: %s", got.Body)
		}
		seen := s.want(200, "ann", "GET", reverseOf+"203.0.113.10", nil).text("seen")
		if got := s.want(200, "ann", "DELETE", reverseOf+"203.0.113.10?seen="+seen, nil); len(texts(got.body["names"])) != 0 || got.text("state") != "" {
			t.Errorf("%s", got.Body)
		}
		is(t, "10")
		if n := one[int](s, `SELECT count(*) FROM dns_links`); n != 0 {
			t.Errorf("%d rows are left", n)
		}
		if got := one[string](s, `SELECT string_agg(action, ' ' ORDER BY timestamp, id) FROM audit_logs WHERE resource_type = 'dns_record' AND resource_name = '10.113.0.203.in-addr.arpa PTR' AND tenant_id = 'acme' AND status = 'success'`); got != "update update delete" {
			t.Errorf("the log says %q", got)
		}
	})
	t.Run("what is refused", func(t *testing.T) {
		s.dns.Calls()
		for name, status := range map[string]int{"www.bank.org": 409, "nothing.shop.org": 409, "twelve.shop.org": 409, "": 400, "bank": 400, "203.0.113.10": 400, "a b.org": 400} {
			got := s.names("ann", "v1", "203.0.113.10", name)
			if got.Code != status || status == 409 && code(got) != "DNS_NOT_POINTING" {
				t.Errorf("%q: %d %s", name, got.Code, got.Body)
			}
		}
		if a, b := s.names("ann", "v1", "203.0.113.10", "www.bank.org"), s.names("ann", "v1", "203.0.113.10", "www.bonk.org"); strings.ReplaceAll(a.Body.String(), "bank", "bonk") != b.Body.String() {
			t.Errorf("a tenant learns which names there are: %s and %s", a.Body, b.Body)
		}
		s.holds("rests", "203.0.113.13", "v1", "acme")
		s.exec(givesBack + `'rests'`)
		// One of another vDC, one that was given back, one that nobody has, and what is none
		// give the same answer.
		none := s.want(404, "ann", "GET", reverseOf+"203.0.113.12", nil).Body.String()
		for _, address := range []string{"203.0.113.12", "203.0.113.13", "203.0.113.14", "50.0.0.1", "x"} {
			for _, method := range []string{"GET", "PUT", "DELETE"} {
				if got := s.want(404, "ann", method, reverseOf+address, object{"name": "twelve.shop.org"}); got.Body.String() != none {
					t.Errorf("%s %s: %s", method, address, got.Body)
				}
			}
		}
		if wrote() {
			t.Error("something was written")
		}
	})
	t.Run("who", func(t *testing.T) {
		s.dns.Calls()
		for user, want := range map[string][2]int{"olga": {200, 403}, "vic": {200, 403}, "bob": {404, 404}, "": {401, 401}} {
			s.want(want[0], user, "GET", reverseOf+"203.0.113.10", nil)
			s.want(want[1], user, "PUT", reverseOf+"203.0.113.10", object{"name": "mail.shop.org"})
			s.want(want[1], user, "DELETE", reverseOf+"203.0.113.10", nil)
		}
		if wrote() {
			t.Error("something was written")
		}
		if got := s.names("bob", "v2", "203.0.113.12", "twelve.shop.org"); got.Code != 200 {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		if got := s.names("root", "v1", "203.0.113.10", "mail.shop.org"); got.Code != 200 {
			t.Errorf("the provider: %d %s", got.Code, got.Body)
		}
		if n := one[int](s, `SELECT count(DISTINCT tenant_id) FROM audit_logs WHERE resource_name = '10.113.0.203.in-addr.arpa PTR' AND user_id = 'root' AND tenant_id IN ('acme', 'default')`); n != 2 {
			t.Errorf("%d logs say what the provider did", n)
		}
	})
	t.Run("one of the provider", func(t *testing.T) {
		got := s.want(200, "ann", "GET", reverseOf+"203.0.113.11", nil)
		if !slices.Equal(texts(got.body["names"]), []string{"host-11.provider.com"}) || got.text("state") != "" {
			t.Errorf("%s", got.Body)
		}
		if got := s.want(409, "ann", "DELETE", reverseOf+"203.0.113.11?seen="+got.text("seen"), nil); code(got) != "DNS_NOT_WRITABLE" {
			t.Errorf("a tenant deletes it: %s", got.Body)
		}
		if got := s.names("ann", "v1", "203.0.113.11", "eleven.shop.org"); got.Code != 200 {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		is(t, "11", "eleven.shop.org.")
	})
	t.Run("an address that is given back", func(t *testing.T) {
		s.moved(PublicIP, "twelve", givesBack+`'twelve'`)
		s.tends()
		is(t, "12")
		is(t, "10", "mail.shop.org.")
		// The provider gave this one another name meanwhile, which stays.
		s.dns.Change(net113, "11."+net113, "PTR", "host-11.provider.com.")
		s.moved(PublicIP, "eleven", givesBack+`'eleven'`)
		s.tends()
		is(t, "11", "host-11.provider.com.")
		if n := one[int](s, `SELECT count(*) FROM dns_links WHERE name NOT LIKE '10.%'`); n != 0 {
			t.Errorf("%d rows are left", n)
		}
	})
	t.Run("the next holder", func(t *testing.T) {
		s.dns.Down(true)
		s.moved(PublicIP, "ten", givesBack+`'ten'`, `UPDATE public_ips SET busy = false WHERE id = 'ten'`)
		s.tends()
		s.dns.Down(false)
		s.holds("again", "203.0.113.10", "v2", "beta")
		if got := s.want(200, "bob", "GET", "/vdcs/v2/dns/reverse/203.0.113.10", nil); got.text("state") != "" {
			t.Errorf("the name of the holder before counts as that of the next: %s", got.Body)
		}
		if got := s.names("bob", "v2", "203.0.113.10", "new.shop.org"); got.Code != 200 {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		s.tends()
		is(t, "10", "new.shop.org.")
	})
	t.Run("the server", func(t *testing.T) {
		s.dns.LoseRequest()
		if got := s.names("bob", "v2", "203.0.113.10", "mail.shop.org"); got.Code != 502 || code(got) != "DNS_NOT_SURE" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		if got := s.names("bob", "v2", "203.0.113.10", "mail.shop.org"); got.Code != 409 || code(got) != "DNS_BUSY" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		clear(workshopOf(s.Kit).unsure)
		s.tends()
		is(t, "10", "mail.shop.org.")
		s.dns.Refuse(422, `{"error":"too odd"}`)
		if got := s.names("bob", "v2", "203.0.113.10", "new.shop.org"); got.Code != 400 || code(got) != "DNS_REFUSED" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		s.tends()
		is(t, "10", "mail.shop.org.")
		s.exec(`UPDATE dns_servers SET paused = true`)
		if got := s.names("bob", "v2", "203.0.113.10", "new.shop.org"); got.Code != 409 || code(got) != "DNS_PAUSED" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		s.exec(`UPDATE dns_servers SET paused = false`)
	})
	t.Run("the settings of the provider", func(t *testing.T) {
		at := "/admin/dns-servers/" + server
		if got := s.want(200, "root", "GET", at, nil); !slices.Equal(texts(got.body["reverseZones"]), []string{net113}) {
			t.Errorf("%s", got.Body)
		}
		with := func(status int, zones ...string) reply {
			t.Helper()
			body := s.settings()
			body["reverseZones"] = append([]string{}, zones...)
			return s.want(status, "root", "PUT", at, body)
		}
		for _, zone := range []string{"203.0.113.0/24", "0-127.113.0.203.in-addr.arpa", "10.113.0.203.in-addr.arpa", "in-addr.arpa", "01.0.203.in-addr.arpa", "256.0.203.in-addr.arpa", "3.0.8.b.d.0.1.0.0.2.ip6.arpa", "example.org"} {
			with(400, net113, zone)
		}
		with(400, net113, "0.203.in-addr.arpa") // two zones for one address
		with(200, net113, "9.10.in-addr.arpa")
		if got := with(409); !strings.Contains(got.text("error"), "10."+net113) {
			t.Errorf("%s", got.Body)
		}
		// What is not sent stays.
		if got := s.want(200, "root", "PUT", at, s.settings()); len(texts(got.body["reverseZones"])) != 2 {
			t.Errorf("%s", got.Body)
		}
		other := s.settings()
		other["name"], other["parents"], other["reverseZones"] = "Other", []string{}, []string{"0.203.in-addr.arpa"}
		s.want(409, "root", "POST", "/admin/dns-servers", other)
		// Names of addresses keep the server, also when nothing else is on it.
		s.exec(`DELETE FROM dns_grants`)
		if got := s.want(409, "root", "DELETE", at, nil); !strings.Contains(got.text("error"), "10."+net113) {
			t.Errorf("%s", got.Body)
		}
		checks := func(id string) string {
			for _, c := range s.want(200, "root", "POST", at+"/test", nil).body["checks"].([]any) {
				if c := c.(object); c["id"] == "reverse:"+id {
					return c["state"].(string)
				}
			}
			return ""
		}
		if got := checks("9.10.in-addr.arpa"); got != "error" {
			t.Errorf("a zone that is not on the server is %q", got)
		}
		if got := checks(net113); got != "warn" {
			t.Errorf("a zone whose serial does not grow is %q", got)
		}
		s.dns.Alter(net113, func(z *dnstest.Zone) { z.SOAEdit = "DEFAULT" })
		if got := checks(net113); got != "ok" {
			t.Errorf("a zone that works is %q", got)
		}
	})
	t.Run("where nobody opened names", func(t *testing.T) {
		s.dns.Drop(net113)
		if got := s.want(409, "bob", "GET", "/vdcs/v2/dns/reverse/203.0.113.10", nil); code(got) != "DNS_NO_REVERSE" {
			t.Errorf("without the zone: %s", got.Body)
		}
		s.exec(`UPDATE dns_servers SET reverse_zones = '{}'`)
		if got := s.want(409, "bob", "GET", "/vdcs/v2/dns/reverse/203.0.113.10", nil); code(got) != "DNS_NO_REVERSE" {
			t.Errorf("without a setting: %s", got.Body)
		}
	})
}
