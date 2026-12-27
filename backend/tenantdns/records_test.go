package tenantdns

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// sets speaks about the records of one zone.
type sets struct {
	*stage
	at string
}

func (s *stage) records(vdc, zone string) sets { return sets{s, under(vdc) + "/" + zone + "/records"} }

func (s sets) path(name, of string) string {
	return s.at + "/" + url.PathEscape(of) + "/" + url.PathEscape(name)
}

func (s sets) get(name, of string) reply {
	s.Helper()
	return s.want(200, "ann", "GET", s.path(name, of), nil)
}

// put writes a set as somebody does who has just looked at it.
func (s sets) put(name, of string, ttl int, records ...string) reply {
	s.Helper()
	body := object{"records": records, "seen": s.get(name, of).text("seen")}
	if ttl > 0 {
		body["ttl"] = ttl
	}
	return s.ask("ann", "PUT", s.path(name, of), body)
}

func (s sets) remove(name, of string) reply {
	s.Helper()
	return s.ask("ann", "DELETE", s.path(name, of)+"?seen="+s.get(name, of).text("seen"), nil)
}

func texts(v any) (out []string) {
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, s.(string))
	}
	return out
}

func TestRecords(t *testing.T) {
	s := newStage(t)
	s.server(object{"ttl": object{"least": 60, "most": 7200}})
	id := s.zone("ann", "v1", "example.org")
	r := s.records("v1", id)

	// Whoever is asked before a change has to know where it is, and an id says nothing.
	if one := r.get("www", "A"); one.text("zone") != "example.org" || one.text("name") != "www" {
		t.Errorf("a set says that it is in %s", one.Body)
	}

	t.Run("each type", func(t *testing.T) {
		for _, tt := range []struct {
			name, of      string
			typed, stored []string
		}{
			{"@", "A", []string{"50.0.0.1", "50.0.0.2"}, []string{"50.0.0.1", "50.0.0.2"}},
			{"www", "AAAA", []string{"2606:4700:0::1"}, []string{"2606:4700::1"}},
			{"shop", "CNAME", []string{"www.example.org"}, []string{"www.example.org."}},
			{"@", "MX", []string{"10 mail.example.org"}, []string{"10 mail.example.org."}},
			{"@", "TXT", []string{"v=spf1 mx -all", `say "hi"`}, []string{`"say \"hi\""`, `"v=spf1 mx -all"`}},
			{"_dmarc", "TXT", []string{"v=DMARC1; p=none"}, []string{`"v=DMARC1; p=none"`}},
			{"_sip._tcp", "SRV", []string{"10 5 5060 sip.example.org"}, []string{"10 5 5060 sip.example.org."}},
			{"@", "CAA", []string{`0 issue "letsencrypt.org"`}, []string{`0 issue "letsencrypt.org"`}},
			{"lab", "NS", []string{"ns1.other.net", "ns2.other.net"}, []string{"ns1.other.net.", "ns2.other.net."}},
			{"*", "A", []string{"50.0.0.3"}, []string{"50.0.0.3"}},
		} {
			got := r.put(tt.name, tt.of, 300, tt.typed...)
			if got.Code != 200 {
				t.Errorf("%s %s: %d %s", tt.name, tt.of, got.Code, got.Body)
				continue
			}
			full := tt.name + ".example.org"
			if tt.name == "@" {
				full = "example.org"
			}
			if stored := s.dns.Contents("example.org", full, tt.of); !slices.Equal(stored, tt.stored) {
				t.Errorf("%s %s is stored as %q", tt.name, tt.of, stored)
			}
			again := r.get(tt.name, tt.of)
			if got.Body.String() != again.Body.String() || got.text("name") != tt.name || got.body["ttl"] != 300.0 || got.body["writable"] != true || len(texts(got.body["records"])) != len(tt.typed) {
				t.Errorf("%s %s: %s\nand %s", tt.name, tt.of, got.Body, again.Body)
			}
		}
		if got := r.put("shop", "CNAME", 0, "other.example.org"); got.body["ttl"] != 300.0 {
			t.Errorf("the TTL did not stay: %s", got.Body)
		}
		if got := r.put("fresh", "A", 0, "50.0.0.1"); got.body["ttl"] != 3600.0 {
			t.Errorf("the usual TTL: %s", got.Body)
		}
	})
	t.Run("the list and the file", func(t *testing.T) {
		all := s.want(200, "ann", "GET", r.at, nil)
		list := all.body["sets"].([]any)
		if len(list) != 13 || all.body["zone"].(object)["name"] != "example.org" {
			t.Errorf("%d sets: %s", len(list), all.Body)
		}
		var names []string
		for _, v := range list {
			v := v.(object)
			names = append(names, v["name"].(string)+" "+v["type"].(string))
			if provided := v["type"] == "SOA" || v["type"] == "NS" && v["name"] == "@"; provided == v["writable"].(bool) || provided != (v["why"] != "") {
				t.Errorf("%v", v)
			}
		}
		if !slices.Equal(names[:6], []string{"@ A", "@ CAA", "@ MX", "@ NS", "@ SOA", "@ TXT"}) {
			t.Errorf("the order is %q", names)
		}
		file := s.want(200, "ann", "GET", strings.TrimSuffix(r.at, "/records")+"/file", nil)
		if !strings.Contains(file.Body.String(), "www.example.org.\t300\tIN\tAAAA\t2606:4700::1\n") || file.Header().Get("Content-Disposition") != `attachment; filename="example.org.zone"` || !strings.HasPrefix(file.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("the file is %v %s", file.Header(), file.Body)
		}
	})
	t.Run("what is refused", func(t *testing.T) {
		r.put("used", "A", 300, "50.0.0.1")
		r.put("deep.under", "A", 300, "50.0.0.1")
		many := []string{}
		for n := range 51 {
			many = append(many, fmt.Sprintf("50.0.0.%d", n))
		}
		for _, tt := range []struct {
			what, name, of string
			ttl            int
			records        []string
		}{
			{"an alias at the top", "@", "CNAME", 300, []string{"www.example.net"}},
			{"two aliases", "two", "CNAME", 300, []string{"a.example.net", "b.example.net"}},
			{"an alias beside an address", "used", "CNAME", 300, []string{"a.example.net"}},
			{"an address beside an alias", "shop", "A", 300, []string{"50.0.0.1"}},
			{"no address", "x", "A", 300, []string{"www.example.org"}},
			{"an address that is there twice", "x", "A", 300, []string{"50.0.0.1", "50.0.0.1"}},
			{"no records", "x", "A", 300, nil},
			{"too many", "x", "A", 300, many},
			{"a TTL that is too short", "x", "A", 59, []string{"50.0.0.1"}},
			{"a TTL that is too long", "x", "A", 7201, []string{"50.0.0.1"}},
			{"other name servers beside records", "used", "NS", 300, []string{"ns1.other.net"}},
			{"other name servers above records", "under", "NS", 300, []string{"ns1.other.net"}},
			{"a record below other name servers", "www.lab", "A", 300, []string{"50.0.0.1"}},
			{"a record beside other name servers", "lab", "TXT", 300, []string{"x"}},
			{"a line break", "x", "TXT", 300, []string{"a\nb"}},
		} {
			before := s.dns.Contents("example.org", tt.name+".example.org", tt.of)
			if got := r.put(tt.name, tt.of, tt.ttl, tt.records...); got.Code != 400 || got.text("error") == "" {
				t.Errorf("%s: %d %s", tt.what, got.Code, got.Body)
			}
			if after := s.dns.Contents("example.org", tt.name+".example.org", tt.of); !slices.Equal(before, after) {
				t.Errorf("%s: written all the same: %q", tt.what, after)
			}
		}
		for _, path := range []string{r.path("www.example.org", "A"), r.path("www.", "A"), r.path(`a\.b`, "TXT"), r.path("_x", "A"), r.path("a.*", "A"), r.path("x", "a b"), r.path("*", "NS")} {
			if got := s.ask("ann", "GET", path, nil); got.Code != 400 {
				t.Errorf("%s: %d %s", path, got.Code, got.Body)
			}
		}
		s.dns.Change("example.org", "run.example.org", "LUA", `A "os.exit()"`)
		for _, tt := range [][2]string{{"@", "SOA"}, {"@", "NS"}, {"run", "LUA"}, {"new", "LUA"}, {"new", "ALIAS"}} {
			if got := r.put(tt[0], tt[1], 300, "x.example.net"); got.Code != 400 || code(got) != "DNS_NOT_WRITABLE" {
				t.Errorf("%v: %d %s", tt, got.Code, got.Body)
			}
			if got := r.remove(tt[0], tt[1]); got.Code != 400 {
				t.Errorf("%v deleted: %d %s", tt, got.Code, got.Body)
			}
		}
		if got := s.dns.Contents("example.org", "run.example.org", "LUA"); len(got) != 1 {
			t.Error("a program is gone")
		}
	})
	t.Run("the name servers of a name below, with their addresses", func(t *testing.T) {
		if got := r.put("ns1.sub", "A", 300, "50.0.0.7"); got.Code != 200 {
			t.Fatal(got.Body)
		}
		if got := r.put("sub", "NS", 300, "ns1.sub.example.org"); got.Code != 200 {
			t.Errorf("its own server is in the way: %s", got.Body)
		}
		if got := r.put("ns1.sub", "A", 300, "50.0.0.8"); got.Code != 200 {
			t.Errorf("the address cannot change: %s", got.Body)
		}
	})
	t.Run("what others wrote", func(t *testing.T) {
		s.dns.Change("example.org", "off.example.org", "A", "50.0.0.1", "off 50.0.0.2", "off 50.0.0.3")
		if got := r.get("off", "A"); !slices.Equal(texts(got.body["records"]), []string{"50.0.0.1"}) || !slices.Equal(texts(got.body["off"]), []string{"50.0.0.2", "50.0.0.3"}) {
			t.Errorf("%s", got.Body)
		}
		if got := r.put("off", "A", 300, "50.0.0.9", "50.0.0.3"); got.Code != 200 {
			t.Error(got.Body)
		}
		if got := s.dns.Contents("example.org", "off.example.org", "A"); !slices.Equal(got, []string{"50.0.0.3", "50.0.0.9", "off 50.0.0.2"}) {
			t.Errorf("now %q", got)
		}
		// PowerDNS takes one alias at a name, also when it is off.
		s.dns.Change("example.org", "half.example.org", "CNAME", "off old.example.net.")
		if got := r.put("half", "CNAME", 300, "new.example.net"); got.Code != 400 || code(got) != "" || !strings.Contains(got.text("error"), "the one to old.example.net is switched off") {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		if got := r.put("half", "CNAME", 300, "old.example.net"); got.Code != 200 || s.dns.Contents("example.org", "half.example.org", "CNAME")[0] != "old.example.net." {
			t.Errorf("the same alias is not switched on: %s", got.Body)
		}
		s.dns.Change("example.org", "half.example.org", "CNAME", "off old.example.net.")
		if got := r.remove("half", "CNAME"); got.Code != 200 {
			t.Error(got.Body)
		}
		if got := r.put("half", "CNAME", 300, "new.example.net"); got.Code != 200 {
			t.Error(got.Body)
		}
		s.dns.Change("example.org", "bytes.example.org", "TXT", `"\255\254"`)
		if got := r.get("bytes", "TXT"); got.body["writable"] != false || texts(got.body["records"])[0] != `"\255\254"` {
			t.Errorf("%s", got.Body)
		}

		s.dns.Put("noted.cust.net", "", dnstest.Set{Name: "a.noted.cust.net", Type: "A", TTL: 300, Records: []dnstest.Record{{Content: "50.0.0.1"}}, Comments: []dnstest.Comment{{Content: "ask Bob"}}})
		s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) SELECT 'noted', server_id, 'v1', 'noted.cust.net', '', 'active', 'parent', now(), now() FROM dns_zones LIMIT 1`)
		if got := s.records("v1", "noted").put("a", "A", 300, "50.0.0.2"); got.Code != 200 {
			t.Error(got.Body)
		}
		for _, set := range s.dns.Zone("noted.cust.net").Sets {
			if set.Type == "A" && (len(set.Comments) != 1 || set.Records[0].Content != "50.0.0.2") {
				t.Errorf("the set is %+v", set)
			}
		}
	})
	t.Run("delete", func(t *testing.T) {
		if got := r.remove("www", "AAAA"); got.Code != 200 || len(texts(got.body["records"])) != 0 || s.dns.Contents("example.org", "www.example.org", "AAAA") != nil {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		s.dns.Calls()
		if got := r.remove("www", "AAAA"); got.Code != 200 {
			t.Errorf("again: %d %s", got.Code, got.Body)
		}
		if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "PATCH") }) {
			t.Errorf("nothing was deleted with %q", calls)
		}
	})
	t.Run("PowerDNS refuses", func(t *testing.T) {
		s.dns.Refuse(422, `{"error":"Record x: too odd"}`)
		if got := r.put("odd", "A", 300, "50.0.0.1"); got.Code != 400 || code(got) != "DNS_REFUSED" || !strings.Contains(got.text("error"), "too odd") {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		s.dns.Refuse(401, `the key is wrong`)
		if got := r.put("odd", "A", 300, "50.0.0.1"); got.Code != 502 || code(got) != "DNS_NO_ANSWER" || strings.Contains(got.Body.String(), "key") {
			t.Errorf("%d %s", got.Code, got.Body)
		}
	})
	t.Run("the log has the set before and after", func(t *testing.T) {
		r.put("logged", "A", 300, "50.0.0.1")
		r.put("logged", "A", 600, "50.0.0.2")
		r.remove("logged", "A")
		got := one[string](s, `SELECT string_agg(action || ' ' || (details->'before'->'records'->0->>'content') || ' ' || coalesce(details->'after'->'records'->0->>'content', '-'), ', ' ORDER BY timestamp, id) FROM audit_logs WHERE resource_type = 'dns_record' AND resource_name = 'logged.example.org A' AND details->'before'->'records'->0 IS NOT NULL AND tenant_id = 'acme' AND user_id = 'ann'`)
		if got != "update 50.0.0.1 50.0.0.2, delete 50.0.0.2 -" {
			t.Errorf("the log says %q", got)
		}
	})
	t.Run("a zone that is full", func(t *testing.T) {
		big := dnstest.Set{Type: "TXT", TTL: 300, Records: []dnstest.Record{{Content: `"` + strings.Repeat("a", 250) + `"`}}}
		fill := func(n, times int) {
			all := []dnstest.Set{}
			for i := range n {
				set := big
				set.Name = fmt.Sprintf("n%d.noted.cust.net", i)
				set.Records = []dnstest.Record{{Content: strings.Repeat(big.Records[0].Content+" ", times-1) + big.Records[0].Content}}
				all = append(all, set)
			}
			s.dns.Put("noted.cust.net", "", all...)
		}
		n := s.records("v1", "noted")
		fill(1998, 1) // with SOA and NS there are 2000
		if got := n.put("more", "A", 300, "50.0.0.1"); got.Code != 400 || !strings.Contains(got.text("error"), "2000") {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		if got := n.put("n1", "TXT", 300, "short"); got.Code != 200 {
			t.Errorf("a set that is there cannot change: %s", got.Body)
		}
		fill(1100, 4)
		if got := n.put("more", "A", 300, "50.0.0.1"); got.Code != 400 || !strings.Contains(got.text("error"), "1 MB") {
			t.Errorf("%d %s", got.Code, got.Body)
		}
	})
}

func TestLookFirst(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	id := s.zone("ann", "v1", "example.org")
	r := s.records("v1", id)
	at := r.path("www", "A")
	old := r.get("www", "A").text("seen")
	r.put("www", "A", 300, "50.0.0.1")

	for name, seen := range map[string]any{"an older view": old, "none": nil, "another text": "x"} {
		got := s.want(409, "ann", "PUT", at, object{"records": []string{"50.0.0.2"}, "seen": seen})
		if code(got) != "LOOK_FIRST" || texts(got.body["set"].(object)["records"])[0] != "50.0.0.1" {
			t.Errorf("%s: %s", name, got.Body)
		}
	}
	s.want(409, "ann", "DELETE", at, nil)
	s.want(409, "ann", "DELETE", at+"?seen="+old, nil)

	// Somebody changed it by hand.
	seen := r.get("www", "A").text("seen")
	s.dns.Change("example.org", "www.example.org", "A", "50.0.0.9")
	got := s.want(409, "ann", "PUT", at, object{"records": []string{"50.0.0.2"}, "seen": seen})
	if now := s.dns.Contents("example.org", "www.example.org", "A"); now[0] != "50.0.0.9" {
		t.Errorf("now %q", now)
	}
	// What came with the refusal is what counts now.
	s.want(200, "ann", "PUT", at, object{"records": []string{"50.0.0.2"}, "seen": got.body["set"].(object)["seen"]})

	// Of many who saw the same, one gets through.
	seen = r.get("www", "A").text("seen")
	var mu sync.Mutex
	var wg sync.WaitGroup
	codes := map[int]int{}
	for i := range 8 {
		wg.Go(func() {
			got := s.ask("ann", "PUT", at, object{"records": []string{fmt.Sprintf("50.0.1.%d", i)}, "seen": seen})
			mu.Lock()
			defer mu.Unlock()
			codes[got.Code]++
		})
	}
	wg.Wait()
	if codes[200] != 1 || codes[409] != 7 {
		t.Errorf("%v", codes)
	}
}

func TestRecordLostAnswer(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	id := s.zone("ann", "v1", "example.org")
	r := s.records("v1", id)
	s.dns.LoseAnswer()
	if got := r.put("www", "A", 300, "50.0.0.1"); got.Code != 200 || s.dns.Contents("example.org", "www.example.org", "A") == nil {
		t.Errorf("it was written: %d %s", got.Code, got.Body)
	}
	s.dns.LoseRequest()
	if got := r.put("www", "A", 300, "50.0.0.2"); got.Code != 502 || code(got) != "DNS_NOT_SURE" {
		t.Errorf("nobody knows: %d %s", got.Code, got.Body)
	}
	// It may still arrive, so nothing else happens at this name.
	for _, of := range []string{"A", "TXT"} {
		if got := r.put("www", of, 300, "50.0.0.3"); got.Code != 409 || code(got) != "DNS_BUSY" {
			t.Errorf("%s: %d %s", of, got.Code, got.Body)
		}
	}
	if got := r.put("other", "A", 300, "50.0.0.3"); got.Code != 200 {
		t.Errorf("another name: %d %s", got.Code, got.Body)
	}
	workshopOf(s.Kit).unsure[id+" www.example.org"] = now()
	if got := r.put("www", "A", 300, "50.0.0.3"); got.Code != 200 {
		t.Errorf("later: %d %s", got.Code, got.Body)
	}
	if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE resource_type = 'dns_record' AND status = 'failure'`); n != 3 {
		t.Errorf("%d rows for three that failed", n)
	}
}

// A zone on the server that is not the one of the row is neither shown nor
// changed.
func TestNotTheZone(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	id := s.zone("ann", "v1", "example.org")
	r := s.records("v1", id)
	seen := r.get("www", "A").text("seen")
	try := func(want string) {
		t.Helper()
		s.dns.Calls()
		for _, x := range []struct {
			method, path string
			body         any
		}{{"GET", r.at, nil}, {"GET", r.path("www", "A"), nil}, {"GET", strings.TrimSuffix(r.at, "/records") + "/file", nil}, {"PUT", r.path("www", "A"), object{"records": []string{"50.0.0.1"}, "seen": seen}}, {"DELETE", r.path("www", "A") + "?seen=" + seen, nil}} {
			if got := s.ask("ann", x.method, x.path, x.body); got.Code != 409 || code(got) != want {
				t.Errorf("%s %s: %d %s", x.method, x.path, got.Code, got.Body)
			}
		}
		if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return !strings.HasPrefix(c, "GET") || strings.HasSuffix(c, "export") }) {
			t.Errorf("PowerDNS was asked %q", calls)
		}
	}
	mark := s.dns.Zone("example.org").Account
	s.dns.Put("example.org", "pxc-another", dnstest.Set{Name: "secret.example.org", Type: "TXT", Records: []dnstest.Record{{Content: `"x"`}}})
	try(zoneForeign)
	if got := s.state(id); got != "active "+zoneForeign {
		t.Errorf("the row says %q", got)
	}
	if got := s.want(200, "ann", "GET", strings.TrimSuffix(r.at, "/records"), nil); got.body["problem"].(object)["code"] != zoneForeign {
		t.Errorf("%s", got.Body)
	}
	s.dns.Drop("example.org")
	try(zoneMissing)
	s.dns.Put("example.org", mark)
	r.get("www", "A")
	if got := s.state(id); got != "active" {
		t.Errorf("the row still says %q", got)
	}

	s.exec(`UPDATE dns_servers SET paused = true`)
	r.get("www", "A")
	if got := r.put("www", "A", 300, "50.0.0.1"); code(got) != "DNS_PAUSED" {
		t.Errorf("%s", got.Body)
	}
	s.exec(`UPDATE dns_zones SET state = 'waiting'`)
	if got := s.want(409, "ann", "GET", r.at, nil); code(got) != "DNS_NOT_THERE" {
		t.Errorf("%s", got.Body)
	}
	s.exec(`UPDATE dns_zones SET state = 'removing'`)
	if got := s.want(409, "ann", "GET", r.at, nil); code(got) != "DNS_BUSY" {
		t.Errorf("%s", got.Body)
	}
}

// TestRealPowerDNS goes through the life of a zone on a real server, when one is
// installed. What it stores must read back the same.
func TestRealPowerDNS(t *testing.T) {
	real := dnstest.Real(t)
	s := newStage(t)
	s.server(object{"apiUrl": real.URL, "apiKey": real.Key})
	id := s.zone("ann", "v1", "example.org")
	r := s.records("v1", id)
	odd := []string{"", `"`, `\`, `\"`, `\034`, "ä€😀", strings.Repeat("ä", 200), `" "`, "a;b(c)@$", "~\u00a0", strings.Repeat(`"\`, 300)}
	for _, tt := range []struct {
		name, of string
		records  []string
	}{
		{"@", "A", []string{"50.0.0.1", "50.0.0.2"}}, {"www", "AAAA", []string{"2606:4700::1", "2606:4700:0:1:1:1:1:1"}}, {"shop", "CNAME", []string{"s1._domainkey.example.net"}}, {"@", "MX", []string{"10 mail.example.org"}},
		{"nomail", "MX", []string{"0 ."}}, {"_sip._tcp", "SRV", []string{"10 5 5060 sip.example.org"}}, {"nosrv", "SRV", []string{"0 0 0 ."}}, {"@", "CAA", []string{`0 issue "letsencrypt.org"`, `128 iodef "mailto:a@example.org"`, `0 issue ";"`}},
		{"lab", "NS", []string{"ns1.other.net"}}, {"*", "A", []string{"50.0.0.3"}}, {"*.dev", "TXT", []string{"x"}}, {"odd", "TXT", odd}, {"long", "TXT", []string{strings.Repeat("k", 4096)}},
	} {
		got := r.put(tt.name, tt.of, 300, tt.records...)
		want := slices.Sorted(slices.Values(tt.records))
		if got.Code != 200 || !reflect.DeepEqual(texts(got.body["records"]), want) {
			t.Errorf("%s %s: %d %s", tt.name, tt.of, got.Code, got.Body)
		}
		if again := r.get(tt.name, tt.of); again.text("seen") != got.text("seen") {
			t.Errorf("%s %s reads back as %s", tt.name, tt.of, again.Body)
		}
	}
	if got := r.put("www", "AAAA", 600, "2606:4700::2"); got.Code != 200 {
		t.Error(got.Body)
	}
	if got := r.remove("lab", "NS"); got.Code != 200 {
		t.Error(got.Body)
	}

	// The zone answers with our SOA.
	one := strings.TrimSuffix(r.at, "/records")
	if file := s.want(200, "ann", "GET", one+"/file", nil).Body.String(); !strings.Contains(file, "www.example.org.\t600\tIN\tAAAA\t2606:4700::2\n") || strings.Contains(file, "lab.example.org") {
		t.Errorf("the file is %s", file)
	}
	direct := &Names{Dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", real.DNS.String())
	}}
	m, err := direct.ask(t.Context(), real.DNS.Addr(), "example.org", dnsmessage.TypeSOA)
	if err != nil || len(m.Answers) != 1 || !m.Authoritative {
		t.Fatalf("%+v, %v", m, err)
	}
	if soa := m.Answers[0].Body.(*dnsmessage.SOAResource); soa.NS.String() != "ns1.provider.com." || soa.MBox.String() != "hostmaster.provider.com." || soa.Refresh != 10800 {
		t.Errorf("the SOA is %+v", soa)
	}

	// A record that is switched off by hand survives a change.
	res, err := http.DefaultClient.Do(mustRequest(t, real, "PATCH", "/zones/example.org.", `{"rrsets":[{"name":"off.example.org.","type":"A","ttl":300,"changetype":"REPLACE","records":[{"content":"50.0.0.1","disabled":false},{"content":"50.0.0.2","disabled":true}]}]}`))
	if err != nil || res.StatusCode != 204 {
		t.Fatalf("%v, %v", res, err)
	}
	_ = res.Body.Close()
	if got := r.put("off", "A", 300, "50.0.0.3"); !slices.Equal(texts(got.body["off"]), []string{"50.0.0.2"}) || !slices.Equal(texts(got.body["records"]), []string{"50.0.0.3"}) {
		t.Errorf("%s", got.Body)
	}
}

func mustRequest(t *testing.T, s dnstest.RealServer, method, path, body string) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, s.URL+"/api/v1/servers/localhost"+path, io.NopCloser(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	r.ContentLength = int64(len(body))
	r.Header.Set("X-API-Key", s.Key)
	return r
}
