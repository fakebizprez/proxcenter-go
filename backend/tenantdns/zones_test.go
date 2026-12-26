package tenantdns

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

func code(r reply) string { return r.text("code") }

func TestMakeZone(t *testing.T) {
	s := newStage(t)
	if r := s.want(200, "ann", "GET", under("v1"), nil); r.body["most"] != 0.0 || len(r.body["zones"].([]any)) != 0 {
		t.Errorf("without a server: %s", r.Body)
	}
	if r := s.want(409, "ann", "POST", under("v1"), object{"name": "example.org"}); code(r) != "DNS_NOT_ALLOWED" {
		t.Errorf("without a server: %s", r.Body)
	}
	s.server(nil)

	t.Run("below a parent domain", func(t *testing.T) {
		r := s.want(201, "ann", "POST", under("v1"), object{"name": "Shop.cust.net"})
		if r.text("name") != "shop.cust.net" || r.text("state") != "active" || r.text("basis") != "parent" || r.body["proof"] != nil || r.body["problem"] != nil || r.body["nameServers"].([]any)[1] != "ns2.provider.com" {
			t.Errorf("the zone is %s", r.Body)
		}
		z := s.dns.Zone("shop.cust.net")
		if z == nil || z.Kind != "Native" || z.SOAEdit != "DEFAULT" || !strings.HasPrefix(z.Account, "pxc-") || len(z.Account) != 28 {
			t.Fatalf("PowerDNS has %+v", z)
		}
		if soa := s.dns.Contents("shop.cust.net", "shop.cust.net", "SOA"); len(soa) != 1 || soa[0] != "ns1.provider.com. hostmaster.provider.com. 0 10800 3600 604800 3600" {
			t.Errorf("the SOA is %q", soa)
		}
		if ns := s.dns.Contents("shop.cust.net", "shop.cust.net", "NS"); !slices.Equal(ns, []string{"ns1.provider.com.", "ns2.provider.com."}) {
			t.Errorf("the name servers are %q", ns)
		}
	})
	t.Run("a domain of its own", func(t *testing.T) {
		s.dns.Calls()
		r := s.want(201, "ann", "POST", under("v1"), object{"name": "München.org"})
		proof := r.body["proof"].(object)
		if r.text("name") != "xn--mnchen-3ya.org" || r.text("unicode") != "münchen.org" || r.text("state") != "waiting" || proof["record"] != "_proxcenter-challenge.xn--mnchen-3ya.org" || len(proof["value"].(string)) != len("proxcenter-verification=")+64 {
			t.Errorf("the zone is %s", r.Body)
		}
		if calls := s.dns.Calls(); calls != nil {
			t.Errorf("PowerDNS heard of it: %q", calls)
		}
		again := s.want(201, "ann", "POST", under("v1"), object{"name": "xn--mnchen-3ya.org"})
		if again.text("id") != r.text("id") || again.body["proof"].(object)["value"] != proof["value"] {
			t.Errorf("the same domain again is %s", again.Body)
		}
		at := under("v1") + "/" + r.text("id")
		if r := s.want(409, "ann", "POST", at+"/prove", nil); code(r) != "DNS_NOT_PROVEN" || s.dns.Zone("xn--mnchen-3ya.org") != nil {
			t.Errorf("without the record: %s", r.Body)
		}
		if r := s.want(429, "ann", "POST", at+"/prove", nil); code(r) != "DNS_TOO_SOON" || r.Header().Get("Retry-After") != "10" {
			t.Errorf("right again: %s", r.Body)
		}
		s.publish("xn--mnchen-3ya.org", "proxcenter-verification=other")
		s.later(11 * time.Second)
		if r := s.want(409, "ann", "POST", at+"/prove", nil); len(r.body["asked"].([]any)) != 1 || r.body["asked"].([]any)[0].(object)["server"] != "ns.hoster.net" {
			t.Errorf("another value: %s", r.Body)
		}
		s.publish("xn--mnchen-3ya.org", proof["value"].(string))
		s.later(11 * time.Second)
		if r := s.want(200, "ann", "POST", at+"/prove", nil); r.text("state") != "active" || r.body["proof"] != nil || s.dns.Zone("xn--mnchen-3ya.org") == nil {
			t.Errorf("proven: %s", r.Body)
		}
		s.want(200, "ann", "POST", at+"/prove", nil) // it is there
	})
	t.Run("the domain points here already", func(t *testing.T) {
		id := s.proven("ann", "v1", "points.org")
		s.domains = append(s.domains, "points.org NS ns1.provider.com")
		s.world.Serve("50.0.0.1", "org", s.domains...)
		if r := s.want(409, "ann", "POST", under("v1")+"/"+id+"/prove", nil); code(r) != "DNS_POINTS_HERE" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("look", func(t *testing.T) {
		id := s.proven("ann", "v1", "look.org")
		if r := s.want(200, "vic", "POST", under("v1")+"/"+one[string](s, `SELECT id FROM dns_zones WHERE name = 'shop.cust.net'`)+"/look", nil); r.body["pointsHere"] != true || r.body["found"].([]any)[0] != "ns1.provider.com" {
			t.Errorf("a zone below a parent domain: %s", r.Body)
		}
		if r := s.want(200, "vic", "POST", under("v1")+"/"+id+"/look", nil); r.body["pointsHere"] != false || r.body["found"].([]any)[0] != "ns.hoster.net" {
			t.Errorf("%s", r.Body)
		}
		s.want(429, "ann", "POST", under("v1")+"/"+id+"/look", nil)
		s.later(11 * time.Second)
		many := slices.Clone(s.domains)
		for n := range 9 {
			many = append(many, fmt.Sprintf("look.org NS n%d.hoster.net", n))
		}
		s.world.Serve("50.0.0.1", "org", many...)
		if r := s.want(409, "vic", "POST", under("v1")+"/"+id+"/look", nil); code(r) != "DNS_NOT_FOUND" || r.text("error") != tooMany {
			t.Errorf("a crowd: %s", r.Body)
		}
		s.later(11 * time.Second)
		if r := s.want(409, "ann", "POST", under("v1")+"/"+id+"/prove", nil); code(r) != "DNS_NOT_PROVEN" || r.text("error") != tooMany {
			t.Errorf("a crowd: %s", r.Body)
		}
		s.world.Serve("50.0.0.1", "org", s.domains...)
	})
	t.Run("what is refused", func(t *testing.T) {
		for _, name := range []string{"", "org", "no name", "_dmarc.example.org", "a.cust.net", "ab.cust.net", "xn--mnchen-3ya.cust.net", strings.Repeat("a.", 118) + "org"} {
			if r := s.ask("ann", "POST", under("v1"), object{"name": name}); r.Code != 400 {
				t.Errorf("%q: %d %s", name, r.Code, r.Body)
			}
		}
		s.dns.Put("theirs.org", "")
		s.dns.Put("cust.net", "", dnstest.Set{Name: "used.cust.net", Type: "A", Records: []dnstest.Record{{Content: "50.0.0.9", Disabled: true}}})
		said := map[string]bool{}
		for _, name := range []string{"co.uk", "panel.provider.com", "shop.cust.net", "x.shop.cust.net", "www.cust.net", "used.cust.net", "cust.net", "example.lan"} {
			r := s.ask("ann", "POST", under("v1"), object{"name": name})
			if r.Code != 409 || code(r) != nameTaken {
				t.Errorf("%q: %d %s", name, r.Code, r.Body)
			}
			said[r.Body.String()] = true
		}
		if len(said) != 1 {
			t.Errorf("a tenant learns why: %v", said)
		}
		// Whether the server has a zone is only told to who proved the domain.
		id := s.proven("ann", "v1", "theirs.org")
		if r := s.want(409, "ann", "POST", under("v1")+"/"+id+"/prove", nil); code(r) != nameTaken || s.dns.Zone("theirs.org").Account != "" {
			t.Errorf("a zone of the provider: %s", r.Body)
		}
		s.want(200, "ann", "GET", under("v1")+"/"+id, nil)
		s.want(404, "ann", "GET", under("v1")+"/none", nil)
	})
	t.Run("two try for one domain", func(t *testing.T) {
		a, b := s.proven("ann", "v1", "both.org"), s.want(201, "bob", "POST", under("v2"), object{"name": "both.org"}).text("id")
		s.want(200, "ann", "POST", under("v1")+"/"+a+"/prove", nil)
		if r := s.want(409, "bob", "POST", under("v2")+"/"+b+"/prove", nil); code(r) != "DNS_NOT_PROVEN" {
			t.Errorf("without the record: %s", r.Body)
		}
		s.publish("both.org", one[string](s, `SELECT proof FROM dns_zones WHERE id = $1`, b))
		s.later(11 * time.Second)
		if r := s.want(409, "bob", "POST", under("v2")+"/"+b+"/prove", nil); code(r) != nameTaken {
			t.Errorf("proven later than the other: %s", r.Body)
		}
	})
	t.Run("a proof runs out", func(t *testing.T) {
		id := s.proven("ann", "v3", "late.org")
		s.exec(`UPDATE dns_zones SET until = now() AT TIME ZONE 'UTC' - interval '1 minute' WHERE id = '` + id + `'`)
		if r := s.want(409, "ann", "POST", under("v3")+"/"+id+"/prove", nil); code(r) != "DNS_PROOF_OVER" {
			t.Errorf("%s", r.Body)
		}
		if r := s.want(201, "ann", "POST", under("v3"), object{"name": "late.org"}); r.text("id") == id {
			t.Error("the old value counts again")
		}
	})
	t.Run("too many that wait", func(t *testing.T) {
		for n := range 10 {
			s.want(201, "bob", "POST", under("v2"), object{"name": fmt.Sprintf("many%d.org", n)})
			if n == 8 {
				break // both.org waits too
			}
		}
		if r := s.want(409, "bob", "POST", under("v2"), object{"name": "many.org"}); code(r) != "DNS_TOO_MANY" {
			t.Errorf("%s", r.Body)
		}
		s.want(201, "bob", "POST", under("v2"), object{"name": "many3.org"})
	})
	t.Run("a server that is paused or gone", func(t *testing.T) {
		id := s.proven("ann", "v3", "paused.org")
		if r := s.want(200, "ann", "GET", under("v3")+"/"+id, nil); r.body["paused"] != false {
			t.Errorf("%s", r.Body)
		}
		s.exec(`UPDATE dns_servers SET paused = true`)
		s.dns.Calls()
		if r := s.want(200, "ann", "GET", under("v3")+"/"+id, nil); r.body["paused"] != true {
			t.Errorf("%s", r.Body)
		}
		if r := s.want(409, "ann", "POST", under("v3")+"/"+id+"/prove", nil); code(r) != "DNS_PAUSED" {
			t.Errorf("%s", r.Body)
		}
		if r := s.want(409, "ann", "POST", under("v3"), object{"name": "paused.cust.net"}); code(r) != "DNS_PAUSED" {
			t.Errorf("%s", r.Body)
		}
		if calls := s.dns.Calls(); calls != nil {
			t.Errorf("it was asked: %q", calls)
		}
		s.exec(`UPDATE dns_servers SET paused = false`)
		s.dns.Down(true)
		if r := s.want(502, "ann", "POST", under("v3"), object{"name": "away.cust.net"}); code(r) != "DNS_NO_ANSWER" || strings.Contains(r.Body.String(), "127.0.0.1") {
			t.Errorf("%s", r.Body)
		}
		s.dns.Down(false)
		s.dns.Broken(true)
		s.want(502, "ann", "POST", under("v3"), object{"name": "away.cust.net"})
		s.dns.Broken(false)
		if n := one[int](s, `SELECT count(*) FROM dns_zones WHERE name = 'away.cust.net'`); n != 0 {
			t.Error("a row is left of nothing")
		}
	})
	t.Run("the log", func(t *testing.T) {
		if got := one[string](s, `SELECT string_agg(DISTINCT action, ' ' ORDER BY action) FROM audit_logs WHERE category = 'dns' AND resource_type = 'dns_zone' AND status = 'success' AND resource_name = 'xn--mnchen-3ya.org' AND resource_id <> '' AND tenant_id = 'acme'`); got != "create prove" {
			t.Errorf("the actions are %q", got)
		}
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE action = 'read' OR details->>'route' LIKE '%look'`); n != 0 {
			t.Errorf("%d rows for looking", n)
		}
	})
}

// Many ask at once, and each name and each place is given once.
func TestLastPlace(t *testing.T) {
	s := newStage(t)
	id := s.server(nil)
	atOnce := func(n int, f func(int) reply) map[int]int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		out := map[int]int{}
		for i := range n {
			wg.Go(func() {
				r := f(i)
				mu.Lock()
				defer mu.Unlock()
				out[r.Code]++
			})
		}
		wg.Wait()
		return out
	}
	s.want(200, "ann", "GET", under("v1"), nil) // the session is there
	if got := atOnce(12, func(i int) reply {
		return s.ask("ann", "POST", under("v1"), object{"name": fmt.Sprintf("place%d.cust.net", i)})
	}); got[201] != 5 || got[409] != 7 {
		t.Errorf("one place after the other: %v", got)
	}
	if n := one[int](s, `SELECT count(*) FROM dns_zones WHERE state = 'active'`); n != 5 {
		t.Errorf("%d zones with a limit of 5", n)
	}
	s.grant(id, "v3", 100)
	if got := atOnce(8, func(int) reply { return s.ask("ann", "POST", under("v3"), object{"name": "same.cust.net"}) }); got[201] != 1 || got[409] != 7 {
		t.Errorf("one name: %v", got)
	}
	names := []string{"a.org", "x.a.org", "y.x.a.org", "z.a.org"}
	ids := []string{}
	for _, name := range names {
		ids = append(ids, s.proven("ann", "v3", name))
	}
	if got := atOnce(4, func(i int) reply { return s.ask("ann", "POST", under("v3")+"/"+ids[i]+"/prove", nil) }); got[200] == 0 || got[200] == 4 {
		t.Errorf("names above and below each other: %v", got)
	}
	var there []string
	for _, name := range names {
		if s.dns.Zone(name) != nil {
			there = append(there, name)
		}
	}
	for i, a := range there {
		for _, b := range there[i+1:] {
			if related(a, b) {
				t.Errorf("%s and %s are both there", a, b)
			}
		}
	}

	// Names that are held fill the limit too.
	s.exec(`INSERT INTO dns_freed (name, server_id, tenant_id, vdc_id, until, created_at) VALUES ('one.cust.net', 'x', 'beta', 'v2', now() + interval '9 days', now()), ('two.cust.net', 'x', 'beta', 'v2', now() + interval '9 days', now()), ('old.cust.net', 'x', 'beta', 'v2', now() - interval '9 days', now())`)
	s.grant(id, "v2", 2)
	if r := s.want(409, "bob", "POST", under("v2"), object{"name": "three.cust.net"}); code(r) != "DNS_LIMIT" {
		t.Errorf("%s", r.Body)
	}
	if r := s.want(200, "bob", "GET", under("v2"), nil); r.body["used"] != 2.0 || len(r.body["held"].([]any)) != 2 {
		t.Errorf("%s", r.Body)
	}
	s.want(201, "bob", "POST", under("v2"), object{"name": "one.cust.net"}) // it counts once
	if r := s.want(200, "bob", "GET", under("v2"), nil); r.body["used"] != 2.0 || len(r.body["held"].([]any)) != 1 {
		t.Errorf("%s", r.Body)
	}
	if r := s.want(409, "ann", "POST", under("v3"), object{"name": "two.cust.net"}); code(r) != nameTaken {
		t.Errorf("a name held for another tenant: %s", r.Body)
	}
}

// What was decided while a request waited for its turn counts.
func TestMakeAfterOthers(t *testing.T) {
	const lock = `SELECT pg_advisory_xact_lock(hashtext('tenant-dns'))`
	s := newStage(t)
	server := s.server(nil)
	behind := func(want int, code, path string, body any, statements ...string) {
		t.Helper()
		var r reply
		_ = apitest.Behind(t, s.Kit, statements, func() error { r = s.ask("ann", "POST", path, body); return nil })
		if r.Code != want || r.text("code") != code {
			t.Errorf("%d %s, want %d %s", r.Code, r.Body, want, code)
		}
	}
	s.want(200, "ann", "GET", under("v1"), nil) // the session is there
	row := func(id, vdc, name string) string {
		return `INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES ('` + id + `', '` + server + `', '` + vdc + `', '` + name + `', '` + id + `', 'making', 'proof', now(), now())`
	}
	shop := object{"name": "shop.cust.net"}
	behind(409, nameTaken, under("v1"), shop, lock, row("a", "v2", "shop.cust.net"))
	behind(409, nameTaken, under("v1"), object{"name": "example.org"}, lock, row("b", "v2", "www.example.org"))
	s.exec(`DELETE FROM dns_zones`)
	behind(409, "DNS_LIMIT", under("v1"), shop, lock, `UPDATE dns_grants SET most = 0 WHERE vdc_id = 'v1'`)
	s.grant(server, "v1", 5)
	behind(409, nameTaken, under("v1"), shop, lock, `UPDATE dns_grants SET parents = '{}' WHERE vdc_id = 'v1'`)
	s.grant(server, "v1", 5)
	behind(409, "DNS_PAUSED", under("v1"), shop, lock, `UPDATE dns_servers SET paused = true`)
	s.exec(`UPDATE dns_servers SET paused = false`)
	if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "POST") }) {
		t.Errorf("PowerDNS was asked %q", calls)
	}

	// The virtual datacenter goes at this moment.
	behind(404, "", under("v1"), object{"name": "example.org"}, `SELECT FROM vdcs WHERE id = 'v1' FOR UPDATE`, `UPDATE vdcs SET id = 'elsewhere' WHERE id = 'v1'`)
	s.exec(`UPDATE vdcs SET id = 'v1' WHERE id = 'elsewhere'`)
	behind(404, "", under("v1"), shop, `SELECT FROM vdcs WHERE id = 'v1' FOR UPDATE`, `DELETE FROM vdcs WHERE id = 'v1'`)
	if s.dns.Zone("shop.cust.net") != nil {
		t.Error("a zone is left without an owner")
	}
}

// One virtual datacenter does not have the server ask for many domains at once.
func TestOneLookAtATime(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	var ids []string
	for _, name := range []string{"a.org", "b.org", "c.org"} {
		ids = append(ids, s.proven("ann", "v1", name))
	}
	var busy, most atomic.Int32
	ask := NamesOf(s.Kit).LookupNS
	NamesOf(s.Kit).LookupNS = func(ctx context.Context, zone string) ([]string, error) {
		n := busy.Add(1)
		defer busy.Add(-1)
		if n > most.Load() {
			most.Store(n)
		}
		time.Sleep(20 * time.Millisecond)
		return ask(ctx, zone)
	}
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			path := "/look"
			if i == 0 {
				path = "/prove"
			}
			if r := s.ask("ann", "POST", under("v1")+"/"+id+path, nil); r.Code != 200 {
				t.Errorf("%d %s", r.Code, r.Body)
			}
		})
	}
	wg.Wait()
	if n := most.Load(); n != 1 {
		t.Errorf("%d looks at once", n)
	}
}

func TestMakeLostAnswer(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	at := under("v1")
	row := func(name string) string { return one[string](s, `SELECT id FROM dns_zones WHERE name = $1`, name) }

	t.Run("it was made", func(t *testing.T) {
		s.dns.LoseAnswer()
		if r := s.want(201, "ann", "POST", at, object{"name": "made.cust.net"}); r.text("state") != "active" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("nobody knows", func(t *testing.T) {
		s.dns.LoseRequest()
		if r := s.want(502, "ann", "POST", at, object{"name": "lost.cust.net"}); code(r) != "DNS_NOT_SURE" || s.state(row("lost.cust.net")) != "making" {
			t.Errorf("%s", r.Body)
		}
		// The request may still arrive, so nobody gets the name.
		if r := s.want(409, "bob", "POST", under("v2"), object{"name": "lost.cust.net"}); code(r) != nameTaken {
			t.Errorf("%s", r.Body)
		}
		if r := s.want(409, "ann", "POST", at+"/"+row("lost.cust.net")+"/prove", nil); code(r) != "DNS_BUSY" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("PowerDNS refuses", func(t *testing.T) {
		s.dns.Refuse(422, `{"error":"no backend at 10.1.2.3"}`)
		r := s.want(502, "ann", "POST", at, object{"name": "refused.cust.net"})
		if code(r) != notMade || strings.Contains(r.Body.String(), "10.1.2.3") || s.state(row("refused.cust.net")) != "waiting DNS_NOT_MADE" {
			t.Errorf("%s", r.Body)
		}
		s.later(11 * time.Second)
		if r := s.want(200, "ann", "POST", at+"/"+row("refused.cust.net")+"/prove", nil); r.text("state") != "active" || r.body["problem"] != nil {
			t.Errorf("another try: %s", r.Body)
		}
	})
	t.Run("the first request came after all", func(t *testing.T) {
		s.dns.LoseRequest()
		s.want(502, "ann", "POST", at, object{"name": "slow.cust.net"})
		s.exec(`UPDATE dns_zones SET state = 'waiting' WHERE name = 'slow.cust.net'`)
		s.dns.Put("slow.cust.net", one[string](s, `SELECT mark FROM dns_zones WHERE name = 'slow.cust.net'`))
		if r := s.want(200, "ann", "POST", at+"/"+row("slow.cust.net")+"/prove", nil); r.text("state") != "active" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("somebody else made it meanwhile", func(t *testing.T) {
		s.dns.Refuse(409, "Conflict")
		if r := s.want(409, "ann", "POST", at, object{"name": "conflict.cust.net"}); code(r) != nameTaken || s.state(row("conflict.cust.net")) != "waiting DNS_NAME_TAKEN" {
			t.Errorf("%s", r.Body)
		}
	})
}

// While the DNS server refuses to make zones, the attempts do not pile up.
func TestTooManyAttempts(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	s.grant(server, "v1", 1)
	for n := range 10 {
		s.dns.Refuse(422, "no")
		if r := s.want(502, "ann", "POST", under("v1"), object{"name": fmt.Sprintf("try%d.cust.net", n)}); code(r) != notMade {
			t.Errorf("%s", r.Body)
		}
	}
	s.dns.Calls()
	if r := s.want(409, "ann", "POST", under("v1"), object{"name": "more.cust.net"}); code(r) != "DNS_TOO_MANY" {
		t.Errorf("%s", r.Body)
	}
	if n := one[int](s, `SELECT count(*) FROM dns_zones`); n != 10 {
		t.Errorf("%d rows", n)
	}
	if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return !strings.HasPrefix(c, "GET ") }) {
		t.Errorf("PowerDNS was asked %q", calls)
	}
	// The provider is not kept from giving a name, and a name that waits is no new one.
	s.want(201, "root", "POST", "/admin/dns-servers/"+server+"/zones", object{"name": "given.org", "vdcId": "v1", "reason": "x"})
	s.grant(server, "v1", 2)
	s.want(201, "ann", "POST", under("v1"), object{"name": "try3.cust.net"})
}

func TestMakeOnce(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	ask := func(name string) reply {
		return s.ask("ann", "POST", under("v1"), object{"name": name}, "Idempotency-Key", "one")
	}
	a, b := ask("shop.cust.net"), ask("shop.cust.net")
	if a.Code != 201 || b.Code != 201 || a.text("id") != b.text("id") || b.Header().Get("Idempotency-Replayed") != "true" {
		t.Errorf("%d %s and %d %s", a.Code, a.Body, b.Code, b.Body)
	}
	if n := len(slices.DeleteFunc(s.dns.Calls(), func(c string) bool { return !strings.HasPrefix(c, "POST") })); n != 1 {
		t.Errorf("%d requests to make one zone", n)
	}
	if r := ask("other.cust.net"); r.Code != 422 || r.body["look"].(object)["name"] != "shop.cust.net" {
		t.Errorf("%d %s", r.Code, r.Body)
	}
	again := func() reply {
		return s.ask("ann", "POST", under("v1"), object{"name": "taken.cust.net"}, "Idempotency-Key", "two")
	}
	s.dns.LoseRequest()
	if r := again(); r.Code != 502 || code(r) != "ONCE_UNKNOWN" {
		t.Errorf("a lost request: %d %s", r.Code, r.Body)
	}
	if r := again(); r.Code != 409 || code(r) != "ONCE_UNKNOWN" {
		t.Errorf("and again: %d %s", r.Code, r.Body)
	}
	// A refusal changed nothing, so the key is free.
	refused := func() reply {
		return s.ask("ann", "POST", under("v1"), object{"name": "www.cust.net"}, "Idempotency-Key", "three")
	}
	if a, b := refused(), refused(); code(a) != nameTaken || code(b) != nameTaken {
		t.Errorf("%s and %s", a.Body, b.Body)
	}
}
