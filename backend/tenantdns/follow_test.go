package tenantdns

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// boxes are things whose address can change, by the vDC and their id.
type boxes struct {
	at map[string]string
	// after is called once, when somebody has just looked for one.
	after func()
}

func (b *boxes) find(_ context.Context, _ authz.Querier, vdc, id string) (*netip.Addr, string, error) {
	text := b.at[vdc+" "+id]
	if do := b.after; do != nil {
		b.after = nil
		do()
	}
	if text == "" {
		return nil, "", nil
	}
	a := netip.MustParseAddr(text)
	return &a, "the box " + id, nil
}

// follows makes public addresses and boxes things that records can follow. v1 has the
// addresses 203.0.113.10 (ten) and .11 (eleven), and v2 has .12 (twelve).
func (s *stage) follows() *boxes {
	s.Helper()
	b := &boxes{at: map[string]string{}}
	Follow(s.Kit, Source{Kind: PublicIP, Find: held.Find})
	Follow(s.Kit, Source{Kind: "box", Find: b.find})
	s.exec(`INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, created_at, updated_at)
		VALUES ('p', 'Main', 'c1', 'vmbr1', 'vmbr1', 0, '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`)
	for id, on := range map[string][3]string{"ten": {"203.0.113.10", "v1", "acme"}, "eleven": {"203.0.113.11", "v1", "acme"}, "twelve": {"203.0.113.12", "v2", "beta"}} {
		s.holds(id, on[0], on[1], on[2])
	}
	return b
}

func (s *stage) holds(id, address, vdc, tenant string) {
	s.Helper()
	s.exec(`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, busy)
		VALUES ('` + id + `', '` + address + `', 'p', 'Main', '` + vdc + `', '` + vdc + `', '` + tenant + `', '` + tenant + `', 'BC:24:11:00:00:01', now(), true)`)
}

// moved says that something changed, in a transaction of its own.
func (s *stage) moved(kind, id string, statements ...string) {
	s.Helper()
	if err := pgx.BeginFunc(s.Context(), s.DB, func(tx pgx.Tx) error {
		for _, sql := range statements {
			if _, err := tx.Exec(s.Context(), sql); err != nil {
				return err
			}
		}
		return Changed(s.Context(), tx, kind, id)
	}); err != nil {
		s.Fatal(err)
	}
}

const givesBack = `UPDATE public_ips SET given_back_at = now(), rest_until = now() + interval '1 day' WHERE id = `

// tends does what the job does each minute.
func (s *stage) tends() {
	s.Helper()
	if err := look(s.Context(), s.Kit); err != nil {
		s.Fatal(err)
	}
}

// follow lets a set follow something, as somebody who has just looked at it.
func (s sets) follow(name, of, kind, id string) reply {
	s.Helper()
	return s.ask("ann", "PUT", s.path(name, of), object{"follow": object{"kind": kind, "id": id}, "seen": s.get(name, of).text("seen")})
}

func (s sets) letGo(name, of string) reply {
	s.Helper()
	return s.ask("ann", "PUT", s.path(name, of), object{"follow": nil, "seen": s.get(name, of).text("seen")})
}

// state is how it is with what a set follows, or "" when it follows nothing.
func (r reply) follows() string {
	f, _ := r.body["follows"].(object)
	if f == nil {
		return ""
	}
	return strings.TrimSpace(strings.Join([]string{f["state"].(string), f["kind"].(string), f["id"].(string), f["address"].(string)}, " "))
}

func TestFollow(t *testing.T) {
	s := newStage(t)
	s.server(object{"ttl": object{"least": 60, "most": 7200}})
	b := s.follows()
	id := s.zone("ann", "v1", "example.org")
	r := s.records("v1", id)
	is := func(t *testing.T, name string, want ...string) {
		t.Helper()
		if got := s.dns.Contents("example.org", name+".example.org", "A"); !slices.Equal(got, want) {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	links := func(name string) int {
		return one[int](s, `SELECT count(*) FROM dns_links WHERE name = $1`, name+".example.org")
	}
	wrote := func() bool {
		return slices.ContainsFunc(s.dns.Calls(), func(c string) bool { return !strings.HasPrefix(c, "GET ") })
	}

	t.Run("one that is chosen", func(t *testing.T) {
		got := r.follow("www", "A", PublicIP, "ten")
		if got.Code != 200 || got.follows() != "ok public-ip ten 203.0.113.10" || got.body["writable"] != false || got.body["ttl"] != 3600.0 || got.text("why") == "" {
			t.Fatalf("%d %s", got.Code, got.Body)
		}
		is(t, "www", "203.0.113.10")
		if again := r.get("www", "A"); again.Body.String() != got.Body.String() {
			t.Errorf("%s\nand %s", got.Body, again.Body)
		}
		for _, v := range s.want(200, "vic", "GET", r.at, nil).body["sets"].([]any) {
			if v := v.(object); (v["follows"] != nil) != (v["name"] == "www") {
				t.Errorf("the list has %v", v)
			}
		}
		if row := one[string](s, `SELECT details->'follows'->>'address' FROM audit_logs WHERE resource_type = 'dns_record' AND resource_name = 'www.example.org A' AND user_id = 'ann'`); row != "203.0.113.10" {
			t.Errorf("the log has %q", row)
		}
		// Another one takes its place at once.
		if got := r.follow("www", "A", PublicIP, "eleven"); got.follows() != "ok public-ip eleven 203.0.113.11" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		is(t, "www", "203.0.113.11")
		// It can also be named by itself.
		if got := r.follow("www", "A", PublicIP, "203.0.113.10"); got.follows() != "ok public-ip ten 203.0.113.10" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		r.follow("www", "A", PublicIP, "eleven")
		s.tends()
		if s.dns.Calls(); links("www") != 1 {
			t.Error("there is more than one row")
		}
	})
	t.Run("what is refused", func(t *testing.T) {
		s.holds("old", "203.0.113.13", "v1", "acme")
		s.exec(givesBack + `'old'`)
		r.put("mail", "MX", 300, "10 mail.example.net")
		r.put("shop", "CNAME", 300, "www.example.net")
		s.dns.Calls()
		for what, x := range map[string]struct{ name, of, kind, id string }{
			"the address of another vDC": {"x", "A", PublicIP, "twelve"}, "the same by itself": {"x", "A", PublicIP, "203.0.113.12"}, "one that was given back": {"x", "A", PublicIP, "old"}, "one that is not there": {"x", "A", PublicIP, "none"},
			"no id": {"x", "A", PublicIP, ""}, "an unknown kind": {"x", "A", "moon", "ten"}, "an IPv6 record": {"x", "AAAA", PublicIP, "ten"}, "a text": {"x", "TXT", PublicIP, "ten"},
			"an alias at the name": {"shop", "A", PublicIP, "ten"},
		} {
			if got := r.follow(x.name, x.of, x.kind, x.id); got.Code != 400 || got.text("error") == "" {
				t.Errorf("%s: %d %s", what, got.Code, got.Body)
			}
		}
		if a, b := r.follow("x", "A", PublicIP, "twelve"), r.follow("x", "A", PublicIP, "none"); a.Body.String() != b.Body.String() {
			t.Errorf("a tenant learns that another one has it: %s and %s", a.Body, b.Body)
		}
		seen := r.get("x", "A").text("seen")
		for what, body := range map[string]object{"records too": {"follow": object{"kind": PublicIP, "id": "ten"}, "records": []string{"50.0.0.1"}, "seen": seen}, "a text": {"follow": "ten", "seen": seen}, "a TTL that is too long": {"follow": object{"kind": PublicIP, "id": "ten"}, "ttl": 9999, "seen": seen}} {
			if got := s.ask("ann", "PUT", r.path("x", "A"), body); got.Code != 400 {
				t.Errorf("%s: %d %s", what, got.Code, got.Body)
			}
		}
		if got := s.ask("ann", "PUT", r.path("x", "A"), object{"follow": object{"kind": PublicIP, "id": "ten"}, "seen": "older"}); code(got) != "LOOK_FIRST" {
			t.Errorf("an older view: %s", got.Body)
		}
		for user, status := range map[string]int{"olga": 403, "vic": 403, "bob": 404, "": 401} {
			s.want(status, user, "PUT", r.path("x", "A"), object{"follow": object{"kind": PublicIP, "id": "ten"}, "seen": seen})
			s.want(status, user, "PUT", r.path("www", "A"), object{"follow": nil, "seen": r.get("www", "A").text("seen")})
		}
		if wrote() || links("x") != 0 {
			t.Error("something was written")
		}
	})
	t.Run("nobody edits it by hand", func(t *testing.T) {
		s.dns.Calls()
		for what, got := range map[string]reply{"a change": r.put("www", "A", 300, "50.0.0.1"), "a deletion": r.remove("www", "A")} {
			if got.Code != 409 || code(got) != "DNS_FOLLOWS" {
				t.Errorf("%s: %d %s", what, got.Code, got.Body)
			}
		}
		if wrote() {
			t.Error("something was written")
		}
	})
	t.Run("let go of", func(t *testing.T) {
		r.follow("free", "A", PublicIP, "ten")
		s.dns.Calls()
		for range 2 { // again changes nothing
			if got := r.letGo("free", "A"); got.Code != 200 || got.follows() != "" || got.body["writable"] != true || !slices.Equal(texts(got.body["records"]), []string{"203.0.113.10"}) {
				t.Errorf("%d %s", got.Code, got.Body)
			}
		}
		if wrote() || links("free") != 0 {
			t.Error("the record did not stay as it was")
		}
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE resource_name = 'free.example.org A' AND details->>'letGo' = 'public-ip ten'`); n != 1 {
			t.Errorf("%d rows of the log", n)
		}
		if got := r.put("free", "A", 300, "50.0.0.1"); got.Code != 200 {
			t.Errorf("%d %s", got.Code, got.Body)
		}
	})
	t.Run("an address that changes", func(t *testing.T) {
		b.at["v1 a"] = "50.0.0.1"
		s.dns.Change("example.org", "box.example.org", "A", "50.0.9.9", "off 50.0.9.8")
		if got := r.follow("box", "A", "box", "a"); got.follows() != "ok box a 50.0.0.1" {
			t.Fatalf("%d %s", got.Code, got.Body)
		}
		is(t, "box", "50.0.0.1", "off 50.0.9.8")
		s.dns.Calls()
		b.at["v1 a"] = "50.0.0.2"
		s.moved("box", "a")
		if wrote() {
			t.Error("the change waited for the DNS server")
		}
		if got := r.get("box", "A"); got.follows() != "due box a 50.0.0.2" {
			t.Errorf("before it is written: %s", got.Body)
		}
		s.tends()
		is(t, "box", "50.0.0.2", "off 50.0.9.8")
		if got := r.get("box", "A"); got.follows() != "ok box a 50.0.0.2" || got.body["ttl"] != 300.0 {
			t.Errorf("%s", got.Body)
		}
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE resource_name = 'box.example.org A' AND tenant_id = 'acme' AND user_id IS NULL AND action = 'update'`); n != 1 {
			t.Errorf("%d rows of the log", n)
		}
		s.dns.Calls()
		s.tends()
		if wrote() {
			t.Error("it is written again")
		}
		// It changes once more while the job writes.
		b.at["v1 a"] = "50.0.0.3"
		s.moved("box", "a")
		b.after = func() { b.at["v1 a"] = "50.0.0.4"; s.moved("box", "a") }
		s.tends()
		is(t, "box", "50.0.0.3", "off 50.0.9.8")
		s.tends()
		is(t, "box", "50.0.0.4", "off 50.0.9.8")
	})
	t.Run("an address that goes", func(t *testing.T) {
		delete(b.at, "v1 a")
		s.moved("box", "a")
		s.tends()
		is(t, "box", "off 50.0.9.8")
		if links("box") != 0 || r.get("box", "A").follows() != "" {
			t.Error("it is still followed")
		}
		s.holds("thirteen", "203.0.113.14", "v1", "acme")
		r.follow("gone", "A", PublicIP, "thirteen")
		s.moved(PublicIP, "thirteen", givesBack+`'thirteen'`)
		s.tends()
		is(t, "gone")
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE resource_name = 'gone.example.org A' AND tenant_id = 'acme' AND action = 'delete'`); links("gone") != 0 || n != 1 {
			t.Errorf("%d rows of the log", n)
		}
	})
	t.Run("changed by hand", func(t *testing.T) {
		b.at["v1 b"] = "50.0.1.1"
		r.follow("hand", "A", "box", "b")
		s.dns.Change("example.org", "hand.example.org", "A", "50.0.1.1", "50.0.7.7")
		if got := r.get("hand", "A"); got.follows() != "changed box b 50.0.1.1" {
			t.Errorf("%s", got.Body)
		}
		b.at["v1 b"] = "50.0.1.2"
		s.moved("box", "b")
		s.tends()
		is(t, "hand", "50.0.1.1", "50.0.7.7")
		s.dns.Calls()
		if s.tends(); len(slices.DeleteFunc(s.dns.Calls(), func(c string) bool { return !strings.Contains(c, "example.org") })) != 0 {
			t.Error("it is looked at again and again")
		}
		// A person decides, for the address or against it.
		if got := r.follow("hand", "A", "box", "b"); got.follows() != "ok box b 50.0.1.2" {
			t.Errorf("%s", got.Body)
		}
		is(t, "hand", "50.0.1.2")
		s.dns.Change("example.org", "hand.example.org", "A", "50.0.7.7")
		delete(b.at, "v1 b")
		s.moved("box", "b")
		s.tends()
		is(t, "hand", "50.0.7.7")
		if got := r.get("hand", "A"); got.follows() != "changed box b" {
			t.Errorf("what it followed is gone: %s", got.Body)
		}
		if got := r.letGo("hand", "A"); got.follows() != "" || got.body["writable"] != true {
			t.Errorf("%s", got.Body)
		}
	})
	t.Run("a DNS server that is off, or paused", func(t *testing.T) {
		b.at["v1 c"] = "50.0.2.1"
		r.follow("off", "A", "box", "c")
		b.at["v1 c"] = "50.0.2.2"
		s.dns.Down(true)
		s.moved("box", "c")
		s.tends()
		s.dns.Down(false)
		s.exec(`UPDATE dns_servers SET paused = true`)
		s.dns.Calls()
		if s.tends(); wrote() {
			t.Error("a server that is paused was written to")
		}
		is(t, "off", "50.0.2.1")
		s.exec(`UPDATE dns_servers SET paused = false`)
		s.tends()
		is(t, "off", "50.0.2.2")
	})
	t.Run("answers that get lost", func(t *testing.T) {
		b.at["v1 d"] = "50.0.3.1"
		s.dns.LoseAnswer()
		if got := r.follow("lost", "A", "box", "d"); got.follows() != "ok box d 50.0.3.1" {
			t.Errorf("it was written: %d %s", got.Code, got.Body)
		}
		s.dns.LoseRequest()
		if got := r.follow("late", "A", "box", "d"); got.Code != 502 || code(got) != "DNS_NOT_SURE" || links("late") != 1 {
			t.Errorf("nobody knows: %d %s", got.Code, got.Body)
		}
		if s.tends(); s.dns.Contents("example.org", "late.example.org", "A") != nil {
			t.Error("the job did not wait for the request to arrive")
		}
		workshopOf(s.Kit).unsure[id+" late.example.org"] = now()
		s.tends()
		is(t, "late", "50.0.3.1")
		// The job loses one, too.
		b.at["v1 d"] = "50.0.3.2"
		s.dns.LoseAnswer()
		s.moved("box", "d")
		s.tends()
		is(t, "lost", "50.0.3.2")
		is(t, "late", "50.0.3.2")
	})
	t.Run("PowerDNS refuses", func(t *testing.T) {
		s.dns.Refuse(422, `{"error":"too odd"}`)
		if got := r.follow("odd", "A", "box", "d"); got.Code != 400 || code(got) != "DNS_REFUSED" || links("odd") != 0 {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		s.dns.Refuse(401, `no`)
		if got := r.follow("www", "A", "box", "d"); got.Code != 502 || code(got) != "DNS_NO_ANSWER" {
			t.Errorf("%d %s", got.Code, got.Body)
		}
		if got := r.get("www", "A"); !strings.HasSuffix(got.follows(), "public-ip eleven 203.0.113.11") {
			t.Errorf("what it followed before is lost: %s", got.Body)
		}
		s.tends()
		is(t, "www", "203.0.113.11")
		if got := r.get("www", "A"); got.follows() != "ok public-ip eleven 203.0.113.11" {
			t.Errorf("%s", got.Body)
		}
	})
	t.Run("a kind that nobody knows stays", func(t *testing.T) {
		s.exec(`UPDATE dns_links SET kind = 'moon', asked = asked + 1 WHERE name = 'www.example.org'`)
		s.tends()
		is(t, "www", "203.0.113.11")
		s.exec(`UPDATE dns_links SET kind = 'public-ip' WHERE kind = 'moon'`)
	})
	t.Run("not the zone any more", func(t *testing.T) {
		mark := s.dns.Zone("example.org").Account
		s.dns.Alter("example.org", func(z *dnstest.Zone) { z.Account = "intruder" })
		b.at["v1 d"] = "50.0.3.3"
		s.moved("box", "d")
		s.dns.Calls()
		if s.tends(); wrote() {
			t.Error("a zone of somebody else was changed")
		}
		s.dns.Alter("example.org", func(z *dnstest.Zone) { z.Account = mark })
		r.get("www", "A") // finds that it is ours again
		s.tends()
		is(t, "lost", "50.0.3.3")
	})
	t.Run("it goes back while somebody chooses it", func(t *testing.T) {
		s.holds("race", "203.0.113.15", "v1", "acme")
		seen := r.get("race", "A").text("seen")
		var got reply
		_ = apitest.Behind(t, s.Kit, []string{`SELECT FROM public_ips WHERE id = 'race' FOR UPDATE`, givesBack + `'race'`}, func() error {
			got = s.ask("ann", "PUT", r.path("race", "A"), object{"follow": object{"kind": PublicIP, "id": "race"}, "seen": seen})
			return nil
		})
		if got.Code != 400 || links("race") != 0 {
			t.Errorf("%d %s", got.Code, got.Body)
		}
	})
	t.Run("the zone goes", func(t *testing.T) {
		s.want(200, "ann", "DELETE", under("v1")+"/"+id+"?name=example.org", nil)
		if n := one[int](s, `SELECT count(*) FROM dns_links`); n != 0 {
			t.Errorf("%d rows are left", n)
		}
	})
}

// An address of a pool that the vDC does not have is shown with a warning, because
// somebody else can have it or get it.
func TestStrangeAddress(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	s.follows()
	r := s.records("v1", s.zone("ann", "v1", "shop.cust.net"))
	for name, x := range map[string]struct {
		of, at string
		warns  bool
	}{
		"mine": {"A", "203.0.113.10", false}, "theirs": {"A", "203.0.113.12", true}, "nobodys": {"A", "203.0.113.20", true}, "outside": {"A", "203.0.113.21", false},
		"far": {"A", "50.0.0.1", false}, "six": {"AAAA", "2606:4700::1", false}, "text": {"TXT", "203.0.113.12", false},
	} {
		got := r.put(name, x.of, 300, x.at)
		if warns := got.text("warning") != ""; got.Code != 200 || warns != x.warns {
			t.Errorf("%s: %d %s", name, got.Code, got.Body)
		}
		if x.warns && !strings.Contains(got.text("warning"), x.at) {
			t.Errorf("%s: %s", name, got.text("warning"))
		}
	}
	for _, v := range s.want(200, "ann", "GET", r.at, nil).body["sets"].([]any) {
		if v := v.(object); (v["warning"] != "") != (v["name"] == "theirs" || v["name"] == "nobodys") {
			t.Errorf("the list has %v", v)
		}
	}
	s.exec(givesBack + `'ten'`)
	if got := r.get("mine", "A"); got.text("warning") == "" {
		t.Errorf("after it was given back: %s", got.Body)
	}
}

// Settle has the running job write at once, and not at its next minute.
func TestSettle(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	s.follows()
	r := s.records("v1", s.zone("ann", "v1", "shop.cust.net"))
	r.follow("www", "A", PublicIP, "ten")
	ctx, stop := context.WithCancel(t.Context())
	over := make(chan struct{})
	go func() { defer close(over); watch(s.Kit)(ctx) }()
	defer func() { stop(); <-over }()
	s.moved(PublicIP, "ten", givesBack+`'ten'`)
	Settle(s.Kit)
	for range 100 {
		if s.dns.Contents("shop.cust.net", "www.shop.cust.net", "A") == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the record is still there after five seconds")
}
