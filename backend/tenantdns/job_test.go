package tenantdns

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// glance does what the job does each minute, and checks that PowerDNS got nothing
// but questions.
func (s *stage) glance() {
	s.Helper()
	s.dns.Calls()
	if err := look(s.Context(), s.Kit); err != nil {
		s.Fatal(err)
	}
	if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return !strings.HasPrefix(c, "GET ") }) {
		s.Errorf("the job sent %q", calls)
	}
}

func (s *stage) alerts() (out []string) {
	s.Helper()
	found, err := findingsOf(s.Kit)(s.Context())
	if err != nil {
		s.Fatal(err)
	}
	for tenant, all := range found {
		for _, f := range all {
			out = append(out, tenant+" "+f.Severity+" "+f.Name+": "+f.Message)
		}
	}
	return out
}

func TestLooks(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	row := func(id, name, state string, ago time.Duration) {
		t.Helper()
		if _, err := s.DB.Exec(t.Context(), `INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, sent_at, created_at) VALUES ($1, $2, 'v1', $3, 'pxc-' || $1, $4, 'proof', $5, $6, $6)`, id, server, name, state, now().Add(proofLasts), now().Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a server that stopped in the middle", func(t *testing.T) {
		row("made", "made.org", making, 2*time.Minute)
		s.dns.Put("made.org", "pxc-made")
		row("fresh", "fresh.org", making, 30*time.Second)
		s.dns.Put("fresh.org", "pxc-fresh")
		row("soon", "soon.org", making, 90*time.Second)
		row("never", "never.org", making, 3*time.Minute)
		row("other", "other.org", making, 3*time.Minute)
		s.dns.Put("other.org", "")
		row("gone", "gone.org", removing, 90*time.Second)
		row("still", "still.org", removing, 90*time.Second)
		s.dns.Put("still.org", "pxc-still")
		row("kept", "kept.org", removing, 3*time.Minute)
		s.dns.Put("kept.org", "pxc-kept")
		row("again", "again.org", removing, 3*time.Minute)
		s.dns.Put("again.org", "")
		s.glance()
		for id, want := range map[string]string{"made": "active", "fresh": "making", "soon": "making", "never": "waiting " + notMade, "other": "waiting " + nameTaken,
			"gone": "gone", "still": "removing", "kept": "active " + notRemoved, "again": "active " + zoneForeign} {
			if got := s.state(id); got != want {
				t.Errorf("%s: %q, want %q", id, got, want)
			}
		}
		if s.dns.Zone("kept.org") == nil || s.dns.Zone("again.org") == nil {
			t.Error("the job deleted a zone")
		}
		// While the server is away, nobody knows more.
		row("away", "away.org", making, 5*time.Minute)
		s.dns.Down(true)
		if err := look(t.Context(), s.Kit); err != nil {
			t.Error(err)
		}
		s.dns.Down(false)
		if got := s.state("away"); got != "making" {
			t.Errorf("away: %q", got)
		}
	})
	t.Run("a name below a parent domain is held", func(t *testing.T) {
		row("shop", "shop.cust.net", removing, 90*time.Second)
		s.glance()
		if got := one[string](s, `SELECT tenant_id || ' ' || vdc_id FROM dns_freed WHERE name = 'shop.cust.net'`); got != "acme v1" {
			t.Errorf("held for %q", got)
		}
	})
	t.Run("what ran out", func(t *testing.T) {
		s.exec(`DELETE FROM dns_zones`)
		row("old", "old.org", waiting, 0)
		s.exec(`UPDATE dns_zones SET until = now() AT TIME ZONE 'UTC' - interval '1 minute'`, `UPDATE dns_freed SET until = now() AT TIME ZONE 'UTC' - interval '1 minute'`)
		row("new", "new.org", waiting, 0)
		s.glance()
		if s.state("old") != "gone" || s.state("new") != "waiting" || one[int](s, `SELECT count(*) FROM dns_freed`) != 0 {
			t.Error("the wrong ones are left")
		}
	})

	hour := func() {
		s.exec(`UPDATE dns_servers SET looked_at = looked_at - interval '2 hours'`)
		s.glance()
	}
	t.Run("what does not fit", func(t *testing.T) {
		s.exec(`DELETE FROM dns_zones`)
		for _, name := range []string{"made.org", "fresh.org", "other.org", "still.org", "kept.org", "again.org"} {
			s.dns.Drop(name)
		}
		row("fine", "fine.org", active, time.Hour)
		s.dns.Put("fine.org", "pxc-fine")
		row("miss", "miss.org", active, time.Hour)
		row("swap", "swap.org", active, time.Hour)
		s.dns.Put("swap.org", "")
		s.dns.Put("lost.org", "pxc-lost")
		s.dns.Put("theirs.org", "customer 42")
		row("up", "up.org", active, time.Hour)
		s.dns.Put("up.org", "pxc-up")
		s.dns.Put("below.up.org", "")
		s.dns.Put("cust.net", "")
		s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES ('sub', '` + server + `', 'v1', 'sub.cust.net', 'pxc-sub', 'active', 'parent', now(), now())`)
		s.dns.Put("sub.cust.net", "pxc-sub")
		hour()
		for id, want := range map[string]string{"fine": "active", "miss": "active " + zoneMissing, "swap": "active " + zoneForeign, "up": "active", "sub": "active"} {
			if got := s.state(id); got != want {
				t.Errorf("%s: %q, want %q", id, got, want)
			}
		}
		got := s.alerts()
		for _, want := range []string{"default crit miss.org: The DNS zone miss.org is not on the server any more", "default crit swap.org: ", "default warn lost.org: ", "default warn up.org: The DNS zones up.org and below.up.org answer for the same names"} {
			if !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, want) }) {
				t.Errorf("no alert %q in %q", want, got)
			}
		}
		if len(got) != 4 {
			t.Errorf("the alerts are %q", got)
		}
	})
	t.Run("a list that breaks off says nothing", func(t *testing.T) {
		s.dns.Broken(true)
		hour()
		if got := s.state("fine"); got != "active" {
			t.Errorf("fine.org is %q", got)
		}
		if got := s.alerts(); len(got) != 5 || !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "default warn Main: ") }) {
			t.Errorf("the alerts are %q", got)
		}
		s.dns.Broken(false)
	})
	t.Run("and all is well again", func(t *testing.T) {
		s.dns.Put("miss.org", "pxc-miss")
		s.dns.Put("swap.org", "pxc-swap")
		s.dns.Drop("lost.org")
		s.dns.Drop("below.up.org")
		s.glance() // the last look failed, so it does not wait an hour
		if got := s.alerts(); len(got) != 0 || s.state("miss") != "active" || s.state("swap") != "active" {
			t.Errorf("the alerts are %q", got)
		}
		s.dns.Drop("miss.org")
		s.glance()
		if got := s.alerts(); len(got) != 0 {
			t.Errorf("it looked again at once: %q", got)
		}
	})
	t.Run("a zone that came after everybody gave up", func(t *testing.T) {
		row("late", "late.org", waiting, time.Hour)
		row("import", "import.org", waiting, time.Hour)
		s.exec(`UPDATE dns_zones SET sent_at = NULL WHERE id = 'import'`, `UPDATE dns_zones SET problem = 'DNS_NOT_MADE' WHERE id = 'late'`)
		s.dns.Put("late.org", "pxc-late")
		s.dns.Put("import.org", "pxc-import")
		row("patient", "patient.org", waiting, time.Hour)
		s.dns.Put("patient.org", "")
		// Of two, one can have the name.
		row("first", "two.org", active, time.Hour)
		s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, created_at) VALUES ('second', '` + server + `', 'v2', 'two.org', 'pxc-second', 'waiting', 'proof', now() + interval '1 day', now())`)
		s.dns.Put("two.org", "pxc-second")
		s.dns.Put("miss.org", "pxc-miss")
		hour()
		for id, want := range map[string]string{"late": "active", "import": "active", "patient": "waiting", "first": "active " + zoneForeign, "second": "waiting"} {
			if got := s.state(id); got != want {
				t.Errorf("%s: %q, want %q", id, got, want)
			}
		}
		if got := s.alerts(); len(got) != 1 || !strings.HasPrefix(got[0], "default crit two.org: ") {
			t.Errorf("the alerts are %q", got)
		}
		s.exec(`DELETE FROM dns_zones WHERE name = 'two.org'`)
		s.dns.Drop("two.org")
		s.dns.Drop("miss.org")
	})
	t.Run("a server that is paused is looked at", func(t *testing.T) {
		s.exec(`UPDATE dns_servers SET paused = true`)
		hour()
		if got := s.alerts(); len(got) != 1 {
			t.Errorf("the alerts are %q", got)
		}
	})
}

// A zone that is made or deleted while the list is read is not lost.
func TestFindingsMeanwhile(t *testing.T) {
	there := []remote{{Name: "new.org", Account: "pxc-new"}, {Name: "old.org", Account: "pxc-old"}}
	fresh, old := zone{ID: "new", Name: "new.org", Mark: "pxc-new", State: active}, zone{ID: "old", Name: "old.org", Mark: "pxc-old", State: removing}
	if got := (server{}).findings([]zone{old}, []zone{fresh}, there); len(got) != 0 {
		t.Errorf("found %+v", got)
	}
	if got := (server{}).findings(nil, nil, there); len(got) != 2 {
		t.Errorf("found %+v", got)
	}

	// Its tenant deletes it, and perhaps makes it again.
	row := zone{ID: "a", Name: "gone.org", Mark: "pxc-a", State: active}
	leaving, again := row, row
	leaving.State = removing
	again.ID, again.Mark = "b", "pxc-b"
	for what, there := range map[string][]remote{isMissing: {}, isForeign: {{Name: "gone.org", Account: "pxc-b"}}, isRelated: {{Name: "gone.org", Account: "pxc-a"}, {Name: "www.gone.org", Account: "x"}}} {
		for how, after := range map[string][]zone{"gone": nil, "leaving": {leaving}, "made again": {again}} {
			if got := (server{}).findings([]zone{row}, after, there); slices.ContainsFunc(got, func(f finding) bool { return f.Kind != isLost }) {
				t.Errorf("%s, %s: found %+v", what, how, got)
			}
		}
		if got := (server{}).findings([]zone{row}, []zone{row}, there); len(got) == 0 || !slices.ContainsFunc(got, func(f finding) bool { return f.Kind == what && f.Row == "a" }) {
			t.Errorf("%s: found %+v", what, got)
		}
	}
}

// A provider without a DNS server has a job that touches nothing.
func TestNoServerNoLease(t *testing.T) {
	s := newStage(t)
	if err := tend(t.Context(), s.Kit, nil, look); err != nil {
		t.Error(err)
	}
	if n := one[int](s, `SELECT count(*) FROM scheduler_leases`); n != 0 {
		t.Error("it took the lease")
	}
}

func TestDNSAlerts(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	s.zone("ann", "v1", "example.org")
	s.dns.Drop("example.org")
	s.glance()
	if n := one[int](s, `SELECT count(*) FROM dns_servers WHERE id = $1 AND jsonb_array_length(found) = 1`, server); n != 1 {
		t.Fatal("nothing was found")
	}
	s.dns.Put("lost.org", "pxc-lost", dnstest.Set{Name: "a.lost.org", Type: "A", Records: []dnstest.Record{{Content: "50.0.0.1"}}})
	r := s.want(200, "root", "GET", "/admin/dns-servers/"+server+"/zones", nil)
	var said []string
	for _, v := range r.body["zones"].([]any) {
		z := v.(object)
		said = append(said, z["name"].(string)+" "+z["state"].(string)+" "+strings.Join(texts(z["problems"]), "; "))
	}
	if want := []string{"example.org active The DNS zone example.org is not on the server any more", "lost.org  The DNS zone lost.org has a mark of ProxCenter, and belongs to no virtual datacenter"}; !slices.Equal(said, want) {
		t.Errorf("the provider sees %q", said)
	}
}
