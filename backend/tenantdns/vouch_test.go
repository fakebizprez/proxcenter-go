package tenantdns

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

func TestVouch(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	at := "/admin/dns-servers/" + server + "/zones"
	give := func(status int, name, vdc string) reply {
		t.Helper()
		return s.want(status, "root", "POST", at, object{"name": name, "vdcId": vdc, "reason": "They called"})
	}
	t.Run("who", func(t *testing.T) {
		s.role("looks", "admin.settings.view")
		s.role("gives", "admin.settings.vdcs")
		s.user("looks", "default", "looks", "global", "")
		s.user("gives", "default", "gives", "global", "")
		body := object{"name": "who.org", "vdcId": "v1", "reason": "x"}
		for _, user := range []string{"looks", "ann"} {
			s.want(403, user, "POST", at, body)
		}
		s.want(201, "gives", "POST", at, body)
		s.want(200, "looks", "GET", at, nil)
		s.want(403, "ann", "GET", at, nil)
	})
	t.Run("without a proof", func(t *testing.T) {
		if r := give(201, "points.org", "v1"); r.text("state") != "active" || r.text("basis") != "provider" || s.dns.Zone("points.org") == nil {
			t.Errorf("%s", r.Body)
		}
		if got := one[string](s, `SELECT resource_name || ' ' || (details->>'reason') || ' ' || (details->>'vdcId') || ' ' || user_id FROM audit_logs WHERE action = 'vouch' AND resource_name = 'points.org'`); got != "points.org They called v1 root" {
			t.Errorf("the log has %q", got)
		}
	})
	t.Run("no reason", func(t *testing.T) {
		for _, reason := range []string{"", "  ", strings.Repeat("a", 501)} {
			s.want(400, "root", "POST", at, object{"name": "why.org", "vdcId": "v1", "reason": reason})
		}
		if s.dns.Zone("why.org") != nil {
			t.Error("it was made")
		}
	})
	t.Run("a zone that exists", func(t *testing.T) {
		s.dns.Put("old.org", "", dnstest.Set{Name: "www.old.org", Type: "A", TTL: 60, Records: []dnstest.Record{{Content: "50.0.0.1"}}})
		s.dns.Calls()
		r := give(201, "old.org", "v1")
		if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "POST") }) {
			t.Errorf("it was made again: %q", calls)
		}
		if mark := s.dns.Zone("old.org").Account; mark != one[string](s, `SELECT mark FROM dns_zones WHERE id = $1`, r.text("id")) || mark == "" {
			t.Errorf("the mark is %q", mark)
		}
		if got := s.records("v1", r.text("id")).get("www", "A"); texts(got.body["records"])[0] != "50.0.0.1" {
			t.Errorf("its records: %s", got.Body)
		}
		s.dns.Put("lost.org", "pxc-lost")
		give(201, "lost.org", "v1")
	})
	t.Run("a foreign mark", func(t *testing.T) {
		s.dns.Put("theirs.org", "customer 42")
		if r := give(409, "theirs.org", "v1"); !strings.Contains(r.text("error"), "customer 42") || s.dns.Zone("theirs.org").Account != "customer 42" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("a zone that was replaced goes back to its row", func(t *testing.T) {
		id := s.zone("ann", "v3", "swap.org")
		s.dns.Put("swap.org", "")
		s.glance()
		if r := give(201, "swap.org", "v3"); r.text("id") != id || r.body["problem"] != nil || s.dns.Zone("swap.org").Account == "" {
			t.Errorf("%s", r.Body)
		}
		if r := give(409, "swap.org", "v1"); code(r) != nameTaken {
			t.Errorf("another virtual datacenter: %s", r.Body)
		}
	})
	t.Run("what is refused all the same", func(t *testing.T) {
		s.zone("bob", "v2", "taken.org")
		s.dns.Put("zone.org", "")
		for name, why := range map[string]string{"taken.org": "virtual datacenter already", "sub.taken.org": "taken.org", "sub.zone.org": "zone.org", "co.uk": "suffix", "panel.provider.com": "ProxCenter", "a.b.cust.net": "parent"} {
			if r := give(409, name, "v1"); code(r) != nameTaken || !strings.Contains(strings.ToLower(r.text("error")), strings.ToLower(why)) {
				t.Errorf("%s: %s", name, r.Body)
			}
		}
		give(400, "no name", "v1")
		give(404, "free.org", "none")
		apitest.Connect(t, s.Kit, "c3", "https://127.0.0.1:1", "x")
		s.exec(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v4', 'acme', 'c3', 'None', 'none', 'vdc-acme-none')`)
		give(409, "free.org", "v4") // no grant
	})
	t.Run("a tenant repeats what failed", func(t *testing.T) {
		s.dns.Refuse(422, "no")
		give(502, "later.org", "v1")
		id := one[string](s, `SELECT id FROM dns_zones WHERE name = 'later.org' AND state = 'waiting'`)
		// Since then the provider made a zone for itself.
		s.dns.Put("later.org", "")
		if r := s.want(409, "ann", "POST", under("v1")+"/"+id+"/prove", nil); code(r) != nameTaken || s.dns.Zone("later.org").Account != "" {
			t.Errorf("a tenant got the zone of the provider: %s", r.Body)
		}
		s.dns.Drop("later.org")
		s.later(11 * time.Second)
		s.want(200, "ann", "POST", under("v1")+"/"+id+"/prove", nil)
	})
	t.Run("a label of the list", func(t *testing.T) {
		if r := give(201, "mail.cust.net", "v3"); r.text("state") != "active" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("a lost answer", func(t *testing.T) {
		s.dns.Put("slow.org", "")
		s.dns.LoseAnswer()
		give(201, "slow.org", "v3")
		s.dns.Put("slower.org", "")
		s.dns.LoseRequest()
		if r := give(502, "slower.org", "v3"); code(r) != "DNS_NOT_SURE" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("once", func(t *testing.T) {
		s.grant(server, "v2", 10)
		body := object{"name": "once.org", "vdcId": "v2", "reason": "x"}
		a, b := s.want(201, "root", "POST", at, body, "Idempotency-Key", "k"), s.want(201, "root", "POST", at, body, "Idempotency-Key", "k")
		if a.text("id") != b.text("id") || b.Header().Get("Idempotency-Replayed") != "true" {
			t.Errorf("%s and %s", a.Body, b.Body)
		}
	})
	t.Run("the names that are held", func(t *testing.T) {
		id := s.zone("bob", "v2", "held.cust.net")
		s.drop(200, "bob", "v2", id, "held.cust.net")
		r := s.want(200, "root", "GET", at, nil)
		held := r.body["held"].([]any)
		if len(held) != 1 || held[0].(object)["name"] != "held.cust.net" || held[0].(object)["tenantName"] != "Beta" || held[0].(object)["vdcName"] != "Two" {
			t.Errorf("%v", held)
		}
		s.dns.Down(true)
		if r := s.want(200, "root", "GET", at, nil); r.text("problem") == "" || len(r.body["zones"].([]any)) == 0 {
			t.Errorf("while the server is away: %s", r.Body)
		}
		s.dns.Down(false)
	})
}
