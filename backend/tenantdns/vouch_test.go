package tenantdns

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// With the kind Master, a second real server fetches what a tenant writes. It only
// does so when the serial grew, and a zone made with pdnsutil has no setting for
// that.
func TestRealPowerDNSSecond(t *testing.T) {
	first, second := dnstest.Real(t, "primary=yes"), dnstest.Real(t, "secondary=yes")
	s := newStage(t)
	server := s.server(object{"apiUrl": first.URL, "apiKey": first.Key, "kind": "Master"})
	first.Util("create-zone", "old.org", "ns1.provider.com")
	first.Util("add-record", "old.org", "www", "A", "50.0.0.1")
	first.Util("set-kind", "old.org", "primary")
	names := &Names{Dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", second.DNS.String())
	}}
	has := func(name, address string) bool {
		m, err := names.ask(t.Context(), second.DNS.Addr(), name, dnsmessage.TypeA)
		return err == nil && slices.Equal(addressesIn(m.Answers, name), []netip.Addr{netip.MustParseAddr(address)})
	}
	for name, id := range map[string]string{
		"made.org": s.zone("ann", "v1", "made.org"),
		"old.org":  s.want(201, "root", "POST", "/admin/dns-servers/"+server+"/zones", object{"name": "old.org", "vdcId": "v1", "reason": "x"}).text("id"),
	} {
		second.Util("create-secondary-zone", name, first.DNS.String())
		for _, address := range []string{"50.0.0.2", "50.0.0.3"} {
			if got := s.records("v1", id).put("new", "A", 300, address); got.Code != 200 {
				t.Fatal(got.Body)
			}
			first.Control("notify-host", name, second.DNS.String())
			for until := time.Now().Add(10 * time.Second); !has("new."+name, address); time.Sleep(50 * time.Millisecond) {
				if time.Now().After(until) {
					t.Fatalf("%s: the second server never fetched %s", name, address)
				}
			}
		}
	}
	if !has("www.old.org", "50.0.0.1") {
		t.Error("the records of the zone that was given away are gone")
	}
}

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
		if got := one[string](s, `SELECT resource_name || ' ' || (details->>'reason') || ' ' || (details->>'vdcId') || ' ' || (details->>'existed') || ' ' || user_id FROM audit_logs WHERE action = 'vouch' AND resource_name = 'points.org' AND tenant_id = 'default'`); got != "points.org They called v1 false root" {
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
		if got := one[string](s, `SELECT string_agg(resource_name || ' ' || (details->>'existed'), ', ' ORDER BY resource_name) FROM audit_logs WHERE action = 'vouch' AND resource_name IN ('old.org', 'lost.org') AND tenant_id = 'default'`); got != "lost.org true, old.org true" {
			t.Errorf("the log does not say that the zones were there: %q", got)
		}
	})
	t.Run("other name servers see what a tenant writes", func(t *testing.T) {
		check := func(name, id, setting string) {
			t.Helper()
			before := s.dns.Zone(name).Serial()
			if got := s.records("v3", id).put("new", "A", 300, "50.0.0.2"); got.Code != 200 {
				t.Fatal(got.Body)
			}
			if z := s.dns.Zone(name); z.Serial() <= before || z.SOAEdit != setting || z.Kind != "Master" {
				t.Errorf("%s: the serial went from %d to %d, with %q", name, before, z.Serial(), z.SOAEdit)
			}
		}
		master := func(z *dnstest.Zone) { z.Kind = "Master" }
		s.dns.Put("quiet.org", "")
		s.dns.Alter("quiet.org", master)
		id := give(201, "quiet.org", "v3").text("id")
		check("quiet.org", id, "DEFAULT")
		// One that somebody put in its place has no setting again.
		s.dns.Put("quiet.org", "")
		s.dns.Alter("quiet.org", master)
		give(201, "quiet.org", "v3")
		check("quiet.org", id, "DEFAULT")
		// What the provider chose stays.
		s.dns.Put("chosen.org", "")
		s.dns.Alter("chosen.org", func(z *dnstest.Zone) { z.Kind, z.SOAEdit = "Master", "INCREASE" })
		check("chosen.org", give(201, "chosen.org", "v3").text("id"), "INCREASE")
		for _, id := range []string{id, one[string](s, `SELECT id FROM dns_zones WHERE name = 'chosen.org'`)} {
			s.drop(200, "ann", "v3", id, one[string](s, `SELECT name FROM dns_zones WHERE id = $1`, id))
		}
	})
	// unchanged checks that nothing but questions went to PowerDNS.
	unchanged := func(what string) {
		t.Helper()
		if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return !strings.HasPrefix(c, "GET ") }) {
			t.Errorf("%s: PowerDNS was asked %q", what, calls)
		}
	}
	t.Run("a copy of a zone elsewhere", func(t *testing.T) {
		for _, kind := range []string{"Slave", "Secondary", "Consumer"} {
			s.dns.Put("copy.org", "")
			s.dns.Alter("copy.org", func(z *dnstest.Zone) { z.Kind = kind })
			s.dns.Calls()
			if r := give(409, "copy.org", "v1"); code(r) != nameTaken || !strings.Contains(r.text("error"), "copy of a zone") || s.dns.Zone("copy.org").Account != "" {
				t.Errorf("%s: %s", kind, r.Body)
			}
			unchanged(kind)
		}
		if n := one[int](s, `SELECT count(*) FROM dns_zones WHERE name = 'copy.org'`); n != 0 {
			t.Error("a row is left")
		}
		s.dns.Drop("copy.org")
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

		// Its row does not make the zone of somebody else ours.
		for _, tt := range []struct {
			what, account, kind, why string
		}{
			{"one of another program", "customer 42", "Native", "customer 42"},
			{"a copy", "", "Slave", "copy of a zone"},
			{"one of another row", one[string](s, `SELECT mark FROM dns_zones WHERE name = 'old.org'`), "Native", "belongs to a virtual datacenter"},
		} {
			s.dns.Put("swap.org", tt.account)
			s.dns.Alter("swap.org", func(z *dnstest.Zone) { z.Kind = tt.kind })
			s.dns.Calls()
			if r := give(409, "swap.org", "v3"); code(r) != nameTaken || !strings.Contains(r.text("error"), tt.why) || s.dns.Zone("swap.org").Account != tt.account {
				t.Errorf("%s: %s", tt.what, r.Body)
			}
			unchanged(tt.what)
			if r := s.drop(409, "ann", "v3", id, "swap.org"); code(r) != zoneForeign || s.dns.Zone("swap.org") == nil {
				t.Errorf("%s: a tenant deleted it: %s", tt.what, r.Body)
			}
		}
		s.dns.Put("swap.org", "")
		s.exec(`UPDATE dns_servers SET paused = true`)
		s.dns.Calls()
		if r := give(409, "swap.org", "v3"); code(r) != "DNS_PAUSED" || s.dns.Zone("swap.org").Account != "" {
			t.Errorf("a server that is paused: %s", r.Body)
		}
		if r := give(409, "paused.org", "v3"); code(r) != "DNS_PAUSED" {
			t.Errorf("a server that is paused: %s", r.Body)
		}
		unchanged("a server that is paused")
		s.exec(`UPDATE dns_servers SET paused = false`)
		give(201, "swap.org", "v3")
	})
	t.Run("a virtual datacenter that uses another DNS server", func(t *testing.T) {
		body := s.settings()
		body["name"], body["parents"] = "Second", []string{}
		second := s.want(201, "root", "POST", "/admin/dns-servers", body).text("id")
		s.dns.Calls()
		if r := s.want(409, "root", "POST", "/admin/dns-servers/"+second+"/zones", object{"name": "elsewhere.org", "vdcId": "v1", "reason": "x"}); !strings.Contains(r.text("error"), "does not use this DNS server") || s.dns.Zone("elsewhere.org") != nil {
			t.Errorf("%s", r.Body)
		}
		unchanged("another server")
		s.want(200, "root", "DELETE", "/admin/dns-servers/"+second, nil)
	})
	t.Run("a name that is held for another tenant", func(t *testing.T) {
		s.exec(`INSERT INTO dns_freed (name, server_id, tenant_id, vdc_id, until, created_at) VALUES ('kept.cust.net', '` + server + `', 'beta', 'v2', now() + interval '9 days', now())`)
		if r := give(409, "kept.cust.net", "v3"); code(r) != nameTaken || !strings.Contains(r.text("error"), "held for the tenant beta") || s.dns.Zone("kept.cust.net") != nil {
			t.Errorf("%s", r.Body)
		}
		s.exec(`DELETE FROM dns_freed`)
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

// What the provider does to a zone is in the log of its tenant too, who reads who it was and
// not from where. What the job finds out later is there as well.
func TestTenantIsTold(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	agent := []string{"User-Agent", "secret browser"}
	told := func(kind, action, want string) {
		t.Helper()
		if got := one[string](s, `SELECT coalesce(string_agg(concat_ws(' ', tenant_id, user_id, user_agent, ip_address), ', ' ORDER BY tenant_id), '') FROM audit_logs WHERE resource_type = $1 AND action = $2 AND status = 'success'`, kind, action); got != want {
			t.Errorf("%s of a %s: the logs have %q", action, kind, got)
		}
		s.exec(`DELETE FROM audit_logs`)
	}
	const both = "acme root, default root secret browser 192.0.2.1"
	id := s.want(201, "root", "POST", under("v1"), object{"name": "told.cust.net"}, agent...).text("id")
	told("dns_zone", "create", both)
	at := under("v1") + "/" + id
	seen := s.want(200, "root", "GET", at+"/records/A/www", nil).text("seen")
	seen = s.want(200, "root", "PUT", at+"/records/A/www", object{"ttl": 300, "records": []string{"50.0.0.1"}, "seen": seen}, agent...).text("seen")
	told("dns_record", "update", both)
	s.want(200, "root", "DELETE", at+"/records/A/www?seen="+seen, nil, agent...)
	told("dns_record", "delete", both)
	s.want(200, "root", "DELETE", at+"?name=told.cust.net", nil, agent...)
	told("dns_zone", "delete", both)
	s.want(200, "root", "DELETE", "/admin/dns-servers/"+server+"/held/told.cust.net", nil, agent...)
	told("dns_zone", "release", both)
	s.want(201, "root", "POST", "/admin/dns-servers/"+server+"/zones", object{"name": "given.org", "vdcId": "v1", "reason": "They called"}, agent...)
	if got := one[string](s, `SELECT string_agg(tenant_id || coalesce(' ' || (details->>'reason'), ''), ', ' ORDER BY tenant_id) FROM audit_logs WHERE action = 'vouch'`); got != "acme, default They called" {
		t.Errorf("the reason is in %q", got)
	}
	told("dns_zone", "vouch", both)
	s.want(201, "ann", "POST", under("v1"), object{"name": "mine.cust.net"}, agent...)
	told("dns_zone", "create", "acme ann secret browser 192.0.2.1")

	for _, z := range []struct{ id, state, basis, action string }{{"left", removing, byProof, "delete"}, {"made", making, byParent, "create"}, {"proven", making, byProof, "prove"}, {"vouched", making, byProvider, "vouch"}, {"late", waiting, byProof, "prove"}} {
		s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, sent_at, created_at) VALUES ('` + z.id + `', '` + server + `', 'v1', '` + z.id + `.org', 'pxc-` + z.id + `', '` + z.state + `', '` + z.basis + `', now() + interval '1 day', now() AT TIME ZONE 'UTC' - interval '5 minutes', now())`)
		if z.state != removing {
			s.dns.Put(z.id+".org", "pxc-"+z.id)
		}
		s.exec(`UPDATE dns_servers SET looked_at = NULL`)
		s.glance()
		told("dns_zone", z.action, "acme")
		s.glance()
		if n := one[int](s, `SELECT count(*) FROM audit_logs`); n != 0 {
			t.Errorf("the next look wrote %d rows about %s", n, z.id)
		}
	}
}
