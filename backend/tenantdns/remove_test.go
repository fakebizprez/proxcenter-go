package tenantdns

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// drop deletes a zone as somebody does who typed its name.
func (s *stage) drop(status int, user, vdc, id, name string) reply {
	s.Helper()
	return s.want(status, user, "DELETE", under(vdc)+"/"+id+"?name="+name, nil)
}

func (s *stage) deletions() int {
	return len(slices.DeleteFunc(s.dns.Calls(), func(c string) bool { return !strings.HasPrefix(c, "DELETE") }))
}

func TestDeleteZone(t *testing.T) {
	s := newStage(t)
	s.server(nil)

	t.Run("its name is typed", func(t *testing.T) {
		id := s.zone("ann", "v1", "one.org")
		for _, name := range []string{"", "on.org", "other.org", "one.org.x"} {
			if r := s.drop(400, "ann", "v1", id, name); code(r) != "DNS_NAME_DIFFERS" {
				t.Errorf("%q: %s", name, r.Body)
			}
		}
		if s.deletions() != 0 {
			t.Error("something was deleted")
		}
		s.drop(200, "ann", "v1", id, "One.org.")
		if s.dns.Zone("one.org") != nil || s.state(id) != "gone" || s.deletions() != 1 {
			t.Error("the zone is still there")
		}
		if n := one[int](s, `SELECT count(*) FROM dns_freed`); n != 0 {
			t.Error("a domain of the tenant itself is held")
		}
		s.drop(404, "ann", "v1", id, "one.org")
	})
	t.Run("one that waits", func(t *testing.T) {
		id := s.proven("ann", "v1", "wait.org")
		s.dns.Put("wait.org", "")
		s.drop(200, "ann", "v1", id, "wait.org")
		if s.dns.Zone("wait.org") == nil || s.deletions() != 0 {
			t.Error("a zone of somebody else was deleted")
		}
	})
	t.Run("another mark", func(t *testing.T) {
		id := s.zone("ann", "v1", "mark.org")
		s.dns.Put("mark.org", "pxc-another")
		if r := s.drop(409, "ann", "v1", id, "mark.org"); code(r) != zoneForeign || s.state(id) != "active "+zoneForeign {
			t.Errorf("%s", r.Body)
		}
		s.drop(200, "root", "v1", id, "mark.org") // the provider lets go of the row
		if s.dns.Zone("mark.org") == nil || s.deletions() != 0 || s.state(id) != "gone" {
			t.Error("the zone of somebody else was deleted")
		}
	})
	t.Run("gone already", func(t *testing.T) {
		id := s.zone("ann", "v1", "gone.org")
		s.dns.Drop("gone.org")
		s.drop(200, "ann", "v1", id, "gone.org")
		if s.deletions() != 0 || s.state(id) != "gone" {
			t.Error("the row is still there")
		}
	})
	t.Run("a lost answer", func(t *testing.T) {
		id := s.zone("ann", "v1", "lost.org")
		s.dns.LoseAnswer()
		s.drop(200, "ann", "v1", id, "lost.org")
		id = s.zone("ann", "v1", "never.org")
		s.dns.LoseRequest()
		if r := s.drop(502, "ann", "v1", id, "never.org"); code(r) != "DNS_NOT_SURE" || s.state(id) != "removing" {
			t.Errorf("%s", r.Body)
		}
		if r := s.drop(409, "ann", "v1", id, "never.org"); code(r) != "DNS_BUSY" {
			t.Errorf("%s", r.Body)
		}
		s.later(3 * time.Minute)
		s.drop(200, "ann", "v1", id, "never.org")
	})
	t.Run("PowerDNS refuses, is away or paused", func(t *testing.T) {
		id := s.zone("ann", "v1", "kept.org")
		s.dns.Refuse(422, "no")
		if r := s.drop(502, "ann", "v1", id, "kept.org"); code(r) != notRemoved || s.state(id) != "active "+notRemoved {
			t.Errorf("%s", r.Body)
		}
		s.dns.Down(true)
		if r := s.drop(502, "ann", "v1", id, "kept.org"); code(r) != "DNS_NO_ANSWER" || !strings.HasPrefix(s.state(id), "active") {
			t.Errorf("%s", r.Body)
		}
		s.dns.Down(false)
		s.exec(`UPDATE dns_servers SET paused = true`)
		if r := s.drop(409, "ann", "v1", id, "kept.org"); code(r) != "DNS_PAUSED" {
			t.Errorf("%s", r.Body)
		}
		s.exec(`UPDATE dns_servers SET paused = false`)
		s.exec(`UPDATE dns_zones SET state = 'making', sent_at = now() AT TIME ZONE 'UTC' WHERE id = '` + id + `'`)
		if r := s.drop(409, "ann", "v1", id, "kept.org"); code(r) != "DNS_BUSY" {
			t.Errorf("%s", r.Body)
		}
	})
	t.Run("one that waits, and whose zone came after all", func(t *testing.T) {
		// late has a row that waits, and the zone that its lost request made.
		late := func(name string, sent bool) string {
			t.Helper()
			id := s.proven("ann", "v3", name)
			s.dns.Put(name, one[string](s, `SELECT mark FROM dns_zones WHERE id = $1`, id))
			if sent {
				s.exec(`UPDATE dns_zones SET sent_at = now() AT TIME ZONE 'UTC' - interval '1 hour', problem = 'DNS_NOT_MADE' WHERE id = '` + id + `'`)
			}
			return id
		}
		for _, sent := range []bool{true, false} { // or it is not known here, after an import
			id := late("late.org", sent)
			s.dns.Calls()
			s.drop(200, "ann", "v3", id, "late.org")
			if s.dns.Zone("late.org") != nil || s.state(id) != "gone" || s.deletions() != 1 {
				t.Error("the zone is left without an owner")
			}
		}
		id := late("late.org", true)
		s.exec(`UPDATE dns_servers SET paused = true`)
		if r := s.drop(409, "ann", "v3", id, "late.org"); code(r) != "DNS_PAUSED" || s.state(id) != "waiting DNS_NOT_MADE" {
			t.Errorf("%s", r.Body)
		}
		s.exec(`UPDATE dns_servers SET paused = false`)
		s.dns.Down(true)
		if r := s.drop(502, "ann", "v3", id, "late.org"); code(r) != "DNS_NO_ANSWER" || s.state(id) != "waiting DNS_NOT_MADE" {
			t.Errorf("%s", r.Body)
		}
		// Of an attempt that nothing was ever sent for, nothing can be there.
		s.drop(200, "ann", "v3", s.proven("ann", "v3", "never2.org"), "never2.org")
		s.dns.Down(false)
		s.drop(200, "ann", "v3", id, "late.org")

		// Such a name was visited, so it is held.
		s.exec(`INSERT INTO dns_zones (id, server_id, vdc_id, name, mark, state, basis, until, sent_at, created_at) SELECT 'sub', id, 'v3', 'sub.cust.net', 'pxc-sub', 'waiting', 'parent', now() + interval '1 day', now() - interval '1 hour', now() FROM dns_servers`)
		s.dns.Put("sub.cust.net", "pxc-sub")
		s.drop(200, "ann", "v3", "sub", "sub.cust.net")
		if n := one[int](s, `SELECT count(*) FROM dns_freed WHERE name = 'sub.cust.net'`); n != 1 || s.dns.Zone("sub.cust.net") != nil {
			t.Error("it is not held, or still there")
		}
	})
	if got := one[string](s, `SELECT string_agg(resource_name, ' ' ORDER BY resource_name) FROM audit_logs WHERE resource_type = 'dns_zone' AND action = 'delete' AND status = 'success' AND tenant_id = 'acme'`); got != "gone.org late.org late.org late.org lost.org mark.org never.org never2.org one.org sub.cust.net wait.org" {
		t.Errorf("the log has %q", got)
	}
}

// A virtual datacenter with room for one name cannot take one good name after the
// other.
func TestHeld(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	s.grant(server, "v1", 1)
	id := s.zone("ann", "v1", "good.cust.net")
	s.drop(200, "ann", "v1", id, "good.cust.net")
	if days := one[float64](s, `SELECT extract(epoch FROM until - now() AT TIME ZONE 'UTC') / 86400 FROM dns_freed WHERE name = 'good.cust.net' AND tenant_id = 'acme' AND vdc_id = 'v1'`); days < 89.9 || days > 90 {
		t.Errorf("held for %f days", days)
	}
	if r := s.want(409, "ann", "POST", under("v1"), object{"name": "better.cust.net"}); code(r) != "DNS_LIMIT" {
		t.Errorf("%s", r.Body)
	}
	if r := s.want(409, "bob", "POST", under("v2"), object{"name": "good.cust.net"}); code(r) != nameTaken {
		t.Errorf("%s", r.Body)
	}
	// Its own tenant gets it back, also in another virtual datacenter.
	id = s.zone("ann", "v3", "good.cust.net")
	if r := s.want(200, "ann", "GET", under("v1"), nil); r.body["used"] != 0.0 {
		t.Errorf("a name counts twice: %s", r.Body)
	}
	s.drop(200, "ann", "v3", id, "good.cust.net")
	if vdc := one[string](s, `SELECT vdc_id FROM dns_freed`); vdc != "v3" {
		t.Errorf("it is held for %s", vdc)
	}

	at := "/admin/dns-servers/" + server + "/held/good.cust.net"
	s.want(403, "ann", "DELETE", at, nil)
	s.want(404, "root", "DELETE", "/admin/dns-servers/"+server+"/held/none.cust.net", nil)
	s.want(200, "root", "DELETE", at, nil)
	s.want(404, "root", "DELETE", at, nil)
	s.zone("bob", "v2", "good.cust.net")

	// Without days, nothing is held.
	body := s.settings()
	body["holdDays"] = 0
	s.want(200, "root", "PUT", "/admin/dns-servers/"+server, body)
	id = s.zone("ann", "v1", "short.cust.net")
	s.drop(200, "ann", "v1", id, "short.cust.net")
	s.zone("bob", "v2", "short.cust.net")

	// The hold outlives the virtual datacenter and the tenant.
	body["holdDays"] = 30
	s.want(200, "root", "PUT", "/admin/dns-servers/"+server, body)
	id = s.zone("ann", "v1", "stays.cust.net")
	s.drop(200, "ann", "v1", id, "stays.cust.net")
	s.exec(`DELETE FROM vdcs WHERE tenant_id = 'acme'`, `DELETE FROM user_tenants WHERE tenant_id = 'acme'`, `DELETE FROM rbac_user_roles WHERE tenant_id = 'acme'`, `DELETE FROM tenants WHERE id = 'acme'`)
	if r := s.want(409, "bob", "POST", under("v2"), object{"name": "stays.cust.net"}); code(r) != nameTaken {
		t.Errorf("%s", r.Body)
	}
	s.later(31 * 24 * time.Hour)
	s.zone("bob", "v2", "stays.cust.net")
}
