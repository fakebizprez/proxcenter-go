package tenantdns

import (
	"slices"
	"strings"
	"testing"
)

func TestServerTest(t *testing.T) {
	s := newStage(t)
	server := s.server(nil)
	at := "/admin/dns-servers/" + server + "/test"
	s.role("looks", "admin.settings.view")
	s.user("looks", "default", "looks", "global", "")
	s.want(403, "ann", "POST", at, nil)
	checks := func(user string) map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, v := range s.want(200, user, "POST", at, nil).body["checks"].([]any) {
			c := v.(object)
			out[c["id"].(string)] = c["state"].(string)
		}
		return out
	}
	if got := checks("looks"); got["api"] != "ok" || got["zones"] != "ok" || got["name-servers"] != "warn" {
		t.Errorf("without a zone: %v", got)
	}
	s.dns.Put("cust.net", "")
	if got := checks("root"); got["name-server:ns1.provider.com"] != "ok" || got["name-server:ns2.provider.com"] != "error" || got["parent:cust.net"] != "" {
		t.Errorf("%v", got)
	}
	s.dns.Sign("cust.net")
	if got := checks("root"); got["parent:cust.net"] != "warn" {
		t.Errorf("a signed parent domain: %v", got)
	}
	s.exec(`UPDATE dns_servers SET paused = true`)
	if r := s.want(200, "root", "POST", at, nil); r.text("version") != "4.8.3" {
		t.Errorf("%s", r.Body)
	}
	if calls := s.dns.Calls(); slices.ContainsFunc(calls, func(c string) bool { return !strings.HasPrefix(c, "GET ") }) {
		t.Errorf("the test sent %q", calls)
	}
	s.dns.Down(true)
	if got := checks("root"); got["api"] != "error" || len(got) != 1 {
		t.Errorf("a server that is away: %v", got)
	}
	if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE details->>'route' LIKE '%/test'`); n != 0 {
		t.Errorf("%d rows for a test that changes nothing", n)
	}
}
