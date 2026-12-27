package mcp

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

func init() {
	elsewhere["TestDNSTools"] = []string{"set_dns_record", "delete_dns_record", "delete_dns_zone", "follow_public_ip", "let_go_dns_record", "set_reverse_name", "delete_reverse_name"}
}

// An agent edits the records of a zone and deletes it, through the real routes and a
// stand-in PowerDNS. Whoever is asked sees the zone by its name, and the records before and
// after.
func TestDNSTools(t *testing.T) {
	w := newWorld(t, tenantdns.Register, publicips.Register)
	dns := dnstest.New(t)
	ask := func(user, method, path, body string) (out struct{ ID string }) {
		t.Helper()
		r := apitest.Ask(t, w.Kit, user, method, "/api/v1"+path, body)
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil || r.Code >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, r.Code, r.Body)
		}
		return out
	}
	server := ask("root", "POST", "/admin/dns-servers", `{"name":"Main","apiUrl":"`+dns.URL+`","apiKey":"`+dns.Key+`","nameServers":["ns1.provider.com","ns2.provider.com"],"soa":{"contact":"hostmaster@provider.com"},"parents":["cust.net"],"reverseZones":["113.0.203.in-addr.arpa"]}`).ID
	ask("root", "PUT", "/admin/dns-servers/"+server+"/grants/v", `{"most":3,"parents":["cust.net"]}`)
	zone := ask("ann", "POST", "/vdcs/v/dns/zones", `{"name":"shop.cust.net"}`).ID

	id, secret := w.token("acme", "ann", nil, "dns:write")
	w.open(id, askDangerous)
	a := w.agent(secret)
	left := map[string]bool{}
	for _, name := range elsewhere["TestDNSTools"] {
		allOf(find(name).args, name, left)
	}
	in := func(more map[string]any) map[string]any {
		out := map[string]any{"vdc": "v", "zone": zone}
		maps.Copy(out, more)
		return out
	}
	stored := func(name, kind string) string { return fmt.Sprint(dns.Contents("shop.cust.net", name, kind)) }
	try := func(tool string, args map[string]any, asks string) map[string]any {
		t.Helper()
		usedOf(args, tool, left)
		dns.Calls()
		q := question(t, w.use(a, tool, args))
		if q.Will != asks {
			t.Errorf("%s asks\n%s\nwant\n%s", tool, q.Will, asks)
		}
		for _, call := range dns.Calls() {
			if !strings.HasPrefix(call, "GET ") {
				t.Errorf("the question of %s sent %s", tool, call)
			}
		}
		args["confirm"] = q.Confirm
		r := w.use(a, tool, args)
		if marked := strings.HasPrefix(textOf(r), ofOthers+"\n"); marked != (tool != "delete_dns_zone") {
			t.Errorf("%s marks its answer as text of others: %v", tool, marked)
		}
		return jsonOf(t, r)
	}

	list := jsonOf(t, w.use(a, "list_dns_zones", map[string]any{"vdc": "v"}))
	if all := list["zones"].([]any); len(all) != 1 || all[0].(map[string]any)["name"] != "shop.cust.net" || list["total"] != 1.0 || fmt.Sprint(list["parents"]) != "[cust.net]" {
		t.Errorf("the zones are %v", list)
	}
	try("set_dns_record", in(map[string]any{"type": "A", "name": "www", "records": []any{"203.0.113.10", "203.0.113.11"}, "ttl": 300}),
		`Set the A records of "www" in the DNS zone shop.cust.net to ["203.0.113.10","203.0.113.11"], with the TTL 300. They replace []. The name @ is the domain itself.`)
	if got := stored("www.shop.cust.net", "A"); got != "[203.0.113.10 203.0.113.11]" {
		t.Errorf("the server has %s", got)
	}
	try("set_dns_record", in(map[string]any{"type": "TXT", "name": "@", "records": []any{"v=spf1 -all"}}),
		`Set the TXT records of "@" in the DNS zone shop.cust.net to ["v=spf1 -all"], with the TTL as before, or the usual one. They replace []. The name @ is the domain itself.`)
	sets := jsonOf(t, w.use(a, "list_dns_records", in(nil)))
	if text := fmt.Sprint(sets["sets"]); sets["total"] != 4.0 || !strings.Contains(text, "v=spf1 -all") || !strings.Contains(text, "203.0.113.11") {
		t.Errorf("the records are %v", sets)
	}
	try("set_dns_record", in(map[string]any{"type": "A", "name": "www", "records": []any{"203.0.113.12"}}),
		`Set the A records of "www" in the DNS zone shop.cust.net to ["203.0.113.12"], with the TTL as before, or the usual one. They replace ["203.0.113.10","203.0.113.11"]. The name @ is the domain itself.`)

	// Somebody else changes the set between the question and the answer.
	args := in(map[string]any{"type": "A", "name": "www", "records": []any{"203.0.113.13"}})
	args["confirm"] = question(t, w.use(a, "set_dns_record", args)).Confirm
	dns.Change("shop.cust.net", "www.shop.cust.net", "A", "203.0.113.99")
	if r := w.use(a, "set_dns_record", args); !r.IsError || !strings.Contains(textOf(r), "the target has changed") || stored("www.shop.cust.net", "A") != "[203.0.113.99]" {
		t.Errorf("a set that somebody changed: %s", textOf(r))
	}
	// The route takes 0 for no TTL at all, so nobody is asked about one of 0.
	if r := w.use(a, "set_dns_record", in(map[string]any{"type": "A", "name": "www", "records": []any{"203.0.113.13"}, "ttl": 0})); !r.IsError || textOf(r) != `The argument "ttl" must be at least 1.` {
		t.Errorf("a TTL of 0: %s", textOf(r))
	}
	// A question that nobody can read is not asked.
	var long []string
	for i := range 40 {
		long = append(long, strings.TrimSpace(strings.Repeat(fmt.Sprintf(`"%02d%s" `, i, strings.Repeat("a", 200)), 20)))
	}
	dns.Change("shop.cust.net", "long.shop.cust.net", "TXT", long...)
	dns.Calls()
	for tool, args := range map[string]map[string]any{"delete_dns_record": in(map[string]any{"type": "TXT", "name": "long"}), "set_dns_record": in(map[string]any{"type": "TXT", "name": "long", "records": []any{"short"}})} {
		if r := w.use(a, tool, args); !r.IsError || !strings.HasPrefix(textOf(r), "Nothing was done: the question for a person has more than 64 KB.") {
			t.Errorf("%s of 160 KB: %.300s", tool, textOf(r))
		}
	}
	dns.Change("shop.cust.net", "long.shop.cust.net", "TXT")
	// A name cannot leave its place in the path.
	if r := w.use(a, "set_dns_record", in(map[string]any{"type": "A", "name": "../../x", "records": []any{"203.0.113.13"}})); !r.IsError || !strings.HasPrefix(textOf(r), `The argument "name" cannot`) {
		t.Errorf("a name with slashes: %s", textOf(r))
	}
	if r := w.use(a, "set_dns_record", in(map[string]any{"type": "SOA", "name": "@", "records": []any{"x"}})); !r.IsError || !strings.HasPrefix(textOf(r), `The argument "type" must be one of`) {
		t.Errorf("the SOA: %s", textOf(r))
	}

	try("delete_dns_record", in(map[string]any{"type": "A", "name": "www"}),
		`Delete the A records of "www" in the DNS zone shop.cust.net: ["203.0.113.99"]. Those that are switched off go too: []. The name @ is the domain itself.`)
	if got := stored("www.shop.cust.net", "A"); got != "[]" {
		t.Errorf("after the deletion the server has %s", got)
	}

	// A record that follows an address, and the name of that address.
	apitest.Exec(t, w.Kit, `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, busy) VALUES ('ip', '203.0.113.10', 'p', 'Main', 'v', 'v', 'acme', 'Acme', 'BC:24:11:00:00:01', now(), true)`)
	dns.Put("113.0.203.in-addr.arpa", "")
	world := dnstest.NewWorld(t)
	world.Host("mail.shop.cust.net", "203.0.113.10")
	tenantdns.NamesOf(w.Kit).LookupHost = world.LookupHost
	try("follow_public_ip", in(map[string]any{"type": "A", "name": "mail", "address": "203.0.113.10"}),
		`Have the A records of "mail" in the DNS zone shop.cust.net follow the public address 203.0.113.10. It takes the place of [], and goes when the address is given back. The name @ is the domain itself.`)
	if got := stored("mail.shop.cust.net", "A"); got != "[203.0.113.10]" {
		t.Errorf("the server has %s", got)
	}
	named := func(more ...string) map[string]any {
		out := map[string]any{"vdc": "v", "address": "203.0.113.10"}
		if len(more) > 0 {
			out["name"] = more[0]
		}
		return out
	}
	try("set_reverse_name", named("mail.shop.cust.net"), `Give the public address 203.0.113.10 the reverse name "mail.shop.cust.net", in the place of [].`)
	if got := jsonOf(t, w.use(a, "get_reverse_name", named())); fmt.Sprint(got["names"]) != "[mail.shop.cust.net]" || got["state"] != "ok" {
		t.Errorf("the name is %v", got)
	}
	try("delete_reverse_name", named(), `Delete the reverse name ["mail.shop.cust.net"] of the public address 203.0.113.10. Other mail servers may refuse mail from it then.`)
	letGo := in(map[string]any{"type": "A", "name": "mail"})
	if q := question(t, w.use(a, "let_go_dns_record", letGo)); !strings.HasPrefix(q.Will, `Let go of what the A records of "mail" in the DNS zone shop.cust.net follow: {`) || !strings.Contains(q.Will, "203.0.113.10") {
		t.Errorf("it asks %s", q.Will)
	} else {
		try("let_go_dns_record", letGo, q.Will)
	}
	if got := w.count(`SELECT count(*) FROM dns_links`); got != 0 || stored("mail.shop.cust.net", "A") != "[203.0.113.10]" {
		t.Errorf("%d are left, and the server has %s", got, stored("mail.shop.cust.net", "A"))
	}

	// Whoever only reads cannot change anything, and a zone of others is not there.
	reader, reads := w.token("acme", "ann", nil, "dns:read")
	w.open(reader, askEvery)
	b := w.agent(reads)
	if got := slices.DeleteFunc(names(t, b), func(name string) bool { return !strings.Contains(name, "dns") && !strings.Contains(name, "reverse") }); !slices.Equal(got, []string{"get_reverse_name", "list_dns_records", "list_dns_zones"}) {
		t.Errorf("a token that reads has %v", got)
	}
	if r := w.use(b, "list_dns_records", in(nil)); r.IsError {
		t.Errorf("a token that reads: %s", textOf(r))
	}
	apitest.Exec(t, w.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('rival', 'rival', 'Rival', 'iaas', now(), now())`)
	w.member("rob", "rival", "role_tenant_admin")
	other, others := w.token("rival", "rob", nil, "dns:write")
	w.open(other, askDangerous)
	for tool, args := range map[string]map[string]any{"list_dns_records": in(nil), "delete_dns_zone": in(nil), "delete_dns_record": in(map[string]any{"type": "TXT", "name": "@"})} {
		if r := w.use(w.agent(others), tool, args); !r.IsError || !strings.HasPrefix(textOf(r), fmt.Sprintf("HTTP %d: ", http.StatusNotFound)) {
			t.Errorf("another tenant uses %s: %s", tool, textOf(r))
		}
	}

	try("delete_dns_zone", in(nil), `Delete the DNS zone shop.cust.net with all its records. Every name in it stops working, such as those of websites and mail. This cannot be undone.`)
	if dns.Zone("shop.cust.net") != nil || w.count(`SELECT count(*) FROM dns_zones`) != 0 {
		t.Error("the zone is still there")
	}
	if len(left) > 0 {
		t.Errorf("not tried: %v", slices.Sorted(maps.Keys(left)))
	}
	if strings.Contains(w.log.String(), dns.Key) {
		t.Error("the log has the key of the server")
	}
}
