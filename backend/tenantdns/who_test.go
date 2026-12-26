package tenantdns

import (
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// routesOfTenant are the routes about one zone of a vDC. Each request is one that
// works for who may, whatever was asked before.
func routesOfTenant(vdc, zone, name string) []struct {
	method, path string
	body         any
	changes      bool
} {
	at := under(vdc)
	one := at + "/" + zone
	seen := rrset{Name: "www." + name + ".", Type: "A"}.seen() // before there is one
	return []struct {
		method, path string
		body         any
		changes      bool
	}{
		{"GET", at, nil, false},
		{"GET", one, nil, false},
		{"POST", one + "/look", nil, false},
		{"GET", one + "/records", nil, false},
		{"GET", one + "/file", nil, false},
		{"GET", one + "/records/A/www", nil, false},
		{"POST", one + "/prove", nil, true},
		{"PUT", one + "/records/A/www", object{"records": []string{"50.0.0.1"}, "seen": seen}, true},
		{"DELETE", one + "/records/A/www?seen=" + (rrset{Name: "www." + name + ".", Type: "A", TTL: 3600, Records: []record{{Content: "50.0.0.1"}}}).seen(), nil, true},
		{"POST", at, object{"name": "example.org"}, true},
	}
}

func TestWhoMayDNS(t *testing.T) {
	s := newStage(t)
	s.server(nil)
	s.role("dns", "dns.view", "dns.manage")
	for user, on := range map[string][3]string{
		"whole": {"acme", "global"}, "cluster": {"acme", "connection", "c1"}, "elsewhere": {"acme", "connection", "c2"},
		"pool": {"acme", "pool", "vdc-acme-shop"}, "foreignpool": {"acme", "pool", "vdc-beta-two"}, "guest": {"acme", "vm", "c1:pve1:qemu:100"}, "node": {"acme", "node", "c1:pve1"},
		"helper": {"default", "pool", "vdc-acme-shop"}, "otherhelper": {"default", "pool", "vdc-beta-two"},
	} {
		s.user(user, on[0], "dns", on[1], on[2])
	}
	mine, theirs, lab := s.zone("ann", "v1", "mine.cust.net"), s.zone("bob", "v2", "theirs.cust.net"), s.zone("ann", "v3", "lab.cust.net")
	name := map[string]string{mine: "mine.cust.net", theirs: "theirs.cust.net", lab: "lab.cust.net"}

	const no, none = 403, 404
	ask := func(user, vdc, zone string, want [2]int, headers ...string) {
		t.Helper()
		for _, x := range routesOfTenant(vdc, zone, name[zone]) {
			s.later(11 * time.Second)
			r := s.ask(user, x.method, x.path, x.body, headers...)
			code := want[0]
			if x.changes {
				code = want[1]
			}
			if ok := r.Code >= 200 && r.Code < 300; ok != (code == 200) || !ok && r.Code != code {
				t.Errorf("%s %s %s: %d %s, want %d", user, x.method, x.path, r.Code, r.Body, code)
			}
		}
	}
	for user, want := range map[string][2]int{
		"ann": {200, 200}, "olga": {200, no}, "vic": {200, no}, "whole": {200, 200}, "cluster": {200, 200}, "pool": {200, 200},
		"elsewhere": {no, no}, "foreignpool": {no, no}, "guest": {no, no}, "node": {no, no},
		"bob": {none, none}, "root": {200, 200}, "helper": {200, 200}, "otherhelper": {no, no}, "": {401, 401},
	} {
		ask(user, "v1", mine, want)
	}
	ask("bob", "v2", theirs, [2]int{200, 200})
	ask("pool", "v3", lab, [2]int{no, no})
	ask("ann", "v2", theirs, [2]int{none, none})

	// A vDC of another tenant looks like one that does not exist, and a zone of
	// another vDC like none.
	if a, b := s.ask("ann", "GET", under("v2"), nil), s.ask("ann", "GET", under("nothing"), nil); a.Body.String() != b.Body.String() || a.Code != b.Code {
		t.Errorf("%d %s and %d %s", a.Code, a.Body, b.Code, b.Body)
	}
	for _, zone := range []string{theirs, lab, "nothing"} {
		all := routesOfTenant("v1", zone, name[zone])
		for _, x := range all[1 : len(all)-1] { // the first and the last are about no zone
			if r := s.ask("ann", x.method, x.path, x.body); r.Code != 404 {
				t.Errorf("%s %s: %d %s", x.method, x.path, r.Code, r.Body)
			}
		}
	}

	token := func(tenant, maker string, connections []string, scopes ...string) []string {
		t.Helper()
		_, secret, err := s.Tokens.Create(t.Context(), tenant, apitoken.Request{Name: "t", Scopes: scopes, Connections: principal.Connections{All: connections == nil, IDs: connections}, RateLimit: 1000, WriteRateLimit: 1000}, maker, "")
		if err != nil {
			t.Fatal(err)
		}
		return []string{"Authorization", "Bearer " + secret}
	}
	ask("", "v1", mine, [2]int{200, 200}, token("acme", "ann", nil, "dns:write")...)
	ask("", "v1", mine, [2]int{200, 200}, token("acme", "ann", []string{"c1"}, "dns:write")...)
	ask("", "v1", mine, [2]int{no, no}, token("acme", "ann", []string{"c2"}, "dns:write")...)
	ask("", "v1", mine, [2]int{no, no}, token("acme", "ann", nil, "vms:read")...)
	ask("", "v1", mine, [2]int{no, no}, token("acme", "vic", nil, "dns:write")...) // vic holds only half of the scope
	ask("", "v1", mine, [2]int{none, none}, token("beta", "bob", nil, "dns:write")...)
	reads := token("acme", "ann", nil, "dns:read")
	for _, x := range routesOfTenant("v1", mine, name[mine]) {
		s.later(11 * time.Second)
		want := 200
		if x.method != "GET" {
			want = no // a scope that only reads takes no other method, also not to look
		}
		if r := s.ask("", x.method, x.path, x.body, reads...); r.Code != want {
			t.Errorf("a token that reads: %s %s: %d %s", x.method, x.path, r.Code, r.Body)
		}
	}

	for user, status := range map[string]int{"vic": no, "olga": no, "guest": no, "foreignpool": no, "otherhelper": no, "bob": none, "": 401} {
		s.want(status, user, "DELETE", under("v1")+"/"+mine+"?name="+name[mine], nil)
	}
	s.want(none, "ann", "DELETE", under("v1")+"/"+lab+"?name="+name[lab], nil)
	if s.dns.Zone(name[mine]) == nil || s.dns.Zone(name[lab]) == nil {
		t.Error("a zone was deleted by who may not")
	}
	s.want(200, "", "DELETE", under("v1")+"/"+mine+"?name="+name[mine], nil, token("acme", "ann", nil, "dns:write")...)
	s.want(200, "pool", "DELETE", under("v1")+"/"+s.zone("pool", "v1", name[mine])+"?name="+name[mine], nil)

	if r := s.ask("", "GET", "/admin/dns-servers", nil, token("default", "root", nil, "dns:write")...); r.Code != 401 {
		t.Errorf("a token reached the servers: %d %s", r.Code, r.Body)
	}
}
