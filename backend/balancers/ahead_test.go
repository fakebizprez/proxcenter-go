package balancers

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// query puts an order into the query of a GET.
func query(t *testing.T, body object) string {
	t.Helper()
	q := url.Values{}
	for key, v := range body {
		text, is := v.(string)
		if !is {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			text = string(raw)
		}
		q.Set(key, text)
	}
	return "?" + q.Encode()
}

// Before somebody orders or changes something, the routes say in words what that does. They
// refuse what the order would be refused for, and change nothing.
func TestAhead(t *testing.T) {
	s := newStage(t)
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	showback.Register(s.Kit)
	pool := s.opens()
	cert := s.want(201, "ann", "POST", certificates, paperOf(t, nil, "www.example.test", "example.test").body("shop")).text("id")
	secure := door(object{"port": 443, "protocol": "https", "certificates": []string{cert}, "targets": []object{{"vmid": 105, "port": 80}, {"address": "10.0.0.12", "port": 81, "weight": 2}}})
	order := func(changes ...object) string { return mine + query(t, asked(pool, changes...)) }
	words := func(r reply, part string) string { v, _ := json.Marshal(r.body[part]); return string(v) }

	if r := s.want(200, "ann", "GET", mine, nil); r.body["order"] != nil {
		t.Errorf("without an order: %s", r.Body)
	}
	r := s.want(200, "ann", "GET", order(object{"listeners": []object{secure, door(object{"redirect": true, "targets": nil}), door(object{"port": 25, "protocol": "tcp", "targets": nil, "sources": []string{"192.0.2.7/32", "198.51.100.0/24"}, "check": object{"every": 9}})}}), nil)
	if got, want := words(r, "order"), `{"network":"The front (10.0.0.0/24)","opens":["port 443 (https) for everybody, to web-105 (105) at port 80, 10.0.0.12 at port 81 with the weight 2; with the certificate “shop” for www.example.test, example.test","port 80 (http) for everybody, which sends them to HTTPS","port 25 (tcp) for 192.0.2.7/32, 198.51.100.0/24, which answers nobody; with a check by a connection every 9 seconds, down after 3 and up after 2"],"publicAddress":"a new one of the pool “Main”"}`; got != want {
		t.Errorf("the order is\n%s\nwant\n%s", got, want)
	}

	// With a price, and an address that is there already.
	held := s.want(201, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": pool}).text("id")
	s.want(200, "root", "PUT", "/admin/showback/meters", object{"meters": []object{{"name": "balancer", "price": 0.01}, {"name": "public-ip", "price": 0.002}}})
	costs := func(changes object) string {
		t.Helper()
		o, _ := s.want(200, "ann", "GET", order(changes), nil).body["order"].(object)
		return fmt.Sprint(o["publicAddress"], ": ", o["costs"])
	}
	price := func(user string) any { return s.want(200, user, "GET", mine, nil).body["price"] }
	s.equal("the price before that", price("ann"), nil)
	s.equal("before the tenant sees costs", costs(nil), "a new one of the pool “Main”: <nil>")
	s.want(200, "root", "PUT", "/admin/showback/tenants/acme", object{"shown": true, "since": "2020-01"})
	s.equal("the price of a month", price("vic"), object{"unit": 7.3, "address": 1.46, "currency": "EUR"})
	s.role("balances", "balancer.view", "vm.view")
	s.user("mute", "acme", "balances", "global", "")
	s.equal("the price for who sees no costs", price("mute"), nil)
	s.equal("a pair", costs(object{"size": "medium"}), "a new one of the pool “Main”: 29.20 EUR for a month of 730 hours, and 1.46 EUR for its public address")
	s.equal("with an address of its own", costs(object{"publicPool": nil, "publicAddressId": held, "machines": 1}), "203.0.113.10, which the virtual datacenter has already: 7.30 EUR for a month of 730 hours")

	for name, tt := range map[string]struct {
		status int
		change object
	}{
		"a network of somebody else": {400, object{"networkId": "theirs"}}, "a guest of somebody else": {400, object{"listeners": []object{door(object{"targets": []object{{"vmid": 205, "port": 80}}})}}},
		"a certificate of nobody": {400, object{"listeners": []object{door(object{"protocol": "https", "certificates": []string{firstExample}})}}}, "no networks": {400, object{"listeners": []object{door(object{"sources": []string{}})}}},
		"a pool of nobody": {404, object{"publicPool": "nothing"}}, "an address of nobody": {404, object{"publicPool": nil, "publicAddressId": "nothing"}}, "a size": {400, object{"size": "huge"}}, "no number": {400, object{"machines": "many"}}, "no list": {400, object{"listeners": "x"}},
	} {
		if r := s.ask("ann", "GET", order(tt.change), nil); r.Code != tt.status || r.text("error") == "" {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	for user, status := range map[string]int{"": 401, "olga": 403, "vic": 403, "bob": 404, "root": 200} {
		if r := s.ask(user, "GET", order(), nil); r.Code != status {
			t.Errorf("an order by %q: %d %s", user, r.Code, r.Body)
		}
	}

	b := s.make(asked(pool, object{"machines": 1}))
	free := object{"name": "two", "publicPool": nil, "publicAddressId": held}
	for name, tt := range map[string]struct {
		code   string
		change object
	}{
		"a name that is taken": {"NAME_TAKEN", nil}, "the address of another balancer": {"PUBLIC_IP_OWNED", object{"name": "two", "publicPool": nil, "publicAddressId": b.body["publicAddress"].(object)["id"]}}, "nothing": {"", free},
	} {
		// The order itself says the same. The last one would be made.
		if r := s.ask("ann", "GET", order(tt.change), nil); r.text("code") != tt.code || (r.Code == 409) != (tt.code != "") {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		} else if tt.code != "" {
			s.equal(name, r.Body, s.ask("ann", "POST", mine, asked(pool, tt.change)).Body)
		}
	}
	s.want(200, "root", "PUT", "/admin/balancer-limits/v1", object{"most": 1})
	if r := s.ask("ann", "GET", order(free), nil); r.Code != 409 || r.text("code") != "BALANCER_LIMIT" {
		t.Errorf("one more than the limit: %d %s", r.Code, r.Body)
	}
	if got := s.names(`SELECT owner_kind FROM public_ips`); !slices.Equal(got, []string{"", "balancer"}) {
		t.Errorf("looking took an address: %q", got)
	}
	one := mine + "/" + b.text("id")
	change := func(listeners ...object) string { return one + query(t, object{"listeners": listeners}) }
	if r := s.want(200, "ann", "GET", change(), nil); words(r, "change") != `{"after":["nothing"],"before":["port 80 (http) for everybody, to web-105 (105) at port 8080"]}` {
		t.Errorf("a change to nothing is %s", words(r, "change"))
	}
	if r := s.want(200, "ann", "GET", one, nil); r.body["change"] != nil {
		t.Errorf("without a change: %s", r.Body)
	}
	if r := s.ask("vic", "GET", change(), nil); r.Code != 403 {
		t.Errorf("who may only look asks for a change: %d", r.Code)
	}
	if r := s.ask("ann", "GET", change(door(object{"targets": []object{{"address": "10.0.9.11", "port": 80}}})), nil); r.Code != 400 {
		t.Errorf("a target in another network: %d %s", r.Code, r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	if r := s.ask("ann", "GET", change(), nil); r.Code != 409 || r.text("code") != "BALANCERS_PAUSED" {
		t.Errorf("a change while they rest: %d %s", r.Code, r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = false`)
	// Whoever does not see a guest reads its number and not its name.
	s.role("balancing", "balancer.view", "balancer.manage")
	s.user("pooled", "acme", "balancing", "pool", "vdc-acme-shop")
	if r := s.want(200, "pooled", "GET", change(), nil); !strings.Contains(words(r, "change"), "to machine 105 at port 8080") || strings.Contains(r.Body.String(), "web-105") {
		t.Errorf("somebody who does not see the guest reads %s", words(r, "change"))
	}
	if got := s.names(`SELECT name FROM balancers`); !slices.Equal(got, []string{"web"}) || len(s.names(`SELECT id FROM k8s_runs`)) != 1 {
		t.Errorf("looking made something: %q", got)
	}
}
