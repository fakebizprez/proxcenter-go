package balancers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const every = "/admin/balancers"

// neighbors gives v1 more neighbors than the stage has: v3 is another vDC of acme on
// another cluster, with a pool, a network and a balancer of its own, and v2 has a balancer
// too. It returns what is not of v1, by what it is.
func (s *stage) neighbors(pool string) (foreign map[string][]string) {
	s.Helper()
	other := lab.New(s.T, "far1", nil)
	other.Wire("far1", object{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2", "bridge_vlan_aware": 1})
	apitest.Connect(s.T, s.Kit, "c2", other.URL, lab.Token)
	s.exec(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v3', 'acme', 'c2', 'Lab', 'lab', 'vdc-acme-lab', 'z3')`)
	s.network("side", "v3", "10.0.3.0/24", 9)
	far := s.want(201, "root", "POST", "/admin/public-ip-pools", object{"name": "Far", "connectionId": "c2", "network": "vmbr1", "vlan": 300, "cidr": "192.0.2.0/24", "gateway": "192.0.2.1", "first": "192.0.2.10", "last": "192.0.2.20"}).text("id")
	s.want(200, "root", "PUT", "/admin/public-ip-pools/"+far+"/grants/v3", object{"most": 4})
	theirs := s.want(202, "bob", "POST", "/vdcs/v2/balancers", asked(pool, object{"networkId": "theirs", "machines": 1, "listeners": []object{door(object{"targets": []object{{"vmid": 205, "port": 80}}})}}))
	k8sruns.Of(s.Kit).Wait()
	held := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": pool}).text("id")
	own := s.want(201, "ann", "POST", "/vdcs/v3/public-ips", object{"pool": far}).text("id")
	s.exec(`INSERT INTO balancers (id, vdc_id, network_id, public_ip_id, name, size, machines, listeners, state, created_at, updated_at) VALUES ('side', 'v3', 'side', 'x', 'side', 'small', 1, '[]', 'serving', now(), now())`)
	return map[string][]string{
		"balancer": {theirs.text("id"), "side", "nothing"}, "networkId": {"theirs", "side", "nothing"}, "publicAddressId": {held, own, "nothing"}, "publicPool": {far, "nothing"},
	}
}

func TestWho(t *testing.T) {
	s := newStage(t)
	pool := s.opens(object{"most": 20})
	foreign := s.neighbors(pool)
	s.role("balancing", "balancer.view", "balancer.manage")
	s.role("looking", "balancer.view")
	s.role("else", "vm.view", "vm.create", "vm.config", "publicip.manage", "sdn.vnet.create")
	s.role("settings", "admin.settings.view")
	for user, on := range map[string][4]string{
		"whole": {"acme", "balancing", "global"}, "cluster": {"acme", "balancing", "connection", "c1"}, "elsewhere": {"acme", "balancing", "connection", "c2"},
		"pool": {"acme", "balancing", "pool", "vdc-acme-shop"}, "looks": {"acme", "looking", "pool", "vdc-acme-shop"}, "foreignpool": {"acme", "balancing", "pool", "vdc-beta-two"}, "otherpool": {"acme", "balancing", "pool", "vdc-acme-lab"},
		"guest": {"acme", "balancing", "vm", "c1:pve1:qemu:105"}, "node": {"acme", "balancing", "node", "c1:pve1"}, "other": {"acme", "else", "global"},
		"helper": {"default", "balancing", "pool", "vdc-acme-shop"}, "otherhelper": {"default", "balancing", "pool", "vdc-beta-two"}, "clerk": {"default", "settings", "global"},
	} {
		s.user(user, on[0], on[1], on[2], on[3])
	}
	if err := s.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	cert := s.want(201, "ann", "POST", certificates, paperOf(t, nil, "www.example.test").body("shop")).text("id")
	id := s.make(asked(pool, object{"name": "shop", "listeners": []object{door(), door(object{"port": 443, "protocol": "https", "certificates": []string{cert}})}})).text("id")

	const ok, no, none = 200, 403, 404
	for user, want := range map[string][3]int{ // looking, changing, and what the provider sees
		"ann": {ok, ok, no}, "olga": {ok, no, no}, "vic": {ok, no, no}, "bob": {none, none, no}, "root": {ok, ok, ok}, "": {401, 401, 401},
		"whole": {ok, ok, no}, "cluster": {ok, ok, no}, "pool": {ok, ok, no}, "looks": {ok, no, no}, "elsewhere": {no, no, no}, "foreignpool": {no, no, no}, "otherpool": {no, no, no},
		"guest": {no, no, no}, "node": {no, no, no}, "other": {no, no, no}, "helper": {ok, ok, no}, "otherhelper": {no, no, no}, "clerk": {no, no, ok},
	} {
		check := func(what string, r reply, want int, allowed ...int) {
			t.Helper()
			if want == ok && !slices.Contains(append(allowed, ok), r.Code) || want != ok && r.Code != want {
				t.Errorf("%s by %q: %d %s, want %d", what, user, r.Code, r.Body, want)
			}
		}
		check("list", s.ask(user, "GET", mine, nil), want[0])
		check("one", s.ask(user, "GET", mine+"/"+id, nil), want[0])
		// Who may, hears what is wrong with it, or that there is nothing to do.
		check("make", s.ask(user, "POST", mine, asked(pool, object{"name": ""})), want[1], 400)
		check("change", s.ask(user, "PUT", mine+"/"+id, object{"version": 1, "name": ""}), want[1], 400)
		check("the health", s.ask(user, "GET", mine+"/"+id+"/health", nil), want[0])
		check("go on", s.ask(user, "POST", mine+"/"+id+"/continue", nil), want[1], 409)
		check("renew", s.ask(user, "POST", mine+"/"+id+"/renew", object{"machines": 9}), want[1], 400)
		check("delete", s.ask(user, "DELETE", mine+"/"+id+"?name=another", nil), want[1], 400)
		check("the certificates", s.ask(user, "GET", certificates, nil), want[0])
		check("bring one", s.ask(user, "POST", certificates, object{}), want[1], 400)
		check("change one", s.ask(user, "PUT", certificates+"/"+cert, object{}), want[1], 400)
		check("delete one", s.ask(user, "DELETE", certificates+"/"+cert, nil), want[1], 409)
		check("all balancers", s.ask(user, "GET", every, nil), want[2])
		check("the log", s.ask(user, "GET", every+"/"+id, nil), want[2])
	}
	// A right on the pool of the vDC alone is enough. But a guest that somebody does not see
	// is no target for him, and says so as one that is not there.
	if r := s.ask("pool", "POST", mine, asked(pool, object{"name": "mine"})); r.Code != 400 || r.text("field") != "listeners[0].targets[0]" {
		t.Errorf("a guest that the caller does not see: %d %s", r.Code, r.Body)
	}
	made := s.want(202, "pool", "POST", mine, asked(pool, object{"name": "mine", "machines": 1, "listeners": []object{door(object{"targets": []object{{"address": "10.0.0.20", "port": 80}}})}}))
	helped := s.want(202, "root", "POST", mine, asked(pool, object{"name": "helped", "machines": 1}))
	k8sruns.Of(s.Kit).Wait()
	for _, r := range []reply{made, helped} {
		if b := s.want(200, "ann", "GET", mine+"/"+r.text("id"), nil); b.text("state") != "serving" {
			t.Errorf("it is %s", b.Body)
		}
	}
	// So a guest has no name for him.
	if b := s.want(200, "pool", "GET", mine+"/"+id, nil); strings.Contains(b.Body.String(), "web-105") {
		t.Errorf("the name of a guest that the caller does not see: %s", b.Body)
	}

	t.Run("a target that the caller does not see", func(t *testing.T) {
		shut := []string{"192.0.2.0/24"}
		b := s.make(asked(pool, object{"name": "shut", "machines": 1, "listeners": []object{door(object{"sources": shut}), door(object{"port": 81, "sources": shut})}}))
		at := mine + "/" + b.text("id")
		vmid := s.machines(b.text("id"))[0]
		before := s.loaded(vmid)
		// asks sends what is there with a change of the first listener.
		asks := func(user string, change func(first object)) reply {
			t.Helper()
			now := s.want(200, user, "GET", at, nil)
			all := now.body["listeners"].([]any)
			change(all[0].(object))
			return s.ask(user, "PUT", at, object{"version": now.body["version"], "listeners": all})
		}
		own := object{"address": "10.0.0.20", "port": 80}
		for name, change := range map[string]func(object){
			"another port":     func(l object) { l["port"] = 8443 },
			"other sources":    func(l object) { l["sources"] = []string{"0.0.0.0/0"} },
			"another protocol": func(l object) { l["protocol"] = "tcp" },
			"another limit":    func(l object) { l["limit"] = 7 },
			"one more target":  func(l object) { l["targets"] = append(l["targets"].([]any), own) },
		} {
			if r := asks("pool", change); r.Code != 400 || r.text("field") != "listeners[0].targets[0]" {
				t.Errorf("%s: %d %s", name, r.Code, r.Body)
			}
			// Who asks before it hears the same.
			now := s.want(200, "pool", "GET", at, nil)
			all := now.body["listeners"].([]any)
			change(all[0].(object))
			raw, _ := json.Marshal(all)
			if r := s.ask("pool", "GET", at+"?listeners="+url.QueryEscape(string(raw)), nil); r.Code != 400 {
				t.Errorf("%s, before it is done: %d %s", name, r.Code, r.Body)
			}
		}
		// Its card is out for now. It could come back later, so nothing else is allowed.
		s.lab.Change(105, func(g *lab.Guest) { g.Config["net0"] = "virtio=" + webMAC + ",bridge=back" })
		if r := asks("pool", func(l object) { l["port"] = 8443 }); r.Code != 400 {
			t.Errorf("another port while the guest is elsewhere: %d %s", r.Code, r.Body)
		}
		s.lab.Change(105, func(g *lab.Guest) { g.Config["net0"] = "virtio=" + webMAC + ",bridge=front,firewall=1" })
		// Proxmox does not show the guest to anybody here, and says that its number is taken.
		s.lab.Change(105, func(g *lab.Guest) { g.Hidden = true })
		if r := asks("ann", func(l object) { l["port"] = 8443 }); r.Code != 400 {
			t.Errorf("another port while nobody can see the guest: %d %s", r.Code, r.Body)
		}
		s.lab.Change(105, func(g *lab.Guest) { g.Hidden = false })
		k8sruns.Of(s.Kit).Wait()
		if after := s.loaded(vmid); after != before {
			t.Errorf("the machine has\n%s", after)
		}

		// The rest can change, and what is his own.
		now := s.want(200, "pool", "GET", at, nil)
		all := now.body["listeners"].([]any)
		all[0].(object)["targets"] = []object{own}
		all[0].(object)["sources"] = []string{"0.0.0.0/0"}
		s.want(202, "pool", "PUT", at, object{"version": now.body["version"], "listeners": append(all, door(object{"port": 82, "targets": []object{own}}))})
		k8sruns.Of(s.Kit).Wait()
		if file := s.loaded(vmid); strings.Count(file, "10.0.0.11:8080") != 1 || !strings.Contains(file, ":82\n") {
			t.Errorf("the machine has\n%s", file)
		}
		now = s.want(200, "pool", "GET", at, nil)
		all = now.body["listeners"].([]any)
		s.want(202, "pool", "PUT", at, object{"version": now.body["version"], "listeners": []any{all[0], all[2]}})
		k8sruns.Of(s.Kit).Wait()
		if file := s.loaded(vmid); strings.Contains(file, "10.0.0.11") {
			t.Errorf("he closed it, and the machine has\n%s", file)
		}
		// Who sees the guest does all of it.
		s.want(202, "ann", "PUT", at, object{"version": s.want(200, "ann", "GET", at, nil).body["version"], "listeners": []object{door(object{"port": 8443})}})
		k8sruns.Of(s.Kit).Wait()
		if r := asks("ann", func(l object) { l["port"] = 8444 }); r.Code != 202 {
			t.Errorf("another port by who sees the guest: %d %s", r.Code, r.Body)
		}
		k8sruns.Of(s.Kit).Wait()
		if file := s.loaded(vmid); !strings.Contains(file, ":8444\n") || !strings.Contains(file, "10.0.0.11:8080") {
			t.Errorf("then the machine has\n%s", file)
		}
	})
	t.Run("something of another vDC", func(t *testing.T) {
		before := s.names(`SELECT 'balancer ' || name FROM balancers UNION ALL SELECT 'address ' || address || owner_id FROM public_ips`)
		s.lab.Changes()
		for _, user := range []string{"ann", "root"} {
			for _, one := range foreign["balancer"] {
				for _, r := range []reply{s.ask(user, "GET", mine+"/"+one, nil), s.ask(user, "POST", mine+"/"+one+"/continue", nil), s.ask(user, "GET", mine+"/"+one+"/health", nil), s.ask(user, "PUT", mine+"/"+one, object{"version": 1, "name": "x"}),
					s.ask(user, "POST", mine+"/"+one+"/renew", nil), s.ask(user, "DELETE", mine+"/"+one+"?name=side", nil), s.ask(user, "DELETE", mine+"/"+one+"?name=web", nil)} {
					if nothing := s.ask(user, "GET", mine+"/nothing", nil); r.Code != none || r.Body.String() != nothing.Body.String() {
						t.Errorf("%s reaches a foreign balancer: %d %s", user, r.Code, r.Body)
					}
				}
			}
			for field, all := range foreign {
				if field == "balancer" {
					continue
				}
				answers := map[string]bool{}
				for _, one := range all {
					change := object{"name": "x", field: one}
					if field == "publicAddressId" {
						change["publicPool"] = nil
					}
					if field == "networkId" {
						change["listeners"] = []object{}
					}
					r := s.ask(user, "POST", mine, asked(pool, change))
					answers[fmt.Sprint(r.Code, r.Body)] = true
					if r.Code != none && r.Code != 400 {
						t.Errorf("%s uses a foreign %s: %d %s", user, field, r.Code, r.Body)
					}
				}
				if len(answers) != 1 {
					t.Errorf("%s: a foreign one is told from one that does not exist: %v", field, answers)
				}
			}
		}
		if after := s.names(`SELECT 'balancer ' || name FROM balancers UNION ALL SELECT 'address ' || address || owner_id FROM public_ips`); !slices.Equal(before, after) || len(s.lab.Changes()) != 0 {
			t.Errorf("a refusal changed %q to %q", before, after)
		}
		if a, b := s.ask("ann", "GET", "/vdcs/v2/balancers", nil), s.ask("ann", "GET", "/vdcs/nothing/balancers", nil); a.Code != none || a.Body.String() != b.Body.String() {
			t.Errorf("a foreign vDC: %d %s", a.Code, a.Body)
		}
		list := s.want(200, "ann", "GET", mine, nil).Body.String()
		for _, one := range slices.Concat(foreign["balancer"][:2], foreign["publicAddressId"][:2]) {
			if strings.Contains(list, one) {
				t.Errorf("the list of v1 has something of others: %s", list)
			}
		}
	})
	t.Run("a stored row", func(t *testing.T) {
		// Whatever is stored, a network or an address of another vDC is not used when the
		// files are built.
		try := func() error {
			all, err := balancersOf(t.Context(), s.DB, `WHERE b.id = $1`, id)
			if err != nil {
				t.Fatal(err)
			}
			w, err := openWork(t.Context(), s.Kit, all[0])
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.wanted(t.Context())
			return err
		}
		if err := try(); err != nil {
			t.Error(err)
		}
		own := s.names(`SELECT public_ip_id FROM balancers WHERE id = '` + id + `'`)[0]
		for what, change := range map[string][2]string{
			"network": {`network_id = 'theirs'`, `network_id = 'front'`}, "address": {`public_ip_id = '` + foreign["publicAddressId"][0] + `'`, `public_ip_id = '` + own + `'`},
		} {
			s.exec(`UPDATE balancers SET ` + change[0] + ` WHERE id = '` + id + `'`)
			if err := try(); err == nil {
				t.Errorf("a file was built with the %s of another vDC", what)
			}
			s.exec(`UPDATE balancers SET ` + change[1] + ` WHERE id = '` + id + `'`)
		}
	})
	t.Run("a vDC that is off", func(t *testing.T) {
		s.exec(`UPDATE vdcs SET enabled = false WHERE id = 'v1'`)
		defer s.exec(`UPDATE vdcs SET enabled = true WHERE id = 'v1'`)
		s.want(none, "ann", "GET", mine, nil)
		s.want(none, "ann", "POST", mine, asked(pool, object{"name": "off"}))
		s.want(200, "root", "GET", mine+"/"+id, nil)
	})
}

// The provider sees all balancers with their machines, and reads the log.
func TestProviderSees(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	id := s.make(asked(pool)).text("id")
	list := s.want(200, "root", "GET", every, nil).Body.String()
	for _, part := range []string{`"id":"` + id + `"`, `"tenant":"Acme"`, `"vdc":"Shop"`, `"connectionId":"c1"`, `"node":"pve1"`, `"node":"pve2"`, `"vmid":9002`, `"vmid":9003`, `"how":"serves"`} {
		if !strings.Contains(list, part) {
			t.Errorf("the list has no %s: %s", part, list)
		}
	}
	one := s.want(200, "root", "GET", every+"/"+id, nil)
	guests := one.body["guests"].([]any)
	first := guests[0].(object)
	s.equal("the first machine", []any{len(guests), first["place"], first["vmid"], first["node"], first["name"], first["state"], first["how"]}, fmt.Sprintf("[2 a 9002 %s pxc-balancer-%s-a ready serves]", s.lab.Guest(9002).Node, id[:8]))
	log := one.body["log"].([]any)
	if text := fmt.Sprint(log); !strings.Contains(text, "Made the machine 9002") {
		t.Errorf("the log is %s", text)
	}
	last := log[len(log)-1].(object)["number"].(float64)
	if r := s.want(200, "root", "GET", fmt.Sprintf("%s/%s?after=%v", every, id, last-1), nil); len(r.body["log"].([]any)) != 1 {
		t.Errorf("after the last line but one: %s", r.Body)
	}
	if r := s.ask("root", "GET", every+"/nothing", nil); r.Code != 404 {
		t.Errorf("one that is not there: %d", r.Code)
	}
}

// The end of the work is in the log of the tenant, in our words, whoever began it. And who
// works for the provider is not shown with his address.
func TestRunsInTheLog(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	const words = "storage 'disks' is out of space on pve1"
	rows := func(tenant string) []string {
		return s.names(`SELECT concat_ws(' ', action, status, user_email, resource_name, details->>'result', details->>'step', error_message, ip_address, user_agent) FROM audit_logs WHERE category = 'balancer' AND resource_type = 'balancer' AND tenant_id = '` + tenant + `'`)
	}
	s.lab.Trouble = trouble("POST", "/clone", &lab.Trouble{Status: 500, Message: words})
	b := s.make(asked(pool))
	id := b.text("id")
	if b.text("state") != "failed" || strings.Contains(b.Body.String(), "space") || strings.Contains(b.Body.String(), "pve") {
		t.Errorf("the tenant reads %s", b.Body)
	}
	if log := s.log(id); !strings.Contains(log, words) {
		t.Errorf("the provider reads %s", log)
	}
	failed := "create.end failure ann@example.test web failed Machines The work on it did not get to its end"
	if got := rows("acme"); len(got) != 2 || !strings.HasPrefix(got[0], "create success ann@example.test web") || !strings.HasPrefix(got[1], failed) {
		t.Errorf("the log has %q", got)
	}
	// It goes on as the provider.
	s.lab.Trouble = nil
	s.want(202, "root", "POST", mine+"/"+id+"/continue", nil, "User-Agent", "secret browser")
	k8sruns.Of(s.Kit).Wait()
	if got := rows("acme"); len(got) != 3 || !slices.Contains(got, "create.end success root@example.test web done") {
		t.Errorf("the log has %q", got)
	}
	helped := s.want(202, "root", "POST", mine, asked(pool, object{"name": "helped", "machines": 1}), "User-Agent", "secret browser")
	k8sruns.Of(s.Kit).Wait()
	got := rows("acme")
	if !slices.Contains(got, "create success root@example.test helped") || !slices.Contains(got, "create.end success root@example.test helped done") || strings.Contains(fmt.Sprint(got), "browser") {
		t.Errorf("the log of the tenant has %q", got)
	}
	if own := rows("default"); len(own) < 2 || !strings.Contains(fmt.Sprint(own), "secret browser") {
		t.Errorf("the log of the provider has %q", own)
	}
	raw := s.names(`SELECT coalesce(string_agg(a::text, ' '), '') FROM audit_logs a WHERE tenant_id = 'acme'`)[0]
	for _, secret := range []string{"pve", "900", "space", "pxc-"} {
		if strings.Contains(raw, secret) {
			t.Errorf("the log of the tenant has %q: %s", secret, raw)
		}
	}
	for _, user := range []string{"ann", "root"} {
		for _, r := range []reply{s.ask(user, "GET", "/k8s/runs", nil), s.ask(user, "GET", "/k8s/runs/"+s.names(`SELECT run_id FROM balancers WHERE id = '` + helped.text("id") + `'`)[0], nil)} {
			if strings.Contains(r.Body.String(), "alancer") {
				t.Errorf("a route of Kubernetes shows the work to %s: %d %s", user, r.Code, r.Body)
			}
		}
	}

	// The server stops in the middle. The next one tells the end.
	s.exec(`UPDATE k8s_runs SET status = 'running', seen_at = now() - interval '1 hour', instance = 'gone' WHERE target = 'helped'`, `UPDATE k8s_run_steps SET status = 'running' WHERE title = 'Start' AND run_id = (SELECT run_id FROM balancers WHERE name = 'helped')`)
	s.sweep()
	if got := rows("acme"); !slices.Contains(got, "create.end failure root@example.test helped interrupted Start The work on it did not get to its end") {
		t.Errorf("after a crash the log has %q", got)
	}
	if b := s.want(200, "ann", "GET", mine+"/"+helped.text("id"), nil); b.text("state") != "failed" || b.body["work"].(object)["canContinue"] != true {
		t.Errorf("after a crash it is %s", b.Body)
	}
	if s.want(http.StatusAccepted, "ann", "POST", mine+"/"+helped.text("id")+"/continue", nil); true {
		k8sruns.Of(s.Kit).Wait()
	}
	if b := s.want(200, "ann", "GET", mine+"/"+helped.text("id"), nil); b.text("state") != "serving" {
		t.Errorf("then it is %s", b.Body)
	}
}
