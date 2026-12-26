package balancers

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// away asks for the deletion of a balancer as ann, and waits for the end of the work.
func (s *stage) away(id, name string) {
	s.Helper()
	s.want(202, "ann", "DELETE", mine+"/"+id+"?name="+url.QueryEscape(name), nil)
	k8sruns.Of(s.Kit).Wait()
}

// nothing checks that no part of a balancer is left, but the logs.
func (s *stage) nothing(id string, before []string, byHand bool) {
	s.Helper()
	if r := s.ask("ann", "GET", mine+"/"+id, nil); r.Code != 404 {
		s.Errorf("it is still there: %d %s\n%s", r.Code, r.Body, s.lines(id))
	}
	s.clean(before, nil, byHand)
	if left := s.names(`SELECT ip FROM vdc_ipam_allocations WHERE vmid IS NULL`); len(left) != 0 {
		s.Errorf("the network still has the addresses %q", left)
	}
}

// lines is the log of the last work, also when the balancer is gone.
func (s *stage) lines(id string) string {
	return strings.Join(s.names(`SELECT l.text FROM k8s_run_lines l JOIN k8s_runs r ON r.id = l.run_id WHERE r.plan = to_jsonb('`+id+`'::text)`), "\n")
}

func TestDelete(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	b := s.make(asked(pool))
	id, before := b.text("id"), s.known(b.text("id"))
	address := b.body["publicAddress"].(object)["id"].(string)

	for user, status := range map[string]int{"": 401, "olga": 403, "vic": 403, "bob": 404} {
		if r := s.ask(user, "DELETE", mine+"/"+id+"?name=web", nil); r.Code != status {
			t.Errorf("%q deletes it: %d %s", user, r.Code, r.Body)
		}
	}
	for _, name := range []string{"", "?name=", "?name=Web", "?name=web%20"} {
		if r := s.want(400, "ann", "DELETE", mine+"/"+id+name, nil); r.text("code") != "CONFIRM" {
			t.Errorf("with %q: %s", name, r.Body)
		}
	}
	s.exec(`UPDATE balancer_platforms SET paused = true`)
	if r := s.want(409, "ann", "DELETE", mine+"/"+id+"?name=web", nil); r.text("code") != "BALANCERS_PAUSED" {
		t.Errorf("while it rests: %s", r.Body)
	}
	s.exec(`UPDATE balancer_platforms SET paused = false`)
	// Its public address goes back with it, so nothing else may need that.
	s.exec(`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, allowed_addresses, ranges, created_at)
		VALUES ('d', 'v1', 'acme', 'p', 'k', 'pxc-db-x', 'orders', 'db-x', 'x', 'small', 1, 1024, 10, 'x', 1, '{` + address + `}', '{}', now())`)
	if r := s.want(409, "ann", "DELETE", mine+"/"+id+"?name=web", nil); r.text("code") != "IN_USE" || !strings.Contains(r.text("error"), "orders") {
		t.Errorf("while a database lets its address in: %s", r.Body)
	}
	s.exec(`DELETE FROM databases`)
	if len(s.lab.Numbers()) != 8 || len(s.names(`SELECT id FROM balancers WHERE deleting_at IS NOT NULL`)) != 0 {
		t.Fatal("a refusal deleted something")
	}

	goAhead := make(chan struct{})
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/status/stop") {
			<-goAhead
		}
		return nil
	}
	r := s.want(202, "ann", "DELETE", mine+"/"+id+"?name=web", nil)
	if work, _ := r.body["work"].(object); r.text("state") != "deleting" || work["title"] != "Delete the balancer" || r.text("problem") != "" {
		t.Errorf("the answer is %s", r.Body)
	}
	// Once more changes nothing: the client may have lost the answer.
	if r := s.want(202, "ann", "DELETE", mine+"/"+id+"?name=web", nil); r.text("state") != "deleting" {
		t.Errorf("once more: %s", r.Body)
	}
	for _, r := range []reply{s.change(409, b, object{"name": "x"}), s.want(409, "ann", "POST", mine+"/"+id+"/renew", nil)} {
		if r.text("code") != "DELETING" {
			t.Errorf("a change meanwhile: %s", r.Body)
		}
	}
	close(goAhead)
	k8sruns.Of(s.Kit).Wait()
	s.lab.Trouble = nil
	s.nothing(id, before, false)
	s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001]")
	if r := s.want(200, "ann", "GET", "/vdcs/v1/public-ips/"+address, nil); r.text("state") != "resting" {
		t.Errorf("its address is %s", r.Body)
	}
	if got := s.names(`SELECT concat_ws(' ', action, status, resource_name, details->>'result') FROM audit_logs WHERE resource_type = 'balancer' AND action LIKE 'delete%' AND status = 'success' AND resource_name IS NOT NULL`); !slices.Equal(got, []string{"delete success web", "delete.end success web done"}) {
		t.Errorf("the log has %q", got)
	}
	s.job()

	// The name is free again. An address that the tenant had before is its own afterwards.
	held := s.want(201, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": pool, "address": "203.0.113.15"}).text("id")
	b = s.make(asked("", object{"publicPool": nil, "publicAddressId": held, "machines": 1}))
	before = s.known(b.text("id"))
	s.away(b.text("id"), "web")
	s.nothing(b.text("id"), before, false)
	if r := s.want(200, "ann", "GET", "/vdcs/v1/public-ips/"+held, nil); r.text("state") != "held" || r.body["holder"] != nil {
		t.Errorf("the address of the tenant is %s", r.Body)
	}
}

// Only the machine that was made is deleted: by its number, its name, its mark and its
// identifier. Until every one is certainly gone, no address goes back.
func TestDeleteForeign(t *testing.T) {
	config := func(changes object) func(*stage, int) {
		return func(s *stage, vmid int) { s.lab.Change(vmid, func(g *lab.Guest) { maps.Copy(g.Config, changes) }) }
	}
	other := object{"smbios1": "uuid=00000000-0000-0000-0000-00000000beef", "description": "A machine of somebody", "name": "mail", "net0": "virtio=BC:24:11:00:99:99,bridge=vmbr0", "net1": nil}
	unread := func(s *stage, vmid int) {
		s.lab.Trouble = trouble("GET", fmt.Sprintf("/qemu/%d/config", vmid), &lab.Trouble{Status: 500, Message: "cannot read it"})
	}
	readable := func(s *stage, _ int) { s.lab.Trouble = nil }
	drop := func(s *stage, vmid int) { s.lab.Drop(vmid) }
	for name, tt := range map[string]struct {
		spoil func(*stage, int)
		then  func(*stage, int) // what a person does about it, nil when the work goes on by itself
		stays bool
		hand  bool // a person deletes the machine
	}{
		"the number alone": {func(s *stage, vmid int) {
			config(other)(s, vmid)
			s.lab.Change(vmid, func(g *lab.Guest) { delete(g.Config, "net1") })
		}, nil, true, true},
		"the number and the name":          {config(object{"smbios1": other["smbios1"], "description": other["description"]}), drop, true, true},
		"all but the name":                 {config(object{"name": "mail"}), drop, true, true},
		"all but the mark":                 {config(object{"description": "by hand"}), drop, true, true},
		"all but the identifier":           {config(object{"smbios1": other["smbios1"]}), drop, true, true},
		"nothing but the hardware address": {config(object{"smbios1": other["smbios1"], "description": "x", "name": "mail"}), drop, true, true},
		"one that cannot be read":          {unread, readable, true, false},
		"one on a node that is off":        {func(s *stage, vmid int) { s.lab.Power(s.lab.Guest(vmid).Node, false) }, func(s *stage, vmid int) { s.lab.Power(s.lab.Guest(vmid).Node, true) }, true, false},
		"one that somebody deleted before": {drop, func(s *stage, _ int) {
			s.exec(`UPDATE public_ip_cards SET missing_since = missing_since - interval '11 minutes'`)
		}, false, true},
		"one that has a lock":         {config(object{"lock": "backup"}), func(s *stage, vmid int) { s.lab.Change(vmid, func(g *lab.Guest) { delete(g.Config, "lock") }) }, true, false},
		"one that somebody protected": {config(object{"protection": 1}), config(object{"protection": 0}), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			patience, goneWithin = 30*time.Millisecond, 30*time.Millisecond
			t.Cleanup(func() { patience, goneWithin = usualPatience, 15*time.Minute })
			b := s.make(asked(s.opens()))
			id, before := b.text("id"), s.known(b.text("id"))
			tt.spoil(s, 9002)
			was := s.lab.Guest(9002)
			s.lab.Changes()
			s.away(id, "web")
			if s.lab.Guest(9003) != nil {
				t.Error("the other machine is still there")
			}
			if there := s.lab.Guest(9002); (there != nil) != tt.stays {
				t.Fatalf("the machine is there: %t\n%s", there != nil, s.lines(id))
			} else if there != nil && (there.Status != was.Status && name != "one that somebody protected" || fmt.Sprint(there.Config["name"], there.Config["net0"]) != fmt.Sprint(was.Config["name"], was.Config["net0"]) && name != "one that somebody protected") {
				t.Errorf("the machine was %v and is %v", was, there)
			}
			if tt.then == nil {
				if !strings.Contains(s.lines(id), "Another machine has the number 9002") {
					t.Errorf("the provider reads %s", s.lines(id))
				}
				s.nothing(id, before, true)
				return
			}

			b = s.want(200, "ann", "GET", mine+"/"+id, nil)
			work, _ := b.body["work"].(object)
			if b.text("state") != "failed" || work["canContinue"] != true || !strings.Contains(b.text("problem"), "“Machines”") || strings.Contains(b.Body.String(), "9002") {
				t.Errorf("it is %s", b.Body)
			}
			if !strings.Contains(s.log(id), "9002") {
				t.Errorf("the provider reads %s", s.log(id))
			}
			// Nothing is given back, and no other balancer can be told that it is.
			if got := s.names(`SELECT ip FROM vdc_ipam_allocations WHERE vmid IS NULL UNION ALL SELECT address FROM public_ips WHERE given_back_at IS NULL`); len(got) != 3 {
				t.Errorf("the addresses are %q", got)
			}
			s.job()
			if r := s.ask("ann", "POST", mine+"/"+id+"/renew", nil); r.text("code") != "DELETING" {
				t.Errorf("one that is half gone is renewed: %d %s", r.Code, r.Body)
			}
			tt.then(s, 9002)
			for range 3 { // what is gone has to be gone for a while
				if r := s.ask("ann", "POST", mine+"/"+id+"/continue", nil); r.Code == 404 {
					break
				}
				k8sruns.Of(s.Kit).Wait()
				s.exec(`UPDATE public_ip_cards SET missing_since = missing_since - interval '11 minutes'`)
			}
			s.nothing(id, before, tt.hand)
		})
	}
}

// One whose making failed can be deleted, wherever it stopped.
func TestDeleteUnfinished(t *testing.T) {
	for name, what := range map[string]func(string, string, url.Values) *lab.Trouble{
		"no clone":               trouble("POST", "/clone", &lab.Trouble{Status: 500, Message: "no"}),
		"a clone that broke off": trouble("POST", "/clone", &lab.Trouble{Exit: "clone failed"}),
		"no size":                trouble("PUT", "/config", &lab.Trouble{Status: 500, Message: "no"}),
		"no start":               trouble("POST", "/status/start", &lab.Trouble{Status: 500, Message: "no"}),
		"no file":                trouble("POST", "/agent/file-write", &lab.Trouble{Status: 500, Message: "no"}),
	} {
		t.Run(name, func(t *testing.T) {
			s := newStage(t)
			pool := s.opens()
			s.lab.Trouble = what
			b := s.make(asked(pool))
			if b.text("state") != "failed" {
				t.Fatalf("it is %s", b.Body)
			}
			s.lab.Trouble = nil
			id := b.text("id")
			before := s.known(id)
			s.away(id, "web")
			s.nothing(id, before, false)
			s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001]")
		})
	}
	t.Run("without its work", func(t *testing.T) {
		s := newStage(t)
		pool := s.opens()
		s.lab.Trouble = trouble("POST", "/status/start", &lab.Trouble{Status: 500, Message: "no"})
		b := s.make(asked(pool))
		s.lab.Trouble = nil
		// The identifier was not stored before the server stopped, and the run was forgotten.
		s.exec(`UPDATE balancer_machines SET uuid = ''`, `DELETE FROM k8s_run_lines`, `DELETE FROM k8s_run_steps`, `DELETE FROM k8s_runs`)
		s.away(b.text("id"), "web")
		s.nothing(b.text("id"), nil, false)
		s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001]")
	})
	// An import took its public address away, and somebody else may have it.
	t.Run("without its address", func(t *testing.T) {
		s := newStage(t)
		b := s.make(asked(s.opens(), object{"machines": 1}))
		id, before := b.text("id"), s.known(b.text("id"))
		s.exec(`UPDATE public_ips SET owner_id = 'another one'`, `DELETE FROM public_ip_cards`)
		s.away(id, "web")
		if r := s.ask("ann", "GET", mine+"/"+id, nil); r.Code != 404 || slices.Contains(s.lab.Numbers(), 9002) {
			t.Errorf("it is %s\n%s", r.Body, s.lines(id))
		}
		if got := s.names(`SELECT owner_id FROM public_ips WHERE given_back_at IS NULL`); !slices.Equal(got, []string{"another one"}) {
			t.Errorf("the address belongs to %q", got)
		}
		_ = before
	})
}

// Whatever answer is lost, all is gone in the end, and nothing else.
func TestDeleteLostAnswer(t *testing.T) {
	s := newStage(t)
	b := s.make(asked(s.opens()))
	s.lab.Changes()
	s.away(b.text("id"), "web")
	all := len(s.lab.Changes())
	if all < 8 {
		t.Fatalf("it was deleted with %d calls", all)
	}
	for n := range all {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			s := newStage(t)
			b := s.make(asked(s.opens()))
			id, before := b.text("id"), s.known(b.text("id"))
			var mu sync.Mutex
			times, lost := 0, ""
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				mu.Lock()
				defer mu.Unlock()
				if method == "GET" {
					return nil
				}
				if times++; times != n+1 {
					return nil
				}
				lost = method + " " + path
				return &lab.Trouble{Lost: true}
			}
			s.away(id, "web")
			for range 2 {
				if s.ask("ann", "POST", mine+"/"+id+"/continue", nil).Code == 404 {
					break
				}
				k8sruns.Of(s.Kit).Wait()
			}
			if s.nothing(id, before, false); t.Failed() || lost == "" {
				t.Errorf("%q was lost", lost)
			}
			s.equal("the machines", s.lab.Numbers(), "[105 106 107 205 9000 9001]")
		})
	}
}

// A record can follow a balancer. It is due to go with it, also when the tenant keeps the
// address of the balancer.
func TestRecordFollowsBalancer(t *testing.T) {
	s := newStage(t)
	pool := s.opens()
	dns := dnstest.New(t)
	tenantdns.Register(s.Kit)
	server := s.want(201, "root", "POST", "/admin/dns-servers", object{"name": "Main", "apiUrl": dns.URL, "apiKey": dns.Key, "nameServers": []string{"ns1.provider.com"},
		"soa": object{"contact": "hostmaster@provider.com"}, "parents": []string{"cust.net"}}).text("id")
	s.want(200, "root", "PUT", "/admin/dns-servers/"+server+"/grants/v1", object{"most": 1, "parents": []string{"cust.net"}})
	record := "/vdcs/v1/dns/zones/" + s.want(201, "ann", "POST", "/vdcs/v1/dns/zones", object{"name": "shop.cust.net"}).text("id") + "/records/A/www"

	held := s.want(201, "ann", "POST", "/vdcs/v1/public-ips", object{"pool": pool}).body
	b := s.make(asked("", object{"publicPool": nil, "publicAddressId": held["id"]}))
	follow := func(id string) reply {
		t.Helper()
		return s.ask("ann", "PUT", record, object{"follow": object{"kind": "balancer", "id": id}, "seen": s.want(200, "ann", "GET", record, nil).text("seen")})
	}
	if r := follow("none"); r.Code != 400 {
		t.Errorf("one that is not there: %d %s", r.Code, r.Body)
	}
	if r := follow(b.text("id")); r.Code != 200 || r.body["follows"].(object)["address"] != held["address"] || r.body["follows"].(object)["name"] != "web" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if got := dns.Contents("shop.cust.net", "www.shop.cust.net", "A"); len(got) != 1 || got[0] != held["address"] {
		t.Errorf("the record is %q", got)
	}
	s.away(b.text("id"), "web")
	if r := s.want(200, "ann", "GET", record, nil); r.body["follows"].(object)["state"] != "due" || r.body["follows"].(object)["address"] != "" {
		t.Errorf("after the balancer is gone: %s", r.Body)
	}

	// Another one, while the job runs: it hears of the deletion at once. What is due from
	// before goes first, so only that call can wake it for the second.
	ctx, stop := context.WithCancel(t.Context())
	over := make(chan struct{})
	go func() { defer close(over); s.Kit.Run(ctx) }()
	defer func() { stop(); <-over }()
	goes := func() {
		t.Helper()
		for range 200 {
			if dns.Contents("shop.cust.net", "www.shop.cust.net", "A") == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the record is still there after ten seconds")
	}
	goes()
	b = s.make(asked("", object{"publicPool": nil, "publicAddressId": held["id"]}))
	if r := follow(b.text("id")); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	s.away(b.text("id"), "web")
	goes()
}
