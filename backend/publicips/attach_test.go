package publicips

import (
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	Settling, walls.Settling, Taking = time.Millisecond, time.Millisecond, 50*time.Millisecond
	guests.Settling, guests.Unlocking = 300*time.Millisecond, time.Millisecond
	os.Exit(m.Run())
}

const (
	webMAC = "BC:24:11:00:01:00"
	boxMAC = "BC:24:11:00:01:01"
	mine   = "/vdcs/v1/public-ips"
)

// guests puts a machine with cloud-init and a container into the vDC v1. Both run, and
// have a way out through their private network.
func (s *stage) guests() {
	s.lab.Put(100, lab.Guest{Kind: "qemu", Node: "pve1", Status: "running", Pool: "vdc-acme-shop", Config: object{"name": "web", "smbios1": "uuid=WEB-1", "ide2": "disks:vm-100-cloudinit,media=cdrom",
		"net0": "virtio=" + webMAC + ",bridge=front", "ipconfig0": "ip=10.0.0.3/24,gw=10.0.0.1", "nameserver": "10.0.0.1"}})
	s.lab.Put(101, lab.Guest{Kind: "lxc", Node: "pve2", Status: "running", Pool: "vdc-acme-shop", Config: object{"hostname": "box",
		"net0": "name=eth0,bridge=front,hwaddr=" + boxMAC + ",ip=10.0.0.4/24,gw=10.0.0.1"}})
}

// take gives the vDC v1 an address of a pool.
func (s *stage) take(pool, address string) (id string) {
	s.Helper()
	return s.want(201, "ann", "POST", mine, object{"pool": pool, "address": address}).text("id")
}

// attach puts an address on a guest as ann does: she looks, and then says yes.
func (s *stage) attach(id string, vmid int, way string) reply {
	s.Helper()
	body := object{"type": s.lab.Guest(vmid).Kind, "vmid": vmid, "way": way}
	r := s.want(409, "ann", "POST", mine+"/"+id+"/attach", body)
	if r.text("code") != "LOOK_FIRST" {
		s.Fatalf("the first request is answered with %s", r.Body)
	}
	body["seen"] = r.body["data"].(object)["seen"]
	return s.want(202, "ann", "POST", mine+"/"+id+"/attach", body)
}

// until waits for a state of an address.
func (s *stage) until(id, state string) object {
	s.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		idle := one[int](s, `SELECT count(*) FROM public_ip_cards WHERE holder <> ''`) == 0
		r := s.want(200, "ann", "GET", mine+"/"+id, nil)
		if idle && r.text("state") == state {
			return r.body
		}
		if time.Now().After(end) {
			s.Fatalf("the address is not %s, but %s", state, r.Body)
		}
	}
}

// on puts an address on a guest and waits until it is there.
func (s *stage) on(id string, vmid int, way string) object {
	s.Helper()
	s.attach(id, vmid, way)
	return s.until(id, "attached")
}

// off takes an address off its guest.
func (s *stage) off(id string) object {
	s.Helper()
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	return s.until(id, "held")
}

// config is the configuration of a guest without what a test does not care for.
func (s *stage) config(vmid int) object {
	out := maps.Clone(s.lab.Guest(vmid).Config)
	delete(out, "digest")
	return out
}

// wall is all of the firewall of a guest.
func (s *stage) wall(vmid int) string {
	return fmt.Sprint(s.lab.WallOptions(vmid), s.lab.Rules(vmid), s.lab.Sets(vmid))
}

// writes lists the changes of configurations since the last time, without the digest and
// the options of the call, and how many other changes came before the first.
func (s *stage) writes() (out []string, before int) {
	s.Helper()
	for _, call := range s.lab.Changes() {
		head, body, _ := strings.Cut(call, "/config")
		if head == call {
			if len(out) == 0 {
				before++
			}
			continue
		}
		form, err := url.ParseQuery(strings.TrimSpace(body))
		if err != nil {
			s.Fatal(err)
		}
		if form.Get("digest") == "" {
			s.Errorf("%s names no digest", call)
		}
		form.Del("digest")
		var fields []string
		for _, key := range slices.Sorted(maps.Keys(form)) {
			fields = append(fields, key+": "+form.Get(key))
		}
		out = append(out, strings.Join(fields, "; "))
	}
	return out, before
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := fmt.Sprintf("%v", got), fmt.Sprintf("%v", want); g != w {
		t.Errorf("%s:\n got %s\nwant %s", what, g, w)
	}
}

func TestAttachMachine(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(object{"dns": []string{"192.0.2.53", "192.0.2.54"}})
	id := s.take(pool, "203.0.113.10")
	mac := one[string](s, `SELECT mac FROM public_ips WHERE id = $1`, id)
	config, wall := s.config(100), s.wall(100)
	s.lab.Changes()

	r := s.want(409, "ann", "POST", mine+"/"+id+"/attach", object{"type": "qemu", "vmid": 100, "way": "public"})
	plan, _ := r.body["data"].(object)
	if did := s.lab.Changes(); r.text("code") != "LOOK_FIRST" || plan["seen"] == "" || len(did) != 0 || s.want(200, "ann", "GET", mine+"/"+id, nil).text("state") != "held" {
		t.Fatalf("a request that has seen nothing: %s, and it changed %q", r.Body, did)
	}
	if r := s.want(409, "ann", "POST", mine+"/"+id+"/attach", object{"type": "qemu", "vmid": 100, "way": "own", "seen": plan["seen"]}); r.text("code") != "LOOK_FIRST" {
		t.Errorf("a look at another way out: %s", r.Body)
	}

	if r := s.attach(id, 100, "public"); r.text("state") != "attaching" || r.text("guest") != "web" {
		t.Errorf("the answer is %s", r.Body)
	}
	a := s.until(id, "attached")
	same(t, "the address", []any{a["guest"], a["on"], a["way"], a["problems"], a["holder"]}, []any{"web", object{"type": "qemu", "node": "pve1", "vmid": 100, "card": "net1"}, "public", []any{}, nil})
	line := "virtio=" + mac + ",bridge=vmbr1,tag=200,firewall=1"
	wrote, before := s.writes()
	same(t, "the writes", wrote, []string{"ipconfig0: ip=10.0.0.3/24; ipconfig1: ip=203.0.113.10/24,gw=203.0.113.1; net1: " + line + ",link_down=1", "net1: " + line})
	if before == 0 {
		t.Error("the card came before the wall")
	}
	want := maps.Clone(config)
	want["ipconfig0"], want["ipconfig1"], want["net1"] = "ip=10.0.0.3/24", "ip=203.0.113.10/24,gw=203.0.113.1", line
	same(t, "the machine", s.config(100), want)
	same(t, "its rules", s.lab.Rules(100), "[in DROP [pc-public] all else]")
	same(t, "its set", s.lab.Sets(100)["ipfilter-net1 [pc-wall]"], "[203.0.113.10 [pc-wall]]")
	if got := one[string](s, `SELECT identity FROM public_ip_cards`); got != "web-1" {
		t.Errorf("the identity is %q", got)
	}

	s.attach(id, 100, "public") // once more
	s.until(id, "attached")
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("the same once more changed %q", did)
	}
	if r := s.want(409, "ann", "DELETE", mine+"/"+id, nil); r.text("code") != "PUBLIC_IP_ON_GUEST" {
		t.Errorf("an address on a guest was given back: %s", r.Body)
	}

	s.off(id)
	wrote, _ = s.writes()
	same(t, "the writes back", wrote, []string{"delete: net1,ipconfig1; ipconfig0: ip=10.0.0.3/24,gw=10.0.0.1"})
	same(t, "the machine afterwards", s.config(100), config)
	same(t, "its firewall afterwards", s.wall(100), wall)
	if a := s.off(id); a["guest"] != nil || a["on"] != nil {
		t.Errorf("off its guest it is %v", a)
	}
	if n := one[int](s, `SELECT (SELECT count(*) FROM public_ip_cards) + (SELECT count(*) FROM guest_wall_addresses) + (SELECT count(*) FROM guest_walls)`); n != 0 {
		t.Errorf("%d rows are left", n)
	}

	// The next guest gets the same hardware address. It is off, but somebody may start it at
	// once, so its cable is out at first too. It has no name server of its own.
	s.lab.Put(102, lab.Guest{Kind: "qemu", Node: "pve2", Pool: "vdc-acme-shop", Config: object{"name": "app", "smbios1": "uuid=app-1", "net0": "virtio=BC:24:11:00:01:02,bridge=front", "net2": "virtio=BC:24:11:00:01:03,bridge=front"}})
	config = s.config(102)
	s.lab.Changes()
	s.on(id, 102, "own")
	wrote, _ = s.writes()
	same(t, "the writes for one that is off", wrote, []string{"ipconfig1: ip=203.0.113.10/24; nameserver: 192.0.2.53 192.0.2.54; net1: " + line + ",link_down=1", "net1: " + line})
	s.off(id)
	same(t, "that machine afterwards", s.config(102), config)
}

func TestAttachContainer(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(object{"dns": []string{"192.0.2.53"}}), "203.0.113.10")
	mac := one[string](s, `SELECT mac FROM public_ips WHERE id = $1`, id)
	config, wall := s.config(101), s.wall(101)
	s.lab.Changes()
	s.on(id, 101, "public")
	wrote, _ := s.writes()
	line := "name=eth1,hwaddr=" + mac + ",bridge=vmbr1,tag=200,ip=203.0.113.10/24,gw=203.0.113.1,firewall=1"
	private := "name=eth0,bridge=front,hwaddr=" + boxMAC + ",ip=10.0.0.4/24"
	same(t, "the writes", wrote, []string{"net0: " + private, "nameserver: 192.0.2.53; net1: " + line + ",link_down=1", "net1: " + line})
	if got, want := one[string](s, `SELECT identity FROM public_ip_cards`), strings.ToLower(boxMAC+","+mac); got != want {
		t.Errorf("the identity is %q, want %q", got, want)
	}
	if got, want := one[string](s, `SELECT identity FROM guest_walls`), strings.ToLower(boxMAC+","+mac); got != want {
		t.Errorf("the wall knows it as %q, want %q", got, want)
	}
	s.off(id)
	wrote, _ = s.writes()
	same(t, "the writes back", wrote, []string{"delete: net1,nameserver", "net0: " + private + ",gw=10.0.0.1"})
	config["net0"] = private + ",gw=10.0.0.1"
	same(t, "the container afterwards", s.config(101), config)
	same(t, "its firewall afterwards", s.wall(101), wall)
}

// Who cannot have an address hears why, and nothing changes.
func TestAttachRefuses(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	id, other := s.take(pool, "203.0.113.10"), s.take(pool, "203.0.113.11")
	s.lab.Put(200, lab.Guest{Kind: "qemu", Node: "pve1", Pool: "vdc-beta-two", Config: object{"name": "foreign", "smbios1": "uuid=foreign", "net0": "virtio=BC:24:11:00:02:00,bridge=back"}})
	change := func(vmid int, f func(*lab.Guest)) func() {
		return func() { s.lab.Change(vmid, f) }
	}
	for name, tt := range map[string]struct {
		set    func()
		body   object
		status int
		code   string
	}{
		"a template":                      {change(100, func(g *lab.Guest) { g.Config["template"] = 1 }), nil, 409, "PUBLIC_IP_GUEST"},
		"a guest that is worked on":       {change(100, func(g *lab.Guest) { g.Config["lock"] = "backup" }), nil, 409, "PUBLIC_IP_GUEST"},
		"a paused machine":                {change(100, func(g *lab.Guest) { g.Paused = true }), nil, 409, "PUBLIC_IP_GUEST"},
		"a machine without an identity":   {change(100, func(g *lab.Guest) { delete(g.Config, "smbios1") }), nil, 409, "PUBLIC_IP_GUEST"},
		"a container without an identity": {change(101, func(g *lab.Guest) { delete(g.Config, "net0") }), object{"type": "lxc", "vmid": 101}, 409, "PUBLIC_IP_GUEST"},
		"a node without the network":      {func() { s.exec(`UPDATE public_ip_pools SET missing_on = '{pve1}'`) }, nil, 409, "PUBLIC_IP_NODE"},
		"no firewall":                     {func() { s.lab.Firewall(false) }, nil, 409, "CLUSTER_FIREWALL_OFF"},
		"a list that a person made":       {func() { s.lab.GuestSet(100, "ipfilter-net0", "mine", "10.0.0.3") }, nil, 409, "LIST_IN_THE_WAY"},
		"an address that was found elsewhere": {func() {
			s.exec(`UPDATE public_ip_pools SET found = '[{"address": "203.0.113.10", "type": "qemu", "node": "pve1", "vmid": 900}]'`)
		}, nil, 409, "PUBLIC_IP_ELSEWHERE"},
		"a look that is old, and a new one that fails": {func() {
			s.exec(`UPDATE public_ip_pools SET looked_at = now() - interval '25 hours'`)
		}, nil, 503, "PUBLIC_IP_PAUSED"},
		"a guest of somebody else": {nil, object{"vmid": 200}, 404, "NOT_FOUND"},
		"no guest":                 {nil, object{"vmid": 999}, 404, "NOT_FOUND"},
		"the wrong kind":           {nil, object{"type": "lxc"}, 404, "NOT_FOUND"},
		"an unknown kind":          {nil, object{"type": "openvz"}, 400, "INVALID"},
		"an unknown way":           {nil, object{"way": "both"}, 400, "INVALID"},
		"no way":                   {nil, object{"way": ""}, 400, "INVALID"},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.set != nil {
				tt.set()
			}
			if name == "a look that is old, and a new one that fails" {
				s.lab.Power("pve2", false)
				defer s.lab.Power("pve2", true)
			}
			s.lab.Changes()
			body := object{"type": "qemu", "vmid": 100, "way": "public"}
			maps.Copy(body, tt.body)
			r := s.ask("ann", "POST", mine+"/"+id+"/attach", body)
			if did := s.lab.Changes(); r.Code != tt.status || r.text("code") != tt.code || len(did) != 0 {
				t.Errorf("%d %s, want %d %s. It changed %q", r.Code, r.Body, tt.status, tt.code, did)
			}
			if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); n != 0 {
				t.Error("there is a card")
			}
			s.guests()
			s.lab.NoSets(100)
			s.lab.Firewall(true)
			s.exec(`UPDATE public_ip_pools SET missing_on = '{}', found = '[]', looked_at = now()`)
		})
	}

	s.on(id, 100, "public")
	for name, tt := range map[string]struct {
		id   string
		body object
		code string
	}{
		"another address for a guest that has one": {other, object{}, "PUBLIC_IP_GUEST"},
		"the address of another guest":             {id, object{"type": "lxc", "vmid": 101}, "PUBLIC_IP_ON_GUEST"},
		"another way out":                          {id, object{"way": "own"}, "PUBLIC_IP_ON_GUEST"},
	} {
		body := object{"type": "qemu", "vmid": 100, "way": "public"}
		maps.Copy(body, tt.body)
		if r := s.ask("ann", "POST", mine+"/"+tt.id+"/attach", body); r.Code != 409 || r.text("code") != tt.code {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Config["lock"] = "backup" })
	if r := s.ask("ann", "POST", mine+"/"+id+"/detach", nil); r.Code != 409 || r.text("code") != "PUBLIC_IP_GUEST" || s.want(200, "ann", "GET", mine+"/"+id, nil).text("state") != "attached" {
		t.Errorf("off a guest that is worked on: %d %s", r.Code, r.Body)
	}
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "lock") })
	s.off(id)
	s.want(200, "ann", "DELETE", mine+"/"+id, nil)
	if r := s.ask("ann", "POST", mine+"/"+id+"/attach", object{"type": "qemu", "vmid": 100, "way": "public"}); r.Code != 409 || r.text("code") != "PUBLIC_IP_RESTS" {
		t.Errorf("an address that rests: %d %s", r.Code, r.Body)
	}
	s.exec(`UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b' WHERE id = '` + other + `'`)
	for _, path := range []string{"/attach", "/detach"} {
		if r := s.ask("ann", "POST", mine+"/"+other+path, object{"type": "qemu", "vmid": 100, "way": "public"}); r.Code != 409 || r.text("code") != "PUBLIC_IP_OWNED" {
			t.Errorf("%s of an address of a balancer: %d %s", path, r.Code, r.Body)
		}
	}
}

// From the moment the card is there nothing comes in by it, and nothing leaves by it
// from another address. That holds after every single write, until the card is gone.
func TestClosedFirst(t *testing.T) {
	for _, vmid := range []int{100, 101} {
		s := newStage(t)
		s.guests()
		// What was there before lets everything in, and would count for the new card too.
		s.lab.Wall(vmid, object{"enable": 1, "policy_in": "ACCEPT"}, object{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "enable": 1}, object{"type": "in", "action": "ACCEPT", "iface": "net1", "enable": 1})
		id := s.take(s.pool(nil), "203.0.113.10")
		seen, last := 0, time.Time{}
		s.lab.Changed = func(call string) {
			g := s.lab.Guest(vmid)
			line, there := g.Config["net1"].(string)
			if strings.Contains(call, "/firewall/") {
				last = time.Now()
			}
			if !there {
				return
			}
			seen++
			if strings.Contains(call, "/config") && !strings.Contains(line, "link_down=1") && time.Since(last) < Taking {
				t.Errorf("%d: the cable goes in %s after the last change of the firewall, too early for the nodes", vmid, time.Since(last))
			}
			for _, port := range []int{22, 80} {
				if got, _ := s.lab.Verdict(lab.Packet{VMID: vmid, Card: "net1", From: "198.51.100.9", Proto: "tcp", Port: port}); got != "DROP" {
					t.Errorf("%d: after %s port %d is %s", vmid, call, port, got)
				}
			}
			for _, from := range []string{"203.0.113.11", "203.0.113.1", "10.0.0.3", "fe80::1"} {
				for _, proto := range []string{"tcp", "arp"} {
					if from == "fe80::1" && proto == "arp" {
						continue
					}
					if got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: from, To: "192.0.2.1", Proto: proto, Port: 80}); got != lab.None {
						t.Errorf("%d: after %s it sends from %s through %s", vmid, call, from, got)
					}
				}
			}
		}
		s.on(id, vmid, "public")
		if seen < 2 {
			t.Errorf("%d: only %d writes were looked at", vmid, seen)
		}
		if got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: "203.0.113.10", To: "192.0.2.1", Proto: "arp"}); got != lab.All {
			t.Errorf("%d: with its own address it gets through %s", vmid, got)
		}
		if got, _ := s.lab.Verdict(lab.Packet{VMID: vmid, From: "10.0.0.9", Proto: "tcp", Port: 80}); got != "ACCEPT" {
			t.Errorf("%d: the private card is closed", vmid)
		}
		s.off(id)
		s.lab.Changed = nil
	}
}

// Who may put an address on a guest and take it off: that needs the right on the
// addresses and the one on the cards of the guest.
func TestWhoAttaches(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	s.role("addresses", "publicip.view", "publicip.manage")
	s.role("cards", "vm.view", "vm.config.nic")
	s.role("both", "publicip.view", "publicip.manage", "vm.config")
	s.user("anna", "acme", "addresses", "global", "")
	s.user("carl", "acme", "cards", "global", "")
	s.user("paul", "acme", "both", "pool", "vdc-acme-shop")
	s.user("pete", "acme", "both", "pool", "vdc-acme-other")
	body := object{"type": "qemu", "vmid": 100, "way": "public"}
	seen := s.want(409, "root", "POST", mine+"/"+id+"/attach", body).body["data"].(object)["seen"]
	body["seen"] = seen
	const none, no, yes = 404, 403, 202
	for _, tt := range []struct {
		user   string
		status int
	}{{"olga", no}, {"vic", no}, {"anna", no}, {"carl", no}, {"pete", no}, {"bob", none}, {"", 401}, {"ann", yes}, {"paul", yes}, {"root", yes}} {
		if r := s.ask(tt.user, "POST", mine+"/"+id+"/attach", body); r.Code != tt.status {
			t.Errorf("%s puts an address on a guest: %d %s, want %d", tt.user, r.Code, r.Body, tt.status)
		}
		if tt.status != yes {
			if n := one[int](s, `SELECT count(*) FROM public_ip_cards`); n != 0 {
				t.Fatalf("%s made a card", tt.user)
			}
			// So that there is something to take off.
			s.on(id, 100, "public")
			r := s.ask(tt.user, "POST", mine+"/"+id+"/detach", nil)
			if state := s.want(200, "ann", "GET", mine+"/"+id, nil).text("state"); r.Code != tt.status || state != "attached" {
				t.Errorf("%s takes an address off: %d %s, want %d. It is %s", tt.user, r.Code, r.Body, tt.status, state)
			}
			s.off(id)
			continue
		}
		s.until(id, "attached")
		s.want(yes, tt.user, "POST", mine+"/"+id+"/detach", nil)
		s.until(id, "held")
	}
	if got := one[string](s, `SELECT string_agg(DISTINCT concat_ws(' ', action, tenant_id, user_id, status, resource_name, details->>'vmid', details->>'card', details->>'vdc'), ', ') FROM audit_logs WHERE resource_type = 'public_ip' AND action IN ('attach', 'detach') AND user_id IN ('paul', 'root') AND status = 'success'`); got !=
		"attach acme paul success 203.0.113.10 100 net1 Shop, attach acme root success 203.0.113.10 100 net1 Shop, attach default root success 203.0.113.10 100 net1 Shop, detach acme paul success 203.0.113.10 100 net1 Shop, detach acme root success 203.0.113.10 100 net1 Shop, detach default root success 203.0.113.10 100 net1 Shop" {
		t.Errorf("the log has %s", got)
	}

	// A guest that left the vDC is for the provider. Its tenant does not see any more what
	// becomes of it.
	s.on(id, 100, "public")
	s.lab.Change(100, func(g *lab.Guest) { g.Pool, g.Config["name"], g.Node = "vdc-beta-two", "secret", "pve2" })
	s.lab.Edit("guest/100", func(rows []object) []object {
		return append([]object{{"type": "in", "action": "ACCEPT", "comment": "secret", "enable": 1}}, rows...)
	})
	for _, r := range []reply{s.want(200, "ann", "GET", mine, nil), s.want(200, "ann", "GET", mine+"/"+id, nil)} {
		if text := r.Body.String(); strings.Contains(text, "secret") || strings.Contains(text, "pve2") || !strings.Contains(text, "not in this virtual datacenter any more") {
			t.Errorf("of a guest that left its tenant sees %s", text)
		}
	}
	if r := s.ask("ann", "POST", mine+"/"+id+"/detach", nil); r.Code != 409 || r.text("code") != "PUBLIC_IP_GUEST_LEFT" {
		t.Errorf("a guest that left: %d %s", r.Code, r.Body)
	}
	s.want(none, "bob", "POST", mine+"/"+id+"/detach", nil)
	s.want(yes, "root", "POST", mine+"/"+id+"/detach", nil)
	s.until(id, "held")

	s.guests()
	s.exec(`UPDATE vdcs SET enabled = false WHERE id = 'v1'`)
	s.want(none, "ann", "POST", mine+"/"+id+"/attach", body)
	s.want(none, "ann", "POST", mine+"/"+id+"/detach", nil)
}

// Two people act at the same moment. One address is on one guest, and a guest has one.
func TestAttachAtOnce(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	a, b := s.take(pool, "203.0.113.10"), s.take(pool, "203.0.113.11")
	for name, all := range map[string][2]struct {
		id   string
		vmid int
	}{"two guests for one address": {{a, 100}, {a, 101}}, "two addresses for one guest": {{a, 100}, {b, 100}}, "the same twice": {{a, 100}, {a, 100}}} {
		var bodies [2]object
		for i, one := range all {
			bodies[i] = object{"type": s.lab.Guest(one.vmid).Kind, "vmid": one.vmid, "way": "public"}
			bodies[i]["seen"] = s.want(409, "ann", "POST", mine+"/"+one.id+"/attach", bodies[i]).body["data"].(object)["seen"]
		}
		var codes [2]int
		var both sync.WaitGroup
		for i, one := range all {
			both.Go(func() { codes[i] = s.ask("ann", "POST", mine+"/"+one.id+"/attach", bodies[i]).Code })
		}
		both.Wait()
		if slices.Sort(codes[:]); codes != [2]int{202, 409} {
			t.Errorf("%s: %v", name, codes)
		}
		engineOf(s.Kit).workers.Wait()
		if n := one[int](s, `SELECT count(*) FROM public_ip_cards WHERE state = 'attached'`); n != 1 {
			t.Errorf("%s: %d cards", name, n)
		}
		for _, id := range []string{a, b} {
			s.off(id)
		}
	}
}
