package publicips

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/vdcadmin"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// all is everything of a guest that an address changes.
func (s *stage) all(vmid int) string { return fmt.Sprint(s.config(vmid), s.wall(vmid)) }

var changing = regexp.MustCompile(`digest=[0-9a-f]*&?`)

// calls lists the changes since the last time without their digests.
func (s *stage) calls() []string {
	var out []string
	for _, call := range s.lab.Changes() {
		out = append(out, changing.ReplaceAllString(call, ""))
	}
	return out
}

// path is one address with a guest, and how both look before, with the address, and
// after it was taken off. plug and unplug are the changes that this takes.
type path struct {
	id                string
	vmid              int
	before, with, off string
	plug, unplug      []string
}

func (s *stage) path(kind string) *path {
	s.Helper()
	s.guests()
	p := &path{vmid: map[string]int{"qemu": 100, "lxc": 101}[kind]}
	p.id = s.take(s.pool(object{"dns": []string{"192.0.2.53"}}), "203.0.113.10")
	s.want(200, "ann", "PUT", mine+"/"+p.id, object{"open": opens("tcp|443", "udp|53")})
	p.before = s.all(p.vmid)
	s.lab.Changes()
	s.on(p.id, p.vmid, "public")
	p.with, p.plug = s.all(p.vmid), s.calls()
	s.off(p.id)
	p.off, p.unplug = s.all(p.vmid), s.calls()
	return p
}

// ends waits until nobody works on an address any more.
func (s *stage) ends(id string) object {
	s.Helper()
	engineOf(s.Kit).workers.Wait()
	return s.want(200, "ann", "GET", mine+"/"+id, nil).body
}

func (s *stage) shut(vmid int, when string) {
	s.Helper()
	if s.lab.Guest(vmid).Config["net1"] == nil {
		return
	}
	if got, _ := s.lab.Verdict(lab.Packet{VMID: vmid, Card: "net1", From: "198.51.100.9", Proto: "tcp", Port: 22}); got != "DROP" {
		s.Errorf("%s: something comes in by the card", when)
	}
	if got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: "203.0.113.1", To: "203.0.113.20", Proto: "arp"}); got != lab.None {
		s.Errorf("%s: it passes for the gateway through %s", when, got)
	}
}

// An answer that is lost, one that never comes and a refusal, at every single write. What
// was done is never sent twice. What was surely not done is taken back. For everything
// else the address waits for a person, who can go on.
func TestLostAnswer(t *testing.T) {
	for _, kind := range []string{"qemu", "lxc"} {
		for mode, trouble := range map[string]lab.Trouble{"lost": {Lost: true}, "away": {Away: true}, "refused": {Status: 500, Message: "it does not want to"}} {
			t.Run(kind+" "+mode, func(t *testing.T) {
				t.Parallel()
				s := newStage(t)
				p := s.path(kind)
				var n, at int
				s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
					if method == "GET" {
						return nil
					}
					if n++; n == at {
						return &trouble
					}
					return nil
				}
				for at = 1; at <= len(p.plug); at++ {
					when := fmt.Sprintf("%s at write %d of %d, %s", mode, at, len(p.plug), p.plug[at-1])
					s.lab.Changes()
					n = -1000
					body := object{"type": kind, "vmid": p.vmid, "way": "public"}
					body["seen"] = s.want(409, "ann", "POST", mine+"/"+p.id+"/attach", body).body["data"].(object)["seen"]
					n = 0
					s.want(202, "ann", "POST", mine+"/"+p.id+"/attach", body)
					a := s.ends(p.id)
					n = -1000
					s.shut(p.vmid, when)
					problems := fmt.Sprint(a["problems"])
					if strings.Contains(problems, "PVE ") {
						t.Errorf("%s: people read a request to Proxmox: %s", when, problems)
					}
					switch {
					case mode == "lost":
						if a["state"] != "attached" || problems != "[]" || s.all(p.vmid) != p.with || len(s.calls()) != len(p.plug) {
							t.Errorf("%s: it is %s and says %s", when, a["state"], problems)
						}
					case mode == "refused" && at < len(p.plug): // the last one only puts the cable in
						if a["state"] != "held" || !strings.Contains(problems, "could not be put on the guest ") || !strings.Contains(problems, "it does not want to") || s.all(p.vmid) != p.off && s.all(p.vmid) != p.before {
							t.Errorf("%s: it is %s and says %s, with %s", when, a["state"], problems, s.all(p.vmid))
						}
					default:
						if a["state"] != "attaching" || problems == "[]" {
							t.Errorf("%s: it is %s and says %s", when, a["state"], problems)
						}
					}
					if a = s.on(p.id, p.vmid, "public"); s.all(p.vmid) != p.with || fmt.Sprint(a["problems"]) != "[]" {
						t.Fatalf("%s: after going on there is\n%s, want\n%s\nand it says %v", when, s.all(p.vmid), p.with, a["problems"])
					}
					s.off(p.id)
					if s.all(p.vmid) != p.off {
						t.Fatalf("%s: off again there is\n%s, want\n%s", when, s.all(p.vmid), p.off)
					}
				}
				for at = 1; at <= len(p.unplug); at++ {
					when := fmt.Sprintf("%s at write %d of %d back, %s", mode, at, len(p.unplug), p.unplug[at-1])
					n = -1000
					s.on(p.id, p.vmid, "public")
					s.lab.Changes()
					n = 0
					s.want(202, "ann", "POST", mine+"/"+p.id+"/detach", nil)
					a := s.ends(p.id)
					n = -1000
					s.shut(p.vmid, when)
					if mode == "lost" && (a["state"] != "held" || len(s.calls()) != len(p.unplug)) || mode != "lost" && (a["state"] != "detaching" || fmt.Sprint(a["problems"]) == "[]") {
						t.Errorf("%s: it is %s and says %v", when, a["state"], a["problems"])
					}
					if s.off(p.id); s.all(p.vmid) != p.off {
						t.Fatalf("%s: after going on there is\n%s, want\n%s", when, s.all(p.vmid), p.off)
					}
				}
			})
		}
	}
}

// restarted goes on with a new server on the same database.
func (s *stage) restarted() {
	s.Helper()
	s.Kit = apitest.Restart(s.T, s.Kit)
	Register(s.Kit)
	vdcadmin.Register(s.Kit)
}

func (s *stage) pass() {
	s.Helper()
	if err := newJob(s.Kit).pass(s.Context()); err != nil {
		s.Fatal(err)
	}
	s.exec(`DELETE FROM scheduler_leases`)
}

// The server stops after each step. The next one sees what is there and says so, and a
// person goes on or takes the address off. It changes nothing at the guest, but for our
// rules and lists when an address was being taken off and the card is gone.
func TestStoppedServer(t *testing.T) {
	for _, kind := range []string{"qemu", "lxc"} {
		for _, graceful := range []bool{true, false} {
			t.Run(fmt.Sprint(kind, " graceful ", graceful), func(t *testing.T) {
				t.Parallel()
				s := newStage(t)
				p := s.path(kind)
				ends := map[string]int{}
				stop := func(back bool, after int, do func()) (state string) {
					ctx, cancel := context.WithCancel(t.Context())
					e := engineOf(s.Kit)
					e.mu.Lock()
					e.base = ctx
					e.mu.Unlock()
					s.lab.Changes()
					s.lab.Changed = func(string) {
						if after--; after == 0 {
							cancel()
						}
					}
					do()
					e.workers.Wait()
					s.lab.Changed = nil
					cancel()
					if after > 0 {
						t.Fatal("it did not stop")
					}
					if !graceful {
						s.exec(`UPDATE public_ip_cards SET holder = 'dead', beat = now() AT TIME ZONE 'utc', problem = ''`)
						if r := s.ask("ann", "POST", mine+"/"+p.id+"/detach", nil); r.Code != 409 || r.text("code") != "PUBLIC_IP_BUSY" {
							t.Errorf("while the row is held: %d %s", r.Code, r.Body)
						}
						s.pass() // too early to say that nobody works on it
						if n := one[int](s, `SELECT count(*) FROM public_ip_cards WHERE holder = 'dead'`); n != 1 {
							t.Error("the card was taken from a server that may still work on it")
						}
						s.exec(`UPDATE public_ip_cards SET beat = now() AT TIME ZONE 'utc' - interval '3 minutes'`)
					}
					s.restarted()
					s.lab.Changes()
					s.pass()
					for _, call := range s.calls() {
						if !back || strings.Contains(call, "/config") || !strings.Contains(call, "/firewall/") {
							t.Errorf("the job changed %q", call)
						}
					}
					a := s.want(200, "ann", "GET", mine+"/"+p.id, nil).body
					state = a["state"].(string)
					ends[state]++
					if says := strings.Contains(fmt.Sprint(a["problems"]), "Go on, or take"); says != (state == "attaching" || state == "detaching") {
						t.Errorf("it is %s and says %v", state, a["problems"])
					}
					return state
				}
				check := func(when, state string) {
					t.Helper()
					s.shut(p.vmid, when)
					now := s.all(p.vmid)
					if state == "held" && now != p.off && now != p.before || state == "attached" && now != p.with {
						t.Errorf("%s: it is %s with %s", when, state, now)
					}
				}
				for at := range len(p.plug) + 1 {
					when := fmt.Sprintf("a stop after change %d of %d", at, len(p.plug))
					body := object{"type": kind, "vmid": p.vmid, "way": "public"}
					body["seen"] = s.want(409, "ann", "POST", mine+"/"+p.id+"/attach", body).body["data"].(object)["seen"]
					if at == 0 {
						continue
					}
					state := stop(false, at, func() { s.want(202, "ann", "POST", mine+"/"+p.id+"/attach", body) })
					check(when, state)
					if at%2 == 0 {
						if s.on(p.id, p.vmid, "public"); s.all(p.vmid) != p.with {
							t.Fatalf("%s: after going on there is\n%s, want\n%s", when, s.all(p.vmid), p.with)
						}
					}
					if s.off(p.id); s.all(p.vmid) != p.off && s.all(p.vmid) != p.before {
						t.Fatalf("%s: off the guest there is\n%s, want\n%s", when, s.all(p.vmid), p.off)
					}
				}
				for at := 1; at <= len(p.unplug); at++ {
					when := fmt.Sprintf("a stop after change %d of %d back", at, len(p.unplug))
					s.on(p.id, p.vmid, "public")
					state := stop(true, at, func() { s.want(202, "ann", "POST", mine+"/"+p.id+"/detach", nil) })
					check(when, state)
					if at%2 == 0 && state != "held" {
						if s.on(p.id, p.vmid, "public"); s.all(p.vmid) != p.with {
							t.Fatalf("%s: put back there is\n%s, want\n%s", when, s.all(p.vmid), p.with)
						}
					}
					if s.off(p.id); s.all(p.vmid) != p.off {
						t.Fatalf("%s: off the guest there is\n%s, want\n%s", when, s.all(p.vmid), p.off)
					}
				}
				if ends["attaching"] == 0 || ends["detaching"] == 0 || ends["held"] == 0 || ends["attached"] == 0 {
					t.Errorf("the ends were %v, and one of them was never seen", ends)
				}
			})
		}
	}
}

// A machine that cannot lose a card while it runs keeps it. The card is stopped at once,
// and the rest goes when the machine is off.
func TestDetachWaits(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	config, wall := s.config(100), s.wall(100)
	s.lab.Change(100, func(g *lab.Guest) { g.Fixed = true })
	a := s.on(id, 100, "public")
	if s.lab.Guest(100).Status != "running" || !strings.Contains(fmt.Sprint(a["effects"]), "RESTART") {
		t.Errorf("the card waits for a restart, and it says %v", a["effects"])
	}
	s.lab.Restart(100)

	waits := func(when string) {
		t.Helper()
		a := s.until(id, "detaching")
		if !strings.Contains(fmt.Sprint(a["problems"]), "goes when the guest is off") {
			t.Errorf("%s it says %v", when, a["problems"])
		}
		if got := s.lab.Leaves(lab.Packet{VMID: 100, Card: "net1", From: "203.0.113.10", To: "203.0.113.1", Proto: "arp"}); got != lab.None {
			t.Errorf("%s the card still sends through %s", when, got)
		}
		s.shut(100, when)
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	waits("after the detachment")
	s.lab.Changes()
	s.pass()
	waits("after a round of the job")
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("the job changed %q", did)
	}
	if r := s.want(409, "ann", "DELETE", mine+"/"+id, nil); r.text("code") != "PUBLIC_IP_ON_GUEST" {
		t.Errorf("giving it back meanwhile: %s", r.Body)
	}
	if r := s.want(409, "ann", "POST", mine+"/"+id+"/attach", object{"type": "lxc", "vmid": 101, "way": "public"}); r.text("code") != "PUBLIC_IP_ON_GUEST" {
		t.Errorf("another guest meanwhile: %s", r.Body)
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil) // once more changes nothing
	waits("after a second detachment")

	// The other way: the machine keeps it.
	s.on(id, 100, "public")
	if got := s.lab.Leaves(lab.Packet{VMID: 100, Card: "net1", From: "203.0.113.10", To: "203.0.113.1", Proto: "arp"}); got != lab.All {
		t.Errorf("put back it sends through %s", got)
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	waits("after the third detachment")

	s.lab.Restart(100)
	s.pass() // it finishes what a person asked for
	a = s.until(id, "held")
	if fmt.Sprint(a["problems"]) != "[]" || a["guest"] != nil {
		t.Errorf("after the restart it is %v", a)
	}
	same(t, "the machine", s.config(100), config)
	same(t, "its firewall", s.wall(100), wall)
}

// Proxmox can refuse a change of a machine that runs and keep it for the next start. That
// is no reason to take back what is there.
func TestRefusedAndDone(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	s.on(id, 100, "public")
	with := s.all(100)
	off := s.off(id)
	without := s.all(100)
	s.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
		if method != "PUT" || !strings.HasSuffix(path, "/config") {
			return nil
		}
		s.lab.Change(100, func(g *lab.Guest) {
			for key := range form {
				if key != "delete" && key != "digest" {
					g.Config[key] = form.Get(key)
				}
			}
			for key := range strings.SplitSeq(form.Get("delete"), ",") {
				delete(g.Config, key)
			}
		})
		return &lab.Trouble{Status: 400, Message: "Parameter verification failed. net1: hotplug problem - error on hot-unplugging device 'net1'"}
	}
	if a := s.on(id, 100, "public"); s.all(100) != with || fmt.Sprint(a["problems"]) != "[]" {
		t.Errorf("with the address: %v, and %s", a["problems"], s.all(100))
	}
	if a := s.off(id); s.all(100) != without || fmt.Sprint(a["problems"]) != fmt.Sprint(off["problems"]) {
		t.Errorf("without it: %v, and %s", a["problems"], s.all(100))
	}
}

// The guest of an address is gone, or its number belongs to another one. The address is
// free only when that is certain, and nobody else's guest is touched.
func TestDetachGone(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	mac := one[string](s, `SELECT mac FROM public_ips`)
	later := func() { s.exec(`UPDATE public_ip_cards SET missing_since = missing_since - interval '11 minutes'`) }
	still := func(when string) {
		t.Helper()
		if a := s.until(id, "detaching"); fmt.Sprint(a["problems"]) == "[]" {
			t.Errorf("%s it does not say why it waits", when)
		}
	}
	s.on(id, 100, "public")
	s.lab.Drop(100)
	if a := s.want(200, "ann", "GET", mine+"/"+id, nil); a.text("state") != "attached" {
		t.Errorf("a guest that is in no list: %s", a.Body)
	}
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	still("right after the deletion")
	s.pass()
	still("a moment later")
	later()
	for when, trouble := range map[string][2]func(){
		"without a quorum": {func() { s.lab.Quorum(false) }, func() { s.lab.Quorum(true) }},
		"with a node off":  {func() { s.lab.Power("pve2", false) }, func() { s.lab.Power("pve2", true) }},
		"without an answer": {func() {
			s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
		}, func() { s.lab.Trouble = nil }},
		"with a number that nobody may have": {func() {
			s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
				if path == "/cluster/nextid" {
					return &lab.Trouble{Status: 400, Message: "vmid 100 is outside the allowed range"}
				}
				return nil
			}
		}, func() { s.lab.Trouble = nil }},
	} {
		trouble[0]()
		_ = newJob(s.Kit).pass(t.Context()) // it fails without an answer
		trouble[1]()
		s.exec(`DELETE FROM scheduler_leases`)
		still(when)
		s.exec(`UPDATE public_ip_cards SET missing_since = now() AT TIME ZONE 'utc' - interval '11 minutes'`)
	}
	s.pass()
	s.until(id, "held")
	if n := one[int](s, `SELECT count(*) FROM guest_wall_addresses`); n != 0 {
		t.Error("the wall still has the address")
	}

	// Another guest got the number. While it has our hardware address somewhere, nothing is
	// certain.
	s.guests()
	s.on(id, 100, "public")
	s.lab.Put(100, lab.Guest{Kind: "qemu", Node: "pve2", Status: "running", Pool: "vdc-acme-shop", Config: object{"name": "new", "smbios1": "uuid=new", "net2": "virtio=" + mac + ",bridge=front"}})
	s.lab.Wall(100, object{"enable": 1}, object{"type": "in", "action": "DROP", "iface": "net1", "enable": 1, "comment": "[pc-public] all else"})
	was := s.all(100)
	s.lab.Changes()
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	still("for a guest with our hardware address")
	s.pass()
	still("after a round of the job")
	if did := s.lab.Changes(); len(did) != 0 || s.all(100) != was {
		t.Errorf("a guest that may be another one was changed: %q", did)
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Config["net2"] = "virtio=BC:24:11:00:09:09,bridge=front" })
	was = s.all(100)
	s.want(202, "ann", "POST", mine+"/"+id+"/detach", nil)
	s.until(id, "held")
	if did := s.lab.Changes(); len(did) != 0 || s.all(100) != was {
		t.Errorf("another guest was changed: %q", did)
	}
}

// Two pieces of work never have the same card, also not in one server.
func TestOneWorksOnCard(t *testing.T) {
	s := newStage(t)
	s.guests()
	pool := s.pool(nil)
	id := s.take(pool, "203.0.113.10")
	s.on(id, 100, "public")
	body := object{"type": "qemu", "vmid": 100, "way": "public"}
	body["seen"] = s.want(409, "ann", "POST", mine+"/"+id+"/attach", body).body["data"].(object)["seen"]
	s.lab.Changes()

	// Another one takes the card at the very moment of a request.
	for path, tt := range map[string]struct {
		method string
		body   any
	}{"/attach": {"POST", body}, "/detach": {"POST", nil}, "": {"PUT", object{"open": opens("tcp|22")}}} {
		var r reply
		if err := apitest.Behind(t, s.Kit, []string{`UPDATE public_ip_cards SET holder = 'job', beat = now() AT TIME ZONE 'utc'`}, func() error {
			r = s.ask("ann", tt.method, mine+"/"+id+path, tt.body)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if r.Code != 409 || r.text("code") != "PUBLIC_IP_BUSY" || one[string](s, `SELECT holder FROM public_ip_cards`) != "job" {
			t.Errorf("%s %s beside other work: %d %s", tt.method, path, r.Code, r.Body)
		}
		s.exec(`UPDATE public_ip_cards SET holder = '', beat = NULL`)
	}

	s.exec(`UPDATE public_ip_cards SET state = 'detaching'`)
	if err := apitest.Behind(t, s.Kit, []string{`UPDATE public_ip_cards SET holder = 'request', beat = now() AT TIME ZONE 'utc'`}, func() error {
		return newJob(s.Kit).pass(t.Context())
	}); err != nil || one[string](s, `SELECT holder || state FROM public_ip_cards`) != "requestdetaching" {
		t.Errorf("the job took a card that a request had just got: %v", err)
	}
	s.exec(`UPDATE public_ip_cards SET holder = '', beat = NULL, state = 'attached'`)

	// The card is on another guest by the time that a request may change it.
	var r reply
	if err := apitest.Behind(t, s.Kit, []string{`SELECT FROM public_ips FOR UPDATE`, `UPDATE public_ip_cards SET id = 'other', vmid = 101, kind = 'lxc'`}, func() error {
		r = s.ask("ann", "POST", mine+"/"+id+"/detach", nil)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if r.Code != 409 || r.text("code") != "PUBLIC_IP_BUSY" || one[string](s, `SELECT state FROM public_ip_cards`) != "attached" {
		t.Errorf("a card that went elsewhere: %d %s", r.Code, r.Body)
	}
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("it changed %q", did)
	}

	// Whoever lost the card writes nothing about it any more.
	s.exec(`UPDATE public_ip_cards SET holder = 'me', beat = now() AT TIME ZONE 'utc'`)
	all, err := plugs(t.Context(), s.DB, "")
	if err != nil {
		t.Fatal(err)
	}
	s.exec(`UPDATE public_ip_cards SET holder = 'other'`)
	w := &work{engine: engineOf(s.Kit), plug: all[0]}
	if w.store(t.Context(), `problem = 'x'`) == nil || w.over(t.Context(), "", false) == nil || one[string](s, `SELECT problem FROM public_ip_cards`) != "" {
		t.Error("work that lost its card still changes the row")
	}
}

// Before an address goes on a guest, the cluster is looked at when the last look is old.
// Whatever changes in that time is noticed, and nothing is done.
func TestLooksAgain(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	before := s.all(100)
	for name, tt := range map[string]struct {
		meanwhile func()
		state     string
		says      string
	}{
		"nothing":         {func() {}, "attached", ""},
		"a node goes off": {func() { s.lab.Power("pve2", false) }, "attached", ""}, // the look of an hour ago still counts
		"somebody uses the address": {func() {
			s.lab.Put(150, lab.Guest{Kind: "qemu", Node: "pve2", Config: object{"net0": "virtio=BC:24:11:00:0F:01,bridge=vmbr1,tag=200", "ipconfig0": "ip=203.0.113.10/24"}})
		}, "held", "Something else in the network"},
		"the guest leaves the vDC":  {func() { s.lab.Change(100, func(g *lab.Guest) { g.Pool = "vdc-beta-two" }) }, "held", "not in this virtual datacenter"},
		"a rule that would wake up": {func() { s.lab.Wall(100, object{}, object{"type": "in", "action": "DROP", "enable": 1}) }, "held", "changed since you looked"},
		"the guest has another card there": {func() {
			s.lab.Change(100, func(g *lab.Guest) { g.Config["net1"] = "virtio=BC:24:11:00:0F:02,bridge=back" })
		}, "held", "another card net1"},
	} {
		s.guests()
		s.lab.Power("pve2", true)
		s.lab.Drop(150)
		s.lab.Wall(100, object{})
		s.exec(`UPDATE public_ip_pools SET looked_at = now() AT TIME ZONE 'utc' - interval '1 hour', found = '[]'`)
		s.lab.Changes()
		done := false
		body := object{"type": "qemu", "vmid": 100, "way": "public"}
		body["seen"] = s.want(409, "ann", "POST", mine+"/"+id+"/attach", body).body["data"].(object)["seen"]
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if path == "/cluster/sdn/zones" && !done {
				done = true
				tt.meanwhile()
			}
			return nil
		}
		s.want(202, "ann", "POST", mine+"/"+id+"/attach", body)
		a := s.ends(id)
		s.lab.Trouble = nil
		if !done {
			t.Errorf("%s: nobody looked at the cluster", name)
		}
		if problems := fmt.Sprint(a["problems"]); a["state"] != tt.state || (problems != "[]") != (tt.says != "") || !strings.Contains(problems, tt.says) {
			t.Errorf("%s: it is %s and says %s", name, a["state"], problems)
		}
		if tt.state == "held" {
			if did := s.lab.Changes(); len(did) != 0 {
				t.Errorf("%s: it changed %q", name, did)
			}
			continue
		}
		s.off(id)
		if s.all(100) != before {
			t.Errorf("%s: afterwards there is %s", name, s.all(100))
		}
	}
	if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE action = 'attach' AND status = 'failure' AND tenant_id = 'acme' AND resource_name = '203.0.113.10' AND error_message <> ''`); n != 4 {
		t.Errorf("%d failures are in the log", n)
	}
}
