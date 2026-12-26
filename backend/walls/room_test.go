package walls

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// An address that could not be taken out of the list of a guest is not given out
// the next time either, as long as the guest may still use it.
func TestRoomIsMadeAgain(t *testing.T) {
	s := standing(t)
	s.on(102) // may use all that is free
	room := Room(s.k, s.guest(102).Conn)
	card := ipam.Card{MAC: "BC:24:11:00:09:01"}
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.8", card.MAC, "NULL")) // as ipam does before it asks
	for name, trouble := range map[string]*lab.Trouble{"refused": {Status: 500, Message: "got no lock"}, "no answer": {Away: true}} {
		s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			if method != "GET" && strings.Contains(path, "/102/") {
				return trouble
			}
			return nil
		}
		for range 2 {
			if err := room(t.Context(), "s", "10.0.0.8", card); err == nil {
				t.Errorf("%s: 10.0.0.8 was given out, and the other guest may still use it", name)
			}
		}
		s.out("10.0.0.8", 102, lab.All)
	}
	s.lab.Trouble = nil
	if err := room(t.Context(), "s", "10.0.0.8", card); err != nil {
		t.Error(err)
	}
	s.out("10.0.0.8", 102, lab.None)
}

// A guest that has the number by now, one whose wall somebody took away, and one on a
// node that is off keep nobody from an address, and nothing is written to them.
func TestRoomLeavesOthersAlone(t *testing.T) {
	for name, tt := range map[string]struct {
		before func(s *stage)
		after  func(s *stage)
		sends  lab.Firewalls // app from the address, once the job has looked
	}{
		"another guest has the number": {before: func(s *stage) {
			s.lab.Drop(102)
			s.lab.Put(102, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"name": "stranger", "smbios1": "uuid=stranger", "net0": "virtio=BC:24:11:00:07:07,bridge=front,firewall=1"}})
			s.lab.Wall(102, setting{"enable": 1, "policy_in": "ACCEPT"})
		}, sends: lab.All},
		"another guest that brought its lists has the number": {before: func(s *stage) {
			s.lab.Change(102, func(g *lab.Guest) { g.Config["smbios1"] = "uuid=stranger" })
		}, sends: lab.All},
		"another container has the number that was seen free": {before: func(s *stage) {
			s.lab.Drop(102)
			apitest.Exec(s.T, s.k, `UPDATE guest_walls SET kind = 'lxc', identity = 'BC:24:11:00:01:02', gone_at = now() WHERE vmid = 102`)
			s.lab.Put(102, lab.Guest{Kind: "lxc", Status: "running", Pool: "shop", Config: config{"hostname": "stranger", "net0": "name=eth0,bridge=front,firewall=1,hwaddr=BC:24:11:00:07:07"}})
			s.lab.Wall(102, setting{"enable": 1, "policy_in": "ACCEPT"})
		}, sends: lab.All},
		"somebody took its wall away": {before: func(s *stage) {
			s.lab.Wall(102, setting{"enable": 1, "policy_in": "ACCEPT"})
			s.lab.NoSets(102)
			s.round()
		}, sends: lab.All},
		"somebody made its list by hand": {before: func(s *stage) {
			s.lab.NoSets(102)
			s.lab.GuestSet(102, "ipfilter-net0", "mine", "10.0.0.0/28")
			s.round()
		}, sends: lab.All},
		"its node is off": {before: func(s *stage) {
			s.lab.Change(102, func(g *lab.Guest) { g.Node = "pve2" })
			s.lab.Power("pve2", false)
		}, after: func(s *stage) { s.lab.Power("pve2", true) }, sends: lab.None},
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.on(102)
			tt.before(s)
			sets := fmt.Sprint(s.lab.Sets(102))
			s.lab.Changes()
			s.give("10.0.0.13")
			if changes := s.lab.Changes(); len(changes) != 0 {
				t.Errorf("this was changed: %q", changes)
			}
			if now := fmt.Sprint(s.lab.Sets(102)); now != sets {
				t.Errorf("the lists are %s, and were %s", now, sets)
			}
			if tt.after != nil {
				tt.after(s)
			}
			s.round()
			s.out("10.0.0.13", 102, tt.sends)
		})
	}
}

// give gives an address out as ipam does.
func (s *stage) give(ip string) {
	s.Helper()
	card := ipam.Card{MAC: "BC:24:11:00:09:" + strings.ReplaceAll(ip[len(ip)-2:], ".", "0")}
	apitest.Exec(s.T, s.k, gives("s", "c", ip, card.MAC, "NULL"))
	if err := Room(s.k, s.guest(100).Conn)(s.Context(), "s", ip, card); err != nil {
		s.Fatal(err)
	}
}

// An address that is given out right after a guest was told that it may use it does not
// go into its list.
func TestGivenOutMeanwhile(t *testing.T) {
	s := standing(t)
	apitest.Exec(t, s.k, `CREATE FUNCTION meanwhile() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN `+strings.ReplaceAll(gives("s", "c", "10.0.0.13", "BC:24:11:00:09:13", "NULL"), "'", "''")+` ON CONFLICT DO NOTHING; RETURN NEW; END'`,
		`CREATE TRIGGER meanwhile AFTER UPDATE OF lists ON guest_walls FOR EACH ROW WHEN (NEW.lists::text LIKE '%net0%') EXECUTE FUNCTION meanwhile()`)
	s.on(102)
	s.out("10.0.0.13", 102, lab.None)
	s.out("10.0.0.12", 102, lab.All)
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("the job did %q", changes)
	}
}

// Giving out an address asks only for what it needs, at several guests at a time, and
// what is slow in one network holds up nobody in another one.
func TestManyWideGuests(t *testing.T) {
	const many = 50
	s := standing(t)
	apitest.Exec(t, s.k, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('b', 'v', 'big', 'Big', 4)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('b', 'b', '10.4.0.0/20', '10.4.0.1')`)
	for i := range many {
		s.lab.Put(300+i, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"smbios1": fmt.Sprint("uuid=", i), "net0": fmt.Sprintf("virtio=BC:24:11:04:00:%02X,bridge=big,firewall=1", i), "ipconfig0": "ip=dhcp"}})
		apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, state, created_at, updated_at) VALUES ('c', %d, 'qemu', '%d', true, 'waiting', now(), now())`, 300+i, i))
	}
	var calls, now, most atomic.Int32
	var slow time.Duration
	s.lab.Trouble = func(string, string, url.Values) *lab.Trouble {
		calls.Add(1)
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		time.Sleep(slow)
		now.Add(-1)
		return nil
	}
	measure := func(what string, limit int, do func()) {
		t.Helper()
		calls.Store(0)
		most.Store(0)
		began := time.Now()
		do()
		t.Logf("%s: %d calls, %d at a time, in %v", what, calls.Load(), most.Load(), time.Since(began).Round(time.Millisecond))
		if n := int(calls.Load()); n > limit {
			t.Errorf("%s took %d calls, and may take %d", what, n, limit)
		}
	}
	s.round()
	for i := range many {
		if state := s.stored(300 + i); state != held {
			t.Fatalf("guest %d is %s", 300+i, state)
		}
	}
	slow = 2 * time.Millisecond
	measure("a round of the job with nothing to do", many*10+10, func() { s.round() })
	room := Room(s.k, s.guest(100).Conn)
	give := func(ip string) func() {
		return func() {
			if err := room(t.Context(), "b", ip, ipam.Card{MAC: "BC:24:11:00:0A:01"}); err != nil {
				t.Error(err)
			}
		}
	}
	// The first one in a large network splits it into the most smaller ones.
	measure("the first address", many*42+10, give("10.4.8.9"))
	if n := most.Load(); n < 2 || n > atATime {
		t.Errorf("%d guests at a time", n)
	}
	measure("the one after it", many*12+10, give("10.4.8.8"))
	slow = 0
	for _, ip := range []string{"10.4.8.8", "10.4.8.9"} {
		s.out(ip, 300, lab.None)
		s.out(ip, 349, lab.None)
	}
	s.out("10.4.8.10", 349, lab.All)
}

func TestSlowNetworkHoldsUpNobody(t *testing.T) {
	s := standing(t)
	s.on(102)
	s.on(200)
	begun, goesOn := make(chan struct{}, 100), make(chan struct{})
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method != "GET" && strings.Contains(path, "/102/") {
			begun <- struct{}{}
			<-goesOn
		}
		return nil
	}
	room := Room(s.k, s.guest(100).Conn)
	first := make(chan error, 1)
	go func() { first <- room(t.Context(), "s", "10.0.0.8", ipam.Card{MAC: "BC:24:11:00:09:01"}) }()
	<-begun
	second := make(chan error, 1)
	go func() { second <- room(t.Context(), "r", "10.0.1.8", ipam.Card{MAC: "BC:24:11:00:09:02"}) }()
	select {
	case err := <-second:
		if err != nil {
			t.Error(err)
		}
		s.out("10.0.1.8", 200, lab.None)
	case <-time.After(5 * time.Second):
		t.Error("an address of another network waits")
	}
	close(goesOn)
	if err := <-first; err != nil {
		t.Error(err)
	}
	s.out("10.0.0.8", 102, lab.None)
}

// Two changes at two guests that take an address from each other do not wait forever.
func TestNobodyWaitsForever(t *testing.T) {
	defer func(d time.Duration) { patience = d }(patience)
	patience = 200 * time.Millisecond
	s := standing(t)
	apitest.Exec(t, s.k, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('b', 'v', 'side', 'Side', 4)`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('b', 'b', '10.0.4.0/28', '10.0.4.1')`)
	for _, vmid := range []int{110, 111} {
		s.lab.Put(vmid, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"smbios1": fmt.Sprint("uuid=", vmid),
			"net0": fmt.Sprintf("virtio=BC:24:11:05:00:%d,bridge=front,firewall=1", vmid-100), "net1": fmt.Sprintf("virtio=BC:24:11:05:01:%d,bridge=side,firewall=1", vmid-100)}})
		s.on(vmid)
	}
	var both sync.WaitGroup // each has its own guest, and is about to ask for the other
	both.Add(2)
	s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if path == "/cluster/resources" {
			both.Done()
			both.Wait()
		}
		return nil
	}
	allow := func(vmid int, card, address string) error {
		return Allow(t.Context(), s.k, s.guest(vmid), card, For{Kind: Balancer, ID: card}, ip(address))
	}
	done := make(chan error, 2)
	go func() { done <- allow(110, "net0", "10.0.0.8") }()
	go func() { done <- allow(111, "net1", "10.0.4.8") }()
	for range 2 {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("they wait for each other")
		}
	}
	s.lab.Trouble = nil
	if err := errors.Join(allow(110, "net0", "10.0.0.8"), allow(111, "net1", "10.0.4.8")); err != nil {
		t.Fatal(err)
	}
	for _, card := range []string{"net0", "net1"} {
		from := map[string]string{"net0": "10.0.0.8", "net1": "10.0.4.8"}[card]
		for vmid, want := range map[int]bool{110: card == "net0", 111: card == "net1"} {
			if got := s.sends(vmid, card, from); got != map[bool]lab.Firewalls{true: lab.All, false: lab.None}[want] {
				t.Errorf("%s of guest %d sends from %s through %s", card, vmid, from, got)
			}
		}
	}
}
