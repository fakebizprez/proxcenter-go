package walls

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func (s *stage) guest(vmid int) Guest {
	s.Helper()
	conn, err := s.d.connection(s.Context(), "c")
	if err != nil {
		s.Fatal(err)
	}
	g := s.lab.Guest(vmid)
	return Guest{conn, g.Kind, g.Node, vmid}
}

func (s *stage) sends(vmid int, card, from string) lab.Firewalls {
	return s.lab.Leaves(lab.Packet{VMID: vmid, Card: card, From: from, To: "192.0.2.1", Proto: "arp"})
}

// A public address on a card that is plugged in later. Nothing else gets out there,
// not before it is there, not while it is taken away, and not at the other cards
// either way.
func TestAllowAndRevoke(t *testing.T) {
	const address = "203.0.113.10"
	for name, tt := range map[string]struct {
		wall bool // the guest is held to its own addresses besides
	}{"with a wall": {true}, "without a wall": {false}} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			if tt.wall {
				s.on(100)
			}
			g, who := s.guest(100), For{Kind: Public, ID: "p1"}
			lists, options := fmt.Sprint(s.lab.Sets(100)), fmt.Sprint(s.lab.WallOptions(100))
			s.lab.Changes()
			changes, wakes, seen, err := Look(t.Context(), s.k, g, "net1", who, ip(address))
			if err != nil || len(changes) == 0 || len(wakes) != 0 || seen == "" || !strings.Contains(fmt.Sprint(changes), address) {
				t.Errorf("a look says %q, %q, %q, %v", changes, wakes, seen, err)
			}
			if did := s.lab.Changes(); len(did) != 0 || s.one(`SELECT count(*) FROM guest_wall_addresses WHERE who_kind = 'public-address'`) != "0" {
				t.Errorf("a look changed %q", did)
			}
			for range 2 { // it can be called again
				if err := Allow(t.Context(), s.k, g, "net1", who, ip(address)); err != nil {
					t.Fatal(err)
				}
			}
			check := func(card bool, want lab.Firewalls) {
				t.Helper()
				for from, passes := range map[string]lab.Firewalls{address: want, "203.0.113.11": lab.None, "203.0.113.1": lab.None, "10.0.0.3": lab.None} {
					if got := s.sends(100, "net1", from); card && got != passes {
						t.Errorf("net1 sends from %s through %s, want %s", from, got, passes)
					}
				}
				if got := s.sends(100, "net0", "10.0.0.3"); got != lab.All {
					t.Errorf("net0 sends from its own address through %s", got)
				}
				if got := s.sends(100, "net0", "10.0.0.8"); got != map[bool]lab.Firewalls{true: lab.None, false: lab.All}[tt.wall] {
					t.Errorf("net0 sends from another address through %s", got)
				}
			}
			s.second("vmbr1", true) // now the card comes
			check(true, lab.All)
			if s.round(); s.stored(100) != held {
				t.Errorf("the wall is %s", s.stored(100))
			}
			check(true, lab.All)

			stopped := false
			s.lab.Changed = func(call string) {
				if stopped = stopped || strings.HasPrefix(call, "DELETE"); stopped {
					check(true, lab.None)
				} else {
					check(true, lab.All) // the entry for nobody is there before the address goes
				}
			}
			for range 2 {
				if err := Revoke(t.Context(), s.k, g, who); err != nil {
					t.Fatal(err)
				}
				check(true, lab.None)
			}
			s.round()
			s.lab.Changed = nil
			check(true, lab.None)
			if got := s.lab.Sets(100)["ipfilter-net1 "+Mark]; len(got) != 1 || !strings.HasPrefix(got[0], "255.255.255.255") {
				t.Errorf("the list of the stopped card is %q", got)
			}
			s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "net1") })
			for range 2 {
				if err := Revoke(t.Context(), s.k, g, who); err != nil {
					t.Fatal(err)
				}
			}
			check(false, lab.None)
			if now := fmt.Sprint(s.lab.Sets(100)); now != lists {
				t.Errorf("the lists are %s, and were %s", now, lists)
			}
			if now := fmt.Sprint(s.lab.WallOptions(100)); now != options {
				t.Errorf("the options are %s, and were %s", now, options)
			}
			if tt.wall != (s.stored(100) == held) || !tt.wall && s.stored(100) != "none" {
				t.Errorf("the wall is %s", s.stored(100))
			}
		})
	}
}

// Nobody gets an address that somebody else has, and nothing wakes up without a
// person.
func TestAllowRefuses(t *testing.T) {
	s := standing(t)
	s.on(101) // 10.0.0.4
	s.on(102) // asks for a lease
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.6", pairMAC, "NULL"), gives("s", "c", "10.0.0.7", "BC:24:11:00:00:07", "300"))
	g := s.guest(100)
	pair := For{Kind: Balancer, ID: "b1"}
	for name, tt := range map[string]struct {
		who     For
		address string
		why     string
	}{
		"the gateway":                      {pair, "10.0.0.1/32", "gateway"},
		"one of a container":               {pair, "10.0.0.4/32", "another guest"},
		"one that was given to a guest":    {pair, "10.0.0.7/32", "another guest"},
		"one of a balancer, for a person":  {person, "10.0.0.6/32", "another guest"},
		"one of another network":           {person, "10.0.1.5/32", "not one for guests"},
		"a whole network":                  {pair, "10.0.0.8/30", "not one for guests"},
		"nothing":                          {pair, "", "no address"},
		"an address that is written badly": {pair, "10.0.0.9/28", "no address"},
	} {
		var all []netip.Prefix
		if tt.address != "" {
			all = append(all, netip.MustParsePrefix(tt.address))
		}
		_, _, _, looked := Look(t.Context(), s.k, g, "net0", tt.who, all...)
		err := Allow(t.Context(), s.k, g, "net0", tt.who, all...)
		if err == nil || looked == nil || !strings.Contains(err.Error(), tt.why) || looked.Error() != err.Error() {
			t.Errorf("%s: %v, and before %v", name, err, looked)
		}
	}
	if s.stored(100) != "none" {
		t.Errorf("a refusal left a row that is %s", s.stored(100))
	}

	s.lab.Wall(100, setting{}, setting{"type": "in", "action": "DROP", "enable": 1})
	var wakes *Wakes
	s.lab.Changes()
	if err := Allow(t.Context(), s.k, g, "net0", pair, ip("10.0.0.6")); !errors.As(err, &wakes) || len(wakes.What) != 1 || len(s.lab.Changes()) != 0 || s.stored(100) != "none" {
		t.Errorf("a rule that sleeps: %v", err)
	}
	pair.Agreed = true
	if err := Allow(t.Context(), s.k, g, "net0", pair, ip("10.0.0.6")); err != nil {
		t.Fatal(err)
	}
	s.out("10.0.0.6", 100, lab.All)
	s.out("10.0.0.3", 100, lab.None) // a balancer has nothing else
	s.out("10.0.0.6", 102, lab.None)

	// What is given to somebody goes out of the lists of all who may use what is
	// free.
	if got := s.sends(102, "net0", "10.0.0.9"); got != lab.All {
		t.Fatalf("app sends from a free address through %s", got)
	}
	other := For{Kind: Balancer, ID: "b2"}
	apitest.Exec(t, s.k, gives("s", "c", "10.0.0.9", "BC:24:11:00:00:09", "NULL"))
	if err := Allow(t.Context(), s.k, s.guest(101), "net0", other, ip("10.0.0.9")); err != nil {
		t.Fatal(err)
	}
	s.out("10.0.0.9", 102, lab.None)
	if err := Allow(t.Context(), s.k, g, "net0", pair, ip("10.0.0.9")); err == nil {
		t.Error("two balancers have one address")
	}
	if err := Allow(t.Context(), s.k, g, "net0", For{Kind: Balancer, ID: "b2", Agreed: true}, ip("10.0.0.9")); err != nil {
		t.Errorf("two machines of one balancer cannot share an address: %v", err)
	}
}

// A card that may send everything goes on doing so while the guest is changed, also from
// link-local addresses, which need entries of their own.
func TestOpenCardStaysOpen(t *testing.T) {
	s := standing(t)
	g := s.guest(100)
	if err := Allow(t.Context(), s.k, g, "net1", For{Kind: Public, ID: "p1"}, ip("203.0.113.10")); err != nil {
		t.Fatal(err)
	}
	s.lab.Changes()
	s.lab.Changed = func(call string) {
		if got := s.lab.Leaves(lab.Packet{VMID: 100, From: "fe80::1", To: "ff02::1", Proto: "udp", Port: 5353}); got != lab.All {
			t.Errorf("after %s a link-local address gets through %s", call, got)
		}
	}
	change, err := Begin(t.Context(), s.k, g, s.lab.Guest(100).Config)
	if err != nil {
		t.Fatal(err)
	}
	change.End(t.Context(), false, nil)
	if did := s.lab.Changes(); len(did) != 0 {
		t.Errorf("a change of nothing changed %q", did)
	}
}

// Whoever takes an address back calls until it worked. A call that failed at any change
// is finished by the next one, and the guest is as it was before.
func TestRevokeGoesOn(t *testing.T) {
	s := standing(t)
	g, who := s.guest(100), For{Kind: Public, ID: "p1"}
	lists, options := fmt.Sprint(s.lab.Sets(100)), fmt.Sprint(s.lab.WallOptions(100))
	for at, failed := 1, true; failed; at++ {
		if err := Allow(t.Context(), s.k, g, "net1", who, ip("203.0.113.10")); err != nil {
			t.Fatal(err)
		}
		n := 0
		failed = false
		s.lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method != "GET" {
				n++
			}
			if n != at || method == "GET" {
				return nil
			}
			failed = true
			return &lab.Trouble{Status: 500, Message: "no"}
		}
		err := Revoke(t.Context(), s.k, g, who)
		s.lab.Trouble = nil
		if (err != nil) != failed {
			t.Errorf("change %d failed: %t, and it says %v", at, failed, err)
		}
		if err := Revoke(t.Context(), s.k, g, who); err != nil {
			t.Fatal(err)
		}
		if a, b := fmt.Sprint(s.lab.Sets(100)), fmt.Sprint(s.lab.WallOptions(100)); a != lists || b != options || s.stored(100) != "none" {
			t.Fatalf("after change %d failed there is %s %s, and the wall is %s", at, a, b, s.stored(100))
		}
	}
}

// When an address cannot be taken from everybody else, nothing is left of the attempt,
// and the job does not finish it either.
func TestAllowNeedsRoom(t *testing.T) {
	pair := For{Kind: Balancer, ID: "b1"}
	for name, before := range map[string]func(s *stage){
		"without a wall": func(*stage) {},
		"with a wall":    func(s *stage) { s.on(100) },
		"with another address of the same balancer": func(s *stage) {
			if err := Allow(s.Context(), s.k, s.guest(100), "net0", pair, ip("10.0.0.7")); err != nil {
				s.Fatal(err)
			}
		},
		"with a card that was stopped": func(s *stage) {
			if err := Allow(s.Context(), s.k, s.guest(100), "net0", pair, ip("10.0.0.7")); err != nil {
				s.Fatal(err)
			}
			if err := Revoke(s.Context(), s.k, s.guest(100), pair); err != nil {
				s.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.on(102)
			before(s)
			s.round()
			how := func() string {
				return fmt.Sprint(s.lab.Sets(100), s.lab.WallOptions(100), s.one(`SELECT string_agg(concat_ws(' ', card, address, who_kind, who_id), ', ' ORDER BY address) FROM guest_wall_addresses WHERE vmid = 100`),
					s.one(`SELECT concat_ws(' ', state, spoofing, switched, problem) FROM guest_walls WHERE vmid = 100`), s.sends(100, "net0", "10.0.0.3"), s.sends(100, "net0", "10.0.0.7"))
			}
			was := how()
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.Contains(path, "/102/") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			}
			var no *api.Refusal
			if err := Allow(t.Context(), s.k, s.guest(100), "net0", pair, ip("10.0.0.6")); !errors.As(err, &no) || no.Status != http.StatusServiceUnavailable {
				t.Fatalf("an address that another guest may still use: %v", err)
			}
			for range 2 {
				if now := how(); now != was {
					t.Errorf("it is %s, and was %s", now, was)
				}
				s.out("10.0.0.6", 100, map[bool]lab.Firewalls{true: lab.All, false: lab.None}[name == "without a wall"])
				s.lab.Trouble = nil
				s.round()
			}
			if err := Allow(t.Context(), s.k, s.guest(100), "net0", pair, ip("10.0.0.6")); err != nil {
				t.Fatal(err)
			}
			s.out("10.0.0.6", 100, lab.All)
			s.out("10.0.0.6", 102, lab.None)
		})
	}
}

// A server that stopped before it had taken an address from everybody else goes on with
// that, and not with giving it to its new holder.
func TestRoomComesFirst(t *testing.T) {
	for name, claim := range map[string]string{
		"of a balancer": `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, who_id, created_at) VALUES ('x', 'c', 100, 'net0', '10.0.0.6/32', 's', 'balancer', 'b1', now())`,
		"of a person":   `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, created_at) VALUES ('x', 'c', 100, 'net0', '10.0.0.6/32', 's', 'person', now())`,
		"of its own":    `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, created_at) VALUES ('x', 'c', 100, 'net0', '10.0.0.6/32', 's', 'container', now())`,
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.on(100)
			s.on(102)
			apitest.Exec(t, s.k, claim, `UPDATE guest_walls SET state = 'waiting' WHERE vmid = 100`)
			if strings.Contains(claim, "container") {
				s.address(100, "10.0.0.6")
			}
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.Contains(path, "/102/") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			}
			s.round()
			s.out("10.0.0.6", 102, lab.All)
			s.out("10.0.0.6", 100, lab.None)
			if a := s.get(100); a.State != waiting || !strings.Contains(fmt.Sprint(a.Problems), "10.0.0.6 cannot be given out now") {
				t.Errorf("the page shows %+v", a)
			}
			s.lab.Trouble = nil
			s.round()
			s.out("10.0.0.6", 102, lab.None)
			s.out("10.0.0.6", 100, lab.All)
			if s.stored(100) != held {
				t.Errorf("it is %s", s.stored(100))
			}
		})
	}
}
