package walls

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// pool makes one of public addresses on the VLAN 200 of vmbr1, where the VNet pubnet is
// another name for it.
func (s *stage) pool() {
	s.Helper()
	apitest.Exec(s.T, s.k, `INSERT INTO public_ip_pools (id, name, connection_id, network, vlan, bridge, tag, vnets, cidr, gateway, first, last, rest_hours, created_at, updated_at)
		VALUES ('main', 'Main', 'c', 'vmbr1', 200, 'vmbr1', 200, '{"pubnet": 200, "others": 300}', '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`)
}

// A card on the network of a pool that has no address from here can send nothing, once its
// guest has a wall. On other networks that nobody manages it can send everything, also on
// another VLAN of the same bridge.
func TestPoolCardIsNotOpen(t *testing.T) {
	for name, tt := range map[string]struct {
		network string
		none    bool
	}{
		"the VLAN of the pool":        {"vmbr1,tag=200", true},
		"every VLAN of the bridge":    {"vmbr1", true},
		"a list of VLANs that has it": {"vmbr1,tag=300,trunks=100;200", true},
		"its VNet":                    {"pubnet", true},
		"another VLAN":                {"vmbr1,tag=300", false},
		"another VNet":                {"others", false},
		"another bridge":              {"vmbr0,tag=200", false},
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.pool()
			s.on(100)
			s.lab.Change(100, func(g *lab.Guest) {
				g.Config["net1"] = "virtio=BC:24:11:00:09:09,bridge=" + tt.network + ",firewall=1"
				g.Config["net2"] = "virtio=BC:24:11:00:09:0A,bridge=vmbr1,tag=77,firewall=1"
			})
			want, how := lab.All, Open
			if tt.none {
				want, how = lab.None, Stopped
			}
			for _, c := range s.get(100).Cards {
				if c.Card == "net1" && c.How != how {
					t.Errorf("the page says that it is %s", c.How)
				}
			}
			s.round()
			if got := s.sends(100, "net1", "203.0.113.10"); got != want {
				t.Errorf("it sends through %s, want %s", got, want)
			}
			if got := s.sends(100, "net2", "192.0.2.77"); got != lab.All {
				t.Errorf("a card on another VLAN sends through %s", got)
			}
			s.out("10.0.0.3", 100, lab.All)
			s.out("10.0.0.7", 100, lab.None)
			if did := s.round(); len(did) != 0 {
				t.Errorf("the next round changed %q", did)
			}
		})
	}
}

// A pool alone gives no guest a wall: the provider may have guests of its own there.
func TestPoolGivesNoWall(t *testing.T) {
	s := standing(t)
	s.pool()
	s.lab.Put(300, lab.Guest{Kind: "qemu", Status: "running", Config: config{"name": "router", "smbios1": "uuid=router", "net0": "virtio=BC:24:11:00:09:09,bridge=vmbr1,tag=200"}})
	s.lab.Changes()
	if is, err := Protect(t.Context(), s.k, s.guest(300)); is || err != nil {
		t.Errorf("held: %v, %v", is, err)
	}
	s.round()
	if did := s.lab.Changes(); len(did) != 0 || s.stored(300) != "none" {
		t.Errorf("it is %s after %q", s.stored(300), did)
	}
}

// A copy of a guest with a public address brings the lists of its source. Once the card is
// taken out of it, nothing of them stays, and the copy is as its source was before. One
// that is held stays held.
func TestCopyOfPublicGuest(t *testing.T) {
	for name, held := range map[string]bool{"of a guest with a wall": true, "of one without": false} {
		for made, clone := range map[string]bool{"cloned": true, "restored": false} {
			t.Run(made+" "+name, func(t *testing.T) {
				s := standing(t)
				s.pool()
				apitest.Exec(t, s.k, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v', false)`)
				if held {
					s.on(100)
				}
				before := fmt.Sprint(s.lab.WallOptions(100))
				from := s.guest(100)
				if err := Allow(t.Context(), s.k, from, "net1", For{Kind: Public, ID: "p"}, ip("203.0.113.10")); err != nil {
					t.Fatal(err)
				}
				s.second("vmbr1,tag=200", true)
				s.lab.Changes()
				source, of := s.lab.Guest(100).Config, &from
				if !clone {
					source, of = nil, nil // nobody knows what a backup brings
				}
				n, err := Expect(t.Context(), s.k, Guest{from.Conn, "qemu", "pve1", 110}, source, of)
				if err != nil || n == nil {
					t.Fatalf("nothing is expected: %v", err)
				}
				s.twin(110)
				s.lab.Change(110, func(g *lab.Guest) { delete(g.Config, "net1") })
				if err := n.Protect(t.Context()); err != nil {
					t.Fatal(err)
				}
				for set := range s.lab.Sets(110) {
					if strings.Contains(set, "net1") || !held {
						t.Errorf("the copy has the list %s", set)
					}
				}
				s.out("10.0.0.3", 110, map[bool]lab.Firewalls{true: lab.None, false: lab.All}[held]) // the address of the source
				s.out("10.0.0.9", 110, lab.All)                                                      // it may use all that is free, or all
				if options := s.lab.WallOptions(110); clone && !held && fmt.Sprint(options) != before || options["ipfilter"] != nil && !held {
					t.Errorf("the options are %v, and were %s", options, before)
				}
				if want := map[bool]string{true: "held", false: "none"}[held]; s.stored(110) != want {
					t.Errorf("its wall is %s, want %s", s.stored(110), want)
				}
				if got := s.sends(100, "net1", "203.0.113.10"); got != lab.All {
					t.Errorf("the source sends through %s", got)
				}
			})
		}
	}
}

// What the job did to a guest is in the log of whoever has the guest: its pool says so, and
// neither its last card nor the network that a card is on.
func TestWhoseLog(t *testing.T) {
	for name, tt := range map[string]struct{ pool, second, want string }{
		"one private card":                       {"shop", "", "acme"},
		"a public card behind it":                {"shop", "vmbr1,tag=200", "acme"},
		"a machine of the provider":              {"machines", "vmbr1,tag=200", "default"},
		"such a machine without its public card": {"machines", "", "default"},
		"a guest without a pool":                 {"", "", "default"},
		"a guest of somebody else":               {"other", "", "beta"},
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.pool()
			s.lab.Pools("machines")
			s.on(100)
			s.lab.Change(100, func(g *lab.Guest) {
				if g.Pool = tt.pool; tt.second != "" {
					g.Config["net1"] = "virtio=BC:24:11:00:09:09,bridge=" + tt.second + ",firewall=1"
				}
			})
			s.address(100, "10.0.0.6")
			if did := s.round(); len(did) == 0 {
				t.Fatal("the job had nothing to do")
			}
			if got := s.one(`SELECT string_agg(DISTINCT tenant_id, ' ') FROM audit_logs WHERE action = 'walls.follow' AND resource_id = '100'`); got != tt.want {
				t.Errorf("the row is in the log of %s, want %s", got, tt.want)
			}
		})
	}
}
