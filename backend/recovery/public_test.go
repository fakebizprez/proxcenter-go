package recovery

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	private  = "ip=10.0.0.2/24"
	gaveAway = `{"gateways": [{"card": "net0", "bridge": "vmbr0", "ip": "10.0.0.2/24", "gateway": "10.0.0.1"}]}`
)

// wired is a stage whose two guests have a private card without a way out and a public
// one, with the lists of a wall and the rules of the address.
func wired(t *testing.T) *stage {
	return standing(t, func(s *stage) {
		wire := map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2"}
		s.from.Wire("near1", wire)
		s.from.Firewall(true)
		s.to.Firewall(true)
		s.from.Change(100, func(g *lab.Guest) {
			delete(g.Config, "hostpci0")
			g.Config["net0"] = "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"
			g.Config["ipconfig0"], g.Config["net1"], g.Config["ipconfig1"], g.Config["ide2"] = private, heldtest.Card, heldtest.Cloud, "disks:vm-100-cloudinit,media=cdrom"
		})
		s.from.Change(101, func(g *lab.Guest) {
			delete(g.Config, "mp0")
			g.Config["net0"], g.Config["net1"] = "name=eth0,hwaddr=BC:24:11:00:00:02,bridge=vmbr0,"+private+",firewall=1", heldtest.Box
		})
		for _, vmid := range []int{100, 101} {
			s.from.Wall(vmid, map[string]any{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"},
				map[string]any{"type": "in", "action": "ACCEPT", "enable": 1, "iface": "net1", "proto": "tcp", "dport": "443", "comment": "[pc-public] web"},
				map[string]any{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "comment": "mine"},
				map[string]any{"type": "in", "action": "DROP", "enable": 1, "iface": "net1", "comment": "[pc-public] all else"})
			s.from.GuestSet(vmid, "ipfilter-net0", "[pc-wall]", "10.0.0.2")
			s.from.GuestSet(vmid, "ipfilter-net1", "[pc-wall]", heldtest.Address)
		}
		apitest.Exec(t, s.k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'a', 'V', 'v', 'shop'), ('w', 't', 'b', 'W', 'w', 'far')`)
	})
}

// publicBridge gives the target the bridge of the public network.
func (s *stage) publicBridge() {
	s.to.Wire("far1", map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2"})
}

// apart checks a copy that took over: nothing of the public address is left, and the rest
// is as it was.
func (s *stage) apart(name string, vmid int, gateway string) {
	s.Helper()
	g := s.to.Guest(vmid)
	if g == nil || g.Status != "running" {
		s.Fatalf("%s: the copy %d is %+v", name, vmid, g)
	}
	if g.Config["net1"] != nil || g.Config["ipconfig1"] != nil {
		s.Errorf("%s: the copy still has %v and %v", name, g.Config["net1"], g.Config["ipconfig1"])
	}
	at := map[string]string{"qemu": "ipconfig0", "lxc": "net0"}[g.Kind]
	if line := fmt.Sprint(g.Config[at]); !strings.Contains(line, private) || gateway == "" && strings.Contains(line, "gw=") || !strings.Contains(line, gateway) {
		s.Errorf("%s: the private card has %s", name, line)
	}
	if line := fmt.Sprint(g.Config["net0"]); !strings.Contains(line, "bridge=vmbr9") {
		s.Errorf("%s: the private card is %s", name, line)
	}
	if sets := s.to.Sets(vmid); len(sets) != 1 || !slices.Equal(sets["ipfilter-net0 [pc-wall]"], []string{"10.0.0.2"}) {
		s.Errorf("%s: the lists are %v", name, sets)
	}
	if rules := strings.Join(s.to.Rules(vmid), "\n"); strings.Contains(rules, "pc-public") || !strings.Contains(rules, "mine") {
		s.Errorf("%s: the rules are %s", name, rules)
	}
	for _, proto := range []string{"tcp", "arp"} {
		if got := s.to.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: heldtest.Address, To: "203.0.113.1", Proto: proto, Port: 443}); got != lab.None {
			s.Errorf("%s: %s from the public address leaves through %s", name, proto, got)
		}
	}
}

// A copy that takes over leaves the public address behind, and gets back what its private
// card gave up for it.
func TestPublicAddressStays(t *testing.T) {
	const emergency = `{"kind":"emergency","confirm":"Site"}`
	for _, tt := range []struct {
		name, run string
		vmid      int
		pool      bool // of the target
		kept      bool // the source has the address still
	}{
		{"a machine that moves to a cluster without a pool", `{"kind":"move"}`, 100, false, true},
		{"a container that moves to a cluster without a pool", `{"kind":"move"}`, 101, false, true},
		{"a machine that comes back to its address, which somebody else has", emergency, 100, true, false},
		{"a container that comes back to its address, which somebody else has", emergency, 101, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := wired(t)
			kind, identity := "qemu", "aaaa"
			if tt.vmid == 101 {
				kind, identity = "lxc", "bc:24:11:00:00:02,"+strings.ToLower(heldtest.MAC)
			}
			// The other guest has no public card.
			for _, c := range []*lab.Cluster{s.from, s.to} {
				for _, n := range c.Numbers() {
					if g := c.Guest(n); g.Kind != kind {
						c.Change(n, func(g *lab.Guest) { delete(g.Config, "net1"); delete(g.Config, "ipconfig1") })
					}
				}
			}
			gateway := ""
			if tt.pool {
				s.publicBridge()
				heldtest.Pool(t, s.k, "b")
				s.to.Put(500, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "other", "smbios1": "uuid=ffff", "net1": heldtest.Card, "ipconfig1": heldtest.Cloud}})
				heldtest.Give(t, s.k, "b", "w", "qemu", 500, "ffff", `{}`)
				trouble(s.from, "GET", "", &lab.Trouble{Away: true})
			}
			if tt.kept {
				heldtest.Pool(t, s.k, "a")
				heldtest.Give(t, s.k, "a", "v", kind, tt.vmid, identity, gaveAway)
				gateway = ",gw=10.0.0.1"
			}
			started := false
			s.to.Changed = func(call string) {
				for _, n := range s.to.Numbers() {
					if g := s.to.Guest(n); n != 500 && g.Status == "running" && g.Config["net1"] != nil {
						started = true
					}
				}
			}
			r := s.rest(s.begin(tt.run))
			claim := r.find("claim", tt.vmid)
			if claim.Status != "done" || !strings.Contains(claim.Detail.Note, "public address "+heldtest.Address) {
				t.Fatalf("%v, with the note %q", r, claim.Detail.Note)
			}
			s.apart(tt.name, claim.Detail.Machine, gateway)
			if started {
				t.Error("it ran with the public card")
			}
			var notes int
			if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM public_ip_notes WHERE connection_id = 'b' AND vmid = $1 AND about = 'way'`, claim.Detail.Machine).Scan(&notes); err != nil || (notes == 1) != (gateway == "") {
				t.Errorf("%d notes about a lost way out, %v", notes, err)
			}
			if tt.pool {
				if g := s.to.Guest(500); g.Config["net1"] != heldtest.Card || g.Status != "running" {
					t.Errorf("the guest that has the address is %+v", g)
				}
			}
			if other := s.to.Guest(r.find("claim", 201-tt.vmid).Detail.Machine); other.Status != "running" {
				t.Errorf("the other guest is %+v", other)
			}
		})
	}
}

// Whatever goes wrong while the card is taken out, a second try finishes it, and nothing
// starts before that.
func TestPublicAddressStaysAfterTrouble(t *testing.T) {
	for name, tt := range map[string]struct {
		in   string // the path of the call
		what lab.Trouble
		at   int // which of these calls
	}{
		"the card cannot be taken out":  {"/config", lab.Trouble{Status: 500, Message: "broken"}, 1},
		"the gateway is not given back": {"/lxc/", lab.Trouble{Status: 500, Message: "broken"}, 2},
		"a rule stays":                  {"/firewall/rules/", lab.Trouble{Status: 500, Message: "broken"}, 2},
		"the list stays":                {"/firewall/ipset/", lab.Trouble{Status: 500, Message: "broken"}, 1},
		"an answer is lost":             {"/config", lab.Trouble{Lost: true}, 1},
		"the answer of a rule is lost":  {"/firewall/rules/", lab.Trouble{Lost: true}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := wired(t)
			heldtest.Pool(t, s.k, "a")
			heldtest.Give(t, s.k, "a", "v", "lxc", 101, "bc:24:11:00:00:02,"+strings.ToLower(heldtest.MAC), gaveAway)
			apitest.Exec(t, s.k, `UPDATE site_plans SET groups = '[{"name":"Front","wait":0,"guests":[101]}]'`)
			n, begun := 0, false // when the card is taken out
			s.to.Trouble = func(method, path string, form url.Values) *lab.Trouble {
				begun = begun || strings.Contains(form.Get("delete"), "net1")
				if begun && method != "GET" && strings.Contains(path, tt.in) {
					if n++; n == tt.at {
						return &tt.what
					}
				}
				return nil
			}
			r := s.rest(s.begin(`{"kind":"move"}`))
			if !tt.what.Lost {
				if r.Status != "waiting" || r.current().Kind != "claim" {
					t.Fatalf("%v", r)
				}
				if g := s.to.Guest(r.find("claim", 101).Detail.Machine); g.Status != "stopped" {
					t.Errorf("the copy is %+v", g)
				}
				r = s.goOn(r.ID, `{"do":"go"}`)
			}
			if r.Status != "done" || n < tt.at {
				t.Fatalf("after %d calls: %v", n, r)
			}
			s.apart(name, r.find("claim", 101).Detail.Machine, ",gw=10.0.0.1")
		})
	}
}

// A container is known by its cards. One that has only its public card does not take over,
// because nobody could prove afterwards that it is the copy.
func TestOnlyCardIsPublic(t *testing.T) {
	s := wired(t)
	heldtest.Pool(t, s.k, "a")
	heldtest.Give(t, s.k, "a", "v", "lxc", 101, strings.ToLower(heldtest.MAC), `{}`)
	s.from.Change(101, func(g *lab.Guest) { delete(g.Config, "net0") })
	apitest.Exec(t, s.k, `UPDATE site_plans SET groups = '[{"name":"Front","wait":0,"guests":[101]}]'`)
	r := s.rest(s.begin(`{"kind":"move"}`))
	if r.Status != "waiting" || r.current().Kind != "claim" || !strings.Contains(text(r.Error), "Its only network card") {
		t.Fatalf("%v", r)
	}
	if r = s.end(r.ID); r.Status != "ended" || s.from.Guest(101).Status != "running" {
		t.Errorf("ended: %v", r)
	}
}

// Somebody can change the copy between the takeover and its start.
func TestPublicCardBeforeStart(t *testing.T) {
	s := wired(t)
	s.publicBridge()
	heldtest.Pool(t, s.k, "b")
	heldtest.Give(t, s.k, "a", "v", "qemu", 100, "aaaa", gaveAway)
	trouble(s.to, "POST", "/status/start", &lab.Trouble{Exit: "no memory"})
	r := s.rest(s.begin(`{"kind":"move"}`))
	if r.Status != "waiting" || r.current().Kind != "start" {
		t.Fatalf("%v", r)
	}
	trouble(s.to, "", "", nil)
	db := r.find("claim", 100).Detail.Machine
	s.to.Change(db, func(g *lab.Guest) { g.Config["net1"], g.Config["ipconfig1"] = heldtest.Card, heldtest.Cloud })
	r = s.goOn(r.ID, `{"do":"go"}`)
	if r.Status != "waiting" || r.current().Kind != "start" || !strings.Contains(text(r.Error), "net1") || s.to.Guest(db).Status != "stopped" {
		t.Fatalf("with a public card that is back: %v", r)
	}
	s.to.Change(db, func(g *lab.Guest) { delete(g.Config, "net1"); delete(g.Config, "ipconfig1") })
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "done" {
		t.Errorf("without it: %v", r)
	}
}

// The check of a plan says what a guest loses, and what holds it to its old addresses.
func TestCheckOfWalls(t *testing.T) {
	s := wired(t)
	heldtest.Pool(t, s.k, "a")
	heldtest.Give(t, s.k, "a", "v", "qemu", 100, "aaaa", gaveAway)
	look := func(vmid int) string {
		t.Helper()
		all := answer[readiness](t, check, apitest.Call(t, s.k, "", "id", s.planID))
		for _, r := range all.Guests {
			if r.VMID == vmid {
				return strings.Join(r.Problems, "\n")
			}
		}
		t.Fatalf("%d is not in the check", vmid)
		return ""
	}
	const (
		loses = "It loses the public address 203.0.113.10"
		held  = "Its wall holds net0 to the address 10.0.0.2"
		block = "Its outbound traffic is blocked"
	)
	for _, vmid := range []int{100, 101} {
		if got := look(vmid); !strings.Contains(got, loses) || !strings.Contains(got, held) || strings.Contains(got, block) || strings.Contains(got, "vmbr1") || strings.Contains(got, "net1 to") {
			t.Errorf("%d: %q", vmid, got)
		}
	}
	db := s.to.Numbers()[0]
	s.to.Wall(db, map[string]any{"enable": 1, "policy_out": "DROP"})
	if got := look(100); !strings.Contains(got, block) || !strings.Contains(got, held) {
		t.Errorf("with blocked traffic: %q", got)
	}
	s.to.Wall(db, map[string]any{"enable": 0, "policy_out": "DROP"})
	if got := look(100); strings.Contains(got, block) || strings.Contains(got, held) {
		t.Errorf("with the firewall off: %q", got)
	}
	// On the same network its address is right.
	apitest.Exec(t, s.k, `UPDATE site_plans SET networks = '[]'`)
	if got := look(101); strings.Contains(got, held) || !strings.Contains(got, loses) {
		t.Errorf("on the same network: %q", got)
	}
	apitest.Exec(t, s.k, `UPDATE site_plans SET networks = '[{"from":"vmbr0","to":"vmbr9"}]'`)
	trouble(s.to, "GET", "/firewall/options", &lab.Trouble{Status: 500, Message: "broken"})
	if got := look(101); !strings.Contains(got, "could not be read") {
		t.Errorf("when the wall cannot be read: %q", got)
	}
}
