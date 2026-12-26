package walls

import (
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// twin makes a copy of web as Proxmox does it, with its firewall.
func (s *stage) twin(vmid int) {
	s.lab.Copy(100, vmid)
	s.lab.Change(vmid, func(g *lab.Guest) {
		g.Config["smbios1"], g.Status = "uuid=twin", "stopped"
		g.Config["net0"] = "virtio=BC:24:11:00:03:01,bridge=front,firewall=1"
		if g.Config["net1"] != nil {
			g.Config["net1"] = "virtio=BC:24:11:00:03:02,bridge=front"
		}
	})
}

// A copy whose firewall is on is held to the lists of its source from the start. It
// gets its own ones, and what would wake up is left to a person.
func TestProtectCopy(t *testing.T) {
	s := standing(t)
	s.on(100)
	s.second("front", false)
	s.lab.Edit("guest/100", func([]setting) []setting { return []setting{{"type": "in", "action": "DROP", "enable": 1}} })
	s.twin(110)
	held1, err := Protect(t.Context(), s.k, s.guest(110))
	if err != nil || !held1 {
		t.Fatalf("held: %v, %v", held1, err)
	}
	s.out("10.0.0.3", 110, lab.None) // that of the source
	s.out("10.0.0.7", 110, lab.All)  // nobody knows its own one yet
	if line := s.lab.Guest(110).Config["net1"].(string); strings.Contains(line, "firewall=1") {
		t.Errorf("the other card got its firewall by itself: %s", line)
	}
	if a := s.get(110); a.State != "changed" || len(a.Wakes) != 1 {
		t.Errorf("the page shows %+v", a)
	}
	s.out("10.0.0.3", 100, lab.All)
}

// Protect also brings the wall of a guest up to date that is there already, and
// makes none for a guest that is on no network of a virtual datacenter.
func TestProtect(t *testing.T) {
	s := standing(t)
	for range 2 {
		if is, err := Protect(t.Context(), s.k, s.guest(100)); err != nil || !is {
			t.Fatalf("held: %v, %v", is, err)
		}
	}
	s.address(100, "10.0.0.5")
	s.lab.Change(100, func(g *lab.Guest) { g.Status = "stopped" })
	if is, err := Protect(t.Context(), s.k, s.guest(100)); err != nil || !is {
		t.Fatalf("held: %v, %v", is, err)
	}
	s.out("10.0.0.5", 100, lab.All)
	s.out("10.0.0.3", 100, lab.None)

	s.lab.Put(120, lab.Guest{Kind: "qemu", Config: config{"smbios1": "uuid=pair", "net0": "virtio=BC:24:11:00:04:01,bridge=vmbr0"}})
	s.lab.Changes()
	if is, err := Protect(t.Context(), s.k, s.guest(120)); err != nil || is || len(s.lab.Changes()) != 0 || s.stored(120) != "none" {
		t.Errorf("a machine of the provider is held: %v, %v", is, err)
	}
	// One that is still being made has no wall yet, and nothing is lost.
	s.lab.Put(121, lab.Guest{Kind: "qemu", Config: config{"lock": "clone"}})
	if is, err := Protect(t.Context(), s.k, s.guest(121)); err == nil || is || !strings.Contains(err.Error(), "still being made") {
		t.Errorf("a machine that is being made: %v, %v", is, err)
	}
}

// A backup from before there was a wall brings the firewall of that time. Restored
// over the guest it does not take the wall away, and what was blocked since stays
// blocked.
func TestRestoredOverItself(t *testing.T) {
	s := standing(t)
	office := setting{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16"}
	s.ordered(100, `{"spoofing":{"on":true},"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`)
	g := s.guest(100)
	n, err := Expect(t.Context(), s.k, g, nil, nil)
	if err != nil || n == nil {
		t.Fatalf("nobody looks at it: %v", err)
	}
	s.lab.Wall(100, setting{"enable": 1}, office)
	s.lab.NoSets(100)
	s.lab.Change(100, func(g *lab.Guest) { g.Status = "stopped" })
	if err := n.Protect(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.out("10.0.0.5", 100, lab.None)
	s.asks(100, "10.0.0.3", "192.0.2.53")
	if a := s.get(100); a.State != held || !a.Outbound.Blocked {
		t.Errorf("it is %+v", a)
	}
	if rules := s.lab.Rules(100); rules[len(rules)-1] != "in ACCEPT 10.9.0.0/16" {
		t.Errorf("the rules are %q", rules)
	}
	if err := n.Protect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n.Failed(t.Context(), nil); s.stored(100) != held {
		t.Errorf("a restore that was refused left %s", s.stored(100))
	}
}

// A copy that comes to a place without name servers of its own keeps those of its
// source.
func TestCopyKeepsNameServers(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.must(100, block)
	s.twin(110)
	s.lab.NameServers()
	if is, err := Protect(t.Context(), s.k, s.guest(110)); err != nil || !is {
		t.Fatalf("held: %v, %v", is, err)
	}
	s.asks(110, "10.0.0.3", "192.0.2.53")
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("the job did %q", changes)
	}
}
