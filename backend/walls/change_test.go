package walls

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// Another guest that has the number of one with a wall gets nothing of that wall, neither
// with a change of its configuration nor when it leaves a zone.
func TestChangeOfAnotherGuest(t *testing.T) {
	for name, joins := range map[string]bool{"on a network with walls already": false, "that comes to one": true} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			s.on(100)
			s.address(100, "10.0.0.3")
			s.lab.Drop(100)
			bridge := map[bool]string{false: "front", true: "bare"}[joins]
			s.lab.Put(100, lab.Guest{Kind: "qemu", Status: "running", Pool: "shop", Config: config{"name": "stranger", "smbios1": "uuid=stranger", "net0": "virtio=BC:24:11:00:07:07,bridge=" + bridge + ",firewall=1"}})
			g := s.guest(100)
			s.lab.Changes()
			if is, err := Inherit(t.Context(), s.k, g, true, []string{"net0"}); err != nil || is || len(s.lab.Changes()) != 0 {
				t.Errorf("it leaves a zone with the wall of the other one: %v, %v", is, err)
			}
			next := config{"name": "stranger", "smbios1": "uuid=stranger", "net0": "virtio=BC:24:11:00:07:07,bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.9/28"}
			c, err := Begin(t.Context(), s.k, g, next)
			if err != nil {
				t.Fatal(err)
			}
			if changes := s.lab.Changes(); len(changes) != 0 {
				t.Errorf("before its configuration was written this was changed: %q", changes)
			}
			s.lab.Change(100, func(g *lab.Guest) { g.Config = next })
			c.End(t.Context(), false, nil)
			if joins {
				s.out("10.0.0.9", 100, lab.All)
				s.out("10.0.0.3", 100, lab.None)
				if s.stored(100) != held {
					t.Errorf("it is %s", s.stored(100))
				}
				return
			}
			s.out("10.0.0.3", 100, lab.All)
			if changes := s.lab.Changes(); len(changes) != 0 || s.stored(100) != "none" {
				t.Errorf("this was changed: %q, and it is %s", changes, s.stored(100))
			}
		})
	}
}

// A guest that was moved is held like a new one when it comes to its first network where
// new guests are held.
func TestArrive(t *testing.T) {
	s := standing(t)
	g := s.guest(100)
	for name, tt := range map[string]struct {
		bridges map[string]string
		sql     string
		wall    bool
	}{
		"from a network that nobody manages": {bridges: map[string]string{"bare": "front"}, wall: true},
		"from no network of ours":            {bridges: map[string]string{"vmbr0": "front"}, wall: true},
		"from one with walls":                {bridges: map[string]string{"back": "front"}},
		"with one card on such a network":    {bridges: map[string]string{"back": "bare", "vmbr0": "front"}},
		"to a network that nobody manages":   {bridges: map[string]string{"back": "bare"}},
		"without cards":                      {},
	} {
		n, err := Arrive(t.Context(), s.k, g, "c", tt.bridges)
		if err != nil || (n != nil) != tt.wall || (s.stored(100) == waiting) != tt.wall {
			t.Errorf("%s: %v, %v, and stored is %s", name, n, err, s.stored(100))
		}
		if tt.wall {
			if err := n.Protect(t.Context()); err != nil || s.stored(100) != held {
				t.Errorf("%s: %v, and it is %s", name, err, s.stored(100))
			}
			s.out("10.0.0.5", 100, lab.None)
			s.must(100, `{"spoofing":{"on":false}}`)
		}
	}
	apitest.Exec(t, s.k, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('w', false)`)
	if n, err := Arrive(t.Context(), s.k, g, "c", map[string]string{"back": "front"}); err != nil || n == nil {
		t.Errorf("from a datacenter without walls: %v, %v", n, err)
	}
}

// The row of a deleted guest stays until its number is free. A guest that has the number
// by then takes nothing over from it, and one whose deletion failed goes on.
func TestChangeAfterDeletion(t *testing.T) {
	blocked := `{"spoofing":{"on":true},"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`
	t.Run("another guest", func(t *testing.T) {
		s := standing(t)
		s.ordered(100, blocked)
		s.lab.Drop(100)
		apitest.Exec(t, s.k, `UPDATE guest_walls SET gone_at = now()`)
		s.lab.Put(100, lab.Guest{Kind: "qemu", Pool: "shop", Config: config{"name": "fresh", "smbios1": "uuid=fresh"}})
		next := config{"name": "fresh", "smbios1": "uuid=fresh", "net0": "virtio=BC:24:11:00:07:07,bridge=front,firewall=1", "ipconfig0": "ip=10.0.0.9/28"}
		c, err := Begin(t.Context(), s.k, s.guest(100), next)
		if err != nil || c == nil {
			t.Fatalf("it is not followed: %v", err)
		}
		s.lab.Change(100, func(g *lab.Guest) { g.Config = next })
		c.End(t.Context(), false, nil)
		if a := s.get(100); a.State != held || a.Outbound.Blocked {
			t.Errorf("it is %+v", a)
		}
		s.out("10.0.0.9", 100, lab.All)
		s.out("10.0.0.3", 100, lab.None)
	})
	t.Run("the deletion failed", func(t *testing.T) {
		s := standing(t)
		s.ordered(100, blocked)
		apitest.Exec(t, s.k, `UPDATE guest_walls SET gone_at = now()`)
		next := s.lab.Guest(100).Config
		next["ipconfig0"] = "ip=10.0.0.5/28"
		c, err := Begin(t.Context(), s.k, s.guest(100), next)
		if err != nil || c == nil {
			t.Fatalf("it is not followed: %v", err)
		}
		s.lab.Change(100, func(g *lab.Guest) { g.Config, g.Status = next, "stopped" })
		c.End(t.Context(), false, nil)
		if a := s.get(100); a.State != held || !a.Outbound.Blocked {
			t.Errorf("it is %+v", a)
		}
		s.asks(100, "10.0.0.5", "192.0.2.53")
		if s.one(`SELECT gone_at IS NULL FROM guest_walls`) != "true" {
			t.Error("the job may forget its wall")
		}
	})
}
