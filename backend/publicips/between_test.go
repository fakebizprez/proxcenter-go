package publicips

import (
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const back = "/guests/c1:qemu:pve1:100/snapshots/old"

// remembered is a stage where web (100) has the address, is off, and has a snapshot from
// this time.
func remembered(t *testing.T) (s *stage, id string) {
	s = newStage(t)
	guests.Register(s.Kit)
	firewall.Register(s.Kit)
	s.guests()
	s.exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1'), ('n2', 'v1', 'pve2')`, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('vn', 'v1', 'front', 'Front', 1)`)
	s.lab.Change(100, func(g *lab.Guest) {
		g.Status, g.Config["net0"] = "stopped", "virtio="+webMAC+",bridge=front,firewall=1"
	})
	id = s.take(s.pool(nil), "203.0.113.10")
	s.on(id, 100, "public")
	s.lab.Change(100, func(g *lab.Guest) {
		g.Snapshots = append(g.Snapshots, lab.Snapshot{Name: "old", Config: maps.Clone(g.Config)})
	})
	return s, id
}

// before does something right before a change reaches Proxmox, once.
func (s *stage) before(is func(method, path string, form url.Values) bool, do func() *lab.Trouble) {
	s.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
		if method == "GET" || !is(method, path, form) {
			return nil
		}
		s.lab.Trouble = nil
		return do()
	}
}

func rollsBack(_, path string, _ url.Values) bool { return strings.HasSuffix(path, "/rollback") }

func (s *stage) idle() {
	s.Helper()
	for end := time.Now().Add(20 * time.Second); one[int](s, `SELECT count(*) FROM public_ip_cards WHERE holder <> ''`) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			s.Fatal("somebody still works on the address")
		}
	}
}

// tries has ann take the address off. When that begins, it waits until it is done.
func (s *stage) tries(id string) string {
	r := s.ask("ann", "POST", mine+"/"+id+"/detach", nil)
	if r.Code == 202 {
		s.until(id, "held")
	}
	return r.text("code")
}

// From the check of a rollback until its task has ended, nobody takes the address off.
// Otherwise the card would come back with an address that another guest gets.
func TestRollbackKeepsAddress(t *testing.T) {
	for _, user := range []string{"ann", "root"} {
		t.Run(user, func(t *testing.T) {
			s, id := remembered(t)
			var said string
			until := make(chan struct{})
			s.before(rollsBack, func() *lab.Trouble { said = s.tries(id); return &lab.Trouble{Until: until} })
			s.want(200, user, "POST", back, nil)
			if said != "PUBLIC_IP_BUSY" || s.tries(id) != "PUBLIC_IP_BUSY" {
				t.Errorf("it was taken off in between: %q", said)
			}
			close(until)
			s.idle()
			if a := s.until(id, "attached"); fmt.Sprint(a["problems"]) != "[]" || s.config(100)["net1"] == nil {
				t.Errorf("the guest has %v, and the address says %v", s.config(100), a["problems"])
			}
			s.off(id)
		})
	}

	// A lost answer says nothing about the task, so the address stays as long.
	s, id := remembered(t)
	s.before(rollsBack, func() *lab.Trouble { return &lab.Trouble{Lost: true} })
	if r := s.ask("ann", "POST", back, nil); r.Code < 500 {
		t.Errorf("without an answer: %d %s", r.Code, r.Body)
	}
	if said := s.tries(id); said != "PUBLIC_IP_BUSY" {
		t.Errorf("after a lost answer it was taken off: %q", said)
	}
	s.idle()
	s.until(id, "attached")

	// One that was surely not done holds nothing.
	s.before(rollsBack, func() *lab.Trouble { return &lab.Trouble{Status: 500, Message: "no"} })
	s.ask("ann", "POST", back, nil)
	s.off(id)
	s.on(id, 100, "public")

	// Nor does it begin while the address is on its way.
	for name, set := range map[string]string{"being put on": `state = 'attaching'`, "being taken off": `state = 'detaching'`, "worked on": `holder = 'x', beat = now() AT TIME ZONE 'UTC'`} {
		s.exec(`UPDATE public_ip_cards SET ` + set)
		s.lab.Changes()
		if r := s.want(409, "root", "POST", back, nil); r.text("code") != "PUBLIC_ADDRESS" || len(s.lab.Changes()) != 0 {
			t.Errorf("while it is %s: %s", name, r.Body)
		}
		s.exec(`UPDATE public_ip_cards SET state = 'attached', holder = '', beat = NULL`)
	}
}

// Whatever was checked before, the guest is read again when the task has ended. A public
// card that is not its own goes, with its address.
func TestRollbackIsLookedAt(t *testing.T) {
	s, _ := remembered(t)
	s.before(rollsBack, func() *lab.Trouble {
		s.exec(`DELETE FROM public_ip_cards`, `UPDATE public_ips SET mac = 'BC:24:11:00:09:09'`)
		return nil
	})
	s.want(200, "ann", "POST", back, nil)
	for end := time.Now().Add(10 * time.Second); s.config(100)["net1"] != nil || s.config(100)["ipconfig1"] != nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the guest still has %v", s.config(100))
		}
	}

	// When it cannot be taken out, the card can at least send nothing, and people hear it.
	s, id := remembered(t)
	s.before(rollsBack, func() *lab.Trouble {
		s.exec(`UPDATE public_ip_cards SET holder = '', beat = NULL`) // the claim is lost
		if said := s.tries(id); said != "" {
			t.Errorf("it cannot be taken off: %s", said)
		}
		s.lab.Trouble = func(_, path string, form url.Values) *lab.Trouble {
			if strings.Contains(form.Get("delete"), "net1") {
				return &lab.Trouble{Status: 500, Message: "no"}
			}
			return nil
		}
		return nil
	})
	s.want(200, "ann", "POST", back, nil)
	for end := time.Now().Add(10 * time.Second); len(s.alerts()) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody hears of the card")
		}
	}
	arp := lab.Packet{VMID: 100, Card: "net1", From: "203.0.113.10", To: "203.0.113.1", Proto: "arp"}
	for end := time.Now().Add(10 * time.Second); s.lab.Leaves(arp) != lab.None; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("it sends through %s, and its firewall is %s", s.lab.Leaves(arp), s.wall(100))
		}
	}
	// Nothing of that is left once somebody has taken the card out.
	s.lab.Trouble = nil
	s.pass()
	if got := s.lab.Leaves(arp); got != lab.None {
		t.Errorf("after a round of the job it sends through %s", got)
	}
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "net1"); delete(g.Config, "ipconfig1") })
	s.pass()
	if n := one[int](s, `SELECT count(*) FROM guest_wall_addresses`); n != 0 || len(s.alerts()) != 0 {
		t.Errorf("%d rows are left, and people hear %q", n, s.alerts())
	}
}

// Switching the firewall of all cards writes their lines again. One that has gone since
// they were read does not come back.
func TestCardsSwitchedWhileTakenOff(t *testing.T) {
	s, id := remembered(t)
	s.on(func() string { s.off(id); return id }(), 101, "public")
	s.before(func(method, path string, form url.Values) bool {
		return strings.HasSuffix(path, "/101/config") && form.Get("net0") != "" && form.Get("net1") != ""
	}, func() *lab.Trouble {
		if said := s.tries(id); said != "" {
			t.Errorf("it cannot be taken off: %s", said)
		}
		return nil
	})
	s.want(200, "root", "PUT", "/firewall/vms/c1/pve2/lxc/101/nic-firewall", object{"enable": true})
	if got := s.config(101); got["net1"] != nil || s.lab.Trouble != nil || !strings.Contains(got["net0"].(string), "firewall=1") {
		t.Errorf("the container has %v", got)
	}
}
