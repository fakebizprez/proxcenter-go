package provision

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func (h *house) wall(vmid int, body string) string {
	h.Helper()
	status, text := h.ask("root", "PUT", fmt.Sprintf("%s/%s/a/%d/walls", guestsPath, h.lab.Guest(vmid).Kind, vmid), body)
	if status != http.StatusOK {
		h.Fatalf("%s: %d %s", body, status, text)
	}
	return text
}

func (h *house) goes(vmid int, card, to string, port int, want lab.Firewalls) {
	h.Helper()
	p := lab.Packet{VMID: vmid, Card: card, From: "192.0.2.7", To: to, Proto: "tcp", Port: port}
	if card == "net0" {
		if p.From = h.own(vmid); p.From == "" {
			p.From = "10.0.0.13" // it may use all that is free
		}
	}
	if got := h.lab.Leaves(p); got != want {
		h.Errorf("%s of guest %d goes from %s to %s port %d through %s, want %s", card, vmid, p.From, to, port, got, want)
	}
}

// A guest that may open no connection has copies that may not either, however they
// are made and whether walls are on for their network or not.
func TestBlockedStaysBlocked(t *testing.T) {
	const order = `{"outbound":{"blocked":true,"dns":["192.0.2.53"],"allowed":[{"to":"10.9.0.0/16","proto":"tcp","ports":"443","note":"updates: weekly"},{"to":"0.0.0.0/0","proto":"icmp"}]}}`
	copied := func(h *house) {
		h.made(h.ask("ann", "POST", guestsPath+"/qemu/a/100/clone", `{"newid":105,"name":"copy"}`))
	}
	restored := func(h *house) {
		h.made(h.ask("ann", "POST", "/api/v1/connections/c/nodes/a/restore", fmt.Sprintf(`{"vmid":105,"type":"qemu","archive":"%s","storage":"disks","unique":true}`, h.backups[100])))
	}
	for name, make := range map[string]func(*house){"copied": copied, "restored": restored, "restored, and nobody knows the old one": func(h *house) {
		h.lab.Drop(100)
		apitest.Exec(h.T, h.Kit, `DELETE FROM guest_walls WHERE vmid = 100`, `DELETE FROM vdc_ipam_allocations WHERE vmid = 100`)
		restored(h)
	}} {
		for what, held := range map[string]bool{"held as well": true, "only blocked": false} {
			t.Run(name+", "+what, func(t *testing.T) {
				h := newHouse(t)
				apitest.Exec(t, h.Kit, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v', false)`)
				if !held {
					h.wall(100, `{"spoofing":{"on":false}}`)
				}
				h.wall(100, order)
				h.backups[100] = h.lab.BackUp(100, "vault")
				make(h)
				if s := h.settled(105); s != "held" {
					t.Fatalf("the copy is %s", s)
				}
				h.goes(105, "net0", "192.0.2.53", 53, lab.All)
				h.goes(105, "net0", "10.9.1.1", 443, lab.All)
				h.goes(105, "net0", "10.9.1.1", 80, lab.None)
				h.goes(105, "net0", "192.0.2.1", 443, lab.None)
				if held {
					h.leaves(105, "10.0.0.1", lab.None)
				}
				var stored string
				if err := h.DB.QueryRow(t.Context(), `SELECT concat_ws(' ', spoofing, blocked, dns, allowed->0->>'to', allowed->0->>'note', allowed->1->>'to', allowed->1->>'proto') FROM guest_walls WHERE vmid = 105`).Scan(&stored); err != nil {
					t.Fatal(err)
				}
				if want := fmt.Sprintf("%.1s t {192.0.2.53} 10.9.0.0/16 updates: weekly 0.0.0.0/0 icmp", fmt.Sprint(held)); stored != want {
					t.Errorf("stored is %q, want %q", stored, want)
				}

				// Nothing of the wall is left over when it goes, and nobody is cut off.
				h.wall(105, `{"outbound":{"blocked":false}}`)
				h.goes(105, "net0", "192.0.2.1", 443, lab.All)
				h.wall(105, `{"spoofing":{"on":false}}`)
				h.goes(105, "net0", "192.0.2.1", 443, lab.All)
				h.leaves(105, "10.0.0.12", lab.All)
				if sets, rules := h.lab.Sets(105), h.lab.Rules(105); len(sets) != 0 || len(rules) != 0 {
					t.Errorf("%q and %q are left", sets, rules)
				}
			})
		}
	}
}

// A blocked guest reaches a new name server as soon as it has one, and a new card is
// blocked too.
func TestBlockedFollowsTheGuest(t *testing.T) {
	h := newHouse(t)
	h.lab.NameServers("192.0.2.53")
	h.wall(100, `{"spoofing":{"on":false}}`)
	h.wall(100, `{"outbound":{"blocked":true}}`)
	h.lab.Restart(100)
	h.ails(func(method, path string, _ url.Values) *lab.Trouble {
		if method != "GET" && strings.HasSuffix(path, "/100/config") {
			h.goes(100, "net0", "9.9.9.9", 53, lab.All)
		}
		return nil
	})
	h.made(h.change(100, `{"nameserver":"9.9.9.9"}`))
	h.ails(nil)
	h.goes(100, "net0", "9.9.9.9", 53, lab.All)
	h.goes(100, "net0", "192.0.2.53", 53, lab.All) // it still runs with that one
	h.made(h.change(100, `{"net1":"virtio=BC:24:11:00:09:09,bridge=bare"}`))
	h.goes(100, "net1", "192.0.2.1", 443, lab.None)
	h.goes(100, "net1", "9.9.9.9", 53, lab.All)
	line := fmt.Sprint(h.lab.Guest(100).Config["net1"])
	h.made(h.change(100, `{"net1":"`+strings.Replace(line, "firewall=1", "firewall=0", 1)+`"}`))
	h.goes(100, "net1", "192.0.2.1", 443, lab.None)
}
