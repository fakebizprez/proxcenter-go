package marked

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestAskNumber(t *testing.T) {
	k, c, _, m := started(t)
	c.Put(100, lab.Guest{Kind: "qemu", Config: config("")})
	c.Put(101, lab.Guest{Kind: "qemu", Config: config("")})
	c.Drop(101)
	ask := func(what string, n int, want Number, fails bool) {
		t.Helper()
		if got, err := Ask(t.Context(), k.Proxmox, m.Conn, n); got != want || (err != nil) != fails {
			t.Errorf("%s: %q %v, want %q", what, got, err, want)
		}
	}
	ask("a guest has it", 100, Taken, false)
	ask("nobody has it", 101, Vacant, false)
	c.GivesNumbers(lab.NextID{Enforce: true, Unique: true, Lower: 100, Upper: 200})
	ask("a guest has it, with the option", 100, Taken, false)
	ask("a guest had it", 101, Retired, false)
	ask("above the range", 200, Outside, false)
	c.GivesNumbers(lab.NextID{Enforce: true, Lower: 150})
	ask("below the range", 101, Outside, false)
	for what, trouble := range map[string]lab.Trouble{"Proxmox VE 8": {Status: 400, Message: "VM 100 already exists"}, "words nobody knows": {Status: 400, Message: "vmid 100 is outside the allowed range"}, "no right": {Status: 403, Message: "Permission check failed"}, "an error": {Status: 500, Message: "guest ID 100 was used before"}} {
		c.Trouble = func(string, string, url.Values) *lab.Trouble { return &trouble }
		if what == "Proxmox VE 8" {
			ask(what, 100, Taken, false)
		} else {
			ask(what, 100, "", true)
		}
	}
}

// Numbers that a cluster gives to nobody any more do not use up the tries, and a range is
// kept to.
func TestFree(t *testing.T) {
	k, c, _, m := started(t)
	free := func(what string, first, want int, why string) {
		t.Helper()
		n, err := Free(t.Context(), k.Proxmox, m.Conn, first)
		if n != want || (err == nil) != (why == "") || err != nil && !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %d %v, want %d %s", what, n, err, want, why)
		}
	}
	for n := range 150 {
		c.Put(9000+n, lab.Guest{Kind: "qemu", Config: config("")})
		c.Drop(9000 + n)
	}
	free("without the option", 9000, 9000, "")
	c.GivesNumbers(lab.NextID{Unique: true, Enforce: true})
	free("150 were used", 9000, 9150, "")
	c.GivesNumbers(lab.NextID{Enforce: true, Lower: 50000})
	free("the range begins later", 9000, 50000, "")
	c.Put(50000, lab.Guest{Kind: "qemu", Hidden: true, Config: config("")})
	free("the first one is taken", 9000, 50001, "")
	c.GivesNumbers(lab.NextID{Enforce: true, Upper: 5000})
	free("the range ends before", 9000, 0, "next-id")

	// Somebody else had the number for a moment.
	c.GivesNumbers(lab.NextID{Enforce: true, Unique: true})
	m.Number = 0
	asked := []int{}
	_, made, err := m.Make(t.Context(), k.Proxmox, 9150, "qmcreate", 0, func(n int) error { asked = append(asked, n); return nil }, func() (string, error) {
		if len(asked) == 1 {
			c.Put(9150, lab.Guest{Kind: "qemu", Config: config("")})
			c.Drop(9150)
		}
		return send(t.Context(), k.Proxmox, m.Conn, "POST", "/nodes/pve1/qemu", proxmox.Form{{"vmid", strconv.Itoa(m.Number)}})
	})
	if err != nil || !made || m.Number != 9151 {
		t.Errorf("made %t as %d after %v: %v", made, m.Number, asked, err)
	}
}
