package provision

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func (h *house) change(vmid int, body string) (status int, text string) {
	h.Helper()
	return h.ask("root", "PUT", fmt.Sprintf("%s/%s/a/%d/config", guestsPath, h.lab.Guest(vmid).Kind, vmid), body)
}

// A change of a card or an address first adds what the card may use then, and what
// it had goes when nobody uses it any more.
func TestFollowsTheCard(t *testing.T) {
	const web, box = 100, 101
	mac := func(h *house, vmid int) string {
		line := fmt.Sprint(h.lab.Guest(vmid).Config["net0"])
		return line[strings.Index(line, "BC:24:11:"):][:17]
	}
	before := func(h *house, vmid int, from string, want lab.Firewalls) {
		// Right before the configuration is written, what comes with it is there.
		h.ails(func(method, path string, _ url.Values) *lab.Trouble {
			if method != "GET" && strings.HasSuffix(path, fmt.Sprintf("/%d/config", vmid)) {
				h.leaves(vmid, from, want)
			}
			return nil
		})
	}
	for name, do := range map[string]func(h *house){
		"a new address while it runs": func(h *house) {
			h.lab.Restart(web)
			before(h, web, "10.0.0.7", lab.All)
			h.made(h.change(web, `{"ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`))
			h.leaves(web, "10.0.0.7", lab.All)
			h.leaves(web, "10.0.0.2", lab.All)
			h.job(func() bool { return false })
			h.leaves(web, "10.0.0.2", lab.All)
			h.lab.Change(web, func(g *lab.Guest) { g.Since = time.Now().Add(10 * time.Second) }) // a start later on
			h.job(func() bool { return !strings.Contains(fmt.Sprint(h.lab.Sets(web)), "10.0.0.2") })
			h.leaves(web, "10.0.0.2", lab.None)
			h.leaves(web, "10.0.0.7", lab.All)
		},
		"a new address while it is off": func(h *house) {
			h.made(h.change(web, `{"ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`))
			h.leaves(web, "10.0.0.7", lab.All)
			h.leaves(web, "10.0.0.2", lab.None)
		},
		"its old address goes to another guest": func(h *house) {
			h.lab.Restart(web)
			h.made(h.change(web, `{"ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`))
			h.leaves(web, "10.0.0.2", lab.All)
			h.made(h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","ipconfig0":"ip=10.0.0.2/28,gw=10.0.0.1"}`))
			h.leaves(web, "10.0.0.2", lab.None)
			if s := h.settled(105); s != "held" {
				h.Fatalf("the new guest is %s", s)
			}
			h.leaves(105, "10.0.0.2", lab.All)
		},
		"an address beside a guest that asks for a lease": func(h *house) {
			h.made(h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","ipconfig0":"ip=dhcp"}`))
			h.settled(105)
			h.leaves(105, "10.0.0.3", lab.All)
			// It loses the address before the new guest is even asked for.
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method == "POST" && path == "/nodes/a/qemu" {
					h.leaves(105, "10.0.0.3", lab.None)
				}
				return nil
			})
			h.made(h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":106,"net0":"virtio,bridge=net"}`))
			h.ails(nil)
			if ip := h.own(106); ip != "10.0.0.3" {
				h.Fatalf("the next address is %s", ip)
			}
			h.leaves(105, "10.0.0.4", lab.All)

			// When that cannot be done, nobody gets the address.
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.Contains(path, "/105/firewall/") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			})
			status, text := h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":107,"net0":"virtio,bridge=net"}`)
			if status != http.StatusServiceUnavailable || !strings.Contains(text, "another guest may still use it") || strings.Contains(text, "nodes") || h.own(107) != "" || h.lab.Guest(107) != nil || h.settledRow(107) != "none" {
				h.Errorf("an address that another guest may still use: %d %s, given out %q", status, text, h.own(107))
			}
		},
		"another network, and back": func(h *house) {
			h.lab.Restart(web)
			before(h, web, "192.0.2.7", lab.None)
			h.made(h.change(web, `{"net0":"virtio=`+mac(h, web)+`,bridge=bare,firewall=1"}`))
			h.leaves(web, "192.0.2.7", lab.All)
			before(h, web, "10.0.0.1", lab.All)
			h.made(h.change(web, `{"net0":"virtio=`+mac(h, web)+`,bridge=net,firewall=1"}`))
			h.leaves(web, "192.0.2.7", lab.None)
			h.leaves(web, "10.0.0.1", lab.None)
			h.leaves(web, h.own(web), lab.All)
		},
		"a card that comes and goes": func(h *house) {
			h.made(h.change(web, `{"net1":"virtio=BC:24:11:00:09:09,bridge=net"}`))
			line := fmt.Sprint(h.lab.Guest(web).Config["net1"])
			if !strings.Contains(line, "firewall=1") {
				h.Errorf("the new card is %s", line)
			}
			var ip string
			if err := h.DB.QueryRow(h.Context(), `SELECT ip FROM vdc_ipam_allocations WHERE vmid = 100 AND mac = 'BC:24:11:00:09:09'`).Scan(&ip); err != nil {
				h.Fatal(err)
			}
			for from, want := range map[string]lab.Firewalls{ip: lab.All, "10.0.0.2": lab.None, "10.0.0.1": lab.None} {
				if got := h.lab.Leaves(lab.Packet{VMID: web, Card: "net1", From: from, To: "10.0.0.1", Proto: "tcp", Port: 443}); got != want {
					h.Errorf("the new card sends from %s through %s, want %s", from, got, want)
				}
			}
			h.made(h.change(web, `{"delete":"net1"}`))
			if sets := fmt.Sprint(h.lab.Sets(web)); strings.Contains(sets, "net1") {
				h.Errorf("the lists are %s", sets)
			}
		},
		"a change that is refused": func(h *house) {
			was := fmt.Sprint(h.lab.Sets(web))
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.HasSuffix(path, "/100/config") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			})
			if status, _ := h.change(web, `{"ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`); status == http.StatusOK {
				h.Error("a refused change was done")
			}
			if now := fmt.Sprint(h.lab.Sets(web)); now != was || h.own(web) != "10.0.0.2" {
				h.Errorf("the lists are %s, and were %s. Its address is %s", now, was, h.own(web))
			}
		},
		"a wall that cannot follow": func(h *house) {
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method == "POST" && strings.Contains(path, "/firewall/ipset") {
					return &lab.Trouble{Status: 500, Message: "got no lock"}
				}
				return nil
			})
			if status, text := h.change(web, `{"ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`); status == http.StatusOK || h.own(web) != "10.0.0.2" || !strings.Contains(fmt.Sprint(h.lab.Guest(web).Config["ipconfig0"]), "10.0.0.2/") {
				h.Errorf("%d %s, and its address is %s", status, text, h.own(web))
			}
		},
		"an answer that is lost": func(h *house) {
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.HasSuffix(path, "/100/config") {
					return &lab.Trouble{Lost: true}
				}
				return nil
			})
			h.change(web, `{"ipconfig0":"ip=10.0.0.7/28,gw=10.0.0.1"}`)
			h.ails(nil)
			h.leaves(web, "10.0.0.2", lab.All)
			h.leaves(web, "10.0.0.7", lab.All)
			h.job(func() bool { return !strings.Contains(fmt.Sprint(h.lab.Sets(web)), "10.0.0.2") })
			h.leaves(web, "10.0.0.2", lab.None)
			h.leaves(web, "10.0.0.7", lab.All)
		},
		"a container with another address": func(h *house) {
			line := func(ip string) string {
				return `{"net0":"name=eth0,bridge=net,hwaddr=` + mac(h, box) + `,ip=` + ip + `/28,firewall=1"}`
			}
			for ip, why := range map[string]string{"10.0.0.1": "gateway", "10.0.0.2": "Another guest"} {
				if status, text := h.change(box, line(ip)); status != http.StatusConflict || !strings.Contains(text, why) {
					h.Errorf("a container with %s: %d %s", ip, status, text)
				}
			}
			h.made(h.change(box, line("10.0.0.12")))
			h.leaves(box, "10.0.0.12", lab.All)
			h.leaves(box, "10.0.0.9", lab.None)
			if status, text := h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","ipconfig0":"ip=10.0.0.12/28"}`); status != http.StatusConflict {
				h.Errorf("a machine with the address of the container: %d %s", status, text)
			}
			h.made(h.ask("ann", "POST", guestsPath+"/qemu/a", `{"vmid":105,"net0":"virtio,bridge=net","ipconfig0":"ip=10.0.0.9/28"}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			h.T = t
			do(h)
			h.ails(nil)
			h.leaves(web, "10.0.0.1", lab.None)
			for name := range h.lab.Sets(web) {
				if strings.HasPrefix(name, "pcw-") {
					t.Errorf("a list is left: %s", name)
				}
			}
		})
	}
}

// A guest that gets its first card on a network with walls after it was made is held
// like a new one. Otherwise a tenant would only have to make it in two steps.
func TestCardComesLater(t *testing.T) {
	const (
		machine = `/qemu/a`
		box     = `/lxc/a`
		image   = `"ostemplate":"vault:vztmpl/x.tar.zst"`
	)
	sleeps := map[string]any{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16"}
	asleep := func(h *house) { h.lab.Wall(105, map[string]any{}, sleeps) }
	listed := func(h *house) {
		asleep(h)
		h.made(h.change(105, `{"net0":"virtio,bridge=net"}`))
		if state := h.settledRow(105); state != "listed" {
			h.Fatalf("it is %s", state)
		}
		h.made(h.change(105, `{"delete":"net0"}`))
	}
	for name, tt := range map[string]struct {
		kind, make string
		before     func(*house)
		user       string // ann when empty
		change     string
		trouble    *lab.Trouble
		status     int    // 200 when 0
		state      string // held when empty
		job        bool   // it has to look before that is so
		uses       string // an address when it does not get its own one
	}{
		"a machine without a card":          {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio,bridge=net"}`},
		"a card with its own address":       {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio=BC:24:11:00:05:05,bridge=net"}`},
		"the provider does it":              {kind: machine, make: `{"vmid":105}`, user: "root", change: `{"net0":"virtio,bridge=net"}`},
		"a machine that runs":               {kind: machine, make: `{"vmid":105,"start":1}`, change: `{"net0":"virtio,bridge=net"}`},
		"a machine on another network":      {kind: machine, make: `{"vmid":105,"net0":"virtio,bridge=bare"}`, change: `{"net0":"virtio,bridge=net"}`},
		"a second card":                     {kind: machine, make: `{"vmid":105,"net1":"virtio,bridge=bare"}`, change: `{"net0":"virtio,bridge=net"}`},
		"a machine that asks for a lease":   {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio,bridge=net","ipconfig0":"ip=dhcp"}`, uses: "10.0.0.13"},
		"a container without a card":        {kind: box, make: `{"vmid":105,` + image + `}`, change: `{"net0":"name=eth0,bridge=net,ip=10.0.0.12/28"}`, uses: "10.0.0.12"},
		"a container on another network":    {kind: box, make: `{"vmid":105,` + image + `,"net0":"name=eth0,bridge=bare,ip=10.0.0.12/28"}`, change: `{"net0":"name=eth0,bridge=net,ip=10.0.0.12/28"}`, uses: "10.0.0.12"},
		"a container that asks for a lease": {kind: box, make: `{"vmid":105,` + image + `}`, change: `{"net0":"name=eth0,bridge=net,ip=dhcp"}`, uses: "10.0.0.13"},
		"a rule sleeps":                     {kind: machine, make: `{"vmid":105}`, before: asleep, change: `{"net0":"virtio,bridge=net"}`, state: "listed"},
		"it was listed once": {kind: machine, make: `{"vmid":105}`, before: func(h *house) {
			listed(h)
			h.lab.Wall(105, map[string]any{})
		}, change: `{"net0":"virtio,bridge=net"}`},
		"it was listed, and the change is refused": {kind: machine, make: `{"vmid":105}`, before: listed, change: `{"net0":"virtio,bridge=net"}`, trouble: &lab.Trouble{Status: 500, Message: "no"}, status: 500, state: "listed"},
		"the change is refused":                    {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio,bridge=net"}`, trouble: &lab.Trouble{Status: 500, Message: "no"}, status: 500, state: "none"},
		"the answer is lost":                       {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio,bridge=net"}`, trouble: &lab.Trouble{Lost: true}, status: 500, job: true},
		"nobody knows, and it was not done":        {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio,bridge=net"}`, trouble: &lab.Trouble{Away: true}, status: 500, state: "waiting"},
		"walls are off": {kind: machine, make: `{"vmid":105}`, before: func(h *house) {
			apitest.Exec(h.T, h.Kit, `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v', false)`)
		}, change: `{"net0":"virtio,bridge=net"}`, state: "none"},
		"another network without walls": {kind: machine, make: `{"vmid":105}`, change: `{"net0":"virtio,bridge=bare"}`, state: "none"},
		"it had a card there before": {kind: machine, make: `{"vmid":105}`, before: func(h *house) {
			h.lab.Change(105, func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:05:05,bridge=net,firewall=1" })
		}, change: `{"net1":"virtio,bridge=net"}`, state: "none"},
		"its outbound traffic is blocked": {kind: machine, make: `{"vmid":105,"net0":"virtio,bridge=bare"}`, before: func(h *house) {
			h.wall(105, `{"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`)
		}, change: `{"net0":"virtio=BC:24:11:00:05:05,bridge=net"}`},
		"it is blocked, and the change is refused": {kind: machine, make: `{"vmid":105,"net0":"virtio,bridge=bare"}`, before: func(h *house) {
			h.wall(105, `{"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`)
		}, change: `{"net0":"virtio,bridge=net"}`, trouble: &lab.Trouble{Status: 500, Message: "no"}, status: 500, state: "held, open"},
		"it is blocked, and the answer is lost": {kind: machine, make: `{"vmid":105,"net0":"virtio,bridge=bare"}`, before: func(h *house) {
			h.wall(105, `{"outbound":{"blocked":true,"dns":["192.0.2.53"]}}`)
		}, change: `{"net0":"virtio,bridge=net"}`, trouble: &lab.Trouble{Lost: true}, status: 500, job: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			h.made(h.ask("ann", "POST", guestsPath+tt.kind, tt.make))
			h.settled(105)
			if tt.before != nil {
				tt.before(h)
			}
			state := func() string {
				var text string
				if err := h.DB.QueryRow(t.Context(), `SELECT coalesce((SELECT concat_ws(', ', state, CASE WHEN state = 'held' AND NOT spoofing THEN 'open' END) FROM guest_walls WHERE vmid = 105), 'none')`).Scan(&text); err != nil {
					t.Fatal(err)
				}
				return text
			}
			was := fmt.Sprint(h.lab.Sets(105), h.lab.WallOptions(105), h.lab.Rules(105))
			h.ails(func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" && strings.HasSuffix(path, "/105/config") {
					if state := state(); tt.state == "" && !strings.HasPrefix(state, "waiting") {
						t.Errorf("before the change is asked for, its wall is %s", state)
					}
					if tt.trouble != nil {
						return tt.trouble
					}
				}
				return nil
			})
			user := tt.user
			if user == "" {
				user = "ann"
			}
			status, text := h.ask(user, "PUT", guestsPath+tt.kind+"/105/config", tt.change)
			h.ails(nil)
			if status != max(tt.status, 200) {
				t.Fatalf("%d %s", status, text)
			}
			want := map[bool]string{true: "held", false: tt.state}[tt.state == ""]
			if tt.job {
				if state := state(); state != "waiting" {
					t.Errorf("before the job looks its wall is %s", state)
				}
				h.job(func() bool { return state() == want })
			}
			looks := 0
			h.job(func() bool { looks++; return looks > 20 }) // and that changes nothing
			if state := state(); state != want {
				t.Fatalf("its wall is %s, want %s", state, want)
			}
			if tt.state != "" {
				if now := fmt.Sprint(h.lab.Sets(105), h.lab.WallOptions(105), h.lab.Rules(105)); now != was {
					t.Errorf("its firewall is %s, and was %s", now, was)
				}
				if want == "waiting" { // Proxmox could still do it, but not for ever
					apitest.Exec(t, h.Kit, `UPDATE guest_walls SET created_at = created_at - interval '1 hour' WHERE vmid = 105`)
					h.job(func() bool { return state() == "none" })
					if state := state(); state != "none" {
						t.Errorf("a card that never came leaves %s", state)
					}
				}
				return
			}
			uses := cmp.Or(tt.uses, h.own(105), "10.0.0.13") // one that nobody has
			if given := strings.Contains(tt.change, "BC:24:11"); given != (h.own(105) != "") {
				t.Errorf("its address is %q", h.own(105))
			}
			blocked := strings.Contains(name, "blocked")
			for _, ip := range []string{uses, "10.0.0.1", "10.0.0.2", "10.0.0.9"} {
				want := map[bool]lab.Firewalls{true: lab.All, false: lab.None}[ip == uses]
				if got := h.lab.Leaves(lab.Packet{VMID: 105, From: ip, To: "10.0.0.1", Proto: "arp"}); got != want {
					t.Errorf("it sends from %s through %s, want %s", ip, got, want)
				}
				if got := h.lab.Leaves(lab.Packet{VMID: 105, From: ip, To: "192.0.2.1", Proto: "tcp", Port: 443}); blocked && got != lab.None || !blocked && got != want {
					t.Errorf("it opens a connection from %s through %s", ip, got)
				}
			}
		})
	}
}

// Nobody gets rid of a wall with a change of the guest.
func TestCannotShedWall(t *testing.T) {
	h := newHouse(t)
	for _, body := range []string{`{"delete":"smbios1"}`, `{"revert":"smbios1"}`, `{"delete":"nameserver, smbios1"}`} {
		for _, user := range []string{"root", "ann"} {
			h.lab.Changes()
			if status, text := h.ask(user, "PUT", guestsPath+"/qemu/a/100/config", body); status != http.StatusConflict || len(h.lab.Changes()) != 0 {
				t.Errorf("%s with %s: %d %s", user, body, status, text)
			}
		}
	}
	h.made(h.ask("root", "POST", guestsPath+"/qemu/a", `{"vmid":105}`)) // without a wall
	h.made(h.ask("root", "PUT", guestsPath+"/qemu/a/105/config", `{"delete":"smbios1"}`))

	line := func(vmid int) string { return fmt.Sprint(h.lab.Guest(vmid).Config["net0"]) }
	h.made(h.change(100, `{"net0":"`+strings.Replace(line(100), "firewall=1", "firewall=0", 1)+`"}`))
	if !strings.Contains(line(100), "firewall=1") {
		t.Errorf("a change took the firewall from the card: %s", line(100))
	}

	// A container is known by its cards. With another one it is still the same.
	for _, body := range []string{`{"net0":"name=eth0,bridge=net,ip=10.0.0.9/28"}`, `{"net0":"name=eth0,bridge=net,hwaddr=BC:24:11:00:0A:0A,ip=10.0.0.9/28"}`} {
		h.made(h.change(101, body))
		h.job(func() bool { return false })
		var identity string
		if err := h.DB.QueryRow(t.Context(), `SELECT identity FROM guest_walls WHERE vmid = 101`).Scan(&identity); err != nil || !strings.Contains(strings.ToLower(line(101)), "hwaddr="+identity) {
			t.Fatalf("the container is known by %q (%v), and its card is %s", identity, err, line(101))
		}
		h.leaves(101, "10.0.0.9", lab.All)
		h.leaves(101, "10.0.0.2", lab.None)
	}
	h.made(h.change(101, `{"delete":"net0"}`))
	h.made(h.change(101, `{"net0":"name=eth0,bridge=net,ip=10.0.0.12/28"}`))
	h.job(func() bool { return false })
	h.leaves(101, "10.0.0.12", lab.All)
	h.leaves(101, "10.0.0.2", lab.None)
	if s := h.settledRow(101); s != "held" {
		t.Errorf("after its card was taken out and another put in the container is %s", s)
	}
}
