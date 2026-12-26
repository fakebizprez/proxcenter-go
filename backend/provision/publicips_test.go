package provision

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	publicips.Settling, publicips.Taking = time.Millisecond, time.Millisecond
	guests.Settling, guests.Unlocking = 300*time.Millisecond, time.Millisecond
	os.Exit(m.Run())
}

// public gives a guest of the house a public address, as its tenant does. It has the port
// 443 open.
func (h *house) public(vmid int, way string) (id string) {
	h.Helper()
	publicips.Register(h.Kit)
	h.lab.Wire("a", map[string]any{"iface": "vmbr1", "type": "bridge", "bridge_ports": "eno2"})
	h.lab.Settle()
	h.lab.Change(100, func(g *lab.Guest) {
		if vmid == 100 {
			g.Config["ide2"] = "disks:vm-100-cloudinit,media=cdrom"
		}
	})
	pool := h.data(h.ask("root", "POST", "/api/v1/admin/public-ip-pools", `{"name":"Main","connectionId":"c","network":"vmbr1","vlan":200,"cidr":"203.0.113.0/24","gateway":"203.0.113.1","first":"203.0.113.10","last":"203.0.113.20"}`))
	h.data(h.ask("root", "PUT", "/api/v1/admin/public-ip-pools/"+text(pool["id"])+"/grants/v", `{"most":4}`))
	const mine = "/api/v1/vdcs/v/public-ips"
	id = text(h.data(h.ask("ann", "POST", mine, `{"pool":"`+text(pool["id"])+`","address":"`+heldtest.Address+`"}`))["id"])
	h.data(h.ask("ann", "PUT", mine+"/"+id, `{"open":[{"proto":"tcp","ports":"443"}]}`))
	h.attach(id, vmid, way)
	return id
}

func (h *house) attach(id string, vmid int, way string) {
	h.Helper()
	path := "/api/v1/vdcs/v/public-ips/" + id
	order := func(seen string) string {
		return fmt.Sprintf(`{"type":"%s","vmid":%d,"way":"%s","seen":"%s"}`, h.lab.Guest(vmid).Kind, vmid, way, seen)
	}
	_, first := h.ask("ann", "POST", path+"/attach", order(""))
	_, seen, _ := strings.Cut(first, `"seen":"`)
	h.data(h.ask("ann", "POST", path+"/attach", order(seen[:64])))
	h.address(id, "attached")
}

func (h *house) data(status int, text string) object {
	h.Helper()
	var a struct{ Data object }
	if err := json.Unmarshal([]byte(text), &a); err != nil || status >= 300 {
		h.Fatalf("%d %s", status, text)
	}
	return a.Data
}

// address waits until nobody works on the address any more and it has a state.
func (h *house) address(id, state string) object {
	h.Helper()
	for range 1000 {
		var idle bool
		if err := h.DB.QueryRow(h.Context(), `SELECT NOT EXISTS (SELECT FROM public_ip_cards WHERE holder <> '')`).Scan(&idle); err != nil {
			h.Fatal(err)
		}
		if a := h.data(h.ask("ann", "GET", "/api/v1/vdcs/v/public-ips/"+id, "")); idle && a["state"] == state {
			return a
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.Fatalf("the address does not get %s", state)
	return nil
}

// ways are the gateways that a configuration names, with the card of each.
func ways(config object) (out []string) {
	for _, key := range sorted(config) {
		if _, gw, is := strings.Cut(text(config[key]), "gw="); is && (strings.HasPrefix(key, "net") || strings.HasPrefix(key, "ipconfig")) {
			gw, _, _ = strings.Cut(gw, ",")
			out = append(out, strings.NewReplacer("ipconfig", "", "net", "").Replace(key)+" "+gw)
		}
	}
	return out
}

func kindOf(vmid int) string { return map[bool]string{true: "lxc", false: "qemu"}[vmid == 101] }

// The public card, its address and what the guest is known by stay, whoever changes the
// configuration, and no change brings a second way out.
func TestConfigKeepsPublicCard(t *testing.T) {
	const more = `virtio,bridge=net`
	for _, way := range []string{"public", "own"} {
		for name, tt := range map[string]struct {
			vmid    int
			body    string
			refused bool
			only    string // the way out of the guest for which this holds, "" for both
		}{
			"another line for the card":               {100, `{"net1":"virtio,bridge=net"}`, true, ""},
			"its cable out":                           {100, `{"net1":"` + heldtest.Card + `,link_down=1"}`, true, ""},
			"the card goes":                           {100, `{"delete":"net1"}`, true, ""},
			"the card goes back":                      {100, `{"revert":"net1"}`, true, ""},
			"another address":                         {100, `{"ipconfig1":"ip=203.0.113.11/24,gw=203.0.113.1"}`, true, ""},
			"no address":                              {100, `{"delete":"cores,ipconfig1"}`, true, ""},
			"the address goes back":                   {100, `{"revert":"ipconfig1"}`, true, ""},
			"the identifier goes":                     {100, `{"delete":"smbios1"}`, true, ""},
			"the identifier goes back":                {100, `{"revert":"smbios1"}`, true, ""},
			"a gateway for the private card":          {100, `{"ipconfig0":"ip=10.0.0.2/28,gw=10.0.0.1"}`, true, "public"},
			"the gateway it has":                      {100, `{"ipconfig0":"ip=10.0.0.2/28,gw=10.0.0.1"}`, false, "own"},
			"a third card with a gateway":             {100, `{"net2":"virtio,bridge=bare","ipconfig2":"ip=10.9.0.2/24,gw=10.9.0.1"}`, true, ""},
			"a gateway for a card that comes later":   {100, `{"ipconfig4":"ip=10.9.0.2/24,gw=10.9.0.1"}`, true, ""},
			"a card where addresses are managed":      {100, `{"net2":"` + more + `"}`, false, "public"},
			"a third card":                            {100, `{"net2":"virtio,bridge=bare","ipconfig2":"ip=10.9.0.2/24"}`, false, ""},
			"another model for the private card":      {100, `{"net0":"e1000,bridge=net"}`, false, "public"},
			"another address for the private card":    {100, `{"ipconfig0":"ip=10.0.0.7/28"}`, false, "public"},
			"something else":                          {100, `{"cores":2,"name":"shop"}`, false, ""},
			"a container: another line for the card":  {101, `{"net1":"name=eth1,bridge=net,ip=10.0.0.12/28"}`, true, ""},
			"a container: the card goes":              {101, `{"delete":"net1"}`, true, ""},
			"a container: a gateway for the old card": {101, `{"net0":"name=eth0,bridge=net,ip=10.0.0.9/28,gw=10.0.0.1"}`, true, "public"},
			"a container: another private card":       {101, `{"net0":"name=eth0,bridge=net,hwaddr=BC:24:11:00:0A:0A,ip=10.0.0.9/28"}`, false, "public"},
			"a container: a third card":               {101, `{"net2":"name=eth2,bridge=bare,ip=10.9.0.2/24"}`, false, ""},
			"a container: a third one with a gateway": {101, `{"net2":"name=eth2,bridge=bare,ip=10.9.0.2/24,gw=10.9.0.1"}`, true, ""},
		} {
			if tt.only != "" && tt.only != way {
				continue
			}
			t.Run(way+": "+name, func(t *testing.T) {
				t.Parallel()
				h := newHouse(t)
				id := h.public(tt.vmid, way)
				was := h.lab.Guest(tt.vmid).Config
				rules := fmt.Sprint(h.lab.Rules(tt.vmid), h.lab.Sets(tt.vmid)["ipfilter-net1 [pc-wall]"])
				h.lab.Changes()
				for _, user := range []string{"ann", "root"} {
					status, answer := h.ask(user, "PUT", fmt.Sprintf("%s/%s/a/%d/config", guestsPath, kindOf(tt.vmid), tt.vmid), tt.body)
					if tt.refused {
						if status != 409 || !strings.Contains(answer, `"PUBLIC_ADDRESS"`) || !strings.Contains(answer, heldtest.Address) || len(h.lab.Changes()) != 0 {
							t.Errorf("%s: %d %s", user, status, answer)
						}
						continue
					}
					if status != 200 {
						t.Fatalf("%s: %d %s", user, status, answer)
					}
				}
				now := h.lab.Guest(tt.vmid).Config
				if now["net1"] != was["net1"] || now["ipconfig1"] != was["ipconfig1"] || now["smbios1"] != was["smbios1"] {
					t.Errorf("the guest has %v", now)
				}
				if out := ways(now); len(out) != 1 {
					t.Errorf("it has the ways out %q", out)
				}
				if got := fmt.Sprint(h.lab.Rules(tt.vmid), h.lab.Sets(tt.vmid)["ipfilter-net1 [pc-wall]"]); got != rules {
					t.Errorf("the firewall has %s, and had %s", got, rules)
				}
				var known string
				if err := h.DB.QueryRow(t.Context(), `SELECT identity FROM public_ip_cards`).Scan(&known); err != nil {
					t.Fatal(err)
				}
				if line := text(now["net0"]); tt.vmid == 101 && !strings.Contains(known, strings.ToLower(line[strings.Index(line, "hwaddr=")+7:][:17])) {
					t.Errorf("the container is known by %s, and has %s", known, line)
				}
				h.address(id, "attached")
			})
		}
	}
}

// Who gets the number next has a card of that name for itself.
func TestConfigOfTheNextGuest(t *testing.T) {
	h := newHouse(t)
	h.public(100, "public")
	h.lab.Drop(100)
	h.lab.Put(100, lab.Guest{Kind: "qemu", Status: "stopped", Config: object{"name": "next", "smbios1": "uuid=next", "net0": "virtio=BC:24:11:00:0C:01,bridge=bare"}})
	h.made(h.ask("root", "PUT", guestsPath+"/qemu/a/100/config", `{"net1":"virtio,bridge=bare"}`))
	if got := text(h.lab.Guest(100).Config["net1"]); !strings.Contains(got, "bridge=bare") {
		t.Errorf("the next guest has the card %q", got)
	}
}

// Without a pool a change asks the cluster for nothing more than before.
func TestConfigWithoutPool(t *testing.T) {
	h := newHouse(t)
	reads := []string{}
	h.ails(func(method, path string, _ url.Values) *lab.Trouble {
		reads = append(reads, method+" "+path)
		return nil
	})
	h.made(h.ask("root", "PUT", guestsPath+"/qemu/a/100/config", `{"cores":2}`))
	if got := strings.Join(reads, ", "); got != "GET /nodes/a/qemu/100/config, POST /nodes/a/qemu/100/config" {
		t.Errorf("it asks for %s", got)
	}
}

// left names what of a public card a guest has.
func (h *house) left(vmid int) (out []string) {
	config := h.lab.Guest(vmid).Config
	for _, key := range sorted(config) {
		if line := text(config[key]); strings.Contains(line, "vmbr1") || strings.Contains(line, "203.0.113.") {
			out = append(out, key)
		}
	}
	for _, rule := range h.lab.Rules(vmid) {
		if strings.Contains(rule, "[pc-public]") {
			out = append(out, rule)
		}
	}
	for set, entries := range h.lab.Sets(vmid) {
		if strings.Contains(set, "net1") || strings.Contains(fmt.Sprint(entries), "203.0.113.") {
			out = append(out, set)
		}
	}
	return out
}

func (h *house) all(vmid int) string {
	return fmt.Sprint(h.lab.Guest(vmid).Config, h.lab.Rules(vmid), h.lab.Sets(vmid), h.lab.WallOptions(vmid))
}

// notes are what people are told about guests.
func (h *house) notes() (out string) {
	h.Helper()
	if err := h.DB.QueryRow(h.Context(), `SELECT coalesce(string_agg(tenant_id || ' ' || vmid || ' ' || about || ': ' || message, '; ' ORDER BY vmid, about), '') FROM public_ip_notes`).Scan(&out); err != nil {
		h.Fatal(err)
	}
	return out
}

// Proxmox copies the public card with its address, its filter and its rules. The copy
// loses all of it, and its private card gets a way out again. The source keeps everything.
func TestCloneLosesAddress(t *testing.T) {
	refused := &lab.Trouble{Status: 500, Message: "got no lock"}
	for name, tt := range map[string]struct {
		vmid  int
		way   string
		user  string
		set   func(*house) // before the address comes
		fails func(method, path string, form url.Values) bool
		ways  string
		state string // the beginning of the failure, "" for none
		left  bool
		ha    bool // it is asked for
	}{
		"a machine":                               {vmid: 100, way: "public", user: "ann", ways: "[0 10.0.0.1]"},
		"a machine, by the provider":              {vmid: 100, way: "public", user: "root", ways: "[0 10.0.0.1]", ha: true},
		"a machine that kept its way":             {vmid: 100, way: "own", user: "ann", ways: "[0 10.0.0.1]"},
		"a container":                             {vmid: 101, way: "public", user: "ann", ways: "[0 10.0.0.1]"},
		"a container that kept its way":           {vmid: 101, way: "own", user: "ann", ways: "[0 10.0.0.1]"},
		"a machine where nobody manages the rest": {vmid: 100, way: "public", user: "ann", ways: "[0 10.9.0.1]", set: func(h *house) { h.bare(100) }},
		"the card stays": {vmid: 100, way: "public", user: "root", ha: true, left: true, state: "public-card: ", ways: "[0 10.0.0.1 1 203.0.113.1]", fails: func(method, path string, form url.Values) bool {
			return strings.HasSuffix(path, "/105/config") && strings.Contains(form.Get("delete"), "net1")
		}},
		"the rules stay": {vmid: 101, way: "public", user: "root", ha: true, left: true, state: "public-card: ", ways: "[0 10.0.0.1]", fails: func(method, path string, _ url.Values) bool {
			return method == "DELETE" && strings.Contains(path, "/105/firewall/rules/")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			h.lab.Shared()
			if tt.set != nil {
				tt.set(h)
			}
			h.public(tt.vmid, tt.way)
			source := h.all(tt.vmid)
			if tt.fails != nil {
				h.ails(func(method, path string, form url.Values) *lab.Trouble {
					if method != "GET" && tt.fails(method, path, form) {
						return refused
					}
					return nil
				})
			}
			h.made(h.ask(tt.user, "POST", fmt.Sprintf("%s/%s/a/%d/clone", guestsPath, kindOf(tt.vmid), tt.vmid), fmt.Sprintf(`{"newid":105,"name":"copy","ha":%v}`, tt.ha)))
			if state, _ := h.provisioning(105); state != "running" && state != "failed" {
				t.Errorf("nobody can see that the copy is not finished: %q", state)
			}
			for !h.provisioned(105) {
				time.Sleep(5 * time.Millisecond)
			}
			h.ails(nil)
			_, failures := h.provisioning(105)
			if left := h.left(105); (len(left) > 0) != tt.left || fmt.Sprint(ways(h.lab.Guest(105).Config)) != tt.ways {
				t.Errorf("the copy has %q and the ways out %q", left, ways(h.lab.Guest(105).Config))
			}
			if h.all(tt.vmid) != source {
				t.Errorf("the source is\n%s, and was\n%s", h.all(tt.vmid), source)
			}
			if tt.state == "" && len(failures) != 0 || tt.state != "" && (len(failures) == 0 || !strings.HasPrefix(failures[0], tt.state)) {
				t.Errorf("it says %q", failures)
			}
			if starts := h.lab.HA("vm:105")+h.lab.HA("ct:105") != ""; starts != (tt.ha && !tt.left) {
				t.Errorf("under high availability: %v", starts)
			}
			if tt.ha && tt.left && !strings.Contains(strings.Join(failures, "; "), "ha: ") {
				t.Errorf("nobody says why it was not started: %q", failures)
			}
			if notes := h.notes(); tt.left != (notes != "") {
				t.Errorf("people are told %q", notes)
			}
		})
	}
}

// bare puts the private card of a guest on a network whose addresses nobody manages.
func (h *house) bare(vmid int) {
	h.lab.Change(vmid, func(g *lab.Guest) {
		if g.Kind == "qemu" {
			g.Config["net0"] = strings.Replace(text(g.Config["net0"]), "bridge=net", "bridge=bare", 1)
			g.Config["ipconfig0"] = "ip=10.9.0.2/24,gw=10.9.0.1"
			return
		}
		g.Config["net0"] = "name=eth0,bridge=bare,hwaddr=BC:24:11:00:0B:0B,ip=10.9.0.2/24,gw=10.9.0.1"
	})
}

// A backup brings back a public card. The guest loses it, unless it has exactly this card
// now, and does not run before. After a restore over itself, the rules are those that its
// tenant wants today.
func TestRestoreLosesAddress(t *testing.T) {
	off := func(h *house, id string) {
		h.data(h.ask("ann", "POST", "/api/v1/vdcs/v/public-ips/"+id+"/detach", ""))
		h.address(id, "held")
	}
	warned := func(method, path string, form url.Values) *lab.Trouble {
		if method == "POST" && (form.Get("archive") != "" || form.Get("restore") != "") {
			return &lab.Trouble{Exit: "WARNINGS: 1"}
		}
		return nil
	}
	for name, tt := range map[string]struct {
		vmid    int
		to      int // 105 when 0
		more    string
		user    string // ann when empty
		set     func(*house)
		before  func(h *house, id string)
		trouble func(method, path string, form url.Values) *lab.Trouble
		status  int
		own     bool // it keeps its card
		left    bool // it has the card although it should not
		lists   bool // the address is still its own, so the list for the card stays
		runs    bool
		ways    string
		note    string
	}{
		"beside itself":                         {vmid: 100, more: `,"start":true`, runs: true, ways: "[0 10.0.0.1]"},
		"beside itself, a container":            {vmid: 101, more: `,"start":true`, runs: true, ways: "[0 10.0.0.1]"},
		"after a warning":                       {vmid: 100, more: `,"start":true`, trouble: warned, runs: true, ways: "[0 10.0.0.1]"},
		"over itself, after a warning":          {vmid: 101, to: 101, more: `,"force":true,"start":true`, trouble: warned, own: true, runs: true, ways: "[1 203.0.113.1]"},
		"with new cards":                        {vmid: 100, more: `,"unique":true`, ways: "[0 10.0.0.1]"},
		"over itself":                           {vmid: 100, to: 100, more: `,"force":true,"start":true`, own: true, runs: true, ways: "[1 203.0.113.1]"},
		"over itself, a container":              {vmid: 101, to: 101, more: `,"force":true,"start":true`, own: true, runs: true, ways: "[1 203.0.113.1]"},
		"over itself with new cards":            {vmid: 100, to: 100, more: `,"force":true,"start":true,"unique":true`, runs: true, ways: "[0 10.0.0.1]"},
		"after the address was taken off":       {vmid: 100, to: 100, more: `,"force":true,"start":true`, before: off, runs: true, ways: "[0 10.0.0.1]"},
		"by the provider":                       {vmid: 100, user: "root", more: `,"start":true`, runs: true, ways: "[0 10.0.0.1]"},
		"where the row still knows the gateway": {vmid: 101, more: `,"start":true`, set: func(h *house) { h.bare(101) }, runs: true, ways: "[0 10.9.0.1]"},
		"where nobody knows the gateway":        {vmid: 101, more: `,"start":true`, set: func(h *house) { h.bare(101) }, before: off, runs: true, ways: "[]", note: "t 105 way: "},
		"live":                                  {vmid: 100, more: `,"start":true,"live":true`, status: 409},
		"the backup cannot be read":             {vmid: 100, status: 503, trouble: func(_, path string, _ url.Values) *lab.Trouble { return fails(strings.Contains(path, "extractconfig")) }},
		"the card cannot be taken out": {vmid: 100, more: `,"start":true`, left: true, ways: "[1 203.0.113.1]", note: "t 105 card: ", trouble: func(method, path string, form url.Values) *lab.Trouble {
			return fails(method == "PUT" && strings.Contains(form.Get("delete"), "net1"))
		}},
		"its wall fails": {vmid: 101, more: `,"start":true`, lists: true, ways: "[0 10.0.0.1]", note: "t 105 start: ", trouble: func(method, path string, _ url.Values) *lab.Trouble {
			return fails(method != "GET" && strings.Contains(path, "/105/firewall/ipset"))
		}},
		"the openings cannot be brought up to date": {vmid: 100, to: 100, more: `,"force":true,"start":true`, own: true, ways: "[1 203.0.113.1]", note: "t 100 start: ", trouble: func(method, path string, form url.Values) *lab.Trouble {
			return fails(method == "POST" && strings.HasSuffix(path, "/100/firewall/rules"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHouse(t)
			h.lab.Replaces = true
			if tt.set != nil {
				tt.set(h)
			}
			id := h.public(tt.vmid, "public")
			archive := h.lab.BackUp(tt.vmid, "vault")
			// Since the backup its tenant has closed one port and opened another one.
			h.data(h.ask("ann", "PUT", "/api/v1/vdcs/v/public-ips/"+id, `{"open":[{"proto":"tcp","ports":"8443"}]}`))
			if tt.before != nil {
				tt.before(h, id)
			}
			to, user := tt.to, tt.user
			if to == 0 {
				to = 105
			}
			if user == "" {
				user = "ann"
			}
			h.lab.Changes()
			h.ails(func(method, path string, form url.Values) *lab.Trouble {
				if g := h.lab.Guest(to); strings.HasSuffix(path, "/status/start") && g != nil && !tt.own && g.Config["net1"] != nil {
					t.Errorf("it is started with %v", g.Config["net1"])
				}
				if tt.trouble != nil {
					return tt.trouble(method, path, form)
				}
				return nil
			})
			status, answer := h.ask(user, "POST", "/api/v1/connections/c/nodes/a/restore", fmt.Sprintf(`{"vmid":%d,"type":"%s","archive":"%s","storage":"disks"%s}`, to, kindOf(tt.vmid), archive, tt.more))
			if status != max(tt.status, 200) {
				t.Fatalf("%d %s", status, answer)
			}
			if tt.status != 0 {
				if changes := h.lab.Changes(); len(changes) != 0 {
					t.Errorf("it changed %q", changes)
				}
				// With the code a page knows that nothing was done, and not only that something failed.
				if code := map[int]string{409: "PUBLIC_ADDRESS", 503: "BACKUP_UNREADABLE"}[status]; !strings.Contains(answer, `"code":"`+code+`"`) {
					t.Errorf("the refusal has no code %s: %s", code, answer)
				}
				return
			}
			h.restored(to)
			h.ails(nil)
			calls := h.lab.Changes()
			if strings.Contains(calls[0], "start=1") {
				t.Errorf("Proxmox was asked to start it: %s", calls[0])
			}
			g := h.lab.Guest(to)
			if runs := g.Status == "running"; runs != tt.runs {
				t.Errorf("it runs: %v, after %q", runs, calls)
			}
			left := h.left(to)
			if tt.lists {
				left = slices.DeleteFunc(left, func(what string) bool { return strings.HasPrefix(what, "ipfilter-") })
			}
			if (len(left) > 0) != (tt.own || tt.left) || tt.own && (g.Config["net1"] == nil || !tt.left && tt.note == "" && !slices.Contains(h.lab.Rules(to), "in ACCEPT tcp 8443 [pc-public]")) {
				t.Errorf("it has %q, with the rules %q", left, h.lab.Rules(to))
			}
			if rules := strings.Join(h.lab.Rules(to), "; "); tt.own && tt.note == "" && strings.Contains(rules, " 443 ") {
				t.Errorf("a port is open that its tenant has closed: %s", rules)
			}
			if got := fmt.Sprint(ways(g.Config)); got != tt.ways {
				t.Errorf("it has the ways out %s, want %s", got, tt.ways)
			}
			if notes := h.notes(); !strings.HasPrefix(notes, tt.note) || tt.note == "" && notes != "" {
				t.Errorf("people are told %q", notes)
			}
			if tt.own {
				h.address(id, "attached")
			}
		})
	}
}

// before does something right before a change reaches Proxmox, once.
func (h *house) before(is func(method, path string, form url.Values) bool, do func() *lab.Trouble) (done func() bool) {
	did := false
	h.ails(func(method, path string, form url.Values) *lab.Trouble {
		if did || method == "GET" || !is(method, path, form) {
			return nil
		}
		did = true
		return do()
	})
	return func() bool { return did }
}

// tries has ann take the address off. When that begins, it waits until it is done.
func (h *house) tries(id string) int {
	status, _ := h.ask("ann", "POST", "/api/v1/vdcs/v/public-ips/"+id+"/detach", "")
	if status == 202 {
		h.address(id, "held")
	}
	return status
}

// From the check of a restore until its end, nobody takes the address off. And whatever
// was checked, a card that is not its own by then goes before the first start.
func TestRestoreKeepsAddress(t *testing.T) {
	restores := func(method, path string, form url.Values) bool {
		return method == "POST" && (form.Get("archive") != "" || form.Get("restore") != "")
	}
	for _, vmid := range []int{100, 101} {
		stage := func(t *testing.T) (h *house, id string, ask func() int) {
			h = newHouse(t)
			h.lab.Replaces = true
			id = h.public(vmid, "public")
			archive := h.lab.BackUp(vmid, "vault")
			return h, id, func() int {
				status, _ := h.ask("ann", "POST", "/api/v1/connections/c/nodes/a/restore", fmt.Sprintf(`{"vmid":%d,"type":"%s","archive":"%s","storage":"disks","force":true,"start":true}`, vmid, kindOf(vmid), archive))
				return status
			}
		}
		t.Run(kindOf(vmid), func(t *testing.T) {
			h, id, ask := stage(t)
			until, said := make(chan struct{}), 0
			h.before(restores, func() *lab.Trouble { said = h.tries(id); return &lab.Trouble{Until: until} })
			if status := ask(); status != 200 || said != 409 || h.tries(id) != 409 {
				t.Errorf("%d, and in between it was taken off: %d", status, said)
			}
			close(until)
			h.restored(vmid)
			if h.address(id, "attached"); h.lab.Guest(vmid).Status != "running" || h.lab.Guest(vmid).Config["net1"] == nil {
				t.Errorf("it has %v", h.lab.Guest(vmid).Config)
			}
			h.stopped(vmid)
			if h.tries(id) != 202 {
				t.Error("afterwards it cannot be taken off")
			}
		})
		t.Run(kindOf(vmid)+", without a claim", func(t *testing.T) {
			h, _, ask := stage(t)
			h.ails(func(method, path string, form url.Values) *lab.Trouble {
				if restores(method, path, form) {
					if _, err := h.DB.Exec(t.Context(), `DELETE FROM public_ip_cards`); err != nil {
						t.Error(err)
					}
				}
				if strings.HasSuffix(path, "/status/start") && h.lab.Guest(vmid).Config["net1"] != nil {
					t.Error("it is started with a card that is not its own")
				}
				return nil
			})
			ask()
			h.restored(vmid)
			if g := h.lab.Guest(vmid); g.Config["net1"] != nil {
				t.Errorf("it has %v", g.Config)
			}
		})
		t.Run(kindOf(vmid)+", without an answer", func(t *testing.T) {
			h, id, ask := stage(t)
			h.before(restores, func() *lab.Trouble { return &lab.Trouble{Lost: true} })
			if status := ask(); status < 500 || h.tries(id) != 409 {
				t.Errorf("%d, and then it can be taken off", status)
			}
			h.address(id, "attached")
			if h.lab.Guest(vmid).Status == "running" {
				t.Error("it was started, and nobody knows whether the restore did its work")
			}
		})
		t.Run(kindOf(vmid)+", while it is on its way", func(t *testing.T) {
			h, id, ask := stage(t)
			if _, err := h.DB.Exec(t.Context(), `UPDATE public_ip_cards SET state = 'detaching'`); err != nil {
				t.Fatal(err)
			}
			h.lab.Changes()
			if status := ask(); status != 409 || len(h.lab.Changes()) != 0 {
				t.Errorf("a restore begins: %d", status)
			}
			// A refusal for another reason holds nothing.
			if _, err := h.DB.Exec(t.Context(), `UPDATE public_ip_cards SET state = 'attached'`); err != nil {
				t.Fatal(err)
			}
			h.before(restores, func() *lab.Trouble { return fails(true) })
			ask()
			if h.tries(id) != 202 {
				t.Error("a restore that was refused still holds the address")
			}
		})
	}
}

func (h *house) stopped(vmid int) {
	h.lab.Change(vmid, func(g *lab.Guest) { g.Status = "stopped" })
}

// A change that names the card as it was does not bring it back when it has gone since.
func TestConfigWhileTakenOff(t *testing.T) {
	for _, vmid := range []int{100, 101} {
		h := newHouse(t)
		h.public(vmid, "own")
		body, _ := json.Marshal(object{"net1": h.lab.Guest(vmid).Config["net1"]})
		h.before(func(_, path string, form url.Values) bool {
			return strings.HasSuffix(path, "/config") && form.Get("net1") != ""
		}, func() *lab.Trouble {
			h.lab.Change(vmid, func(g *lab.Guest) { delete(g.Config, "net1") })
			return nil
		})
		status, answer := h.ask("root", "PUT", fmt.Sprintf("%s/%s/a/%d/config", guestsPath, kindOf(vmid), vmid), string(body))
		if status < 400 || h.lab.Guest(vmid).Config["net1"] != nil {
			t.Errorf("%d %s, and it has %v", status, answer, h.lab.Guest(vmid).Config)
		}
	}
}

// The source of a copy can get its address after the look at it.
func TestCloneWhilePutOn(t *testing.T) {
	h := newHouse(t)
	h.lab.Shared()
	id := h.public(101, "public")
	if h.tries(id) != 202 {
		t.Fatal("it stays")
	}
	h.before(func(_, path string, _ url.Values) bool { return strings.HasSuffix(path, "/clone") }, func() *lab.Trouble {
		h.attach(id, 101, "public")
		return nil
	})
	h.made(h.ask("root", "POST", guestsPath+"/lxc/a/101/clone", `{"newid":105,"name":"copy","ha":true}`))
	for !h.provisioned(105) {
		time.Sleep(5 * time.Millisecond)
	}
	if left := h.left(105); len(left) > 0 || h.lab.Guest(101).Config["net1"] == nil {
		t.Errorf("the copy has %q", left)
	}
}

func fails(is bool) *lab.Trouble {
	if !is {
		return nil
	}
	return &lab.Trouble{Status: 500, Message: "got no lock"}
}

// restored waits until the server has done everything at a restored guest.
func (h *house) restored(vmid int) {
	h.Helper()
	quiet := 0
	for last := ""; quiet < 30; time.Sleep(10 * time.Millisecond) {
		now := ""
		if h.lab.Guest(vmid) != nil {
			now = h.all(vmid) + h.lab.Guest(vmid).Status + h.notes()
		}
		if quiet++; now != last || now == "" {
			quiet, last = 0, now
		}
	}
}

// The provider has a router on the public network by itself. It comes back from its backup
// as it was.
func TestRestoredRouter(t *testing.T) {
	h := newHouse(t)
	h.public(100, "public")
	h.lab.Put(300, lab.Guest{Kind: "qemu", Status: "stopped", Config: object{"name": "router", "smbios1": "uuid=router", "net0": "virtio=BC:24:11:00:09:09,bridge=vmbr1,tag=200", "ipconfig0": "ip=203.0.113.3/24,gw=203.0.113.1"}})
	archive := h.lab.BackUp(300, "vault")
	h.lab.Drop(300)
	h.made(h.ask("root", "POST", "/api/v1/connections/c/nodes/a/restore", `{"vmid":300,"type":"qemu","archive":"`+archive+`","storage":"disks","start":true}`))
	h.restored(300)
	if g := h.lab.Guest(300); g.Status != "running" || g.Config["net0"] == nil || g.Config["ipconfig0"] == nil || h.notes() != "" || len(h.lab.Sets(300)) != 0 {
		t.Errorf("it is %s with %v, and people are told %q", g.Status, g.Config, h.notes())
	}
}
