package publicips

import (
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func (s *stage) plan(status int, user, id string, vmid any, kind, way string) reply {
	s.Helper()
	return s.want(status, user, "GET", fmt.Sprintf("%s/%s/plan?type=%s&vmid=%v&way=%s", mine, id, kind, vmid, way), nil)
}

func TestPlan(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	open := object{"enable": 1, "policy_in": "ACCEPT", "ipfilter": 1}
	const second = "virtio=BC:24:11:00:01:09,bridge=front"
	for name, tt := range map[string]struct {
		kind, way string
		set       func(*lab.Guest)
		wall      object
		want      string
	}{
		"a container that runs":                    {"lxc", "public", nil, open, "NOW PRIVATE_WAY_GOES"},
		"a container that is off":                  {"lxc", "public", func(g *lab.Guest) { g.Status = "stopped" }, open, "PRIVATE_WAY_GOES"},
		"a container with a way of its own":        {"lxc", "own", nil, open, "NOW"},
		"a container that asks for its address":    {"lxc", "public", func(g *lab.Guest) { g.Config["net0"] = "name=eth0,bridge=front,hwaddr=" + boxMAC + ",ip=dhcp" }, open, "NOW PRIVATE_DHCP"},
		"a container whose firewall is off":        {"lxc", "own", nil, object{}, "NOW FIREWALL_GOES_ON"},
		"a machine that runs":                      {"qemu", "public", nil, open, "RESTART NEW_HOST_KEYS PRIVATE_WAY_GOES"},
		"a machine that is off":                    {"qemu", "public", func(g *lab.Guest) { g.Status = "stopped" }, open, "NEW_HOST_KEYS PRIVATE_WAY_GOES"},
		"a machine with a way of its own":          {"qemu", "own", nil, open, "RESTART NEW_HOST_KEYS"},
		"a machine with a card without an address": {"qemu", "public", func(g *lab.Guest) { g.Config["net3"] = second }, open, "RESTART NEW_HOST_KEYS PRIVATE_WAY_GOES PRIVATE_DHCP"},
		"a machine without cloud-init":             {"qemu", "public", func(g *lab.Guest) { delete(g.Config, "ide2") }, object{}, "BY_HAND FIREWALL_GOES_ON"},
		"a machine without cloud-init that is off": {"qemu", "own", func(g *lab.Guest) { delete(g.Config, "ide2"); g.Status = "stopped" }, open, "BY_HAND"},
	} {
		s.guests()
		vmid := map[string]int{"qemu": 100, "lxc": 101}[tt.kind]
		if tt.set != nil {
			s.lab.Change(vmid, tt.set)
		}
		s.lab.Wall(vmid, tt.wall)
		s.lab.Changes()
		r := s.plan(200, "ann", id, vmid, tt.kind, tt.way)
		if got := strings.Trim(fmt.Sprint(r.body["effects"]), "[]"); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
		if did := s.lab.Changes(); len(did) != 0 || fmt.Sprint(r.body["wakes"]) != "[]" || r.text("seen") == "" {
			t.Errorf("%s: it says %s, and changed %q", name, r.Body, did)
		}
	}
	if n := one[int](s, `SELECT (SELECT count(*) FROM public_ip_cards) + (SELECT count(*) FROM guest_wall_addresses) + (SELECT count(*) FROM guest_walls)`); n != 0 {
		t.Errorf("a look left %d rows", n)
	}

	t.Run("seen", func(t *testing.T) {
		s.guests()
		s.lab.Wall(100, object{}, object{"type": "in", "action": "DROP", "proto": "tcp", "dport": "22", "enable": 1})
		first, again := s.plan(200, "ann", id, 100, "qemu", "public"), s.plan(200, "ann", id, 100, "qemu", "public")
		if first.text("seen") != again.text("seen") || !strings.Contains(fmt.Sprint(first.body["wakes"]), "port 22") {
			t.Errorf("two looks say %s and %s", first.Body, again.Body)
		}
		s.lab.Wall(100, object{}, object{"type": "in", "action": "DROP", "proto": "tcp", "dport": "80", "enable": 1})
		body := object{"type": "qemu", "vmid": 100, "way": "public", "seen": first.text("seen")}
		if r := s.want(409, "ann", "POST", mine+"/"+id+"/attach", body); r.text("code") != "LOOK_FIRST" || !strings.Contains(r.Body.String(), "port 80") {
			t.Errorf("after a change of the rules: %s", r.Body)
		}
		body["seen"] = s.plan(200, "ann", id, 100, "qemu", "public").text("seen")
		s.want(202, "ann", "POST", mine+"/"+id+"/attach", body)
		s.until(id, "attached")
		s.plan(409, "ann", id, 101, "lxc", "public") // it is somewhere else
		s.off(id)
	})

	t.Run("who", func(t *testing.T) {
		s.guests()
		s.role("addresses", "publicip.view", "publicip.manage")
		s.user("anna", "acme", "addresses", "global", "")
		s.lab.Put(150, lab.Guest{Kind: "qemu", Node: "pve1", Config: object{"name": "loose", "smbios1": "uuid=loose"}})
		s.lab.Put(200, lab.Guest{Kind: "qemu", Node: "pve1", Pool: "vdc-beta-two", Config: object{"name": "foreign", "smbios1": "uuid=foreign"}})
		s.lab.Wall(200, object{}, object{"type": "in", "action": "ACCEPT", "comment": "secret", "enable": 1})
		s.lab.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
			if strings.Contains(path, "/200/") || strings.Contains(path, "/150/") {
				t.Errorf("%s was read for somebody who may not know about it", path)
			}
			return nil
		}
		nothing := s.plan(404, "ann", id, 999, "qemu", "public").Body.String()
		for _, vmid := range []int{150, 200} {
			for _, user := range []string{"ann", "anna", "root"} {
				if got := s.plan(404, user, id, vmid, "qemu", "public").Body.String(); got != nothing {
					t.Errorf("%s hears about %d: %s", user, vmid, got)
				}
			}
		}
		s.lab.Trouble = nil
		s.plan(200, "root", id, 100, "qemu", "public")
		s.plan(403, "anna", id, 100, "qemu", "public")
		s.plan(403, "olga", id, 100, "qemu", "public")
		s.plan(404, "bob", id, 100, "qemu", "public")
		s.plan(400, "ann", id, "web", "qemu", "public")
		s.plan(400, "ann", id, 100, "qemu", "")
	})
}

// What was taken from the private card comes back, but only while that card is still what
// it was. Otherwise the address says what is missing.
func TestGatewayComesBack(t *testing.T) {
	s := newStage(t)
	id := s.take(s.pool(object{"dns": []string{"192.0.2.53"}}), "203.0.113.10")
	private := map[string]string{"qemu": "ip=10.0.0.3/24", "lxc": "name=eth0,bridge=front,hwaddr=" + boxMAC + ",ip=10.0.0.4/24"}
	key := map[string]string{"qemu": "ipconfig0", "lxc": "net0"}
	edit := func(field, from, to string) func(string, *lab.Guest) {
		return func(kind string, g *lab.Guest) {
			g.Config[field] = strings.Replace(g.Config[field].(string), from, to, 1)
		}
	}
	for name, tt := range map[string]struct {
		change func(kind string, g *lab.Guest)
		want   func(kind string) string // of the private card
		says   bool
	}{
		"nothing changed":          {nil, func(kind string) string { return private[kind] + ",gw=10.0.0.1" }, false},
		"it has another address":   {func(kind string, g *lab.Guest) { edit(key[kind], "ip=10.0.0.", "ip=10.0.0.1")(kind, g) }, func(kind string) string { return strings.Replace(private[kind], "ip=10.0.0.", "ip=10.0.0.1", 1) }, true},
		"it is in another network": {edit("net0", "bridge=front", "bridge=back"), func(kind string) string { return strings.Replace(private[kind], "bridge=front", "bridge=back", 1) }, true},
		"it has it back":           {func(kind string, g *lab.Guest) { g.Config[key[kind]] = private[kind] + ",gw=10.0.0.1" }, func(kind string) string { return private[kind] + ",gw=10.0.0.1" }, false},
		"it has another gateway":   {func(kind string, g *lab.Guest) { g.Config[key[kind]] = private[kind] + ",gw=10.0.0.254" }, func(kind string) string { return private[kind] + ",gw=10.0.0.254" }, true},
		"another card has one": {func(kind string, g *lab.Guest) {
			g.Config["net5"] = map[string]string{"qemu": "virtio=BC:24:11:00:01:05,bridge=back", "lxc": "name=eth5,hwaddr=BC:24:11:00:01:05,bridge=back,ip=10.1.0.4/24,gw=10.1.0.1"}[kind]
			if kind == "qemu" {
				g.Config["ipconfig5"] = "ip=10.1.0.4/24,gw=10.1.0.1"
			}
		}, func(kind string) string { return private[kind] }, true},
	} {
		for kind, vmid := range map[string]int{"qemu": 100, "lxc": 101} {
			s.guests()
			s.on(id, vmid, "public")
			if got := s.config(vmid)[key[kind]]; got != private[kind] {
				t.Errorf("%s, %s: with the address the private card is %s", name, kind, got)
			}
			if tt.change != nil {
				s.lab.Change(vmid, func(g *lab.Guest) { tt.change(kind, g) })
			}
			a := s.off(id)
			if got := s.config(vmid)[key[kind]]; got != tt.want(kind) {
				t.Errorf("%s, %s: afterwards the private card is %s, want %s", name, kind, got, tt.want(kind))
			}
			if said := strings.Contains(fmt.Sprint(a["problems"]), "net0 did not get its gateway 10.0.0.1 back"); said != tt.says {
				t.Errorf("%s, %s: the address says %v", name, kind, a["problems"])
			}
		}
	}

	// The guest went back to a snapshot from before, with another way out. That is the one
	// to give back now, whichever card has it.
	for name, change := range map[string]func(kind string, g *lab.Guest){
		"another gateway": func(kind string, g *lab.Guest) { g.Config[key[kind]] = private[kind] + ",gw=10.0.0.254" },
		"the gateway at another card": func(kind string, g *lab.Guest) {
			g.Config["net4"] = map[string]string{"qemu": "virtio=BC:24:11:00:01:04,bridge=back", "lxc": "name=eth4,hwaddr=BC:24:11:00:01:04,bridge=back,ip=10.1.0.4/24,gw=10.1.0.1"}[kind]
			if kind == "qemu" {
				g.Config["ipconfig4"] = "ip=10.1.0.4/24,gw=10.1.0.1"
			}
		},
	} {
		for kind, vmid := range map[string]int{"qemu": 100, "lxc": 101} {
			s.guests()
			s.on(id, vmid, "public")
			s.guests()
			s.lab.Change(vmid, func(g *lab.Guest) {
				g.Config[key[kind]], g.Config["nameserver"] = private[kind], "192.0.2.53" // its own by then
				change(kind, g)
			})
			was := s.config(vmid)
			s.pass()
			s.on(id, vmid, "public")
			if out := strings.Count(fmt.Sprint(s.config(vmid)), "gw="); out != 1 {
				t.Errorf("%s, %s: with the address it has %d ways out", name, kind, out)
			}
			if a := s.off(id); fmt.Sprint(a["problems"]) != "[]" {
				t.Errorf("%s, %s: the address says %v", name, kind, a["problems"])
			}
			same(t, name+", "+kind, s.config(vmid), was)
		}
	}

	// The next attachment starts without what the last one said. Name servers that somebody
	// typed in since stay, and two cards get theirs back.
	s.guests()
	s.lab.Change(101, func(g *lab.Guest) {
		g.Config["net4"] = "name=eth4,hwaddr=BC:24:11:00:01:04,bridge=back,ip=10.1.0.4/24,gw=10.1.0.1"
	})
	config := s.config(101)
	if a := s.on(id, 101, "public"); fmt.Sprint(a["problems"]) != "[]" {
		t.Errorf("it still says %v", a["problems"])
	}
	s.lab.Change(101, func(g *lab.Guest) { g.Config["nameserver"] = "9.9.9.9" })
	s.off(id)
	want := maps.Clone(config)
	want["nameserver"] = "9.9.9.9"
	for _, card := range []string{"net0", "net4"} { // the gateway stands at the end now
		line := config[card].(string)
		want[card] = without(line, "gw") + ",gw=" + marked.Option(line, "gw")
	}
	same(t, "a container with two gateways", s.config(101), want)
}

// The way out that a tenant keeps needs lines to type in, and so does a machine that
// takes nothing from its settings.
func TestByHand(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(object{"dns": []string{"192.0.2.53"}}), "203.0.113.10")
	mac := one[string](s, `SELECT mac FROM public_ips`)
	if a := s.on(id, 100, "public"); a["byHand"] != nil {
		t.Errorf("a machine with cloud-init gets %v", a["byHand"])
	}
	s.off(id)
	a := s.on(id, 101, "own")
	by, _ := a["byHand"].(object)
	same(t, "what to type in", []any{by["address"], by["prefix"], by["gateway"], by["dns"], by["mac"]}, []any{"203.0.113.10", 24, "203.0.113.1", []string{"192.0.2.53"}, mac})
	lines := strings.Trim(fmt.Sprint(by["lines"]), "[]")
	for _, want := range []string{strings.ToLower(mac), "default via 203.0.113.1", "from 203.0.113.10"} {
		if !strings.Contains(lines, want) {
			t.Errorf("the lines do not say %q: %s", want, lines)
		}
	}
	if got := s.config(101)["net0"]; !strings.Contains(got.(string), "gw=10.0.0.1") {
		t.Errorf("the private card lost its gateway: %s", got)
	}
	s.off(id)
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "ide2") })
	a = s.on(id, 100, "public")
	if by, _ := a["byHand"].(object); by["address"] != "203.0.113.10" || fmt.Sprint(by["lines"]) != "[]" {
		t.Errorf("a machine without cloud-init gets %v", by)
	}
}

// What a tenant still has to do goes away once it is done.
func TestEffectsEnd(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	a := s.on(id, 100, "public")
	same(t, "after the attachment", a["effects"], "[RESTART NEW_HOST_KEYS PRIVATE_WAY_GOES FIREWALL_GOES_ON]")
	s.exec(`UPDATE public_ip_cards SET plugged_at = plugged_at - interval '1 minute'`)
	s.lab.Restart(100)
	list := s.want(200, "ann", "GET", mine, nil).body["addresses"].([]any)
	same(t, "after a restart", []any{list[0].(object)["effects"], s.want(200, "ann", "GET", mine+"/"+id, nil).body["effects"]}, "[[PRIVATE_WAY_GOES FIREWALL_GOES_ON] [PRIVATE_WAY_GOES FIREWALL_GOES_ON]]")

	// A card that somebody took out and that comes back waits for a restart again.
	s.exec(`UPDATE public_ip_cards SET plugged_at = plugged_at - interval '1 hour'`)
	s.lab.Change(100, func(g *lab.Guest) { delete(g.Config, "net1"); delete(g.Config, "ipconfig1") })
	if a = s.on(id, 100, "public"); !strings.Contains(fmt.Sprint(a["effects"]), "RESTART") {
		t.Errorf("a card that came back: %v", a["effects"])
	}

	s.lab.Change(100, func(g *lab.Guest) { g.Node, g.Config["name"] = "pve2", "renamed" })
	a = s.want(200, "ann", "GET", mine+"/"+id, nil).body
	same(t, "on another node", []any{a["guest"], a["on"].(object)["node"]}, "[renamed pve2]")
	s.lab.Trouble = func(string, string, url.Values) *lab.Trouble { return &lab.Trouble{Away: true} }
	defer func() { s.lab.Trouble = nil }()
	a = s.want(200, "ann", "GET", mine+"/"+id, nil).body
	if a["state"] != "attached" || a["guest"] != "web" || !strings.Contains(fmt.Sprint(a["problems"]), "does not answer") {
		t.Errorf("without a cluster: %v", a)
	}
}
