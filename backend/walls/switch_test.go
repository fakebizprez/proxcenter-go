package walls

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type setting = map[string]any

// The packets that a guest of the stage sends and gets rightly, by a name.
func rightly(vmid int, card, ip, link string) map[string]lab.Packet {
	return map[string]lab.Packet{
		"sends":              {VMID: vmid, Card: card, From: ip, To: "192.0.2.1", Proto: "tcp", Port: 443},
		"tells its address":  {VMID: vmid, Card: card, From: ip, To: "10.0.0.1", Proto: "arp"},
		"looks for an IPv6":  {VMID: vmid, Card: card, From: link, To: "ff02::1:ff00:1", Proto: "ipv6-icmp", ICMP: "neighbor-solicitation"},
		"answers a question": {VMID: vmid, Card: card, From: ip, To: "192.0.2.1", Proto: "tcp", SourcePort: 80, Known: true},
	}
}

func linkOf(t *testing.T, mac string) string {
	ip, err := linkLocal(mac)
	if err != nil {
		t.Fatal(err)
	}
	return ip.String()
}

// passes says which of some packets get out through every firewall, and which
// connections from outside get in.
func (s *stage) passes(out map[string]lab.Packet, in map[string]lab.Packet) (all []string) {
	for name, p := range out {
		if s.lab.Leaves(p) == lab.All {
			all = append(all, name)
		}
	}
	for name, p := range in {
		if action, _ := s.lab.Verdict(p); action == "ACCEPT" {
			all = append(all, name)
		}
	}
	slices.Sort(all)
	return all
}

// guard looks after each single change in Proxmox whether everything still
// passes that did before. shut are connections from outside that are refused
// before, and must not be let in either.
func (s *stage) guard(out, in map[string]lab.Packet) (check func()) {
	s.Helper()
	before := s.passes(out, in)
	if len(before) < len(out) {
		s.Fatalf("before anything is done only this passes: %q", before)
	}
	var wrong []string
	s.lab.Changed = func(call string) {
		if now := s.passes(out, in); !slices.Equal(now, before) {
			wrong = append(wrong, fmt.Sprintf("after %s this passes: %q, and before %q", call, now, before))
		}
	}
	return func() {
		s.Helper()
		s.lab.Changed = nil
		for _, w := range wrong {
			s.Error(w)
		}
	}
}

func (s *stage) put(user string, vmid int, body string) reply {
	s.Helper()
	return s.ask(user, "PUT", s.path(vmid), body)
}

const switchOn = `{"spoofing":{"on":true}}`

// on switches the wall of a guest on, after a look if there is something to see.
func (s *stage) on(vmid int) answer {
	s.Helper()
	r := s.put("root", vmid, switchOn)
	if r.status == http.StatusConflict && r.Code == "LOOK_FIRST" {
		r = s.put("root", vmid, `{"spoofing":{"on":true},"seen":"`+r.Data.Seen+`"}`)
	}
	if r.status != http.StatusOK {
		s.Fatalf("switching on %d: %d %s", vmid, r.status, r.text)
	}
	return r.Data
}

func (s *stage) out(from string, vmid int, want lab.Firewalls) {
	s.Helper()
	for _, proto := range []string{"tcp", "arp"} {
		if proto == "arp" && strings.Contains(from, ":") {
			continue
		}
		if got := s.lab.Leaves(lab.Packet{VMID: vmid, From: from, To: "10.0.0.1", Proto: proto, Port: 443}); got != want {
			s.Errorf("%s of guest %d from %s leaves through %s, want %s", proto, vmid, from, got, want)
		}
	}
}

func TestNothingCutOff(t *testing.T) {
	office := setting{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16", "proto": "tcp", "dport": "22"}
	bad := setting{"type": "in", "action": "DROP", "enable": 1, "source": "10.0.0.66"}
	asleep := setting{"type": "in", "action": "DROP", "enable": 0}
	for name, tt := range map[string]struct {
		guest    int // web when 0
		before   func(s *stage)
		options  setting // after it
		wakes    []string
		how      string
		off      setting // the options after the wall was taken away
		open     string  // a card that has no firewall
		leftover bool    // the firewall stays on
	}{
		"its firewall was off": {options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}, off: setting{}},
		"its firewall was switched off": {before: func(s *stage) {
			s.lab.Wall(100, setting{"enable": 0, "macfilter": 0, "log_level_in": "info"}, asleep)
		}, options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT", "macfilter": 1, "log_level_in": "info"}, off: setting{"enable": 1, "macfilter": 0, "log_level_in": "info", "policy_in": "ACCEPT"}, leftover: true},
		"on and open": {before: func(s *stage) { s.lab.Wall(100, setting{"enable": 1, "policy_in": "ACCEPT"}, bad) },
			options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}, off: setting{"enable": 1, "policy_in": "ACCEPT"}},
		"on and closed": {before: func(s *stage) { s.lab.Wall(100, setting{"enable": 1}, office) },
			options: setting{"enable": 1, "ipfilter": 1}, off: setting{"enable": 1}},
		"with rules and a policy that sleep": {before: func(s *stage) {
			s.lab.Wall(100, setting{"policy_in": "DROP", "policy_out": "ACCEPT"}, office)
		}, options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT", "policy_out": "ACCEPT"}, wakes: []string{"policy for what comes in is DROP", "in ACCEPT from 10.9.0.0/16"},
			off: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "ACCEPT"}, leftover: true},
		"a card without its firewall": {before: func(s *stage) {
			s.lab.Change(100, func(g *lab.Guest) { g.Config["net0"] = "virtio=" + webMAC + ",bridge=front" })
		}, options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}, off: setting{}, open: "net0"},
		"in a zone": {before: func(s *stage) {
			s.lab.Shelve("group", "pcz-web", "[pc-microseg]")
			s.lab.Edit("group/pcz-web", func([]setting) []setting {
				return []setting{{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80"}}
			})
			s.lab.Wall(100, setting{"enable": 1}, setting{"type": "group", "action": "pcz-web", "enable": 1}, setting{"type": "in", "action": "DROP", "enable": 1, "log": "notice", "comment": "[pc-microseg] rest"})
		}, options: setting{"enable": 1, "ipfilter": 1}, off: setting{"enable": 1}},
		"asks for a lease":   {guest: 102, options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}, how: Wide, off: setting{}},
		"a container":        {guest: 101, options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}, off: setting{}},
		"on another network": {before: func(s *stage) { s.second("vmbr0", true) }, options: setting{"enable": 1, "ipfilter": 1, "policy_in": "ACCEPT"}, off: setting{}},
		"a second card of the provider without a firewall": {before: func(s *stage) {
			s.second("vmbr0", false)
			s.lab.Wall(100, setting{"enable": 1}, office)
		}, options: setting{"enable": 1, "ipfilter": 1}, off: setting{"enable": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			vmid := max(tt.guest, 100)
			if tt.before != nil {
				tt.before(s)
			}
			ip, mac := map[int]string{100: "10.0.0.3", 101: "10.0.0.4", 102: "10.0.0.9"}[vmid], map[int]string{100: webMAC, 101: boxMAC, 102: appMAC}[vmid]
			out := rightly(vmid, "net0", ip, linkOf(t, mac))
			if tt.guest == 102 {
				out["asks for an address"] = lab.Packet{VMID: vmid, From: "0.0.0.0", To: "255.255.255.255", Proto: "udp", SourcePort: 68, Port: 67}
			}
			if s.lab.Guest(vmid).Config["net1"] != nil {
				for name, p := range rightly(vmid, "net1", "198.51.100.7", "fe80::1234") {
					out[name+" on the other card"] = p
				}
			}
			in := map[string]lab.Packet{
				"the web":     {VMID: vmid, From: "192.0.2.9", Proto: "tcp", Port: 80},
				"the office":  {VMID: vmid, From: "10.9.1.1", Proto: "tcp", Port: 22},
				"a stranger":  {VMID: vmid, From: "192.0.2.9", Proto: "tcp", Port: 22},
				"somebody":    {VMID: vmid, From: "10.0.0.66", Proto: "tcp", Port: 80},
				"net1, a web": {VMID: vmid, Card: "net1", From: "192.0.2.9", Proto: "tcp", Port: 80},
			}
			lines := s.lab.Guest(vmid).Config
			was := s.lab.Rules(vmid)

			look := s.get(vmid)
			for i, want := range tt.wakes {
				if len(look.Wakes) != len(tt.wakes) || !strings.Contains(look.Wakes[i], want) {
					t.Fatalf("this wakes up: %q, want something about %q", look.Wakes, tt.wakes)
				}
			}
			if len(tt.wakes) > 0 {
				// The rules of the office wake up, and let in what comes in anyway.
				if r := s.put("root", vmid, switchOn); r.status != http.StatusConflict || r.Code != "LOOK_FIRST" {
					t.Fatalf("without a look: %d %s", r.status, r.text)
				}
			}
			check := s.guard(out, in)
			got := s.on(vmid)
			check()
			how := cmpHow(tt.how)
			if got.State != how || !got.Spoofing.On || len(got.Changes) != 0 || len(got.Problems) != 0 {
				t.Errorf("afterwards it is %+v, want %s", got, how)
			}
			if options := s.lab.WallOptions(vmid); fmt.Sprint(options) != fmt.Sprint(tt.options) {
				t.Errorf("the options are %v, want %v", options, tt.options)
			}
			if rules := s.lab.Rules(vmid); !slices.Equal(rules, was) {
				t.Errorf("the rules are %q, and were %q", rules, was)
			}
			for _, from := range []string{"10.0.0.1", "10.0.1.3", "192.0.2.7", "2001:db8::1", "fe80::1234"} {
				s.out(from, vmid, lab.None)
			}
			for name := range s.lab.Sets(vmid) {
				if strings.HasPrefix(name, "pcw-") || !strings.HasSuffix(name, " "+Mark) {
					t.Errorf("a list is left: %s", name)
				}
			}

			// Doing it again changes nothing.
			s.lab.Changes()
			if s.on(vmid); len(s.lab.Changes()) != 0 {
				t.Error("a second time changes something")
			}

			// Away again, and everything is as before.
			check = s.guard(out, in)
			if r := s.put("root", vmid, `{"spoofing":{"on":false}}`); r.status != http.StatusOK || r.Data.State != Open || r.Data.Spoofing.On || strings.Contains(r.text, "stays on") != tt.leftover {
				t.Errorf("switching off: %d %s", r.status, r.text)
			}
			check()
			if options := s.lab.WallOptions(vmid); fmt.Sprint(options) != fmt.Sprint(tt.off) {
				t.Errorf("the options are %v after it, want %v", options, tt.off)
			}
			if sets := s.lab.Sets(vmid); len(sets) != 0 {
				t.Errorf("these lists are left: %q", sets)
			}
			if after := s.lab.Guest(vmid).Config; !tt.leftover && fmt.Sprint(after) != fmt.Sprint(lines) && tt.open == "" {
				t.Errorf("the guest is %v, and was %v", after, lines)
			}
			if tt.open != "" && strings.Contains(fmt.Sprint(s.lab.Guest(vmid).Config[tt.open]), "firewall=1") {
				t.Errorf("%s has kept its firewall", tt.open)
			}
			var rows int
			if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM guest_walls`).Scan(&rows); err != nil || rows != 0 {
				t.Errorf("%d rows are left (%v)", rows, err)
			}
		})
	}
}

func cmpHow(how string) string {
	if how == "" {
		return held
	}
	return how
}

// second gives web another card.
func (s *stage) second(bridge string, filtered bool) {
	s.lab.Change(100, func(g *lab.Guest) {
		g.Config["net1"] = "virtio=BC:24:11:00:09:09,bridge=" + bridge
		if filtered {
			g.Config["net1"] = g.Config["net1"].(string) + ",firewall=1"
		}
	})
}

// A list that a person made stays, and so does the whole guest.
func TestListOfPerson(t *testing.T) {
	for _, name := range []string{"ipfilter-net0", "ipfilter-net3", "pcw-net0"} {
		s := standing(t)
		s.lab.GuestSet(100, name, "mine", "10.0.0.7")
		r := s.put("root", 100, switchOn)
		if r.status != http.StatusConflict || r.Code != "LIST_IN_THE_WAY" || !strings.Contains(r.Error, name) {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
		if changes := s.lab.Changes(); len(changes) != 0 {
			t.Errorf("%s: this was changed: %q", name, changes)
		}
	}
}

func TestLookFirst(t *testing.T) {
	s := standing(t)
	s.lab.Change(100, func(g *lab.Guest) { g.Speaks(webMAC, "10.0.0.3", "10.0.0.7", "fe80::7777") })
	first := s.put("root", 100, switchOn)
	if first.status != http.StatusConflict || first.Code != "LOOK_FIRST" || len(first.Data.Wakes) != 1 || !strings.Contains(first.Data.Wakes[0], "10.0.0.7") || first.Data.Seen != s.get(100).Seen {
		t.Fatalf("an address stops: %d %s", first.status, first.text)
	}
	seen := func(digest string) reply {
		return s.put("root", 100, `{"spoofing":{"on":true},"seen":"`+digest+`"}`)
	}
	for what, change := range map[string]func(){
		"a rule":          func() { s.lab.Wall(100, setting{}, setting{"type": "out", "action": "DROP", "enable": 1}) },
		"an option":       func() { s.lab.Wall(100, setting{"dhcp": 0}) },
		"a card":          func() { s.second("bare", true) },
		"an address":      func() { s.lab.Change(100, func(g *lab.Guest) { g.Config["ipconfig0"] = "ip=10.0.0.8/28" }) },
		"a list":          func() { s.lab.GuestSet(100, "ipfilter-net0", Mark, "10.0.0.7") },
		"another's lease": func() { s.lab.Change(100, func(g *lab.Guest) { g.Speaks(webMAC, "10.0.0.6") }) },
	} {
		before := s.get(100).Seen
		change()
		s.lab.Changes()
		r := seen(before)
		if r.status != http.StatusConflict || r.Code != "LOOK_FIRST" || r.Data.Seen == before || r.Data.Seen == "" {
			t.Errorf("after %s changed: %d %s", what, r.status, r.text)
		}
		if changes := s.lab.Changes(); len(changes) != 0 {
			t.Errorf("after %s changed this was done: %q", what, changes)
		}
	}
	var rows int
	if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM guest_walls`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("a look left %d rows (%v)", rows, err)
	}
	if r := seen(s.get(100).Seen); r.status != http.StatusOK || r.Data.State != held {
		t.Errorf("with the right digest: %d %s", r.status, r.text)
	}
	for body, want := range map[string]int{`{}`: 400, `{"spoofing":{}}`: 400, `{"spoofing":{"on":"yes"}}`: 400, `[]`: 400, `x`: 400, `{"spoofing":{"on":true},"else":1}`: 400} {
		if r := s.put("root", 100, body); r.status != want {
			t.Errorf("%s: %d %s", body, r.status, r.text)
		}
	}
	// Without a managed network there is nothing to hold.
	s.lab.Put(103, lab.Guest{Kind: "qemu", Pool: "shop", Config: config{"net0": "virtio=BC:24:11:00:01:03,bridge=bare"}})
	if r := s.put("root", 103, switchOn); r.status != http.StatusConflict || r.Code != "NOT_MANAGED" {
		t.Errorf("without a managed network: %d %s", r.status, r.text)
	}
}

// A look says for every order what it would change, and changes nothing. What was
// seen can then be ordered, and nothing else.
func TestLook(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.person("viewer", "acme", "role_tenant_viewer", "global", "")
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	add := func(body, field string) string { return strings.TrimSuffix(body, "}") + "," + field + "}" }
	rows := func(status string) (n int) {
		if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE action = 'walls.update' AND status = $1`, status).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for i, tt := range []struct {
		order, says string
		state       string // after it was done
	}{
		{switchOn, "net0 may send only from 10.0.0.3.", held},
		{extras("10.0.0.9"), "10.0.0.9", held},
		{block, "192.0.2.53", held},
		{unlock, "not blocked any more", held},
		{`{"spoofing":{"on":false}}`, "every address again", Open},
	} {
		before, was := s.get(100), s.asWas(100)
		s.lab.Changes()
		look := s.put("root", 100, add(tt.order, `"look":true`))
		if look.status != http.StatusOK || !strings.Contains(strings.Join(look.Data.Changes, " "), tt.says) || look.Data.Seen == "" {
			t.Errorf("a look at %s: %d %s", tt.order, look.status, look.text)
		}
		if look.Data.State != before.State || look.Data.Spoofing.On != before.Spoofing.On || look.Data.Outbound.Blocked != before.Outbound.Blocked || len(look.Data.Spoofing.Extra) != len(before.Spoofing.Extra) {
			t.Errorf("a look at %s says that the guest is %+v, and it is %+v", tt.order, look.Data, before)
		}
		if changes := s.lab.Changes(); len(changes) != 0 || s.asWas(100) != was {
			t.Errorf("a look at %s changed %q", tt.order, changes)
		}
		if r := s.put("root", 100, add(tt.order, `"seen":"`+look.Data.Seen+`"`)); r.status != http.StatusOK || r.Data.State != tt.state {
			t.Errorf("%s after a look: %d %s", tt.order, r.status, r.text)
		}
		if ok, no := rows("success"), rows("failure"); ok != i+1 || no != 0 {
			t.Errorf("after %s the audit log has %d changes and %d refusals", tt.order, ok, no)
		}
	}
	// It refuses what the order would be refused for, and leaves no row for that.
	if r := s.put("root", 100, add(extras("10.0.0.1"), `"look":true`)); r.status != http.StatusBadRequest {
		t.Errorf("a look at the gateway: %d %s", r.status, r.text)
	}
	s.lab.GuestSet(100, "ipfilter-net0", "by hand", "10.0.0.7")
	if r := s.put("root", 100, add(switchOn, `"look":true`)); r.status != http.StatusConflict || r.Code != "LIST_IN_THE_WAY" {
		t.Errorf("a look at a guest with a list of a person: %d %s", r.status, r.text)
	}
	if r := s.put("root", 100, `{"look":true}`); r.status != http.StatusBadRequest {
		t.Errorf("a look at nothing: %d %s", r.status, r.text)
	}
	if no := rows("failure"); no != 0 {
		t.Errorf("looks left %d rows", no)
	}
	// It needs the same right as the order.
	if r := s.put("viewer", 101, add(switchOn, `"look":true`)); r.status != http.StatusForbidden {
		t.Errorf("a viewer looks at an order: %d %s", r.status, r.text)
	}
	if r := s.put("admin", 101, add(`{"spoofing":{"on":false}}`, `"look":true`)); r.status != http.StatusForbidden {
		t.Errorf("a tenant looks at switching it off: %d %s", r.status, r.text)
	}
}

// What people typed in is stored here only, so no list of Proxmox says that it is lost. A look
// names all of it, and what their own rules still let out.
func TestLookNamesWhatIsLost(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.lab.Wall(100, setting{"enable": 1, "policy_in": "ACCEPT"}, setting{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "198.51.100.0/24", "proto": "tcp", "dport": "443", "comment": "partner"},
		setting{"type": "group", "action": "web", "enable": 1}, setting{"type": "out", "action": "ACCEPT", "enable": 0, "dest": "9.9.9.9"}, setting{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "in"})
	const (
		stillOut = "What rules of people let out still goes out: “out ACCEPT to 198.51.100.0/24 tcp port 443 partner”, “group web”."
		noServer = "It is forgotten that the guest has no name servers."
		servers  = "The name servers that were typed in are forgotten: 192.0.2.7."
		reach    = "What the guest may reach all the same is forgotten: 192.0.2.1 with tcp port 443 (shop), 2001:db8::/32 with icmp, 0.0.0.0/0."
		shared   = "These extra addresses are given up: 10.0.0.9 at net0 (shared)."
	)
	all := []string{stillOut, noServer, servers, reach, shared, "These extra addresses are given up: 10.0.0.8 at net0."}
	for _, tt := range []struct {
		order string
		says  []string // of all
		after string   // the extra addresses, whether it is blocked, the name servers and the destinations
	}{
		{`{"spoofing":{"on":true,"extra":[{"card":"net0","address":"10.0.0.9","note":"shared"}]}}`, nil, "[{net0 10.0.0.9 shared}] false [] true []"},
		{`{"outbound":{"blocked":true,"dns":["192.0.2.7"],"allowed":[{"to":"192.0.2.1","proto":"tcp","ports":"443","note":"shop"},{"to":"2001:db8::/32","proto":"icmp"},{"to":"0.0.0.0/0"}]}}`, []string{stillOut},
			"[{net0 10.0.0.9 shared}] true [192.0.2.7] false [{192.0.2.1 tcp 443 shop} {2001:db8::/32 icmp  } {0.0.0.0/0   }]"},
		{unlock, []string{servers, reach}, "[{net0 10.0.0.9 shared}] false [] true []"},
		{unlock, nil, "[{net0 10.0.0.9 shared}] false [] true []"},
		{`{"outbound":{"blocked":true,"dns":[]}}`, []string{stillOut}, "[{net0 10.0.0.9 shared}] true [] false []"},
		{unlock, []string{noServer}, "[{net0 10.0.0.9 shared}] false [] true []"},
		{`{"spoofing":{"extra":[{"card":"net0","address":"10.0.0.8"}]}}`, []string{shared}, "[{net0 10.0.0.8 }] false [] true []"},
		{`{"spoofing":{"on":false}}`, []string{all[len(all)-1]}, "[] false [] true []"},
	} {
		look := s.put("root", 100, strings.TrimSuffix(tt.order, "}")+`,"look":true}`)
		for _, line := range all {
			if says := slices.Contains(look.Data.Changes, line); says != slices.Contains(tt.says, line) {
				t.Errorf("a look at %s says %v: %s\n%q", tt.order, says, line, look.Data.Changes)
			}
		}
		if r := s.put("root", 100, strings.TrimSuffix(tt.order, "}")+`,"seen":"`+look.Data.Seen+`"}`); r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", tt.order, r.status, r.text)
		}
		a := s.get(100)
		if got := fmt.Sprint(a.Spoofing.Extra, a.Outbound.Blocked, a.Outbound.DNS, a.Outbound.DNS == nil, a.Outbound.Allowed); got != tt.after {
			t.Errorf("after %s it is %s, want %s", tt.order, got, tt.after)
		}
	}
}

// A program looks with a GET, because each PUT of a token counts as a change and leaves a
// row. It hears the same as from a PUT that only looks, and needs the same right.
func TestLookInTheAddress(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.person("viewer", "acme", "role_tenant_viewer", "global", "")
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	all := principal.Connections{All: true}
	walls, reads := s.token("acme", all, "walls:write"), s.token("acme", all, "vms:read")
	rows := func() (n int) {
		if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE action <> 'apitoken.denied'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	look := func(user, token string, fields ...string) reply {
		t.Helper()
		q := url.Values{}
		for i := 0; i < len(fields); i += 2 {
			q.Set(fields[i], fields[i+1])
		}
		var headers []string
		if token != "" {
			headers = []string{"Authorization", token}
		}
		return s.ask(user, "GET", s.path(100)+"?"+q.Encode(), "", headers...)
	}
	s.on(100)
	s.lab.Changes()
	was, before := s.asWas(100), rows()
	const extra = `[{"card":"net0","address":"10.0.0.9","note":"shared"}]`
	for order, fields := range map[string][]string{
		block: {"outbound.blocked", "true"},
		`{"outbound":{"blocked":true,"dns":["192.0.2.7"],"allowed":[{"to":"192.0.2.1","proto":"tcp","ports":"443","note":"shop"}]}}`: {"outbound.blocked", "true", "outbound.dns", `["192.0.2.7"]`, "outbound.allowed", `[{"to":"192.0.2.1","proto":"tcp","ports":"443","note":"shop"}]`},
		`{"spoofing":{"extra":` + extra + `}}`: {"spoofing.extra", extra},
		`{"spoofing":{"on":false}}`:            {"spoofing.on", "false"},
	} {
		want := s.put("root", 100, strings.TrimSuffix(order, "}")+`,"look":true}`)
		if r := look("root", "", fields...); r.status != http.StatusOK || r.text != want.text || len(r.Data.Changes) == 0 || r.Data.Seen == s.get(100).Seen {
			t.Errorf("%s: %d %s\nwant %s", order, r.status, r.text, want.text)
		}
	}
	// The short form for pages says the same.
	if long, short := look("root", "", "outbound.blocked", "true"), look("root", "", "outbound", "blocked"); short.status != http.StatusOK || short.text != long.text {
		t.Errorf("the short form: %d %s\nwant %s", short.status, short.text, long.text)
	}
	if r := look("", walls, "outbound.blocked", "true"); r.status != http.StatusOK || !strings.Contains(fmt.Sprint(r.Data.Changes), "192.0.2.53") || r.Data.Name != "web" {
		t.Errorf("a token for walls: %d %s", r.status, r.text)
	}
	if changes := s.lab.Changes(); len(changes) != 0 || s.asWas(100) != was || rows() != before {
		t.Errorf("looks changed %q and left %d rows", changes, rows()-before)
	}
	// Who only looks at guests sees how one is, and not what an order would do.
	for name, r := range map[string]reply{
		"a viewer": look("viewer", "", "outbound.blocked", "true"), "a token that reads": look("", reads, "outbound.blocked", "true"),
		"a tenant who switches it off": look("admin", "", "spoofing.on", "false"),
	} {
		if r.status != http.StatusForbidden {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	if r := look("viewer", "", "other", "x"); r.status != http.StatusOK || r.Data.Name != "web" {
		t.Errorf("a viewer without an order: %d %s", r.status, r.text)
	}
	// What the order would be refused for, and what nobody knows.
	for _, fields := range [][]string{{"outbound.block", "true"}, {"outbound.blocked", "yes"}, {"outbound.blocked", ""}, {"spoofing", "true"}, {"spoofing.extra", `[{"card":"net0","address":"10.0.0.1"}]`}} {
		if r := look("root", "", fields...); r.status != http.StatusBadRequest {
			t.Errorf("%q: %d %s", fields, r.status, r.text)
		}
	}
}

func TestTenantCannotSwitchOff(t *testing.T) {
	s := standing(t)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	apitest.Exec(t, s.k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'MSP', 'msp', now(), now())`)
	const off = `{"spoofing":{"on":false}}`
	if r := s.put("admin", 100, switchOn); r.status != http.StatusOK || r.Data.MayOpen {
		t.Fatalf("a tenant switches it on: %d %s", r.status, r.text)
	}
	s.lab.Changes()
	if r := s.put("admin", 100, off); r.status != http.StatusForbidden {
		t.Errorf("a tenant switches it off: %d %s", r.status, r.text)
	}
	if changes := s.lab.Changes(); len(changes) != 0 || s.get(100).State != held {
		t.Errorf("this was changed: %q", changes)
	}
	if r := s.put("root", 100, off); r.status != http.StatusOK || r.Data.State != Open {
		t.Errorf("the provider switches it off: %d %s", r.status, r.text)
	}
	var actions string
	if err := s.k.DB.QueryRow(t.Context(), `SELECT string_agg(concat_ws(' ', category, action, status, resource_id, details->'changes'->>0), '; ' ORDER BY timestamp, id) FROM audit_logs WHERE category = 'firewall'`).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(actions, "firewall walls.update success 100"); n != 2 || strings.Count(actions, "failure") != 1 {
		t.Errorf("the audit log says %q", actions)
	}
}

// Whatever becomes of an answer, half a wall cuts nothing off, nothing is sent
// twice, and the next click goes on.
func TestHalfAWall(t *testing.T) {
	probe := standing(t)
	probe.on(100)
	steps := len(probe.lab.Changes())
	if steps < 5 {
		t.Fatalf("a wall takes %d changes", steps)
	}
	for name, trouble := range map[string]lab.Trouble{"done without an answer": {Lost: true}, "not done, without an answer": {Away: true}, "refused": {Status: 500, Message: "got no lock"}} {
		for at := range steps {
			t.Run(fmt.Sprintf("%s at %d", name, at), func(t *testing.T) {
				s := standing(t)
				sent := map[string]int{}
				n := 0
				s.lab.Trouble = func(method, path string, form url.Values) *lab.Trouble {
					if method == "GET" {
						return nil
					}
					sent[method+" "+path+" "+form.Encode()]++
					if n++; n == at+1 {
						return &trouble
					}
					return nil
				}
				check := s.guard(rightly(100, "net0", "10.0.0.3", linkOf(t, webMAC)), map[string]lab.Packet{"the web": {VMID: 100, From: "192.0.2.9", Proto: "tcp", Port: 80}})
				r := s.put("root", 100, switchOn)
				if (r.status == http.StatusOK) != trouble.Lost {
					t.Errorf("the answer is %d %s", r.status, r.text)
				}
				if a := s.get(100); !trouble.Lost && a.State != waiting {
					t.Errorf("half a wall is %s", a.State)
				}
				for call, times := range sent {
					if times > 1 {
						t.Errorf("%s was sent %d times", call, times)
					}
				}
				s.lab.Trouble = nil
				if a := s.on(100); a.State != held {
					t.Errorf("after another click it is %+v", a)
				}
				check()
				s.out("10.0.0.5", 100, lab.None)
			})
		}
	}
}
