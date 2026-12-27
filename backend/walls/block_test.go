package walls

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const (
	block  = `{"outbound":{"blocked":true}}`
	unlock = `{"outbound":{"blocked":false}}`
)

// goes sends a packet of a guest from its card net0.
func (s *stage) goes(vmid int, from, to, proto string, port int, want lab.Firewalls) {
	s.Helper()
	if got := s.lab.Leaves(lab.Packet{VMID: vmid, From: from, To: to, Proto: proto, Port: port}); got != want {
		s.Errorf("%s of guest %d to %s port %d leaves through %s, want %s", proto, vmid, to, port, got, want)
	}
}

// asks checks that a guest reaches its name servers, and nobody else.
func (s *stage) asks(vmid int, from string, servers ...string) {
	s.Helper()
	for _, to := range servers {
		s.goes(vmid, from, to, "udp", 53, lab.All)
		s.goes(vmid, from, to, "tcp", 53, lab.All)
		s.goes(vmid, from, to, "tcp", 853, lab.None)
	}
	for _, to := range []string{"192.0.2.53", "9.9.9.9"} {
		if !slices.Contains(servers, to) {
			s.goes(vmid, from, to, "udp", 53, lab.None)
		}
	}
	s.goes(vmid, from, "192.0.2.1", "tcp", 443, lab.None)
	s.goes(vmid, from, "10.0.0.4", "tcp", 22, lab.None)
}

// ordered sends an order, after a look when there is something to see.
func (s *stage) ordered(vmid int, body string) answer {
	s.Helper()
	r := s.put("root", vmid, body)
	if r.status == http.StatusConflict && r.Code == "LOOK_FIRST" {
		r = s.put("root", vmid, strings.TrimSuffix(body, "}")+`,"seen":"`+r.Data.Seen+`"}`)
	}
	if r.status != http.StatusOK {
		s.Fatalf("%s for %d: %d %s", body, vmid, r.status, r.text)
	}
	return r.Data
}

// asWas is all that a wall may change of a guest. A card without a word about its
// firewall has it off.
func (s *stage) asWas(vmid int) string {
	options := s.lab.WallOptions(vmid)
	if len(options) == 0 {
		options = nil
	}
	return strings.ReplaceAll(fmt.Sprint(options, s.lab.Rules(vmid), s.lab.Sets(vmid), s.lab.Guest(vmid).Config), ",firewall=0", "")
}

// Outbound traffic is blocked and opened again. In between a guest always reaches
// its name servers and answers who calls it, and afterwards all is as it was.
func TestBlockOutbound(t *testing.T) {
	mail := setting{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "10.9.0.25", "proto": "tcp", "dport": "25", "comment": "mail"}
	office := setting{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16", "proto": "tcp", "dport": "22"}
	open := setting{"enable": 1, "policy_in": "ACCEPT"}
	for name, tt := range map[string]struct {
		guest   int // web when 0
		before  func(s *stage)
		body    string // of the order, that of block when empty
		servers []string
		others  int     // rules of people that let something out
		options setting // after it
		wakes   int
	}{
		"name servers of the machine": {before: func(s *stage) {
			s.lab.Change(100, func(g *lab.Guest) { g.Config["nameserver"] = "192.0.2.53 2001:db8::53" })
		}, servers: []string{"192.0.2.53"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"name servers of the container": {guest: 101, before: func(s *stage) {
			s.lab.Change(101, func(g *lab.Guest) { g.Config["nameserver"] = "192.0.2.53" })
		}, servers: []string{"192.0.2.53"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"name servers of the network": {before: func(s *stage) {
			apitest.Exec(s.T, s.k, `UPDATE vdc_subnets SET dns_servers = '9.9.9.9, 192.0.2.53' WHERE id = 's'`)
		}, servers: []string{"9.9.9.9", "192.0.2.53"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"name servers of the node": {before: func(s *stage) { s.lab.NameServers("127.0.0.1", "192.0.2.53") },
			servers: []string{"192.0.2.53"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"typed in": {before: func(s *stage) { s.lab.NameServers("192.0.2.53") }, body: `{"outbound":{"blocked":true,"dns":["9.9.9.9"]}}`,
			servers: []string{"9.9.9.9"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"none, says a person": {before: func(s *stage) { s.lab.NameServers("192.0.2.53") }, body: `{"outbound":{"blocked":true,"dns":[]}}`,
			options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"with a firewall that is on": {before: func(s *stage) {
			s.lab.NameServers("192.0.2.53")
			s.lab.Wall(100, open, mail, office)
		}, servers: []string{"192.0.2.53"}, others: 1, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"refused before": {before: func(s *stage) {
			s.lab.NameServers("192.0.2.53")
			s.lab.Wall(100, setting{"enable": 1, "policy_in": "REJECT", "policy_out": "REJECT"}, setting{"type": "out", "action": "ACCEPT", "enable": 1, "comment": "everything"})
			s.lab.Edit("guest/100", func(rules []setting) []setting { return append(rules, office) })
		}, servers: nil, others: -1, options: setting{"enable": 1, "policy_in": "REJECT", "policy_out": "DROP"}},
		"with rules that sleep": {before: func(s *stage) {
			s.lab.NameServers("192.0.2.53")
			s.lab.Wall(100, setting{"policy_out": "REJECT"}, office)
		}, servers: []string{"192.0.2.53"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}, wakes: 1},
		"a card without its firewall": {before: func(s *stage) {
			s.lab.NameServers("192.0.2.53")
			s.second("vmbr0", false)
			s.unfilter(100)
		}, servers: []string{"192.0.2.53"}, options: setting{"enable": 1, "policy_in": "ACCEPT", "policy_out": "DROP"}},
		"in a zone": {before: func(s *stage) {
			s.lab.NameServers("192.0.2.53")
			s.lab.Shelve("group", "pcz-web", "[pc-microseg]")
			s.lab.Edit("group/pcz-web", func([]setting) []setting {
				return []setting{{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80"}}
			})
			s.lab.Wall(100, setting{"enable": 1}, setting{"type": "group", "action": "pcz-web", "enable": 1, "comment": "[pc-microseg] zone pcz-web"}, setting{"type": "in", "action": "DROP", "enable": 1, "log": "notice", "comment": "[pc-microseg] rest"})
		}, servers: []string{"192.0.2.53"}, options: setting{"enable": 1, "policy_out": "DROP"}},
	} {
		for _, held1 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, held %v", name, held1), func(t *testing.T) {
				s := standing(t)
				vmid := max(tt.guest, 100)
				if tt.before != nil {
					tt.before(s)
				}
				if held1 {
					s.on(vmid)
				}
				from, mac := map[int]string{100: "10.0.0.3", 101: "10.0.0.4"}[vmid], map[int]string{100: webMAC, 101: boxMAC}[vmid]
				// These go on the whole time.
				out := rightly(vmid, "net0", from, linkOf(t, mac))
				delete(out, "sends")
				out["asks for an address"] = lab.Packet{VMID: vmid, From: "0.0.0.0", To: "255.255.255.255", Proto: "udp", SourcePort: 68, Port: 67}
				if held1 {
					delete(out, "asks for an address") // it has one
				}
				for _, to := range tt.servers {
					if tt.wakes == 0 {
						out["asks "+to] = lab.Packet{VMID: vmid, From: from, To: to, Proto: "udp", Port: 53}
					}
				}
				in := map[string]lab.Packet{
					"the web":    {VMID: vmid, From: "192.0.2.9", Proto: "tcp", Port: 80},
					"the office": {VMID: vmid, From: "10.9.1.1", Proto: "tcp", Port: 22},
				}
				was := s.asWas(vmid)
				body := tt.body
				if body == "" {
					body = block
				}
				if tt.wakes > 0 && !held1 {
					if r := s.put("root", vmid, body); r.status != http.StatusConflict || r.Code != "LOOK_FIRST" || len(r.Data.Wakes) != tt.wakes || r.Data.Outbound.Blocked {
						t.Fatalf("without a look: %d %s", r.status, r.text)
					}
				}
				check := s.guard(out, in)
				a := s.ordered(vmid, body)
				check()
				state := map[bool]string{true: held, false: Open}[held1]
				if a.State != state || a.Spoofing.On != held1 || !a.Outbound.Blocked || len(a.Problems) != 0 || tt.others >= 0 && a.Outbound.Others != tt.others {
					t.Errorf("afterwards it is %+v, want %s", a, state)
				}
				want := setting{}
				for key, v := range tt.options {
					want[key] = v
				}
				if held1 {
					want["ipfilter"] = 1
				}
				if options := s.lab.WallOptions(vmid); fmt.Sprint(options) != fmt.Sprint(want) {
					t.Errorf("the options are %v, want %v", options, want)
				}
				if tt.others >= 0 {
					s.asks(vmid, from, tt.servers...)
				}
				if tt.others == 1 {
					s.goes(vmid, from, "10.9.0.25", "tcp", 25, lab.All)
				}
				if s.lab.Guest(vmid).Config["net1"] != nil {
					if got := s.lab.Leaves(lab.Packet{VMID: vmid, Card: "net1", From: "198.51.100.7", To: "192.0.2.1", Proto: "tcp", Port: 443}); got != lab.None {
						t.Errorf("the other card sends through %s", got)
					}
				}
				s.lab.Changes()
				if s.ordered(vmid, body); len(s.lab.Changes()) != 0 {
					t.Error("a second time changes something")
				}
				if changes := s.round(); len(changes) != 0 {
					t.Errorf("the job changed %q", changes)
				}

				check = s.guard(out, in)
				if a = s.ordered(vmid, unlock); a.State != state || a.Outbound.Blocked {
					t.Errorf("open again it is %+v", a)
				}
				check()
				if now := s.asWas(vmid); now != was && tt.wakes == 0 {
					t.Errorf("afterwards the guest is\n%s, and was\n%s", now, was)
				}
				if tt.wakes == 0 && tt.others >= 0 {
					s.goes(vmid, from, "192.0.2.1", "tcp", 443, lab.All)
				}
				if rows := s.one(`SELECT count(*) FROM guest_walls`); rows != map[bool]string{true: "1", false: "0"}[held1] {
					t.Errorf("%s rows are left", rows)
				}
			})
		}
	}
}

// What a person allows, and what a request may not say.
func TestAllowedOutbound(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	const allowed = `{"outbound":{"allowed":[{"to":"10.9.0.7/16","proto":"tcp","ports":"443, 8000-8100","note":"updates"},{"to":"198.51.100.9","proto":"udp","ports":"123"},{"to":"2001:db8::/32","proto":"icmp"},{"to":"0.0.0.0/0","proto":"tcp","ports":"80"}]}}`
	for name, tt := range map[string]struct{ body, text string }{
		"nothing":                    {`{"outbound":{}}`, "Say what should change"},
		"a name":                     {`{"outbound":{"allowed":[{"to":"example.com"}]}}`, "example.com is no address and no network"},
		"no destination":             {`{"outbound":{"allowed":[{"proto":"tcp"}]}}`, "is no address and no network"},
		"a protocol nobody knows":    {`{"outbound":{"allowed":[{"to":"10.9.0.1","proto":"gre"}]}}`, "tcp, udp, icmp or any"},
		"ports without a protocol":   {`{"outbound":{"allowed":[{"to":"10.9.0.1","ports":"80"}]}}`, "Ports need the protocol"},
		"no ports":                   {`{"outbound":{"allowed":[{"to":"10.9.0.1","proto":"tcp","ports":"http"}]}}`, "is no port"},
		"a note that forges a line":  {`{"outbound":{"allowed":[{"to":"10.9.0.1","note":"a\nIN ACCEPT"}]}}`, "note"},
		"too many":                   {`{"outbound":{"allowed":[` + strings.TrimSuffix(strings.Repeat(`{"to":"10.9.0.1"},`, 31), ",") + `]}}`, "30"},
		"a name server that is none": {`{"outbound":{"dns":["dns.example"]}}`, "dns.example is no address"},
		"too many name servers":      {`{"outbound":{"dns":["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5","10.0.0.6","10.0.0.7","10.0.0.8","10.0.0.9"]}}`, "8 name servers"},
		"a loopback name server":     {`{"outbound":{"dns":["127.0.0.53"]}}`, "127.0.0.53"},
		"something else":             {`{"outbound":{"blocked":"yes"}}`, "body"},
	} {
		if r := s.put("admin", 100, tt.body); r.status != http.StatusBadRequest || !strings.Contains(r.text, tt.text) {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	if changes := s.lab.Changes(); len(changes) != 0 || s.stored(100) != "none" {
		t.Fatalf("the refusals changed %q", changes)
	}

	// The list alone does nothing.
	if a := s.put("admin", 100, allowed); a.status != http.StatusBadRequest || !strings.Contains(a.Error, "only count while") {
		t.Errorf("without the switch: %d %s", a.status, a.text)
	}
	a := s.put("admin", 100, strings.Replace(allowed, `{"allowed"`, `{"blocked":true,"allowed"`, 1))
	want := "[{10.9.0.0/16 tcp 443,8000:8100 updates} {198.51.100.9 udp 123 } {2001:db8::/32 icmp  } {0.0.0.0/0 tcp 80 }]"
	if a.status != http.StatusOK || fmt.Sprint(a.Data.Outbound.Allowed) != want || fmt.Sprint(a.Data.Outbound.Servers) != "[192.0.2.53]" || a.Data.Outbound.DNS != nil {
		t.Fatalf("%d %s", a.status, a.text)
	}
	const web = "10.0.0.3"
	for _, p := range []struct {
		to, proto string
		port      int
		want      lab.Firewalls
	}{
		{"10.9.4.4", "tcp", 443, lab.All}, {"10.9.4.4", "tcp", 8050, lab.All}, {"10.9.4.4", "tcp", 22, lab.None}, {"10.9.4.4", "udp", 443, lab.None},
		{"198.51.100.9", "udp", 123, lab.All}, {"198.51.100.8", "udp", 123, lab.None}, {"192.0.2.1", "tcp", 80, lab.All}, {"200.0.2.1", "tcp", 80, lab.All},
		{"192.0.2.53", "udp", 53, lab.All}, {"192.0.2.1", "tcp", 81, lab.None},
	} {
		s.goes(100, web, p.to, p.proto, p.port, p.want)
	}
	six := lab.Packet{VMID: 100, From: "2001:db8::3", To: "2001:db8::9", Proto: "ipv6-icmp", ICMP: "echo-request"}
	if got := s.lab.Leaves(six); got != lab.All {
		t.Errorf("a ping to an allowed network leaves through %s", got)
	}
	for _, r := range s.lab.Rules(100) {
		if !strings.HasPrefix(r, "out ACCEPT ") || !strings.Contains(r, Mark) {
			t.Errorf("a rule is %q", r)
		}
	}

	// A shorter list takes only that away, and the rest stays as it is.
	s.lab.Changes()
	s.must(100, `{"outbound":{"allowed":[{"to":"198.51.100.9","proto":"udp","ports":"123"}]}}`)
	for _, call := range s.lab.Changes() {
		if !strings.HasPrefix(call, "DELETE ") || !strings.Contains(call, "/rules/") {
			t.Errorf("a shorter list did %s", call)
		}
	}
	s.goes(100, web, "10.9.4.4", "tcp", 443, lab.None)
	s.goes(100, web, "198.51.100.9", "udp", 123, lab.All)
	s.goes(100, web, "192.0.2.53", "udp", 53, lab.All)

	// A tenant may open it again, because it protects nobody but the guest.
	if r := s.put("admin", 100, unlock); r.status != http.StatusOK || r.Data.Outbound.Blocked || s.stored(100) != "none" {
		t.Errorf("a tenant opens it: %d %s", r.status, r.text)
	}
	if log := s.one(`SELECT string_agg(details->'outbound'->>'blocked', ' ' ORDER BY timestamp, id) FROM audit_logs WHERE action = 'walls.update' AND status = 'success'`); log != "true true false" {
		t.Errorf("the audit log says %q", log)
	}
}

// Nothing would be blocked while the firewall of the cluster is off, and nobody is
// cut off from name servers that are not known.
func TestOutboundNeedsTheCluster(t *testing.T) {
	s := standing(t)
	if r := s.put("root", 100, block); r.status != http.StatusConflict || r.Code != "NO_NAME_SERVERS" {
		t.Errorf("without a name server: %d %s", r.status, r.text)
	}
	s.lab.NameServers("192.0.2.53")
	s.lab.Firewall(false)
	if r := s.put("root", 100, block); r.status != http.StatusConflict || r.Code != "CLUSTER_FIREWALL_OFF" {
		t.Errorf("without the firewall of the cluster: %d %s", r.status, r.text)
	}
	if changes := s.lab.Changes(); len(changes) != 0 || s.stored(100) != "none" {
		t.Errorf("the refusals changed %q", changes)
	}
	s.lab.Firewall(true)
	s.must(100, block)
	s.lab.Firewall(false)
	if a := s.get(100); a.State != waiting || !strings.Contains(fmt.Sprint(a.Problems), "firewall of the cluster is off") {
		t.Errorf("switched off later: %+v", a)
	}
	if r := s.put("root", 100, unlock); r.status != http.StatusOK || r.Data.State != Open {
		t.Errorf("open again: %d %s", r.status, r.text)
	}
}

// Whatever becomes of an answer, the guest reaches its name servers at each moment,
// nothing is sent twice, and the job finishes. The same holds for the way back, and
// for a server that stops in the middle.
func TestHalfABlock(t *testing.T) {
	for _, way := range []string{"on", "off", "both off"} {
		steps := 0
		prepare := func(t *testing.T) *stage {
			s := standing(t)
			s.lab.NameServers("192.0.2.53", "9.9.9.9")
			s.lab.Wall(100, setting{"enable": 0}, setting{"type": "out", "action": "ACCEPT", "enable": 0, "comment": "mine"})
			s.unfilter(100)
			if way == "off" {
				s.must(100, block)
			} else if way == "both off" {
				s.must(100, `{"spoofing":{"on":true},"outbound":{"blocked":true}}`)
			}
			s.lab.Changes()
			return s
		}
		order := map[string]string{"on": block, "off": unlock, "both off": `{"spoofing":{"on":false},"outbound":{"blocked":false}}`}[way]
		probe := prepare(t)
		probe.must(100, order)
		if steps = len(probe.lab.Changes()); steps < 5 {
			t.Fatalf("%s takes %d changes", way, steps)
		}
		done := probe.asWas(100)
		for name, trouble := range map[string]lab.Trouble{"done without an answer": {Lost: true}, "not done, without an answer": {Away: true}, "refused": {Status: 500, Message: "got no lock"}} {
			for at := range steps {
				t.Run(fmt.Sprintf("%s, %s at %d", way, name, at), func(t *testing.T) {
					s := prepare(t)
					sent, n := map[string]int{}, 0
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
					out := map[string]lab.Packet{"asks": {VMID: 100, From: "10.0.0.3", To: "192.0.2.53", Proto: "udp", Port: 53}, "asks the other": {VMID: 100, From: "10.0.0.3", To: "9.9.9.9", Proto: "tcp", Port: 53}}
					check := s.guard(out, map[string]lab.Packet{"the web": {VMID: 100, From: "192.0.2.9", Proto: "tcp", Port: 80}})
					r := s.put("root", 100, order)
					if (r.status == http.StatusOK) != trouble.Lost {
						t.Errorf("the answer is %d %s", r.status, r.text)
					}
					if a := s.get(100); !trouble.Lost && a.State != waiting {
						t.Errorf("half of it is %s", a.State)
					}
					for call, times := range sent {
						if times > 1 {
							t.Errorf("%s was sent %d times", call, times)
						}
					}
					s.lab.Trouble = nil
					s.round()
					check()
					if now := s.asWas(100); now != done {
						t.Errorf("after the job the guest is\n%s, want\n%s", now, done)
					}
					if rows := s.one(`SELECT count(*) FROM guest_walls`); (rows == "1") != (way == "on") {
						t.Errorf("%s rows are left", rows)
					}
				})
			}
		}
	}
}

// Name servers are followed. One that a running guest still asks stays until its
// next start.
func TestFollowsNameServers(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.must(100, block)
	s.lab.NameServers("9.9.9.9")
	s.round()
	s.asks(100, "10.0.0.3", "9.9.9.9", "192.0.2.53")
	if a := s.get(100); a.State != Open || len(a.Problems) != 0 {
		t.Errorf("the page shows %+v", a)
	}
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("a second look changed %q", changes)
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Since = time.Now().Add(slack + 2*time.Second) })
	s.round()
	s.asks(100, "10.0.0.3", "9.9.9.9")

	// Without any the old ones stay, because nobody knows better.
	s.lab.NameServers()
	s.lab.Change(100, func(g *lab.Guest) { g.Status = "stopped" })
	s.round()
	s.asks(100, "10.0.0.3", "9.9.9.9")
	if a := s.get(100); !strings.Contains(fmt.Sprint(a.Problems), "name server") {
		t.Errorf("the page shows %+v", a)
	}
}

// The job puts our rules back, and leaves alone what is not ours. A policy that
// somebody changed by hand is only shown.
func TestBlockKeepsRight(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	mine := setting{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "10.9.0.25", "comment": "mine"}
	s.must(100, `{"outbound":{"blocked":true,"allowed":[{"to":"10.9.1.0/24"}]}}`)
	s.lab.Edit("guest/100", func(rules []setting) []setting {
		stale := setting{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "203.0.113.1", "comment": Mark + " allowed"}
		rules[0]["dest"] = "203.0.113.2"                    // somebody changed one of ours
		return append(append(rules, stale, rules[1]), mine) // and one of them is there twice
	})
	s.round()
	s.asks(100, "10.0.0.3", "192.0.2.53")
	s.goes(100, "10.0.0.3", "10.9.1.7", "tcp", 443, lab.All)
	s.goes(100, "10.0.0.3", "203.0.113.1", "tcp", 443, lab.None)
	s.goes(100, "10.0.0.3", "203.0.113.2", "tcp", 443, lab.None)
	s.goes(100, "10.0.0.3", "10.9.0.25", "tcp", 443, lab.All)
	if rules := s.lab.Rules(100); len(rules) != 4 || rules[3] != "out ACCEPT 10.9.0.25 mine" {
		t.Errorf("the rules are %q", rules)
	}
	options := s.lab.WallOptions(100)
	options["policy_out"] = "ACCEPT"
	s.lab.Edit("guest/100", func(rules []setting) []setting { return rules })
	rules := []setting{}
	s.lab.Edit("guest/100", func(all []setting) []setting { rules = all; return all })
	s.lab.Wall(100, options, rules...)
	if changes := s.round(); len(changes) != 0 {
		t.Errorf("the job changed %q", changes)
	}
	if a := s.get(100); a.State != "changed" || !strings.Contains(fmt.Sprint(a.Problems), "what goes out") {
		t.Errorf("the page shows %+v", a)
	}
	if a := s.must(100, block); a.State != Open || s.lab.WallOptions(100)["policy_out"] != "DROP" {
		t.Errorf("put right it is %+v", a)
	}
}

// Only what a feature or the first protection needs stays when one of the two goes.
func TestOneWithoutTheOther(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.second("vmbr0", false) // on no managed network, and without its firewall
	was := s.asWas(100)
	s.ordered(100, `{"spoofing":{"on":true},"outbound":{"blocked":true}}`)
	s.out("10.0.0.5", 100, lab.None)
	s.asks(100, "10.0.0.3", "192.0.2.53")
	a := s.must(100, `{"spoofing":{"on":false}}`)
	if a.State != Open || !a.Outbound.Blocked || a.Spoofing.On || len(s.lab.Sets(100)) != 0 || s.lab.WallOptions(100)["ipfilter"] != nil {
		t.Errorf("only blocked: %+v with %v and %v", a, s.lab.Sets(100), s.lab.WallOptions(100))
	}
	s.asks(100, "10.0.0.3", "192.0.2.53")
	s.asks(100, "10.0.0.5", "192.0.2.53") // it may use another address, and is still blocked
	s.on(100)
	if a = s.must(100, unlock); a.State != held || a.Outbound.Blocked {
		t.Errorf("only held: %+v", a)
	}
	s.out("10.0.0.3", 100, lab.All)
	s.out("10.0.0.5", 100, lab.None)
	if line := fmt.Sprint(s.lab.Guest(100).Config["net1"]); strings.Contains(line, "firewall=1") {
		t.Errorf("the card that needs no firewall any more is %s", line)
	}
	s.must(100, `{"spoofing":{"on":false}}`)
	if now := s.asWas(100); now != was {
		t.Errorf("without both the guest is\n%s, and was\n%s", now, was)
	}
}

// Proxmox cuts the last byte of some letters off a comment. The rule is still ours, and
// is there once.
func TestNoteThatProxmoxCuts(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	for _, note := range []string{"déjà", "Š", "СССР", "vu", "à la carte"} {
		s.must(100, `{"outbound":{"blocked":true,"allowed":[{"to":"10.9.1.0/24","note":"`+note+`"}]}}`)
		s.goes(100, "10.0.0.3", "10.9.1.7", "tcp", 443, lab.All)
		s.goes(100, "10.0.0.3", "10.9.2.7", "tcp", 443, lab.None)
		if n := strings.Count(strings.Join(s.lab.Rules(100), "\n"), "10.9.1.0/24"); n != 1 {
			t.Errorf("%s: %d rules", note, n)
		}
		if did := s.round(); len(did) != 0 {
			t.Errorf("%s: the job changes %q", note, did)
		}
	}
	s.must(100, unlock)
	if got := s.lab.Rules(100); len(got) != 0 {
		t.Errorf("these rules are left: %q", got)
	}
}

// Whatever a version of Proxmox may do to a comment, the job never adds without end.
func TestNoteThatNobodyKnows(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	s.must(100, block)
	s.lab.Changed = func(string) {
		s.lab.Edit("guest/100", func(rows []setting) []setting {
			for _, r := range rows {
				if text, _ := r["comment"].(string); strings.Contains(text, "allowed") && !strings.HasSuffix(text, "?") {
					r["comment"] = text + "?"
				}
			}
			return rows
		})
	}
	s.put("root", 100, `{"outbound":{"blocked":true,"allowed":[{"to":"10.9.1.0/24","note":"office"}]}}`)
	for range 5 {
		s.round()
	}
	if n := strings.Count(strings.Join(s.lab.Rules(100), "\n"), "10.9.1.0/24"); n < 1 || n > 2 {
		t.Errorf("%d rules", n)
	}
	s.goes(100, "10.0.0.3", "10.9.1.7", "tcp", 443, lab.All)
}
