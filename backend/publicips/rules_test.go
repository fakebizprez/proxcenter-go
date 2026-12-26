package publicips

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func opens(all ...string) (out []object) {
	for _, one := range all {
		part := append(strings.Split(one, "|"), "", "", "", "")
		out = append(out, object{"proto": part[0], "ports": part[1], "from": part[2], "note": part[3]})
	}
	return out
}

// Nothing comes in by the card but what the tenant opened, whatever other rules the
// guest has. The other cards do not notice any of it.
func TestOpen(t *testing.T) {
	s := newStage(t)
	s.guests()
	s.lab.Shelve("group", "pcz-web", "[pc-microseg]")
	s.lab.Edit("group/pcz-web", func([]object) []object {
		return []object{{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "5432", "enable": 1}}
	})
	s.lab.Change(100, func(g *lab.Guest) { g.Config["net0"] = g.Config["net0"].(string) + ",firewall=1" })
	// A person lets SSH in, and a zone is at the end.
	s.lab.Wall(100, object{"enable": 1, "policy_in": "DROP"},
		object{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "enable": 1},
		object{"type": "group", "action": "pcz-web", "enable": 1, "comment": "[pc-microseg]"},
		object{"type": "in", "action": "DROP", "enable": 1, "comment": "[pc-microseg] last"})
	id := s.take(s.pool(nil), "203.0.113.10")
	at := mine + "/" + id
	const near, far = "198.51.100.7", "192.0.2.99"
	lets := func(when, want string) {
		t.Helper()
		var got []string
		for _, p := range []lab.Packet{
			{Card: "net1", From: far, Proto: "tcp", Port: 443}, {Card: "net1", From: near, Proto: "tcp", Port: 8080}, {Card: "net1", From: far, Proto: "tcp", Port: 8080}, {Card: "net1", From: far, Proto: "icmp", ICMP: "echo-request"}, {Card: "net1", From: far, Proto: "udp", Port: 53},
			{Card: "net1", From: near, Proto: "tcp", Port: 22}, {Card: "net1", From: near, Proto: "tcp", Port: 5432},
			{From: far, Proto: "tcp", Port: 443}, {From: "10.0.0.9", Proto: "tcp", Port: 22}, {From: "10.0.0.9", Proto: "tcp", Port: 5432},
		} {
			p.VMID = 100
			verdict, _ := s.lab.Verdict(p)
			got = append(got, map[bool]string{true: "+", false: "-"}[verdict == "ACCEPT"])
		}
		if all := strings.Join(got, ""); all != want {
			t.Errorf("%s: %s, want %s", when, all, want)
		}
	}
	const private = " -++"
	expect := func(when, public string) { t.Helper(); lets(when, public+strings.TrimSpace(private)) }

	// Openings can be set before there is a guest.
	if r := s.want(200, "ann", "PUT", at, object{"open": opens("tcp|80, 443||the shop")}); fmt.Sprint(r.body["open"]) != "[map[from: note:the shop ports:80,443 proto:tcp]]" {
		t.Errorf("the openings are %s", r.Body)
	}
	s.on(id, 100, "public")
	expect("with the shop open", "+------")
	same(t, "the rules", s.lab.Rules(100), "[in ACCEPT tcp 80,443 [pc-public] the shop in DROP [pc-public] all else in ACCEPT tcp 22 group pcz-web [pc-microseg] in DROP [pc-microseg] last]")

	// What stays open is so at every moment, and what is not named is never open.
	s.lab.Changed = func(call string) {
		if got, _ := s.lab.Verdict(lab.Packet{VMID: 100, Card: "net1", From: far, Proto: "tcp", Port: 443}); got != "ACCEPT" {
			t.Errorf("after %s the shop is closed", call)
		}
		if got, _ := s.lab.Verdict(lab.Packet{VMID: 100, Card: "net1", From: far, Proto: "tcp", Port: 8080}); got != "DROP" {
			t.Errorf("after %s port 8080 is open to everybody", call)
		}
	}
	s.want(200, "ann", "PUT", at, object{"open": opens("tcp|443", "tcp|8000-8100|198.51.100.200/24", "icmp")})
	s.lab.Changed = nil
	expect("with three openings", "++-+---")
	if got := strings.Join(s.lab.Rules(100), "; "); strings.Contains(got, "the shop") || strings.Count(got, "[pc-public]") != 4 {
		t.Errorf("the rules are %s", got)
	}
	s.lab.Changes()
	s.want(200, "ann", "PUT", at, object{"note": "web shop"})
	r := s.want(200, "ann", "PUT", at, object{"open": opens("tcp|443", "tcp|443", "tcp|8000:8100|198.51.100.0/24", "icmp||0.0.0.0/0")})
	if did := s.lab.Changes(); len(did) != 0 || r.text("note") != "web shop" || len(r.body["open"].([]any)) != 3 {
		t.Errorf("the same openings changed %q: %s", did, r.Body)
	}

	// Somebody puts a rule above ours. It counts first, and the address says so. An opening
	// that is saved does not push it away, and the next attachment does.
	s.lab.Edit("guest/100", func(rows []object) []object {
		return append([]object{{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "22", "enable": 1}, {"type": "in", "action": "ACCEPT", "iface": "net0", "enable": 1}, {"type": "in", "action": "ACCEPT", "enable": 0}, {"type": "out", "action": "ACCEPT", "enable": 1}}, rows...)
	})
	if got := s.want(200, "ann", "GET", at, nil).body["alsoOpen"]; fmt.Sprint(got) != "[in ACCEPT tcp port 22]" {
		t.Errorf("also open is %v", got)
	}
	s.want(200, "ann", "PUT", at, object{"open": opens("udp|53")})
	if got, _ := s.lab.Verdict(lab.Packet{VMID: 100, Card: "net1", From: far, Proto: "tcp", Port: 22}); got != "ACCEPT" {
		t.Error("an opening moved the rule of somebody")
	}
	s.on(id, 100, "public")
	if got, _ := s.lab.Verdict(lab.Packet{VMID: 100, Card: "net1", From: far, Proto: "tcp", Port: 22}); got != "DROP" || fmt.Sprint(s.want(200, "ann", "GET", at, nil).body["alsoOpen"]) != "[]" {
		t.Error("putting it on the guest again does not close it")
	}

	// They follow the address to the next guest, and nothing of them stays at the old one.
	s.off(id)
	if got := strings.Join(s.lab.Rules(100), "; "); strings.Contains(got, "[pc-public]") || strings.Count(got, "pc-microseg") != 2 {
		t.Errorf("off the guest it has the rules %s", got)
	}
	s.on(id, 101, "public")
	if got, _ := s.lab.Verdict(lab.Packet{VMID: 101, Card: "net1", From: far, Proto: "udp", Port: 53}); got != "ACCEPT" {
		t.Error("the opening did not follow the address")
	}
	if got, _ := s.lab.Verdict(lab.Packet{VMID: 101, Card: "net1", From: far, Proto: "tcp", Port: 443}); got != "DROP" {
		t.Error("an old opening followed the address")
	}
	if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE resource_type = 'public_ip' AND action = 'update' AND user_id = 'ann' AND details->'open' IS NOT NULL`); n == 0 {
		t.Error("the openings are not in the log")
	}
}

func TestOpenRefuses(t *testing.T) {
	s := newStage(t)
	s.guests()
	s.exec(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1'), ('n2', 'v1', 'pve2')`)
	pool := s.pool(nil)
	id := s.take(pool, "203.0.113.10")
	at := mine + "/" + id
	many := []string{}
	for port := range 21 {
		many = append(many, fmt.Sprint("tcp|", port+1))
	}
	for name, body := range map[string]any{
		"no ports": object{"open": opens("tcp")}, "ports of ICMP": object{"open": opens("icmp|8")}, "another protocol": object{"open": opens("gre")}, "a port that is none": object{"open": opens("tcp|70000")},
		"a name": object{"open": opens("tcp|443|example.test")}, "IPv6": object{"open": opens("tcp|443|2001:db8::/32")}, "too many": object{"open": opens(many...)}, "a set of the cluster": object{"open": opens("tcp|443|+dc/office")},
		"two lines": object{"open": opens("tcp|443||a\nb")}, "a long note": object{"note": strings.Repeat("x", 201)}, "nothing": object{}, "a field nobody knows": object{"opens": opens("tcp|443")},
	} {
		if r := s.ask("ann", "PUT", at, body); r.Code != 400 || r.text("code") != "INVALID" {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	// A form shows what is wrong at the field where somebody typed it.
	for field, open := range map[string][]object{"open.1.ports": opens("tcp|443", "tcp|70000"), "open.0.proto": opens("gre"), "open.2.from": opens("icmp", "udp|53", "tcp|443|web"), "open.0.note": opens("tcp|443||a\nb"), "open": opens(many...)} {
		if r := s.ask("ann", "PUT", at, object{"open": open}); r.text("field") != field {
			t.Errorf("the field is %q, want %q: %s", r.text("field"), field, r.Body)
		}
	}
	s.on(id, 100, "public")
	body := object{"open": opens("tcp|443")}
	for user, status := range map[string]int{"olga": 403, "vic": 403, "bob": 404, "root": 200, "ann": 200} {
		s.want(status, user, "PUT", at, body)
	}

	// A guest that left the vDC is somebody else's, and so are its rules.
	s.lab.Change(100, func(g *lab.Guest) { g.Pool = "vdc-beta-two" })
	s.lab.Changes()
	if r := s.ask("ann", "PUT", at, object{"open": opens("tcp|22")}); r.Code != 409 || r.text("code") != "PUBLIC_IP_GUEST_LEFT" || len(s.lab.Changes()) != 0 {
		t.Errorf("a guest that left: %d %s", r.Code, r.Body)
	}
	s.guests()
	s.on(id, 100, "public")

	// Another guest got the number. Its rules are its own.
	s.lab.Put(100, lab.Guest{Kind: "qemu", Node: "pve1", Pool: "vdc-acme-shop", Config: object{"name": "new", "smbios1": "uuid=new"}})
	s.lab.Changes()
	if r := s.ask("ann", "PUT", at, object{"open": opens("tcp|22")}); r.Code != 502 || len(s.lab.Changes()) != 0 {
		t.Errorf("another guest with the number: %d %s", r.Code, r.Body)
	}

	// What could not be written is an error, and the address goes on saying so.
	s.guests()
	s.on(id, 100, "public")
	s.lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "POST" {
			return &lab.Trouble{Status: 500, Message: "no space on pve1"}
		}
		return nil
	}
	if r := s.ask("ann", "PUT", at, object{"open": opens("tcp|25")}); r.Code != 502 || r.text("code") != "PUBLIC_IP_RULES" || !strings.Contains(r.text("error"), "no space") {
		t.Errorf("a firewall that says no: %d %s", r.Code, r.Body)
	}
	s.lab.Trouble = nil
	if a := s.until(id, "attached"); !strings.Contains(fmt.Sprint(a["problems"]), "no space on (host)") { // tenants hear no names of nodes
		t.Errorf("the address says %v", a["problems"])
	}
	if r := s.want(200, "ann", "PUT", at, object{"open": opens("tcp|25")}); fmt.Sprint(r.body["problems"]) != "[]" {
		t.Errorf("after it worked the address says %v", r.body["problems"])
	}

	s.off(id)
	s.want(200, "ann", "DELETE", at, nil)
	if r := s.ask("ann", "PUT", at, body); r.Code != 409 || r.text("code") != "PUBLIC_IP_RESTS" {
		t.Errorf("an address that rests: %d %s", r.Code, r.Body)
	}
	other := s.take(pool, "203.0.113.11")
	s.exec(`UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b' WHERE id = '` + other + `'`)
	if r := s.ask("ann", "PUT", mine+"/"+other, body); r.Code != 409 || r.text("code") != "PUBLIC_IP_OWNED" {
		t.Errorf("an address of a balancer: %d %s", r.Code, r.Body)
	}
	if r := s.want(200, "ann", "PUT", mine+"/"+other, object{"note": "front"}); r.text("note") != "front" || r.text("holder") != "balancer" {
		t.Errorf("the note of an address of a balancer: %s", r.Body)
	}
}

// Proxmox cuts the last byte of some letters off a comment. The rule is still ours, and
// is there once. Whatever else a version of it does to one, rules do not pile up.
func TestNoteThatProxmoxCuts(t *testing.T) {
	s := newStage(t)
	s.guests()
	id := s.take(s.pool(nil), "203.0.113.10")
	s.on(id, 100, "public")
	at := mine + "/" + id
	count := func(when string, least, most int) {
		t.Helper()
		if n := strings.Count(strings.Join(s.lab.Rules(100), "\n"), "tcp 443"); n < least || n > most {
			t.Errorf("%s: %d rules: %q", when, n, s.lab.Rules(100))
		}
		if got, _ := s.lab.Verdict(lab.Packet{VMID: 100, Card: "net1", From: "192.0.2.99", Proto: "tcp", Port: 443}); got != "ACCEPT" {
			t.Errorf("%s: the port is closed", when)
		}
	}
	for _, note := range []string{"café déjà", "Š", "shop"} {
		r := s.want(200, "ann", "PUT", at, object{"open": opens("tcp|443||" + note)})
		if fmt.Sprint(r.body["problems"]) != "[]" || opens("tcp|443||" + note)[0]["note"] != r.body["open"].([]any)[0].(object)["note"] {
			t.Errorf("%s: %s", note, r.Body)
		}
		count(note, 1, 1)
		s.lab.Changes()
		s.want(200, "ann", "PUT", at, object{"open": opens("tcp|443||" + note)})
		if did := s.lab.Changes(); len(did) != 0 {
			t.Errorf("%s once more: %q", note, did)
		}
	}
	s.want(200, "ann", "PUT", at, object{"open": opens("tcp|443||à", "tcp|443||Š")}) // the same for Proxmox
	count("two that end alike", 1, 1)

	s.lab.Changed = func(string) {
		s.lab.Edit("guest/100", func(rows []object) []object {
			for _, r := range rows {
				if text, _ := r["comment"].(string); strings.Contains(text, "odd") && !strings.HasSuffix(text, "?") {
					r["comment"] = text + "?"
				}
			}
			return rows
		})
	}
	for range 5 {
		s.ask("ann", "PUT", at, object{"open": opens("tcp|443||odd")})
	}
	count("a note that nobody knows again", 1, 3)
}
