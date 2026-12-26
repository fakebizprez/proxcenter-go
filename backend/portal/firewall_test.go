package portal_test

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

type entry = map[string]any

const wallRule = "[pc-wall] name server"

// ruled gives web-01 a firewall that is on, with two own rules around one of ours.
func ruled(s *portaltest.Stage) {
	s.Lab.Firewall(true)
	s.Lab.Wall(100, entry{"enable": 1, "policy_in": "DROP"},
		entry{"type": "in", "action": "ACCEPT", "enable": 1, "source": "192.0.2.0/24", "proto": "tcp", "dport": "22", "comment": "from the office"},
		entry{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "10.20.0.2", "proto": "udp", "dport": "53", "comment": wallRule},
		entry{"type": "in", "action": "ACCEPT", "enable": 1, "macro": "HTTPS"},
		entry{"type": "in", "action": "DROP", "enable": 0, "source": "203.0.113.7", "comment": "noise"})
}

func rules(s *portaltest.Stage, want ...string) {
	s.Helper()
	if got := s.Lab.Rules(100); !slices.Equal(got, want) {
		s.Errorf("the rules are %q, want %q", got, want)
	}
}

func TestFirewallPage(t *testing.T) {
	s := portaltest.New(t)
	ruled(s)
	const office, ours, noise = "in ACCEPT 192.0.2.0/24 tcp 22 from the office", "out ACCEPT 10.20.0.2 udp 53 " + wallRule, "off in DROP 203.0.113.7 noise"
	b := s.As(portaltest.Admin)
	page := b.Open(web).Has("Firewall rules", "asked from top to bottom", "Let in", "192.0.2.0/24", "TCP 22", "from the office", "HTTPS", "Do not let in", "203.0.113.7", "noise", "By ProxCenter, for its wall").
		Lacks("[pc-", "The firewall of the whole cluster is off")
	page.Offers("Add a rule", "What else comes in", "Change of rule 1", "Delete of rule 1", "Up of rule 3").Withholds("Change of rule 2", "Delete of rule 2", "Up of rule 2", "Up of rule 1", "Switch the firewall on")

	// A new one comes on top.
	page = page.Follow("Add a rule").At(web + "/firewall/rules/new")
	page.Press("Add the rule", "source", "10.20.0.300").Is(400).Has("“10.20.0.300” is no address")
	page.Press("Add the rule", "dport", "80").Is(400).Has("Ports need a protocol that has them")
	page.Press("Add the rule", "comment", " [pc-wall] mine").Is(400).Has("A comment cannot start with [pc-")
	rules(s, office, ours, "in ACCEPT", noise)
	page = page.Press("Add the rule", "type", "out", "action", "REJECT", "dest", "198.51.100.0/24", "proto", "tcp", "dport", "25", "comment", "no mail").At(web).Has("The rule “Do not let out, and say so, to 198.51.100.0/24, TCP 25” is there. It is on top, so it is asked first.", "Do not let out, and say so", "198.51.100.0/24", "TCP 25", "no mail")
	rules(s, "out REJECT 198.51.100.0/24 tcp 25 no mail", office, ours, "in ACCEPT", noise)

	// Only what somebody changed is sent, so the macro stays.
	page = page.Follow("Change of rule 4").At(web + "/firewall/rules/3").Has("HTTPS")
	page.Press("Change it").Is(422).Has("This is how it is already.")
	page = page.Press("Change it", "source", "10.20.0.0/24").At(web).Has("The rule is changed.")
	s.Lab.Edit("guest/100", func(all []map[string]any) []map[string]any {
		if all[3]["macro"] != "HTTPS" || all[3]["source"] != "10.20.0.0/24" {
			t.Errorf("the rule is %v", all[3])
		}
		return all
	})
	page = page.Follow("Change of rule 5").Has("noise").Press("Change it", "enable", "1").At(web)
	rules(s, "out REJECT 198.51.100.0/24 tcp 25 no mail", office, ours, "in ACCEPT 10.20.0.0/24", "in DROP 203.0.113.7 noise")

	// Up goes over the rules of ours, and all of them at once.
	page = page.Press("Up of rule 5").At(web).Has("The rule is one further up.")
	page = page.Press("Up of rule 4").At(web)
	rules(s, "out REJECT 198.51.100.0/24 tcp 25 no mail", office, "in DROP 203.0.113.7 noise", ours, "in ACCEPT 10.20.0.0/24")

	// Deleting one names it.
	page = page.Follow("Delete of rule 3").At(web+"/firewall/rules/2/delete").Has("Do not let in", "203.0.113.7", "noise").Press("Delete the rule").At(web).Has("The rule is deleted.")
	rules(s, "out REJECT 198.51.100.0/24 tcp 25 no mail", office, ours, "in ACCEPT 10.20.0.0/24")

	b.Open(web + "/firewall/rules/2").Is(409).Has("ProxCenter needs this rule") // ours
	b.Open(web + "/firewall/rules/9").Is(404)
	b.Open(web + "/firewall/rules/x").Is(404)
	b.Open(web + "/firewall/rules/0/up").At(web + "/firewall/rules/0")

	// Who may not change them sees them.
	for _, who := range []string{portaltest.Operator, portaltest.Viewer} {
		b := s.As(who)
		b.Open(web).Has("from the office").Withholds("Add a rule", "What else comes in", "Change of rule 1", "Delete of rule 1", "Up of rule 2")
		for _, path := range []string{"/firewall", "/firewall/rules/new", "/firewall/rules/0", "/firewall/rules/0/delete"} {
			b.Open(web + path).Is(403)
			b.Post(web+path, "tenant", "acme", "type", "in", "action", "ACCEPT", "policy_in", "ACCEPT").Is(403)
		}
	}
	s.As(portaltest.Neighbor).Post(web+"/firewall/rules/new", "tenant", "beta", "type", "in", "action", "ACCEPT").Is(404)
	rules(s, "out REJECT 198.51.100.0/24 tcp 25 no mail", office, ours, "in ACCEPT 10.20.0.0/24")

	// Somebody whose role holds for this virtual datacenter only can do it all.
	one := s.As(portaltest.OneVDC)
	one.Open(web).Has("from the office").Follow("Delete of rule 1").Press("Delete the rule").At(web).Has("The rule is deleted.")
	rules(s, office, ours, "in ACCEPT 10.20.0.0/24")
}

// A page names a rule by its place, but what counts is the rule that somebody saw.
func TestFirewallChangedMeanwhile(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	const office, ours, noise = "in ACCEPT 192.0.2.0/24 tcp 22 from the office", "out ACCEPT 10.20.0.2 udp 53 " + wallRule, "off in DROP 203.0.113.7 noise"
	onTop := func(all []map[string]any) []map[string]any {
		return append([]map[string]any{{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "[pc-public] tcp 443"}}, all...)
	}
	for name, press := range map[string]func(*portaltest.Page) *portaltest.Page{
		"change": func(p *portaltest.Page) *portaltest.Page { return p.Press("Change it", "comment", "the office") },
		"delete": func(p *portaltest.Page) *portaltest.Page { return p.Press("Delete the rule") },
	} {
		s.Run(name, func(s *portaltest.Stage) {
			ruled(s)
			at := map[string]string{"change": "", "delete": "/delete"}[name]
			page := b.Open(web + "/firewall/rules/0" + at)
			s.Lab.Edit("guest/100", onTop)
			// The rule has moved, and is found where it is now.
			press(page).At(web)
			if got := s.Lab.Rules(100); got[0] != "in ACCEPT [pc-public] tcp 443" || slices.Contains(got, office) || !slices.Contains(got, noise) {
				t.Errorf("the rules are %q", got)
			}
			// Now it is another one, so nothing happens.
			press(page).Is(409).Has("This rule was changed or deleted meanwhile", "Nothing was changed.")
		})
	}
	s.Run("up", func(s *portaltest.Stage) {
		ruled(s)
		page := b.Open(web)
		s.Lab.Edit("guest/100", onTop)
		page.Press("Up of rule 4").At(web)
		rules(s, "in ACCEPT [pc-public] tcp 443", office, ours, noise, "in ACCEPT")
	})
	s.Run("at the last moment", func(s *portaltest.Stage) {
		ruled(s)
		page := b.Open(web + "/firewall/rules/0")
		s.Lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == "PUT" {
				s.Lab.Trouble = nil
				s.Lab.Edit("guest/100", onTop)
			}
			return nil
		}
		page = page.Press("Change it", "comment", "the office").Is(409).Has("Somebody changed these rules meanwhile")
		page.Press("Change it").At(web).Has("The rule is changed.")
		rules(s, "in ACCEPT [pc-public] tcp 443", "in ACCEPT 192.0.2.0/24 tcp 22 the office", ours, "in ACCEPT", noise)
	})
}

func TestSwitchFirewallOn(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	b.Open(web).Has("The firewall of the whole cluster is off", "Only the provider can switch it on").Offers("Switch the firewall on")
	s.Lab.Firewall(true)
	page := b.Open(web).Has("Off, so no rule counts", "No rules yet").Follow("Switch the firewall on").At(web+"/firewall").Has("Switch the firewall of web-01 on?", "No rule lets anybody in")
	s.Lab.Wall(100, entry{"policy_out": "REJECT", "dhcp": 0}, entry{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "comment": "ssh"}, entry{"type": "in", "action": "DROP", "enable": 0, "comment": "sleeps on"})
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["net1"] = "virtio=BC:24:11:00:09:01,bridge=front" })
	page = page.Press("Switch the firewall on").Is(409).Has("Somebody changed these rules meanwhile", "The rule “Let in, everybody, TCP 22, ssh” takes effect.", "What goes out is refused unless a rule lets it out", "DHCP", "net1 is not filtered").
		Lacks("sleeps on", "No rule lets anybody in")
	if got := s.Lab.WallOptions(100); got["enable"] != nil {
		t.Fatalf("the options are %v", got)
	}
	page = page.Press("Switch the firewall on", "policy_in", "DROP").At(web).Has("The firewall of web-01 is on.", "On", "What no rule lets in is refused", "net1 is not filtered")
	if got := s.Lab.WallOptions(100); got["enable"] != 1 || got["policy_in"] != "DROP" || got["policy_out"] != "REJECT" {
		t.Errorf("the options are %v", got)
	}
	page = page.Follow("What else comes in").At(web + "/firewall")
	if got := page.Form("Change it").Get("policy_in"); got != "DROP" {
		t.Errorf("chosen is %q", got)
	}
	page.Press("Change it").Is(422).Has("This is how it is already.")
	page.Press("Change it", "policy_in", "ACCEPT").At(web).Has("What no rule fits comes in")

	// Inside a zone the provider decides.
	s.Lab.Edit("guest/100", func(all []map[string]any) []map[string]any {
		return append(all, entry{"type": "group", "action": "pcz-front", "enable": 1, "comment": "[pc-microseg] zone"}, entry{"type": "in", "action": "DROP", "enable": 1, "comment": "[pc-microseg] last"})
	})
	b.Open(web).Has("The provider has put web-01 into a zone").Lacks("pcz-", "[pc-").Withholds("Add a rule", "What else comes in", "Change of rule 1", "Delete of rule 1")
	b.Open(web+"/firewall/rules/new").Press("Add the rule").Is(409).Has("The provider has put this machine into a zone", "Nothing was changed.")

	// Without a right to see them, there is nothing about them.
	s.Exec(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('looks', 'Looks', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'looks', id FROM rbac_permissions WHERE name = 'vm.view'`)
	s.Person("looks", "acme", "looks")
	s.As("looks").Open(web).Is(200).Lacks("Firewall rules")
}

// Everything that a rule can say is said, and a name of the provider too.
func TestFirewallWords(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	s.Lab.Shelve("set", "partners", "")
	var all []map[string]any
	for i, r := range []entry{
		{"type": "in", "action": "REJECT", "source": "+dc/partners", "proto": "udp", "dport": "1000:2000", "sport": "53"},
		{"type": "out", "action": "DROP", "proto": "icmp"},
		{"type": "out", "action": "ACCEPT", "dest": "2001:db8::/32", "iface": "net0"},
		{"type": "group", "action": "webserver"},
		{"type": "in", "action": "ACCEPT", "dest": "10.20.0.12", "source": "10.20.0.0/24"},
		{"type": "in", "action": "ACCEPT", "comment": "[pc-public] all"},
		{"type": "out", "action": "ACCEPT", "comment": "[pc-balancer] x"},
	} {
		r["enable"] = 1
		if i == 3 {
			r["enable"] = 0
		}
		all = append(all, r)
	}
	s.Lab.Wall(100, entry{"enable": 1, "policy_in": "REJECT", "policy_out": "DROP"}, all...)
	page := s.As(portaltest.Viewer).Open(web)
	page.Has("Do not let in, and say so", "+dc/partners", "UDP 1000:2000", "from port 53", "Do not let out", "ICMP", "Let out", "2001:db8::/32", "net0", "The rules of webserver", "to 10.20.0.12", "for its public address", "What no rule lets out is refused")
	if n := strings.Count(page.Text, "By ProxCenter"); n != 2 {
		t.Errorf("%d rules are ours: %s", n, page)
	}
	b := s.As(portaltest.Admin)
	b.Open(web+"/firewall/rules/3").Has("The rules of webserver").Press("Change it", "enable", "1", "comment", "sites").At(web)
	if got := s.Lab.Rules(100)[3]; got != "group webserver sites" {
		t.Errorf("the group is %q", got)
	}
	b.Open(web+"/firewall/rules/0").Has("source ports 53").Press("Change it", "dport", "").At(web)
	if got := fmt.Sprint(s.Lab.Rules(100)[0]); got != "in REJECT +dc/partners udp" {
		t.Errorf("the rule is %q", got)
	}
}
