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
	page.Press("Add the rule", "proto", "tcp", "dport", "80", "comment", " [pc-wall] mine").Is(400).Has("A comment cannot start with [pc-")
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

// Another machine can have the number since the form was made. Nobody opens it, or switches
// on what only the provider can switch off again.
func TestFirewallOfAnotherMachine(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	b := s.As(portaltest.Admin)
	on, rule := b.Open(web+"/firewall"), b.Open(web+"/firewall/rules/new")
	s.Lab.Change(100, func(g *lab.Guest) {
		g.Config["smbios1"], g.Config["name"] = "uuid=11111111-0000-4000-8000-000000000001", "other-01"
	})
	for _, page := range []*portaltest.Page{on.Press("Switch the firewall on", "policy_in", "DROP"), rule.Press("Add the rule", "proto", "tcp", "dport", "22")} {
		page.Is(409).Has("Another machine has this number now", "Nothing was changed.")
	}
	rules(s)
	if got := s.Lab.WallOptions(100); got["enable"] != nil {
		t.Errorf("the options are %v", got)
	}
}

// gets checks what the nodes do with a connection from the internet.
func gets(s *portaltest.Stage, card string, port int, want string) {
	s.Helper()
	if got, _ := s.Lab.Verdict(lab.Packet{VMID: 100, Card: card, From: "203.0.113.99", Proto: "tcp", Port: port}); got != want {
		s.Errorf("port %d of %s: %s, want %s", port, card, got, want)
	}
}

// A form that is sent as it is, or with a note only, would open the whole machine. It
// asks first, also when a change of a rule comes to the same.
func TestOpenToEverybody(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	const office, all = "in ACCEPT 10.20.0.0/24 tcp 22", "Everybody reaches every port of web-01"
	b := s.As(portaltest.Admin)
	reset := func() {
		s.Lab.Wall(100, entry{"enable": 1, "policy_in": "DROP"}, entry{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.20.0.0/24", "proto": "tcp", "dport": "22"})
		s.Lab.Changes()
	}
	for name, tt := range map[string]struct {
		typed []string
		asks  string // or nothing
		rule  string
	}{
		"as it is":                {nil, all + ".", "in ACCEPT"},
		"only a note":             {[]string{"comment", "database"}, all + ".", "in ACCEPT database"},
		"a protocol":              {[]string{"proto", "tcp"}, "Everybody reaches every port of TCP of web-01.", "in ACCEPT tcp"},
		"one card":                {[]string{"iface", "net0"}, all + " on net0.", "in ACCEPT"},
		"everybody, written down": {[]string{"source", "0.0.0.0/0"}, all + ".", "in ACCEPT 0.0.0.0/0"},
		"from somewhere":          {[]string{"source", "192.0.2.0/24"}, "", "in ACCEPT 192.0.2.0/24"},
		"one port":                {[]string{"proto", "tcp", "dport", "443"}, "", "in ACCEPT tcp 443"},
		"a ping":                  {[]string{"proto", "icmp"}, "", "in ACCEPT icmp"},
		"nobody":                  {[]string{"action", "DROP"}, "", "in DROP"},
		"what goes out":           {[]string{"type", "out"}, "", "out ACCEPT"},
		"one that does not count": {[]string{"enable", ""}, "", "off in ACCEPT"},
	} {
		s.Run(name, func(s *portaltest.Stage) {
			reset()
			page := b.Open(web+"/firewall/rules/new").Press("Add the rule", tt.typed...)
			if tt.asks != "" {
				page.Is(409).Has("Let everybody in to web-01?", tt.asks, "Nothing was changed.").Offers("Limit the rule")
				quiet(s)
				gets(s, "net0", 3306, "DROP")
				page = page.Press("Let everybody in")
			}
			page.At(web).Has("is there. It is on top, so it is asked first.")
			rules(s, tt.rule, office)
		})
	}

	reset()
	page := b.Open(web + "/firewall/rules/0")
	asked := page.Press("Change it", "source", "", "proto", "", "dport", "").Is(409).Has("Let everybody in to web-01?", all, "Nothing was changed.")
	quiet(s)
	// The answer is one about the rules as they were.
	s.Lab.Edit("guest/100", func(all []entry) []entry { return append(all, entry{"type": "in", "action": "DROP", "enable": 1}) })
	asked.Press("Let everybody in").Is(409).Has("Let everybody in to web-01?").Press("Let everybody in").At(web).Has("The rule is changed.")
	rules(s, "in ACCEPT", "in DROP")
	b.Open(web+"/firewall/rules/0").Press("Change it", "comment", "for all").At(web) // it was open before
}

// A rule for the own network stands below those of a public address, where it opens
// nothing on that card. Nobody moves it above them, or writes one there, without being
// asked.
func TestAboveOurRules(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	s.Lab.Change(100, func(g *lab.Guest) { g.Config["net1"] = "virtio=BC:24:11:00:09:01,bridge=wan,firewall=1" })
	const ours, last, ssh = "in ACCEPT tcp 443 [pc-public] tcp 443", "in DROP [pc-public] the rest", "in ACCEPT tcp 22 ssh"
	reset := func() {
		s.Lab.Wall(100, entry{"enable": 1, "policy_in": "DROP"},
			entry{"type": "in", "action": "ACCEPT", "enable": 1, "iface": "net1", "proto": "tcp", "dport": "443", "comment": "[pc-public] tcp 443"},
			entry{"type": "in", "action": "DROP", "enable": 1, "iface": "net1", "comment": "[pc-public] the rest"},
			entry{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "comment": "ssh"},
			entry{"type": "in", "action": "DROP", "enable": 1, "comment": "noise"})
		s.Lab.Changes()
	}
	b := s.As(portaltest.Admin)
	const there = "Everybody reaches TCP 22 of web-01 on net1 then."
	reset()
	page := b.Open(web).Press("Up of rule 3").Is(409).Has("Let this in on net1 too?", "The rule is asked before the one that ProxCenter has for its public address, which refuses the rest on net1.", there, "Nothing was changed.")
	quiet(s)
	gets(s, "net1", 22, "DROP")

	// It can be limited first. Then there is nothing to ask.
	page.Follow("Limit the rule").At(web+"/firewall/rules/2").Has("“All cards” includes net1, where ProxCenter refuses the rest for its public address.").Press("Change it", "iface", "net0").At(web).Press("Up of rule 3").At(web)
	rules(s, ssh, ours, last, "in DROP noise")
	gets(s, "net1", 22, "DROP")
	gets(s, "net0", 22, "ACCEPT")

	// Now it is above, and what makes it wider asks as well. A note does not.
	page = b.Open(web+"/firewall/rules/0").Press("Change it", "comment", "for us").At(web).Follow("Change of rule 1")
	page.Press("Change it", "iface", "").Is(409).Has("Let this in on net1 too?", there)
	page.Press("Change it", "source", "10.20.0.0/24").At(web)
	gets(s, "net1", 22, "DROP")

	// Who says yes gets it.
	reset()
	b.Open(web).Press("Up of rule 3").Press("Let it in there too").At(web).Has("The rule is one further up.")
	rules(s, ssh, ours, last, "in DROP noise")
	gets(s, "net1", 22, "ACCEPT")
	reset()
	b.Open(web).Press("Up of rule 4").At(web) // it passes only the other one
	b.Open(web).Press("Up of rule 3").At(web) // and refuses
	rules(s, "in DROP noise", ours, last, ssh)

	// A new rule comes on top of them.
	reset()
	page = b.Open(web + "/firewall/rules/new").Has("“All cards” includes net1")
	page.Press("Add the rule", "proto", "tcp", "dport", "8080", "source", "192.0.2.0/24").Is(409).Has("Let this in on net1 too?", "Whoever comes from 192.0.2.0/24 reaches TCP 8080 of web-01 on net1 then.")
	page.Press("Add the rule").Is(409).Has("Let everybody in to web-01?", "which refuses the rest on net1")
	quiet(s)
	page.Press("Add the rule", "proto", "tcp", "dport", "8080", "iface", "net0").At(web)
	rules(s, "in ACCEPT tcp 8080", ours, last, ssh, "in DROP noise")
	gets(s, "net1", 8080, "DROP")

	// One that is switched on counts from then on.
	s.Lab.Edit("guest/100", func(all []entry) []entry {
		all[0] = entry{"type": "group", "action": "webserver", "enable": 0}
		return all
	})
	b.Open(web+"/firewall/rules/0").Press("Change it", "enable", "1").Is(409).Has("The rules of webserver decide who reaches web-01 on net1 then.")
}

// A form that is sent twice does no more than one, also without script and after going
// back.
func TestFirewallSentTwice(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	b := s.As(portaltest.Admin)
	has := func(names ...string) {
		var all []entry
		for _, name := range names {
			all = append(all, entry{"type": "in", "action": "DROP", "enable": 1, "comment": name})
		}
		s.Lab.Wall(100, entry{"enable": 1, "policy_in": "DROP"}, all...)
	}
	are := func(names ...string) {
		t.Helper()
		var all []string
		for _, name := range names {
			all = append(all, "in DROP "+name)
		}
		rules(s, all...)
	}
	has("a", "b", "c")
	page := b.Open(web)
	for range 2 {
		page.Press("Up of rule 3").At(web).Has("The rule is one further up.")
		are("a", "c", "b")
	}
	// Somebody added another one in between. It still passes b, and only once.
	has("a", "b", "c")
	page = b.Open(web)
	s.Lab.Edit("guest/100", func(all []entry) []entry {
		return append([]entry{{"type": "in", "action": "DROP", "enable": 1, "comment": "new"}}, all...)
	})
	for range 2 {
		page.Press("Up of rule 3").At(web)
		are("new", "a", "c", "b")
	}
	// Of two that are alike nobody can tell which one it has passed.
	has("a", "a", "c")
	page = b.Open(web)
	page.Press("Up of rule 3").At(web)
	page.Press("Up of rule 3").Is(409).Has("This rule was changed or deleted meanwhile", "Nothing was changed.")
	are("a", "c", "a")

	// A new rule, which is there once.
	has("a")
	const made = "The rule “Let in, everybody, TCP 22” is there. It is on top, so it is asked first."
	page = b.Open(web + "/firewall/rules/new")
	for range 2 {
		page.Press("Add the rule", "proto", "tcp", "dport", "22").At(web).Has(made)
		rules(s, "in ACCEPT tcp 22", "in DROP a")
	}
	b.Open(web+"/firewall/rules/new").Press("Add the rule", "proto", "tcp", "dport", "22").Is(422).Has("There is such a rule already, as rule 1.", "Move that one up")
	// Also after a question, whose answer is sent twice.
	page = b.Open(web+"/firewall/rules/new").Press("Add the rule", "comment", "all").Is(409)
	for range 2 {
		page.Press("Let everybody in").At(web)
		rules(s, "in ACCEPT all", "in ACCEPT tcp 22", "in DROP a")
	}

	// An answer that gets lost. The page says where to look, and the form can be sent again.
	has("a")
	page = b.Open(web + "/firewall/rules/new")
	s.Lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "POST" {
			s.Lab.Trouble = nil
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	page.Press("Add the rule", "proto", "tcp", "dport", "22").Has("Nobody knows whether this was done", "Look under “Firewall rules” before you try again.").Lacks("the tasks")
	page.Press("Add the rule", "proto", "tcp", "dport", "22").At(web).Has(made)
	rules(s, "in ACCEPT tcp 22", "in DROP a")

	// Two that are alike, made by hand: one goes, and the page says that the other is left.
	has("a", "a", "b")
	s.Lab.Edit("guest/100", func(all []entry) []entry { all[1]["log"] = "info"; return all })
	b.Open(web + "/firewall/rules/0/delete").Press("Delete the rule").At(web).Has("The rule is deleted. Rule 1 does the same, and is still there.")
	has("a", "b", "a")
	page = b.Open(web + "/firewall/rules/2/delete")
	page.Press("Delete the rule").At(web).Has("Rule 1 does the same, and is still there.")
	page.Press("Delete the rule").Is(409).Has("This rule was changed or deleted meanwhile", "Nothing was changed.")
	are("a", "b")
	// A note makes no difference, and what a rule does makes one.
	b.Open(web + "/firewall/rules/0/delete").Press("Delete the rule").At(web).Has("Rule 1 does the same")
	has("a", "b")
	s.Lab.Edit("guest/100", func(all []entry) []entry { all[1]["enable"] = 0; return all })
	b.Open(web + "/firewall/rules/0/delete").Press("Delete the rule").At(web).Lacks("does the same")
}

// Lists are shown with spaces, so they can be typed that way.
func TestListsWithSpaces(t *testing.T) {
	s := portaltest.New(t)
	s.Lab.Firewall(true)
	b := s.As(portaltest.Admin)
	b.Open(web+"/firewall/rules/new").Press("Add the rule", "source", " 192.0.2.1, 192.0.2.2 ", "proto", "tcp", "dport", "80, 443").At(web).Has("from 192.0.2.1, 192.0.2.2")
	rules(s, "in ACCEPT 192.0.2.1,192.0.2.2 tcp 80,443")
	page := b.Open(web + "/firewall/rules/0")
	page.Press("Change it", "source", "192.0.2.1, 192.0.2.2", "dport", "80, 443").Is(422).Has("This is how it is already.")
	page.Press("Change it", "dport", "80, 443, 8080").At(web)
	rules(s, "in ACCEPT 192.0.2.1,192.0.2.2 tcp 80,443,8080")
}

// A filter for addresses that sleeps takes effect with the firewall, and a card without
// a list can send nothing then.
func TestFilterWakesUp(t *testing.T) {
	s := filtering(t)
	b := s.As(portaltest.Admin)
	const web1 = "The filter for addresses takes effect. That was set before, and net0 has no list of addresses. From then on, web-01 sends nothing there. Hold it to its addresses first."
	leaves := func(want lab.Firewalls) {
		t.Helper()
		if got := s.Lab.Leaves(lab.Packet{VMID: 100, From: "10.20.0.77", To: "192.0.2.1", Proto: "tcp", Port: 443}); got != want {
			t.Errorf("it leaves through %s, want %s", got, want)
		}
	}
	b.Open(web + "/firewall").Lacks("The filter for addresses")
	s.Lab.Wall(100, entry{"ipfilter": 1})
	leaves(lab.All)
	page := b.Open(web+"/firewall").Has(web1, "Only the provider can switch it off again. You can let everything in instead.")
	page.Press("Switch the firewall on", "policy_in", "ACCEPT").At(web)
	leaves(lab.None)

	// With its lists there is nothing to say.
	b.Open(web).Follow("Hold it to its addresses").Press("Hold it to its addresses").At(web)
	optioned(s, 100, func(o entry) { o["enable"] = 0 })
	b.Open(web + "/firewall").Lacks("has no list of addresses").Has("Only the provider can switch it off again.")

	// A container always has the address in its configuration.
	s.Lab.Wall(102, entry{"ipfilter": 1})
	b.Open(box + "/firewall").Has("From then on, cache-01 sends there only from the address in its configuration.")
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
