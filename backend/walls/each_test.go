package walls

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// A wall says for each of its two protections whether it holds, and for each card
// whether its list counts. A page must not call something blocked that goes out.
func TestEachProtection(t *testing.T) {
	s := standing(t)
	s.lab.NameServers("192.0.2.53")
	options := func(change func(setting)) func() {
		return func() {
			now := s.lab.WallOptions(100)
			change(now)
			var rules []setting
			s.lab.Edit("guest/100", func(all []setting) []setting { rules = all; return all })
			s.lab.Wall(100, now, rules...)
		}
	}
	without := func(option string) func() { return options(func(o setting) { delete(o, option) }) }
	for name, tt := range map[string]struct {
		change                    func()
		state, spoofing, outbound string
		counts                    bool // the list of the card
		mends                     bool // the job puts it right by itself
	}{
		"as it should be":              {func() {}, held, held, blocked, true, false},
		"the policy goes":              {without("policy_out"), changed, held, changed, true, false},
		"the filter goes":              {without("ipfilter"), changed, changed, blocked, false, false},
		"that for hardware addresses":  {options(func(o setting) { o["macfilter"] = 0 }), changed, changed, blocked, false, false},
		"the firewall goes off":        {options(func(o setting) { o["enable"] = 0 }), changed, changed, changed, false, false},
		"that of the card goes off":    {func() { s.unfilter(100) }, changed, changed, changed, false, false},
		"somebody adds an address":     {func() { s.lab.Entry(100, "ipfilter-net0", "10.0.0.12") }, changed, changed, blocked, false, false},
		"all but the policy goes":      {func() { without("ipfilter")(); s.lab.Edit("guest/100", nobodys); s.lab.NoSets(100) }, changed, changed, changed, false, false},
		"the lists go":                 {func() { s.lab.NoSets(100) }, waiting, waiting, waiting, false, true},
		"that of the cluster goes off": {func() { s.lab.Firewall(false) }, waiting, waiting, waiting, false, false},
		"both of them":                 {func() { without("policy_out")(); s.lab.Firewall(false) }, changed, waiting, changed, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := &stage{T: t, k: s.k, d: s.d, lab: s.lab}
			s.lab.Firewall(true)
			s.lab.Change(100, func(g *lab.Guest) { g.Config["net0"] = "virtio=" + webMAC + ",bridge=front,firewall=1" })
			s.ordered(100, block)
			s.on(100)
			tt.change()
			a := s.get(100)
			if a.State != tt.state || a.Spoofing.State != tt.spoofing || a.Outbound.State != tt.outbound || len(a.Cards) != 1 || a.Cards[0].InEffect != tt.counts {
				t.Errorf("it is %s, held %s, outbound %s, cards %+v: %q", a.State, a.Spoofing.State, a.Outbound.State, a.Cards, a.Problems)
			}
			if a.Spoofing.State == held && s.sends(100, "net0", "10.0.0.9") != lab.None {
				t.Error("it is said to be held, and can pass for another one")
			}
			if a.Outbound.State == blocked {
				s.goes(100, "10.0.0.3", "192.0.2.1", "tcp", 443, lab.None)
			}
			s.round()
			if tt.mends {
				tt.state, tt.spoofing, tt.outbound = held, held, blocked
			}
			if _, _, l := s.lists("root", "GET", ofProvider, ""); l.of(100).State != tt.state || l.of(100).AddressState != tt.spoofing || l.of(100).OutboundState != tt.outbound {
				t.Errorf("in the list it is %+v", l.of(100))
			}
		})
	}

	// What a click has done is in the list at once, also that it does not count yet.
	s.lab.Firewall(false)
	s.on(100)
	if _, _, l := s.lists("root", "GET", ofProvider, ""); l.of(100).AddressState != waiting || l.of(100).OutboundState != waiting {
		t.Errorf("with the firewall of the cluster off: %+v", l.of(100))
	}
	s.lab.Firewall(true)

	// One that is only blocked is not held, whatever becomes of the block.
	s.ordered(102, block)
	s.lab.Wall(102, setting{"enable": 1})
	if a := s.get(102); a.State != changed || a.Spoofing.State != Open || a.Outbound.State != changed {
		t.Errorf("only blocked, and changed: %s, %s, %s", a.State, a.Spoofing.State, a.Outbound.State)
	}
	apitest.Exec(t, s.k, `UPDATE guest_walls SET state = 'paused', shown = NULL`)
	if _, _, l := s.lists("root", "GET", ofProvider, ""); l.of(100).AddressState != paused || l.of(102).AddressState != Open || l.of(102).OutboundState != paused || l.of(101).AddressState != Open || l.of(101).OutboundState != Open {
		t.Errorf("after an import: %+v", l.Guests)
	}
	s.lab.Power("pve1", false)
	if a := s.get(100); a.Spoofing.State != waiting || a.Outbound.State != waiting || a.Cards[0].InEffect {
		t.Errorf("on a node that is off: %+v", a)
	}
}

func nobodys([]setting) []setting { return nil }
