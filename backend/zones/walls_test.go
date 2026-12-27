package zones

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func (s *stage) wall(vmid int, body string) {
	s.Helper()
	g := s.lab.Guest(vmid)
	w := apitest.Ask(s.T, s.k, "root", "PUT", fmt.Sprintf("/api/v1/connections/c/guests/%s/%s/%d/walls", g.Kind, g.Node, vmid), body)
	if w.Code != http.StatusOK {
		s.Fatalf("%s: %d %s", body, w.Code, w.Body)
	}
}

// Zones switch off what they had switched on, but not under a wall. The guest is then
// as open for what comes in as before, and its wall holds at each moment.
func TestLeaveZoneKeepsWall(t *testing.T) {
	out := lab.Packet{VMID: 103, From: "10.0.0.13", To: "192.0.2.1", Proto: "tcp", Port: 443}
	for name, tt := range map[string]struct {
		rules []rule // of its own
		wall  bool
		clear bool
	}{"with a wall": {wall: true}, "with rules of its own": {rules: []rule{block}, wall: true}, "without a wall": {}, "everything is taken away": {wall: true, clear: true}} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			if err := seed.Run(t.Context(), s.k.DB); err != nil {
				t.Fatal(err)
			}
			walls.Register(s.k)
			s.lab.Wall(103, rule{}, tt.rules...)
			before := s.state()
			s.set("Old", enforced, "", 103)
			s.apply(103)
			if a, _ := s.lab.Verdict(packets["web to old 80"]); a != "DROP" {
				t.Fatalf("the zone lets web in: %s", a)
			}
			if tt.wall {
				s.wall(103, `{"outbound":{"blocked":true,"dns":[]}}`)
			}
			held := func() {
				if got := s.lab.Leaves(out); tt.wall && got != lab.None {
					t.Errorf("what goes out leaves through %s", got)
				}
			}
			held()
			query, want := "", "Switch the firewall of the guest off again, as it was before"
			if tt.wall {
				want = "Let in what no rule refuses. The firewall of the guest stays on, because it has a wall"
			}
			if tt.clear {
				query = "clear=1"
			} else {
				s.set("Old", enforced, "")
			}
			p := s.plan(query)
			if text := text(p.Steps); !strings.Contains(text, want) || strings.Contains(text, "Switch the firewall of net0 off") == tt.wall {
				t.Errorf("the plan is %s", text)
			}
			s.lab.Changed = func(string) { held() }
			if err := s.begin(p, tt.clear); err != nil {
				t.Fatal(err)
			}
			s.lab.Changed = nil
			if r := s.last(); r.Status != "done" {
				t.Fatalf("the run is %s", r.Status)
			}
			held()
			if a, _ := s.lab.Verdict(packets["web to old 80"]); a != "ACCEPT" {
				t.Errorf("web gets %s", a)
			}
			if rules := fmt.Sprint(s.lab.Rules(103)); strings.Contains(rules, "[pc-microseg]") {
				t.Errorf("rules of the zone are left: %s", rules)
			}
			if !tt.wall {
				if options := s.lab.WallOptions(103); options["enable"] != 0 || options["policy_in"] != nil {
					t.Errorf("the options are %v", options)
				}
				return
			}
			if p := s.plan(""); len(p.Steps) != 0 {
				t.Errorf("this is left to do: %s", text(p.Steps))
			}
			// The wall gives back what the zone had switched on.
			s.wall(103, `{"outbound":{"blocked":false}}`)
			if a, _ := s.lab.Verdict(packets["web to old 80"]); a != "ACCEPT" || s.lab.Leaves(out) != lab.All {
				t.Errorf("without the wall web gets %s", a)
			}
			after := s.state()
			delete(before, "shelves") // the zone is still there, without a guest
			delete(after, "shelves")
			if len(tt.rules) == 0 && text(after) != text(before) {
				t.Errorf("the guests are\n%s, and were\n%s", text(after), text(before))
			}
		})
	}
}

// A lost answer in the middle cuts nobody off, and the next try goes on.
func TestLeaveZoneIsCutOff(t *testing.T) {
	s := standing(t)
	if err := seed.Run(t.Context(), s.k.DB); err != nil {
		t.Fatal(err)
	}
	walls.Register(s.k)
	s.lab.Wall(103, rule{})
	s.set("Old", enforced, "", 103)
	s.apply(103)
	s.wall(103, `{"outbound":{"blocked":true,"dns":[]}}`)
	s.set("Old", enforced, "")
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		return map[bool]*lab.Trouble{true: {Status: 500, Message: "got no lock"}}[method == "PUT" && strings.HasSuffix(path, "/103/firewall/options")]
	}
	if err := s.begin(s.plan(""), false); err != nil {
		t.Fatal(err)
	}
	if r := s.last(); r.Status == "done" || len(s.lab.Rules(103)) == 0 {
		t.Fatalf("the run is %s, and the rules are %q", r.Status, s.lab.Rules(103))
	}
	s.lab.Trouble = nil
	if err := s.tell(s.e.goOn); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.lab.Verdict(packets["web to old 80"]); a != "ACCEPT" || s.last().Status != "done" {
		t.Errorf("web gets %s after a run that is %s", a, s.last().Status)
	}
	s.wall(103, `{"outbound":{"blocked":false}}`)
	if s.lab.WallOptions(103)["enable"] == 1 {
		t.Error("the firewall that the zone had switched on stays on")
	}
}
