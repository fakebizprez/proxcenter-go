package zones

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// Every single change of a run goes wrong once, in three ways, on the way there
// and on the way back. A person continues, and the end is the same each time.
func TestEveryChangeCanFail(t *testing.T) {
	s := standing(t)
	before := s.state()
	all := func() {
		s.set("Web", enforced, public, 100, 103)
		s.set("App", enforced, fromWeb+","+fromSelf, 101)
		s.set("Db", watched, fromApp, 102)
	}
	all()
	s.apply(103)
	ready := s.state()
	count := func(n int, how lab.Trouble) *bool {
		hit := false
		s.lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			if method == http.MethodGet {
				return nil
			}
			if n--; n != 0 {
				return nil
			}
			hit = true
			return &how
		}
		return &hit
	}
	through := func(n int, how lab.Trouble, p plan, clear bool, on ...int) bool {
		t.Helper()
		hit, check := count(n, how), s.guard()
		if err := s.begin(p, clear, on...); err != nil {
			t.Fatal(err)
		}
		r := s.last()
		// A lost answer to something that was done stops nothing.
		if want := map[bool]string{true: "waiting", false: "done"}[*hit && !how.Lost]; r.Status != want {
			t.Fatalf("change %d, %+v: the run is %s, want %s", n, how, r.Status, want)
		}
		if r.Status == "waiting" {
			if err := s.tell(s.e.goOn); err != nil {
				t.Fatal(err)
			}
			if r = s.last(); r.Status != "done" {
				t.Fatalf("change %d, %+v: afterwards the run is %s: %s", n, how, r.Status, *r.Error)
			}
		}
		check()
		s.lab.Trouble = nil
		return *hit
	}
	clearAll := func(n int, how lab.Trouble) bool {
		hit := through(n, how, s.plan("clear=1"), true)
		if after := s.state(); text(after) != text(before) {
			t.Fatalf("change %d, %+v: taking all away leaves %s", n, how, text(after))
		}
		return hit
	}
	fail := func(n int, how lab.Trouble) bool {
		all()
		hit := through(n, how, s.plan("switch=103"), false, 103)
		if after := s.state(); text(after) != text(ready) {
			t.Fatalf("change %d, %+v: applying makes %s\nwant %s", n, how, text(after), text(ready))
		}
		return hit
	}
	for _, how := range []lab.Trouble{{Lost: true}, {Away: true}, {Status: 500, Message: "got no lock"}} {
		n := 1
		for there, back := true, true; there || back; n++ {
			back = clearAll(n, how)
			there = fail(n, how)
		}
		if n < 20 {
			t.Errorf("only %d changes were tried", n)
		}
	}
}

func TestOwnRulesStay(t *testing.T) {
	s := standing(t)
	s.three(watched)
	s.apply()
	// Somebody adds rules in Proxmox, moves ours, changes one, and takes one away.
	mine := rule{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "mine"}
	s.lab.Edit("guest/100", func(rows []rule) []rule { return append([]rule{rows[2], mine}, rows[:2]...) })
	s.lab.Edit("guest/101", func(rows []rule) []rule { return rows[:1] })
	tags := map[string]string{}
	b, _ := read(t.Context(), s.k.DB, "c")
	for _, z := range b.zones {
		tags[z.Name] = z.Tag
	}
	s.lab.Edit("group/"+tags["Web"], func(rows []rule) []rule {
		rows[0] = rule{"type": "in", "action": "ACCEPT", "enable": 1, "comment": rows[0]["comment"]}
		return append(rows, rule{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "25", "comment": "theirs"})
	})
	s.lab.Edit("set/"+tags["Web"], func(rows []rule) []rule {
		return []rule{{"cidr": "10.0.0.200"}, {"cidr": "10.0.0.201", "comment": markFor("201")}}
	})
	p := s.plan("")
	if !p.Outside {
		t.Error("the plan does not say that somebody changed Proxmox")
	}
	s.same("the changes", kindsOf(p), []string{"set Web", "group Web", "last 101", "last 100", "prune Web", "trim Web"})
	if !strings.Contains(text(p.Warnings), "Rule 2 of 100 web (in ACCEPT everything from anywhere) decides about everything") {
		t.Errorf("no word about the rule that comes first: %q", p.Warnings)
	}
	s.apply()
	const m = "[pc-microseg] "
	s.same("the rules of web", s.lab.Rules(100), []string{"in ACCEPT mine", "in DROP 10.0.0.66 bad guy", "group pcz-web " + m + "zone pcz-web", "in ACCEPT notice " + m + "rest pcz-web"})
	s.same("the shelves", s.lab.Shelves()["group/"+tags["Web"]], []string{"in ACCEPT 10.0.0.0/24 icmp " + m + "web1", "in ACCEPT tcp 25 theirs", "in ACCEPT tcp 80,443 " + m + "web0"})
	s.same("the set", s.lab.Shelves()["set/"+tags["Web"]], []string{"10.0.0.10 " + m + "100", "10.0.0.200"})

	// What holds something of somebody else stays, and so does the zone.
	p = s.plan("clear=1")
	if !strings.Contains(s.known(text(p.Warnings)), "Somebody put something of their own into the security group pcz-web") {
		t.Errorf("%q", p.Warnings)
	}
	if err := s.begin(p, true); err != nil || s.last().Status != "done" {
		t.Fatal(err, s.last())
	}
	s.same("what is left", s.lab.Shelves(), map[string][]string{"set/pcz-web": {"10.0.0.200"}, "group/pcz-web": {"in ACCEPT tcp 25 theirs"}})
	s.same("the rules of web", s.lab.Rules(100), []string{"in ACCEPT mine", "in DROP 10.0.0.66 bad guy"})
	s.set("App", off, "", 101)
	s.refuses("Something of this zone may still be in Proxmox", s.erase("Web"))
}

func (s *stage) erase(name string) error {
	return remove(request{apitest.Call(s.T, s.k, "", "connection", "c", "zone", s.ids[name]), "c"})
}

func TestForeignNames(t *testing.T) {
	s := standing(t)
	s.three(watched)
	b, _ := read(t.Context(), s.k.DB, "c")
	tag := b.zone(s.ids["Web"]).Tag
	s.lab.Shelve("group", tag, "somebody made this")
	s.lab.Shelve("group", "pcz-older", "[pc-microseg] of another server")
	p := s.plan("")
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "does not carry our mark") || !strings.Contains(text(p.Warnings), "pcz-older has our mark, but belongs to no zone here") {
		t.Errorf("%q %q", p.Problems, p.Warnings)
	}
	s.refuses("does not carry our mark", s.begin(p, false))
	if err := s.begin(s.plan("clear=1"), true); err != nil {
		t.Fatal(err)
	}
	s.same("what is left", s.lab.Shelves(), map[string][]string{"group/pcz-web": {}})
}

func TestUnknownAddress(t *testing.T) {
	s := standing(t)
	s.lab.Change(101, func(g *lab.Guest) { g.Silent = true })
	s.set("App", enforced, "", 101)
	s.set("Db", watched, fromApp, 102)
	if p := s.apply(); !strings.Contains(text(p.Warnings), "Nobody knows the address of 101 app in the zone “App”, so “Db” would refuse it.") {
		t.Errorf("%q", p.Warnings)
	}
	s.set("Db", enforced, fromApp, 102)
	p := s.plan("")
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "Type its address in") {
		t.Errorf("%q", p.Problems)
	}
	s.refuses("Nobody knows the address", s.begin(p, false))
	if err := s.try("App", `{"name":"App","mode":"enforced","guests":[{"vmid":101,"typed":["10.0.0.11"]}]}`); err != nil {
		t.Fatal(err)
	}
	s.apply()
	if action, _ := s.lab.Verdict(packets["app to db 5432"]); action != "ACCEPT" {
		t.Error("a typed address does not count")
	}
	// Another guest says that it has the address of db, but the configuration of db
	// is more to be believed.
	s.lab.Change(100, func(g *lab.Guest) { g.Config["agent"] = "1"; g.Speaks("BC:24:11:00:00:01", "10.0.0.12") })
	s.set("Web", watched, "", 100)
	if p := s.plan(""); !strings.Contains(text(p.Warnings), "102 db and 100 web both claim the address 10.0.0.12. It counts for the zone “Db”.") {
		t.Errorf("%q", p.Warnings)
	}
}

func TestFirewallsThatAreOff(t *testing.T) {
	s := standing(t)
	s.lab.Firewall(false)
	s.set("Old", watched, "", 103)
	p := s.plan("")
	if len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "The firewall of the cluster is off") {
		t.Errorf("%q", p.Problems)
	}
	s.lab.Firewall(true)
	p = s.apply()
	if len(p.Offers) != 1 || !p.Offers[0].Options || !slices.Equal(p.Offers[0].Cards, []string{"net0"}) || !strings.Contains(text(p.Offers[0].Notes), "Its own rules then take effect (1)") {
		t.Errorf("%+v", p.Offers)
	}
	// Without a clear choice, nothing is switched on and nothing is written.
	if !strings.Contains(text(p.Warnings), "103 old is not protected, because its firewall is off.") || len(s.lab.Rules(103)) != 1 || s.lab.WallOptions(103)["enable"] != nil {
		t.Errorf("%q, %q", p.Warnings, s.lab.Rules(103))
	}
	s.lab.Changes()
	s.apply(103)
	s.same("the last rule", s.lab.Rules(103)[2], "in ACCEPT notice [pc-microseg] rest pcz-old on=fw,net0")
	var order []string
	for _, call := range s.lab.Changes() {
		if !strings.Contains(call, "/firewall/rules") && strings.Contains(call, "/103/") {
			order = append(order, strings.Fields(call)[1])
		} else if len(order) > 0 {
			t.Error("a rule came after the switch")
		}
	}
	if len(order) != 2 {
		t.Errorf("switching on did %q", order)
	}
	// Only its own rule refuses now.
	if a, _ := s.lab.Verdict(packets["web to old 80"]); a != "ACCEPT" {
		t.Error("watching refuses something")
	}
	if a, _ := s.lab.Verdict(packets["bad guy to old"]); a != "DROP" {
		t.Error("its own rules have no effect")
	}
	// Out of the zone it is as before, also when somebody took our rules away, and
	// its policy would refuse everything.
	s.lab.Edit("guest/103", func(rows []rule) []rule { return rows[:1] })
	s.set("Old", watched, "")
	s.apply()
	if a, _ := s.lab.Verdict(packets["web to old 80"]); a != "ACCEPT" || s.lab.WallOptions(103)["enable"] != 0 || !strings.Contains(fmt.Sprint(s.lab.Guest(103).Config["net0"]), "firewall=0") {
		t.Error("the guest is not as it was")
	}
}

func TestClone(t *testing.T) {
	s := standing(t)
	s.set("Old", enforced, "", 103)
	s.apply(103)
	s.lab.Copy(103, 203)
	p := s.plan("")
	if !strings.Contains(text(p.Warnings), "203 old is in no zone and has rules of one") {
		t.Errorf("%q", p.Warnings)
	}
	check := s.guard()
	s.apply()
	check()
	if a, _ := s.lab.Verdict(lab.Packet{VMID: 203, From: "10.0.0.10", Proto: "tcp", Port: 80}); a != "ACCEPT" || len(s.lab.Rules(203)) != 1 || s.lab.WallOptions(203)["enable"] != 0 {
		t.Errorf("the clone is cut off: %q", s.lab.Rules(203))
	}
	if len(s.lab.Rules(103)) != 3 {
		t.Error("the original lost its rules")
	}

	// One that comes between the plan and the end keeps the group from going.
	s.set("Old", off, "", 103)
	p = s.plan("")
	s.lab.Changed = func(call string) {
		if strings.HasPrefix(call, "PUT /nodes/near1/qemu/103/config") {
			s.lab.Changed = nil
			s.lab.Copy(103, 204)
		}
	}
	if err := s.begin(p, false); err != nil {
		t.Fatal(err)
	}
	if r := s.last(); r.Status != "waiting" || !strings.Contains(*r.Error, "204 old uses a group that would be deleted") {
		t.Errorf("the run is %s %v", r.Status, r.Error)
	}
	s.refuses("A run of this cluster is still open", s.try("Old", `{"name":"Old","mode":"off"}`))
	if err := s.tell(s.e.end); err != nil {
		t.Fatal(err)
	}
	s.apply()
	if left := s.lab.Shelves(); len(left) > 0 || len(s.lab.Rules(204)) != 1 {
		t.Errorf("something is left: %q %q", left, s.lab.Rules(204))
	}
}

func TestGuestsThatMoveOrGo(t *testing.T) {
	s := standing(t)
	s.three(watched)
	p := s.plan("")
	moved := false
	s.lab.Changed = func(string) {
		if !moved {
			moved = true
			s.lab.Change(100, func(g *lab.Guest) { g.Node = "near2" })
			s.lab.Drop(102)
		}
	}
	if err := s.begin(p, false); err != nil {
		t.Fatal(err)
	}
	r := s.last()
	if r.Status != "done" || !strings.Contains(text(r.Steps), "The guest does not exist any more") {
		t.Fatalf("%s %s", r.Status, text(r))
	}
	if len(s.lab.Rules(100)) != 3 {
		t.Error("a guest that moved has no rules")
	}
	for _, call := range s.lab.Changes() {
		if strings.Contains(call, "/near1/qemu/100/") {
			t.Errorf("the old node was asked: %s", call)
		}
	}
	// A new guest with the number of a deleted one is not in the zone.
	s.lab.Put(102, lab.Guest{Kind: "lxc", Config: rule{"hostname": "new", "net0": "name=eth0,firewall=1,ip=10.0.0.50/24"}})
	if p = s.plan(""); len(p.Steps) > 0 || !strings.Contains(text(p.Warnings), "its number belongs to another guest now") {
		t.Errorf("%s", text(p))
	}

	// A node that is off: its guests are left, and what they may need stays.
	s.lab.Power("near2", false)
	p = s.plan("clear=1")
	if !strings.Contains(text(p.Warnings), "these guests could not be read and may use them: 100 web, 101 app") {
		t.Errorf("%q", p.Warnings)
	}
	if err := s.begin(p, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := read(t.Context(), s.k.DB, "c"); !b.zone(s.ids["Web"]).Made || len(s.lab.Shelves()) != 5 {
		t.Errorf("too much is gone: %q", s.lab.Shelves())
	}
	s.lab.Power("near2", true)
	s.apply()
	if left := s.lab.Shelves(); len(left) > 0 || len(s.lab.Rules(100)) != 1 {
		t.Errorf("something is left: %q", left)
	}
	for _, name := range []string{"Db", "App", "Web"} {
		if err := s.erase(name); err != nil {
			t.Error(err)
		}
	}
}

func TestInterrupted(t *testing.T) {
	s := standing(t)
	s.three(enforced)
	p := s.plan("")
	apitest.Exec(t, s.k, `INSERT INTO zone_runs (id, connection_id, kind, status, created_at, holder, beat) VALUES ('old', 'c', 'apply', 'running', now(), 'gone', now() - interval '1 hour')`,
		`INSERT INTO zone_steps (run_id, position, kind, title, status) VALUES ('old', 1, 'set', 'x', 'running')`)
	s.refuses("still open", s.begin(p, false))
	if err := s.e.interrupted(t.Context(), now()); err != nil {
		t.Fatal(err)
	}
	if r := s.last(); r.Status != "interrupted" || r.Steps[0].Status != "interrupted" || len(s.lab.Changes()) > 0 {
		t.Errorf("%s", text(r))
	}
	found, err := s.e.waits(t.Context())
	if err != nil || len(found["default"]) != 1 {
		t.Errorf("%v %v", found, err)
	}
	if err := s.tell(s.e.end); err != nil {
		t.Fatal(err)
	}
	// The plan must be the one that was seen.
	s.set("Web", watched, public, 100)
	s.refuses("Something has changed since you looked", s.begin(p, false))

	// Stopping waits for the step in work.
	p = s.plan("")
	s.lab.Changed = func(string) {
		s.lab.Changed = nil
		apitest.Exec(t, s.k, `UPDATE zone_runs SET stopping = true WHERE status = 'running'`)
	}
	if err := s.begin(p, false); err != nil {
		t.Fatal(err)
	}
	if r := s.last(); r.Status != "waiting" || r.Steps[0].Status != "done" || r.Steps[1].Status != "open" {
		t.Errorf("%s", text(r))
	}
	if err := s.tell(s.e.goOn); err != nil || s.last().Status != "done" {
		t.Errorf("%v %s", err, s.last().Status)
	}
	s.refuses("does not go on now", s.tell(s.e.stop))
	s.refuses("does not wait", s.tell(s.e.goOn))
}

func TestRefresh(t *testing.T) {
	s := standing(t)
	s.three(watched)
	s.lab.Changes()
	look := func() {
		t.Helper()
		if err := s.e.refreshAll(t.Context()); err != nil {
			t.Fatal(err)
		}
		var problem string
		if _ = s.k.DB.QueryRow(t.Context(), `SELECT problem FROM zone_looks`).Scan(&problem); problem != "" {
			t.Error(problem)
		}
	}
	// Nothing was applied, so the job has nothing to do.
	if look(); len(s.lab.Changes()) > 0 {
		t.Error("the job applied something by itself")
	}
	s.apply()
	set := func(name string) (out []string) {
		for key, rows := range s.lab.Shelves() {
			if strings.HasPrefix(key, "set/pcz-"+name) {
				for _, r := range rows {
					out = append(out, strings.Fields(r)[0])
				}
			}
		}
		return out
	}
	expect := func(what string, want ...string) {
		t.Helper()
		look()
		if got := set("app"); !slices.Equal(got, want) {
			t.Errorf("%s: the set of app has %q, want %q", what, got, want)
		}
	}
	s.lab.Changes()
	if expect("nothing changed", "10.0.0.11", "fd00::11"); len(s.lab.Changes()) > 0 {
		t.Error("the job changed something without a reason")
	}
	say := func(ips ...string) {
		s.lab.Change(101, func(g *lab.Guest) { delete(g.Config, "-addresses"); g.Speaks("BC:24:11:00:00:02", ips...) })
	}
	say("10.0.0.21")
	expect("another address", "10.0.0.21")
	s.lab.Change(101, func(g *lab.Guest) { g.Silent = true })
	expect("no answer", "10.0.0.21")
	s.lab.Change(101, func(g *lab.Guest) { g.Status = "stopped" })
	expect("switched off", "10.0.0.21")
	for _, call := range s.lab.Changes() {
		if !strings.Contains(call, " /cluster/firewall/ipset/pcz-") {
			t.Errorf("the job did %s", call)
		}
	}
	// What was saved and not applied stays out, and so does what others wrote.
	if err := s.try("App", `{"name":"App","mode":"watched","guests":[{"vmid":101,"typed":["10.0.0.77"]},{"vmid":103}],"rules":[`+fromWeb+`]}`); err != nil {
		t.Fatal(err)
	}
	b, _ := read(t.Context(), s.k.DB, "c")
	tag := b.zone(s.ids["App"]).Tag
	s.lab.Edit("set/"+tag, func(rows []rule) []rule { return append(rows, rule{"cidr": "10.0.0.200"}) })
	expect("a draft", "10.0.0.200", "10.0.0.21")
	s.apply()
	expect("applied", "10.0.0.13", "10.0.0.200", "10.0.0.77")
	// A guest that was deleted leaves the set, and a new one with its number stays out.
	was := *s.lab.Guest(103)
	s.lab.Drop(103)
	expect("deleted", "10.0.0.200", "10.0.0.77")
	s.lab.Put(103, was)
	expect("made anew", "10.0.0.200", "10.0.0.77")
	// A set without our mark is not ours any more.
	s.lab.Shelve("set", tag, "mine now")
	s.lab.Changes()
	if look(); len(s.lab.Changes()) > 0 {
		t.Error("the job changed a set without our mark")
	}
	// Not while a run goes on.
	apitest.Exec(t, s.k, `INSERT INTO zone_runs (id, connection_id, kind, status, created_at) VALUES ('r', 'c', 'apply', 'running', now())`)
	s.lab.Shelve("set", tag, "[pc-microseg] zone App")
	s.lab.Edit("set/"+tag, func([]rule) []rule { return nil })
	expect("a run goes on")
}

func TestRefusedList(t *testing.T) {
	s := standing(t)
	s.three(watched)
	s.apply()
	line := func(vmid, level int, action, from, to string, port int) string {
		return fmt.Sprintf("%d %d tap%di0-IN %s %s: IN=fwbr%di0 OUT=fwbr%di0 PHYSIN=fwln%di0 PHYSOUT=tap%di0 MAC=00 SRC=%s DST=%s LEN=60 PROTO=TCP SPT=5000 DPT=%d SEQ=1",
			vmid, level, vmid, time.Now().Format("02/Jan/2006:15:04:05 -0700"), action, vmid, vmid, vmid, vmid, from, to, port)
	}
	s.lab.Logs("near2",
		line(101, 5, "ACCEPT", "10.0.0.10", "10.0.0.11", 22), line(101, 5, "ACCEPT", "10.0.0.10", "10.0.0.11", 22),
		line(101, 5, "ACCEPT", "10.0.0.10", "10.0.0.11", 8080),   // allowed by now
		line(101, 6, "ACCEPT", "10.0.0.10", "10.0.0.11", 23),     // another rule
		line(101, 5, "ACCEPT", "10.0.0.10", "10.0.0.255", 137),   // for everybody
		line(999, 5, "ACCEPT", "10.0.0.10", "10.0.0.11", 22),     // in no zone
		line(101, 5, "policy DROP", "10.0.0.10", "10.0.0.11", 9)) // not our rule
	s.lab.Logs("near1", line(102, 5, "DROP", "8.8.8.8", "10.0.0.12", 5432))
	out, err := answer[struct {
		Rows    []stranger
		Missing []any
	}](t, refused, asked(t, s.k, "/?hours=2"))
	if err != nil || len(out.Rows) != 2 || len(out.Missing) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	slices.SortFunc(out.Rows, func(a, b stranger) int { return a.VMID - b.VMID })
	if r := out.Rows[0]; r.VMID != 101 || r.Seen != 2 || r.Port != 22 || !r.Let || r.Guest != "100 web" || r.Source != s.ids["Web"] || r.Zone != s.ids["App"] {
		t.Errorf("%+v", r)
	}
	if r := out.Rows[1]; r.VMID != 102 || r.Let || r.From != "8.8.8.8" || r.Source != "" {
		t.Errorf("%+v", r)
	}
	_, err = answer[any](t, refused, asked(t, s.k, "/?hours=1000"))
	s.refuses("seven days", err)
}

func TestSaving(t *testing.T) {
	s := standing(t)
	s.set("Web", off, public, 100)
	for body, want := range map[string]string{
		`{"name":" ","mode":"off"}`:                                                                                           "needs a name",
		`{"name":"x\ny","mode":"off"}`:                                                                                        "needs a name",
		`{"name":"web","mode":"on"}`:                                                                                          "off, watched or enforced",
		`{"name":"Web","mode":"off"}`:                                                                                         "with this name already",
		`{"name":"b","mode":"off","guests":[{"vmid":100}]}`:                                                                   "100 web is in the zone “Web” already",
		`{"name":"b","mode":"off","guests":[{"vmid":999}]}`:                                                                   "no guest 999",
		`{"name":"b","mode":"off","guests":[{"vmid":101},{"vmid":101}]}`:                                                      "twice",
		`{"name":"b","mode":"off","guests":[{"vmid":101,"typed":["127.0.0.1"]}]}`:                                             "“127.0.0.1” is not the address",
		`{"name":"b","mode":"off","rules":[{"source":"zone","zone":"x"}]}`:                                                    "a zone that is not there",
		`{"name":"b","mode":"off","rules":[{"source":"net","net":"0.0.0.0/0"}]}`:                                              "anywhere",
		`{"name":"b","mode":"off","rules":[{"source":"net","net":"+dc/x"}]}`:                                                  "is no network",
		`{"name":"b","mode":"off","rules":[{"source":"any","ports":"80"}]}`:                                                   "Ports need the protocol",
		`{"name":"b","mode":"off","rules":[{"source":"any","proto":"gre"}]}`:                                                  "The protocol is",
		`{"name":"b","mode":"off","rules":[{"source":"any","proto":"tcp","ports":"9:1"}]}`:                                    "is no port",
		`{"name":"b","mode":"off","rules":[{"source":"any","proto":"tcp","ports":"1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16"}]}`: "15 ports",
		`{"name":"b","mode":"off","x":1}`:                                                                                     "right form",
	} {
		s.refuses(want, s.try("b", body))
	}
	s.set("App", off, fromWeb, 101)
	s.refuses("The zone “App” allows this zone", s.erase("Web"))
	s.set("App", off, `{"source":"any","proto":"udp","ports":"53, 5000-5010"}`, 101)
	b, err := read(t.Context(), s.k.DB, "c")
	if err != nil || b.zone(s.ids["App"]).Rules[0].Ports != "53,5000:5010" || b.zone(s.ids["Web"]).Rules[1].Net != "10.0.0.0/24" {
		t.Errorf("%s %v", text(b.zones), err)
	}
	if err := s.erase("Web"); err != nil {
		t.Error(err)
	}
	if b, _ := read(t.Context(), s.k.DB, "c"); len(b.guests) != 1 {
		t.Errorf("a guest without a zone is kept: %+v", b.guests)
	}
	var raw json.RawMessage
	if raw, err = answer[json.RawMessage](t, show, asked(t, s.k, "/")); err != nil || !strings.Contains(string(raw), `"watchedSince":null`) {
		t.Errorf("%s %v", raw, err)
	}
}

func TestTags(t *testing.T) {
	for name, want := range map[string]string{"Web": "pcz-web-", "Büro & Lager 7": "pcz-brolager-", "数据": "pcz-zone-", "a very long name": "pcz-averylon-"} {
		if got := newTag(name); !strings.HasPrefix(got, want) || len(got) > 18 {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestSaid(t *testing.T) {
	for want, err := range map[string]error{
		"Proxmox says: got no lock":             &proxmox.StatusError{Status: 500, Message: `PVE 500 /x: {"data":null,"message":"got no lock\n"}`},
		"Proxmox says: bad source: no such set": fmt.Errorf("a: %w", &proxmox.StatusError{Status: 400, Message: `PVE 400 /x: {"message":"bad","errors":{"source":"no such set"}}`}),
		"PVE 502 /x: <html>":                    &proxmox.StatusError{Status: 502, Message: "PVE 502 /x: <html>"},
		"the firewall of 1 {a} was changed":     fmt.Errorf("the firewall of 1 {a} was changed"),
	} {
		if got := said(err); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Proxmox cuts the last byte of some letters off a comment, also off the name of a zone.
// That is no change that somebody made.
func TestNameThatProxmoxCuts(t *testing.T) {
	s := standing(t)
	s.set("Café déjà", watched, public, 100)
	s.apply()
	if p := s.plan(""); len(kindsOf(p)) != 0 {
		t.Errorf("after it was applied there is still %q to do", kindsOf(p))
	}
}
