package zones

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	settling = time.Millisecond
	os.Exit(m.Run())
}

// stage is a server with one cluster. web (100) and app (101) have an open
// firewall, db (102) refuses all but SSH from the office, and old (103) has its
// firewall off with a rule that nobody uses.
type stage struct {
	*testing.T
	k   *api.Kit
	e   *engine
	lab *lab.Cluster
	ids map[string]string
}

type rule = map[string]any

var (
	office = rule{"type": "in", "action": "ACCEPT", "enable": 1, "source": "10.9.0.0/16", "proto": "tcp", "dport": "22", "comment": "office"}
	unused = rule{"type": "in", "action": "DROP", "enable": 0, "comment": "not used"}
	block  = rule{"type": "in", "action": "DROP", "enable": 1, "source": "10.0.0.66", "comment": "bad guy"}
)

func standing(t *testing.T) *stage {
	t.Helper()
	k := apitest.New(t)
	s := &stage{T: t, k: k, e: engineOf(k), lab: lab.New(t, "near1", nil), ids: map[string]string{}}
	s.lab.AddNode("near2")
	apitest.Connect(t, k, "c", s.lab.URL, lab.Token)
	s.lab.Firewall(true)
	s.lab.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: rule{"name": "web", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1", "ipconfig0": "ip=10.0.0.10/24,gw=10.0.0.1"}})
	s.lab.Put(101, lab.Guest{Kind: "qemu", Status: "running", Node: "near2", Config: rule{"name": "app", "agent": "1", "net0": "virtio=BC:24:11:00:00:02,bridge=vmbr0,firewall=1"}})
	s.lab.Change(101, func(g *lab.Guest) {
		g.Speaks("BC:24:11:00:00:02", "10.0.0.11", "fe80::1", "fd00::11")
		g.Speaks("02:42:00:00:00:01", "172.17.0.1")
	})
	s.lab.Put(102, lab.Guest{Kind: "lxc", Status: "running", Config: rule{"hostname": "db", "net0": "name=eth0,bridge=vmbr0,firewall=1,hwaddr=BC:24:11:00:00:03,ip=10.0.0.12/24"}})
	s.lab.Put(103, lab.Guest{Kind: "qemu", Config: rule{"name": "old", "net0": "virtio=BC:24:11:00:00:04,bridge=vmbr0", "net1": "virtio=BC:24:11:00:00:05,bridge=vmbr1,firewall=1", "ipconfig0": "ip=10.0.0.13/24"}})
	s.lab.Wall(100, rule{"enable": 1, "policy_in": "ACCEPT"}, block)
	s.lab.Wall(101, rule{"enable": 1, "policy_in": "ACCEPT"})
	s.lab.Wall(102, rule{"enable": 1}, office, unused)
	s.lab.Wall(103, rule{}, block)
	t.Cleanup(s.e.workers.Wait)
	return s
}

func answer[T any](t *testing.T, do func(request) error, c *api.Call) (out T, err error) {
	t.Helper()
	if err = do(request{c, "c"}); err != nil {
		return out, err
	}
	var body struct{ Data T }
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Data, nil
}

func asked(t *testing.T, k *api.Kit, address string) *api.Call {
	c := apitest.Call(t, k, "", "connection", "c")
	var err error
	if c.R.URL, err = url.Parse(address); err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *stage) try(name, body string) error {
	s.Helper()
	params := []string{"connection", "c"}
	if id := s.ids[name]; id != "" {
		params = append(params, "zone", id)
	}
	for other, id := range s.ids {
		body = strings.ReplaceAll(body, "<"+other+">", id)
	}
	out, err := answer[struct{ ID string }](s.T, save, apitest.Call(s.T, s.k, body, params...))
	if err == nil {
		s.ids[name] = out.ID
	}
	return err
}

// set saves a zone. rules are the inside of a list.
func (s *stage) set(name, mode, rules string, vmids ...int) {
	s.Helper()
	var guests []string
	for _, vmid := range vmids {
		guests = append(guests, fmt.Sprintf(`{"vmid":%d}`, vmid))
	}
	if err := s.try(name, `{"name":"`+name+`","mode":"`+mode+`","guests":[`+strings.Join(guests, ",")+`],"rules":[`+rules+`]}`); err != nil {
		s.Fatal(err)
	}
}

const (
	fromWeb  = `{"source":"zone","zone":"<Web>","proto":"tcp","ports":"8080"}`
	fromApp  = `{"source":"zone","zone":"<App>","proto":"tcp","ports":"5432"}`
	fromSelf = `{"source":"zone","zone":"self"}`
	public   = `{"source":"any","proto":"tcp","ports":"80,443"},{"source":"net","net":"10.0.0.7/24","proto":"icmp"}`
)

// three makes a zone for each guest: the world to web, web to app, app to db.
func (s *stage) three(mode string) {
	s.Helper()
	s.set("Web", mode, public, 100)
	s.set("App", mode, fromWeb, 101)
	s.set("Db", mode, fromApp, 102)
}

func (s *stage) plan(query string) plan {
	s.Helper()
	s.waitRuns()
	p, err := answer[plan](s.T, s.e.showPlan, asked(s.T, s.k, "/?"+query))
	if err != nil {
		s.Fatal(err)
	}
	return p
}

func (s *stage) begin(p plan, clear bool, on ...int) error {
	s.Helper()
	body, _ := json.Marshal(rule{"print": p.Print, "switch": on, "clear": clear})
	_, err := answer[any](s.T, s.e.start, apitest.Call(s.T, s.k, string(body), "connection", "c"))
	s.waitRuns()
	return err
}

func (s *stage) waitRuns() { s.e.workers.Wait() }

func (s *stage) last() run {
	s.Helper()
	all, err := runsOf(s.Context(), s.k.DB, "c", 1)
	if err != nil || len(all) == 0 {
		s.Fatalf("there is no run: %v", err)
	}
	r, err := load(s.Context(), s.k.DB, "c", all[0].ID)
	if err != nil {
		s.Fatal(err)
	}
	return r
}

func (s *stage) tell(do func(request) error) error {
	s.Helper()
	_, err := answer[any](s.T, do, apitest.Call(s.T, s.k, "", "connection", "c", "run", s.last().ID))
	s.waitRuns()
	return err
}

// apply makes a plan and runs it to its end.
func (s *stage) apply(on ...int) plan {
	s.Helper()
	query := ""
	for _, vmid := range on {
		query += fmt.Sprintf("%d,", vmid)
	}
	p := s.plan("switch=" + query)
	if err := s.begin(p, false, on...); err != nil {
		s.Fatalf("%v, %q", err, p.Problems)
	}
	if r := s.last(); r.Status != "done" {
		s.Fatalf("the run is %s: %s", r.Status, *r.Error)
	}
	return p
}

func (s *stage) refuses(what string, err error) {
	s.Helper()
	if err == nil || !strings.Contains(err.Error(), what) {
		s.Errorf("got %v, want something about %q", err, what)
	}
}

// packets are connections that the tests ask about.
var packets = map[string]lab.Packet{
	"world to web 443":   {VMID: 100, From: "8.8.8.8", Proto: "tcp", Port: 443},
	"world to web 22":    {VMID: 100, From: "8.8.8.8", Proto: "tcp", Port: 22},
	"near to web ping":   {VMID: 100, From: "10.0.0.99", Proto: "icmp"},
	"bad guy to web 443": {VMID: 100, From: "10.0.0.66", Proto: "tcp", Port: 443},
	"web to app 8080":    {VMID: 101, From: "10.0.0.10", Proto: "tcp", Port: 8080},
	"web to app 22":      {VMID: 101, From: "10.0.0.10", Proto: "tcp", Port: 22},
	"db to app 8080":     {VMID: 101, From: "10.0.0.12", Proto: "tcp", Port: 8080},
	"app to db 5432":     {VMID: 102, From: "10.0.0.11", Proto: "tcp", Port: 5432},
	"app6 to db 5432":    {VMID: 102, From: "fd00::11", Proto: "tcp", Port: 5432},
	"web to db 5432":     {VMID: 102, From: "10.0.0.10", Proto: "tcp", Port: 5432},
	"office to db 22":    {VMID: 102, From: "10.9.1.1", Proto: "tcp", Port: 22},
	"web to old 80":      {VMID: 103, From: "10.0.0.10", Proto: "tcp", Port: 80},
	"bad guy to old":     {VMID: 103, From: "10.0.0.66", Proto: "tcp", Port: 80},
	"web to old net1":    {VMID: 103, From: "10.0.0.10", Proto: "tcp", Port: 80, Card: "net1"},
}

// passes lists the connections that get through.
func (s *stage) passes() []string {
	var out []string
	for name, p := range packets {
		if action, _ := s.lab.Verdict(p); action == "ACCEPT" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func (s *stage) through(want ...string) {
	s.Helper()
	slices.Sort(want)
	if got := s.passes(); !slices.Equal(got, want) {
		s.Errorf("these get through:\n%q, want\n%q", got, want)
	}
}

// guard fails when a connection that got through before, and does so at the end,
// is refused at any moment in between. It returns what looks at the end.
func (s *stage) guard() (check func()) {
	before := s.passes()
	seen := map[string]string{}
	s.lab.Changed = func(call string) {
		now := s.passes()
		for _, name := range before {
			if _, already := seen[name]; !already && !slices.Contains(now, name) {
				seen[name] = call
			}
		}
	}
	return func() {
		s.Helper()
		s.lab.Changed = nil
		after := s.passes()
		for name, call := range seen {
			if slices.Contains(after, name) {
				s.Errorf("%s was refused for a while, from %s", name, call)
			}
		}
	}
}

var tagForm = regexp.MustCompile(`(pcz-[a-z0-9]+)-[0-9a-f]{4}`)

// known writes a text without what is random in it.
func (s *stage) known(text string) string {
	b, err := read(s.Context(), s.k.DB, "c")
	if err != nil {
		s.Fatal(err)
	}
	for _, z := range b.zones {
		for i, a := range z.Rules {
			text = strings.ReplaceAll(text, a.ID, fmt.Sprintf("%s%d", strings.ToLower(z.Name), i))
		}
	}
	return tagForm.ReplaceAllString(text, "$1")
}

func (s *stage) same(what string, got, want any) {
	s.Helper()
	a, _ := json.MarshalIndent(got, "", " ")
	b, _ := json.MarshalIndent(want, "", " ")
	if text := s.known(string(a)); text != string(b) {
		s.Errorf("%s:\n%s\nwant\n%s", what, text, b)
	}
}

// state is all that Proxmox has about the firewall.
func (s *stage) state() map[string]any {
	out := map[string]any{"shelves": s.lab.Shelves()}
	for _, vmid := range s.lab.Numbers() {
		g := s.lab.Guest(vmid)
		out[fmt.Sprint("rules ", vmid)], out[fmt.Sprint("options ", vmid)] = s.lab.Rules(vmid), s.lab.WallOptions(vmid)
		// Off is the same as not there.
		if on := s.lab.WallOptions(vmid)["enable"]; on == 0 {
			out[fmt.Sprint("options ", vmid)] = map[string]any{}
		}
		out[fmt.Sprint("cards ", vmid)] = strings.ReplaceAll(fmt.Sprint(g.Config["net0"], " ", g.Config["net1"]), ",firewall=0", "")
	}
	return out
}

func text(v any) string { raw, _ := json.MarshalIndent(v, "", " "); return string(raw) }

func TestWatchThenEnforce(t *testing.T) {
	s := standing(t)
	before := s.passes()
	s.three(watched)
	if calls := s.lab.Changes(); len(calls) > 0 {
		t.Errorf("saving changed Proxmox: %q", calls)
	}
	check := s.guard()
	p := s.apply()
	check()
	if len(p.Problems) > 0 || p.Outside {
		t.Errorf("%+v", p)
	}
	s.same("the order", kindsOf(p), []string{"set App", "set Web", "group App", "group Db", "group Web", "attach 101", "attach 102", "attach 100", "last 101", "last 102", "last 100"})
	const m = "[pc-microseg] "
	s.same("sets and groups", s.lab.Shelves(), map[string][]string{
		"set/pcz-app": {"10.0.0.11 " + m + "101", "fd00::11 " + m + "101"}, "set/pcz-web": {"10.0.0.10 " + m + "100"},
		"group/pcz-app": {"in ACCEPT +dc/pcz-web tcp 8080 " + m + "app0"}, "group/pcz-db": {"in ACCEPT +dc/pcz-app tcp 5432 " + m + "db0"},
		"group/pcz-web": {"in ACCEPT 10.0.0.0/24 icmp " + m + "web1", "in ACCEPT tcp 80,443 " + m + "web0"},
	})
	s.same("the rules of web", s.lab.Rules(100), []string{"in DROP 10.0.0.66 bad guy", "group pcz-web " + m + "zone pcz-web", "in ACCEPT notice " + m + "rest pcz-web"})
	// Its policy refuses already, and watching must not open it.
	s.same("the rules of db", s.lab.Rules(102), []string{"in ACCEPT 10.9.0.0/16 tcp 22 office", "off in DROP not used", "group pcz-db " + m + "zone pcz-db", "in DROP notice " + m + "rest pcz-db"})
	s.through(append(before, "app to db 5432", "app6 to db 5432")...)
	if action, logged := s.lab.Verdict(packets["web to app 22"]); action != "ACCEPT" || !logged {
		t.Error("what a watched zone does not allow is not logged and let through")
	}
	// A new rule is made switched off, and only counts once it is in its place.
	for _, call := range s.lab.Changes() {
		if strings.HasPrefix(call, "POST /nodes/") && !strings.Contains(call, "enable=0") {
			t.Errorf("a rule counts before it is in its place: %s", call)
		}
	}
	if p := s.plan(""); len(p.Steps) > 0 || p.Settles {
		t.Errorf("after a run something is left: %s", text(p))
	}

	s.three(enforced)
	check = s.guard()
	s.apply()
	check()
	s.through("world to web 443", "near to web ping", "web to app 8080", "app to db 5432", "app6 to db 5432", "office to db 22", "web to old 80", "bad guy to old", "web to old net1")
	if action, logged := s.lab.Verdict(packets["web to app 22"]); action != "DROP" || !logged {
		t.Error("what an enforced zone does not allow is not logged and dropped")
	}
	// Only the last rules changed. That of db drops already.
	calls := s.lab.Changes()
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "PUT /nodes/near2/qemu/101/firewall/rules/1 action=DROP") {
		t.Errorf("enforcing did %q", calls)
	}
	b, err := read(t.Context(), s.k.DB, "c")
	if err != nil || b.zone(s.ids["Web"]).Applied != enforced || !b.zone(s.ids["Web"]).Made || b.zone(s.ids["Web"]).Since != nil {
		t.Errorf("%+v %v", b.zones, err)
	}
}

func kindsOf(p plan) []string {
	out := []string{}
	for _, s := range p.Steps {
		name := regexp.MustCompile(`[0-9]{3}`).FindString(s.Title)
		if name == "" {
			name = regexp.MustCompile(`“\w+”`).FindString(s.Title)
		}
		out = append(out, strings.TrimSpace(s.Kind+" "+strings.Trim(name, "“”")))
	}
	return out
}

func TestTakeEverythingAway(t *testing.T) {
	s := standing(t)
	before, passed := s.state(), s.passes()
	s.set("Web", enforced, public, 100, 103)
	s.set("App", enforced, fromWeb, 101)
	s.set("Db", watched, fromApp, 102)
	s.apply(103)
	s.lab.Changes()
	check := s.guard()
	p := s.plan("clear=1")
	s.same("the order", kindsOf(p), []string{"free 100", "free 101", "free 102", "free 103", "drop"})
	if err := s.begin(p, true); err != nil {
		t.Fatal(err)
	}
	check()
	if after := s.state(); text(after) != text(before) {
		t.Errorf("afterwards there is\n%s, want\n%s", text(after), text(before))
	}
	s.through(passed...)
	// What refuses goes first, and what was switched on goes off before that.
	var order []string
	for _, call := range s.lab.Changes() {
		if strings.Contains(call, "/103/") {
			order = append(order, strings.Join(strings.Fields(call)[:2], " "))
		}
	}
	const guest = "/nodes/near1/qemu/103"
	s.same("the order at a guest", order, []string{"PUT " + guest + "/firewall/options", "PUT " + guest + "/config", "DELETE " + guest + "/firewall/rules/2", "DELETE " + guest + "/firewall/rules/1"})
	b, err := read(t.Context(), s.k.DB, "c")
	if err != nil || len(b.zones) != 3 || b.zones[0].Mode != off || b.zones[0].Made || len(b.zones[0].Guests) != 1 {
		t.Errorf("the zones are %+v %v", b.zones, err)
	}
	if p := s.plan(""); p.Settles {
		t.Errorf("something is left: %s", text(p))
	}
}
