package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/replication"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	marked.Every, marked.Agile = 5*time.Millisecond, 20*time.Millisecond
	publicips.Settling = 20 * time.Millisecond
	os.Exit(m.Run())
}

type stage struct {
	*testing.T
	k        *api.Kit
	e        *engine
	from, to *lab.Cluster
	planID   string
}

const body = `{"name":"Site","source":"a","target":"b","groups":[{"name":"Data","guests":[100]},{"name":"Front","guests":[101]}],"networks":[{"from":"vmbr0","to":"vmbr9"}],"settleSeconds":5}`

// standing has two clusters with copies of two guests. prepare changes things before the
// copies are made.
func standing(t *testing.T, prepare ...func(*stage)) *stage {
	t.Helper()
	k, vault := apitest.New(t), &lab.Vault{}
	s := &stage{T: t, k: k, e: engineOf(k), from: lab.New(t, "near1", map[string]*lab.Vault{"vault": vault}), to: lab.New(t, "far1", map[string]*lab.Vault{"vault": vault})}
	apitest.Connect(t, k, "a", s.from.URL, lab.Token)
	apitest.Connect(t, k, "b", s.to.URL, lab.Token)
	s.from.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "db", "description": "The books", "tags": "prod", "onboot": 1, "protection": 1, "agent": "1", "smbios1": "uuid=aaaa",
		"scsi0": "disks:vm-100-disk-0,size=4G", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20", "hostpci0": "0000:01:00"}})
	s.from.Put(101, lab.Guest{Kind: "lxc", Status: "running", Config: map[string]any{"hostname": "web", "rootfs": "disks:vm-101-disk-0,size=4G", "mp0": "/srv/live,mp=/data", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02"}})
	s.from.HA("vm:100", "started")
	for _, f := range prepare {
		f(s)
	}

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); replication.Work(ctx, k) }()
	t.Cleanup(func() { stop(); <-done; s.e.workers.Wait() })
	apitest.Exec(t, k, `INSERT INTO replication_plans (id, tenant_id, name, source_id, source_storage, target_id, target_node, target_storage, fetch_storage, first_number, limit_minutes, schedule, created_at, updated_at)
			VALUES ('rp', 'default', 'copies', 'a', 'vault', 'b', 'far1', 'disks', 'vault', 90000, 60, '{"every":60}', now(), now())`,
		`INSERT INTO replication_guests (plan_id, vmid, source_id, target_id, kind, name, since) VALUES ('rp', 100, 'a', 'b', 'qemu', 'db', now()), ('rp', 101, 'a', 'b', 'lxc', 'web', now())`)
	for _, vmid := range []int{100, 101} {
		if _, _, err := replication.Ask(t.Context(), k, "rp", vmid, "somebody"); err != nil {
			t.Fatal(err)
		}
	}
	s.until("the first copies", func() bool {
		all, err := replication.Copies(t.Context(), k.DB, "default", "a", "b")
		return err == nil && all[100].Run != "" && all[101].Run != ""
	})
	s.planID = answer[struct{ ID string }](t, create, apitest.Call(t, k, body)).ID
	apitest.Exec(t, k, `UPDATE site_plans SET settle = 0`)
	return s
}

func (s *stage) until(what string, ok func() bool) {
	s.Helper()
	for range 4000 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.Fatalf("waited too long for %s", what)
}

func answer[T any](t *testing.T, do func(*api.Call) error, c *api.Call) T {
	t.Helper()
	if err := do(c); err != nil {
		t.Fatal(err)
	}
	var out struct{ Data T }
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Data
}

// begin starts a run, and rest waits until nobody follows it.
func (s *stage) begin(body string) string {
	s.Helper()
	return answer[struct{ ID string }](s.T, s.e.start, apitest.Call(s.T, s.k, body, "id", s.planID)).ID
}

func (s *stage) rest(id string) run {
	s.Helper()
	s.e.workers.Wait()
	r, err := load(s.Context(), s.k.DB, id)
	if err != nil {
		s.Fatal(err)
	}
	return r
}

func (s *stage) goOn(id, body string) run {
	s.Helper()
	if err := s.decide(id, body); err != nil {
		s.Fatal(err)
	}
	return s.rest(id)
}

// decide sends a decision about the step that a run is at.
func (s *stage) decide(id, body string) error {
	s.Helper()
	r, err := load(s.Context(), s.k.DB, id)
	if err != nil {
		s.Fatal(err)
	}
	if at := r.current(); at != nil && body != `{}` {
		body = strings.Replace(body, "{", fmt.Sprintf(`{"step":%d,`, at.Position), 1)
	}
	return s.e.goOn(apitest.Call(s.T, s.k, body, "id", id))
}

func (s *stage) end(id string) run {
	s.Helper()
	if err := s.e.end(apitest.Call(s.T, s.k, "", "id", id)); err != nil {
		s.Fatal(err)
	}
	return s.rest(id)
}

func (r run) String() string {
	var out []string
	for _, s := range r.Steps {
		line := s.Kind + ":" + s.Status
		if s.VMID != nil {
			line = fmt.Sprintf("%s %d:%s", s.Kind, *s.VMID, s.Status)
		}
		if s.Error != nil {
			line += " (" + *s.Error + ")"
		}
		out = append(out, line)
	}
	return r.Kind + " " + r.Status + " " + text(r.Error) + "\n  " + strings.Join(out, "\n  ")
}

// trouble makes one kind of call to a cluster go wrong.
func trouble(c *lab.Cluster, method, end string, what *lab.Trouble) {
	c.Trouble = func(m, path string, _ url.Values) *lab.Trouble {
		if what != nil && m == method && strings.HasSuffix(path, end) {
			return what
		}
		return nil
	}
}

func TestRehearsal(t *testing.T) {
	s := standing(t)
	copies := s.to.Numbers()
	s.from.Changes()
	r := s.rest(s.begin(`{"kind":"rehearsal","pause":true}`))
	if r.Status != "waiting" || r.current().Kind != "look" {
		t.Fatalf("the rehearsal is %v", r)
	}
	db, web := r.find("clone", 100).Detail.Machine, r.find("clone", 101).Detail.Machine
	for _, n := range []int{db, web} {
		g := s.to.Guest(n)
		if g == nil || g.Status != "running" || len(marked.Cards(g.Config)) != 0 || len(marked.Ties(g.Kind, g.Config)) != 0 || slices.Contains(copies, n) {
			t.Fatalf("the clone %d is %+v", n, g)
		}
	}
	if p := r.find("prove", 100).Detail.Proof; p != marked.Agent {
		t.Errorf("the database is proven by %q", p)
	}
	if p := r.find("prove", 101).Detail.Proof; p != marked.Ran {
		t.Errorf("the web server is proven by %q", p)
	}
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "done" || !slices.Equal(s.to.Numbers(), copies) {
		t.Errorf("at the end there are %v and not %v: %v", s.to.Numbers(), copies, r)
	}
	if n := s.from.Changes(); len(n) != 0 {
		t.Errorf("the sources got %q", n)
	}

	// With an isolated bridge, and with one that is not.
	apitest.Exec(t, s.k, `UPDATE site_plans SET isolated = 'vmbr9'`)
	r = s.rest(s.begin(`{"kind":"rehearsal","pause":true}`))
	if g := s.to.Guest(r.find("clone", 100).Detail.Machine); r.Status != "waiting" || g == nil || marked.Bridge(g.Config["net0"]) != "vmbr9" || strings.Contains(fmt.Sprint(g.Config["net0"]), "tag") {
		t.Fatalf("on the isolated bridge: %+v, %v", g, r)
	}
	if r = s.end(r.ID); r.Status != "ended" || !slices.Equal(s.to.Numbers(), copies) {
		t.Errorf("ended with %v: %v", s.to.Numbers(), r)
	}
	apitest.Exec(t, s.k, `UPDATE site_plans SET isolated = 'vmbr0'`)
	r = s.rest(s.begin(`{"kind":"rehearsal"}`))
	if r.Status != "failed" || !strings.Contains(text(r.Error), "has ports") || !slices.Equal(s.to.Numbers(), copies) {
		t.Errorf("a bridge with ports: %v", r)
	}
	for _, change := range s.to.Changes() {
		if strings.HasSuffix(change, "/status/start") && strings.Contains(change, "/90004/") {
			t.Errorf("a clone with a way out was started: %s", change)
		}
	}
}

// A rehearsal deletes what it made, whatever goes wrong, and nothing else.
func TestRehearsalFails(t *testing.T) {
	s := standing(t)
	copies := s.to.Numbers()
	for name, tc := range map[string]struct {
		method, end string
		trouble     lab.Trouble
		ok          bool
	}{
		"the clone fails":            {"POST", "/clone", lab.Trouble{Exit: "no space left"}, false},
		"the clone is refused":       {"POST", "/clone", lab.Trouble{Status: 403, Message: "no right"}, false},
		"the clone answer is lost":   {"POST", "/clone", lab.Trouble{Lost: true}, true},
		"the clone request is lost":  {"POST", "/clone", lab.Trouble{Away: true}, false},
		"the start fails":            {"POST", "/status/start", lab.Trouble{Exit: "no memory"}, false},
		"the start answer is lost":   {"POST", "/status/start", lab.Trouble{Lost: true}, true},
		"the network cannot be read": {"POST", "/config", lab.Trouble{Status: 500, Message: "broken"}, false},
	} {
		trouble(s.to, tc.method, tc.end, &tc.trouble)
		r := s.rest(s.begin(`{"kind":"rehearsal"}`))
		if want := map[bool]string{true: "done", false: "failed"}[tc.ok]; r.Status != want {
			t.Errorf("%s: %v", name, r)
		}
		if !slices.Equal(s.to.Numbers(), copies) {
			t.Errorf("%s: there are %v and not %v", name, s.to.Numbers(), copies)
		}
	}
	trouble(s.to, "", "", nil)

	// A clone that dies is no proof.
	copy := copies[0]
	s.to.Change(copy, func(g *lab.Guest) { g.Dies = true })
	if r := s.rest(s.begin(`{"kind":"rehearsal"}`)); r.Status != "failed" || !slices.Equal(s.to.Numbers(), copies) {
		t.Errorf("a clone that dies: %v", r)
	}
	s.to.Change(copy, func(g *lab.Guest) { g.Dies = false })

	// A machine that took the number of a clone stays, and so does one that
	// cannot be deleted, until somebody tries again.
	r := s.rest(s.begin(`{"kind":"rehearsal","pause":true}`))
	db, web := r.find("clone", 100).Detail.Machine, r.find("clone", 101).Detail.Machine
	s.to.Put(db, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "payroll"}})
	trouble(s.to, "DELETE", "", &lab.Trouble{Status: 500, Message: "storage is away"})
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "waiting" || s.to.Guest(web) == nil || !strings.Contains(text(r.Error), "storage is away") {
		t.Errorf("a clone that cannot be deleted: %v", r)
	}
	trouble(s.to, "", "", nil)
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "done" || s.to.Guest(web) != nil {
		t.Errorf("the second try: %v", r)
	}
	if g := s.to.Guest(db); g == nil || g.Status != "running" || g.Config["name"] != "payroll" {
		t.Errorf("a foreign machine is %+v", g)
	}
}

func TestMove(t *testing.T) {
	s := standing(t)
	s.from.Change(100, func(g *lab.Guest) { g.Config["memory"] = 777 }) // only the last copy has it
	s.from.Changes()
	r := s.rest(s.begin(`{"kind":"move"}`))
	if r.Status != "done" {
		t.Fatalf("the move is %v", r)
	}
	db, web := s.to.Guest(r.find("claim", 100).Detail.Machine), s.to.Guest(r.find("claim", 101).Detail.Machine)
	if db.Status != "running" || db.Config["memory"] != 777 || db.Config["description"] != "The books" || db.Config["tags"] != "prod" || db.Config["onboot"] != "1" || db.Config["protection"] != "1" ||
		db.Config["net0"] != "virtio=BC:24:11:00:00:01,bridge=vmbr9,tag=20" {
		t.Errorf("the database is %+v", db)
	}
	if db.Config["hostpci0"] == nil || web.Config["mp0"] == nil {
		t.Error("a machine that takes over loses its devices")
	}
	if web.Status != "running" || web.Config["description"] != nil || web.Config["tags"] != nil || web.Config["onboot"] != nil || web.Config["net0"] != "name=eth0,bridge=vmbr9,hwaddr=BC:24:11:00:00:02" {
		t.Errorf("the web server is %+v", web)
	}
	for _, n := range []int{100, 101} {
		if g := s.from.Guest(n); g == nil || g.Status != "stopped" || g.Config["onboot"] == 1 {
			t.Errorf("the source %d is %+v", n, g)
		}
	}
	if s.from.HA("vm:100") != "ignored" {
		t.Error("high availability may start the source again")
	}
	// The front goes first, and nothing is forced.
	var stops []string
	for _, c := range s.from.Changes() {
		if strings.Contains(c, "/status/") {
			stops = append(stops, c)
		}
	}
	if len(stops) != 2 || !strings.HasPrefix(stops[0], "POST /nodes/near1/lxc/101/status/shutdown") || !strings.Contains(stops[1], "forceStop=0") {
		t.Errorf("the sources were stopped with %q", stops)
	}

	// Replication never touches these machines again.
	was := s.to.Numbers()
	apitest.Exec(t, s.k, `UPDATE replication_plans SET next_at = now() AT TIME ZONE 'UTC' - interval '1 minute'`)
	replication.Wake(s.k)
	s.until("the schedule", func() bool {
		var due bool
		return s.k.DB.QueryRow(t.Context(), `SELECT next_at < now() AT TIME ZONE 'UTC' FROM replication_plans`).Scan(&due) == nil && !due
	})
	if got := s.to.Numbers(); !slices.Equal(got, was) || s.to.Guest(r.find("claim", 100).Detail.Machine).Status != "running" {
		t.Errorf("there are %v and not %v", got, was)
	}
	if err := s.e.start(apitest.Call(t, s.k, `{"kind":"move"}`, "id", s.planID)); err == nil {
		t.Error("a plan moves twice")
	}
}

// Somebody gives up in the middle: what has not moved is as it was.
func TestMoveGivenUp(t *testing.T) {
	s := standing(t)
	s.from.Change(100, func(g *lab.Guest) { g.Stubborn = true })
	r := s.rest(s.begin(`{"kind":"move"}`))
	if s := r.current(); r.Status != "waiting" || s.Kind != "stop" || *s.VMID != 100 {
		t.Fatalf("with a guest that does not stop: %v", r)
	}
	if s.from.Guest(100).Status != "running" || s.from.Guest(101).Status != "stopped" {
		t.Error("the sources are not as expected")
	}
	if r = s.end(r.ID); r.Status != "ended" {
		t.Fatalf("ended: %v", r)
	}
	for _, n := range []int{100, 101} {
		if g := s.from.Guest(n); g.Status != "running" {
			t.Errorf("the source %d is %+v", n, g)
		}
	}
	if g := s.from.Guest(100); g.Config["onboot"] != "1" || s.from.HA("vm:100") != "started" {
		t.Errorf("the database is %+v under %s", g, s.from.HA("vm:100"))
	}

	// One guest is left out, and the other moves.
	r = s.rest(s.begin(`{"kind":"move"}`))
	if r = s.goOn(r.ID, `{"do":"leave"}`); r.Status != "done" {
		t.Fatalf("without the database: %v", r)
	}
	if s.from.Guest(100).Status != "running" || s.from.Guest(100).Config["onboot"] != "1" || s.from.Guest(101).Status != "stopped" || s.to.Guest(r.find("claim", 101).Detail.Machine).Status != "running" {
		t.Errorf("without the database: %v", r)
	}
}

func TestMoveFails(t *testing.T) {
	for name, tc := range map[string]struct {
		far         bool
		method, end string
		trouble     lab.Trouble
		step        string // where it waits, "" when it does not
	}{
		"the copy fails":            {true, "POST", "/qemu", lab.Trouble{Exit: "no space left"}, "copy"},
		"the claim is refused":      {true, "POST", "/config", lab.Trouble{Status: 500, Message: "broken"}, "claim"},
		"the start fails":           {true, "POST", "/status/start", lab.Trouble{Exit: "no memory"}, "start"},
		"the shutdown is refused":   {false, "POST", "/status/shutdown", lab.Trouble{Status: 403, Message: "no right"}, "stop"},
		"the shutdown answer lost":  {false, "POST", "/status/shutdown", lab.Trouble{Lost: true}, ""},
		"the start answer is lost":  {true, "POST", "/status/start", lab.Trouble{Lost: true}, ""},
		"the config answer is lost": {true, "POST", "/config", lab.Trouble{Lost: true}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := standing(t)
			c := s.from
			if tc.far {
				c = s.to
			}
			trouble(c, tc.method, tc.end, &tc.trouble)
			r := s.rest(s.begin(`{"kind":"move"}`))
			if tc.step == "" {
				if r.Status != "done" {
					t.Errorf("%v", r)
				}
				return
			}
			if r.Status != "waiting" || r.current().Kind != tc.step {
				t.Fatalf("%v", r)
			}
			for from, step := range map[int]*step{100: r.find("claim", 100), 101: r.find("claim", 101)} {
				if n := step.Detail.Machine; n != 0 && s.to.Guest(n).Status == "running" && s.from.Guest(from).Status == "running" {
					t.Errorf("%d runs twice", from)
				}
			}
			trouble(c, "", "", nil)
			if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "done" {
				t.Errorf("the second try: %v", r)
			}
		})
	}
}

func TestEmergency(t *testing.T) {
	s := standing(t)
	for _, confirm := range []string{``, `,"confirm":"site"`} {
		if err := s.e.start(apitest.Call(t, s.k, `{"kind":"emergency"`+confirm+`}`, "id", s.planID)); err == nil || !strings.Contains(err.Error(), "destroy its data") {
			t.Fatalf("an emergency start without the name: %v", err)
		}
	}
	// The source still runs.
	const start = `{"kind":"emergency","confirm":"Site"}`
	r := s.rest(s.begin(start))
	if r.Status != "waiting" || r.current().Kind != "away" || !strings.Contains(text(r.Error), "running on the source") || len(s.from.Changes()) > 2 {
		t.Fatalf("with a source that runs: %v", r)
	}
	if err := s.decide(r.ID, `{"do":"go"}`); err != nil {
		t.Fatal(err)
	}
	if r = s.rest(r.ID); r.Status != "waiting" || r.current().Kind != "away" {
		t.Fatalf("it went on although the source runs: %v", r)
	}
	if r = s.end(r.ID); r.Status != "ended" || s.from.Guest(100).Status != "running" {
		t.Fatalf("ended: %v", r)
	}

	// The source is gone.
	trouble(s.from, "GET", "", &lab.Trouble{Away: true})
	r = s.rest(s.begin(start))
	if s := r.current(); r.Status != "waiting" || s.Kind != "aside" || !strings.Contains(*s.Error, "Go on once it is back") || !strings.Contains(r.find("away", 100).Detail.Note, "Nobody knows") {
		t.Fatalf("without the source: %v", r)
	}
	db := r.find("claim", 100).Detail.Machine
	if g := s.to.Guest(db); g.Status != "running" || g.Config["onboot"] != "1" {
		t.Errorf("the database is %+v", g)
	}

	// It comes back, and both run.
	trouble(s.from, "", "", nil)
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "waiting" || !strings.Contains(text(r.Error), "both write") {
		t.Fatalf("with both: %v", r)
	}
	if g := s.from.Guest(100); g.Status != "running" || g.Config["onboot"] != "0" || s.from.HA("vm:100") != "ignored" {
		t.Errorf("the old database is %+v", g)
	}
	for _, n := range []int{100, 101} {
		s.from.Change(n, func(g *lab.Guest) { g.Status = "stopped" })
	}
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "done" || s.to.Guest(db).Status != "running" {
		t.Errorf("at the end: %v", r)
	}
}

func TestEmergencyAnyway(t *testing.T) {
	s := standing(t)
	r := s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
	s.goOn(r.ID, `{"do":"anyway"}`)
	r = s.rest(r.ID)
	if a := r.find("away", 100); a.Status != "done" || !strings.Contains(a.Detail.Note, "all the same") || r.current().Kind != "away" || *r.current().VMID != 101 {
		t.Errorf("anyway: %v", r)
	}
	if err := s.decide(r.ID, `{"do":"leave"}`); err != nil {
		t.Fatal(err)
	}
	r = s.rest(r.ID)
	if err := s.decide(r.ID, `{"do":"anyway"}`); err == nil {
		t.Errorf("anyway for another step: %v", r)
	}
}

// The server stops in the middle. Nobody goes on, until a person does.
func TestInterrupted(t *testing.T) {
	s := standing(t)
	copies := s.to.Numbers()
	until := make(chan struct{})
	trouble(s.to, "POST", "/clone", &lab.Trouble{Until: until})
	ctx, crash := context.WithCancel(t.Context())
	s.e.base = ctx
	id := s.begin(`{"kind":"rehearsal"}`)
	s.until("the clone", func() bool {
		r, err := load(t.Context(), s.k.DB, id)
		return err == nil && r.find("clone", 100).Detail.Task != ""
	})
	crash()
	r := s.rest(id)
	if r.Status != "interrupted" || r.current().Kind != "clone" || r.current().Status != "interrupted" {
		t.Fatalf("after the stop: %v", r)
	}
	s.e.base = t.Context()
	close(until)
	trouble(s.to, "", "", nil)
	// One step at a time.
	if r = s.goOn(id, `{"do":"go","once":true}`); r.Status != "waiting" || r.find("clone", 100).Status != "done" || r.current().Kind != "start" {
		t.Fatalf("after one step: %v", r)
	}
	if got := s.to.Numbers(); len(got) != len(copies)+1 {
		t.Errorf("the clone was made twice: %v", got)
	}
	if r = s.goOn(id, `{}`); r.Status != "done" || !slices.Equal(s.to.Numbers(), copies) {
		t.Errorf("at the end there are %v: %v", s.to.Numbers(), r)
	}

	// A process that died says nothing. Its run is found by its age, and a
	// machine that carries no mark is not taken for the clone.
	id = s.begin(`{"kind":"rehearsal","pause":true}`)
	r = s.rest(id)
	apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'running', holder = 'gone', beat = now() AT TIME ZONE 'UTC' - interval '3 minutes' WHERE id = '`+id+`'`)
	other := &engine{kit: s.k, holder: lease.Name(s.k.Getenv), base: t.Context(), stops: map[string]context.CancelFunc{}}
	if err := other.interrupted(t.Context(), now()); err != nil {
		t.Fatal(err)
	}
	if r = s.rest(id); r.Status != "interrupted" {
		t.Errorf("a run without its process: %v", r)
	}
	if r = s.end(id); r.Status != "ended" || !slices.Equal(s.to.Numbers(), copies) {
		t.Errorf("ended with %v: %v", s.to.Numbers(), r)
	}
}

// A run that stops after its last step, before it has ended, can still end.
func TestStopAfterTheLastStep(t *testing.T) {
	s := standing(t)
	id := s.begin(`{"kind":"rehearsal"}`)
	if r := s.rest(id); r.Status != "done" {
		t.Fatalf("the run is %v", r)
	}
	apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'interrupted', finished_at = NULL WHERE id = '`+id+`'`)
	if err := s.decide(id, `{"do":"leave"}`); err == nil {
		t.Error("a step was left out, and there is none")
	}
	if err := s.decide(id, `{}`); err != nil {
		t.Fatal(err)
	}
	if r := s.rest(id); r.Status != "done" {
		t.Errorf("the run is %v", r)
	}
}

// A move that stops in each of its steps goes on where it was, and no guest ever
// runs twice.
func TestMoveInterrupted(t *testing.T) {
	s := standing(t)
	id := s.begin(`{"kind":"move"}`)
	twice := func() {
		for _, n := range []int{100, 101} {
			for _, m := range s.to.Numbers() {
				same := s.to.Guest(m).Config["name"] == "db" == (n == 100)
				if same && s.to.Guest(m).Status == "running" && s.from.Guest(n).Status == "running" {
					t.Errorf("%d runs twice", n)
				}
			}
		}
	}
	paused := 0
	for range 200 {
		time.Sleep(3 * time.Millisecond)
		if err := s.e.pause(apitest.Call(t, s.k, "", "id", id)); err == nil {
			paused++
		}
		r := s.rest(id)
		twice()
		if r.Status == "done" {
			break
		}
		if err := s.decide(id, `{}`); err != nil {
			t.Fatal(err, r)
		}
	}
	r := s.rest(id)
	if r.Status != "done" || paused == 0 {
		t.Fatalf("after %d pauses: %v", paused, r)
	}
	if g := s.to.Guest(r.find("claim", 100).Detail.Machine); g.Status != "running" || g.Config["description"] != "The books" {
		t.Errorf("the database is %+v", g)
	}
}

func TestOneRun(t *testing.T) {
	s := standing(t)
	r := s.rest(s.begin(`{"kind":"rehearsal","pause":true}`))
	other := answer[struct{ ID string }](t, create, apitest.Call(t, s.k, strings.Replace(body, "Site", "Other", 1))).ID
	conflict := func(what string, err error) {
		t.Helper()
		if no := (*api.Refusal)(nil); !errors.As(err, &no) || no.Status != 409 {
			t.Errorf("%s: %v", what, err)
		}
	}
	conflict("a second run", s.e.start(apitest.Call(t, s.k, `{"kind":"move"}`, "id", s.planID)))
	conflict("a run with the same guests", s.e.start(apitest.Call(t, s.k, `{"kind":"move"}`, "id", other)))
	conflict("a change", change(apitest.Call(t, s.k, body, "id", s.planID)))
	conflict("a deletion", remove(apitest.Call(t, s.k, "", "id", s.planID)))
	conflict("a pause of a run that waits", s.e.pause(apitest.Call(t, s.k, "", "id", r.ID)))
	s.end(r.ID)
	conflict("going on after the end", s.decide(r.ID, `{}`))
	if err := remove(apitest.Call(t, s.k, "", "id", s.planID)); err != nil {
		t.Error(err)
	}
}

func TestCheck(t *testing.T) {
	s := standing(t)
	out := answer[readiness](t, check, apitest.Call(t, s.k, "", "id", s.planID))
	if out.Source != "answers" || len(out.Guests) != 2 || !out.Guests[0].Runs || out.Guests[0].Taken == nil || len(out.Guests[0].Problems) != 1 || !strings.Contains(out.Guests[0].Problems[0], "device of its node") {
		t.Errorf("a plan that is ready: %+v", out)
	}
	apitest.Exec(t, s.k, `UPDATE site_plans SET networks = '[{"from":"vmbr0","to":"vmbr77"}]'`, `UPDATE replication_runs SET taken_at = now() - interval '1 day'`)
	s.to.Drop(s.to.Numbers()[1])
	trouble(s.from, "GET", "", &lab.Trouble{Away: true})
	out = answer[readiness](t, check, apitest.Call(t, s.k, "", "id", s.planID))
	all := fmt.Sprint(out.Guests[0].Problems, out.Guests[1].Problems)
	if out.Source != "silent" || !out.Guests[0].Late || !strings.Contains(all, "no bridge vmbr77") || !strings.Contains(all, "is gone") {
		t.Errorf("a plan that is not ready: %+v", out)
	}
}

func TestRefusals(t *testing.T) {
	s := standing(t)
	edit := func(old, new string) string {
		return strings.Replace(strings.Replace(body, "Site", "Other", 1), old, new, 1)
	}
	for name, tc := range map[string]struct{ body, why string }{
		"the same name":       {body, "this name"},
		"one cluster":         {edit(`"target":"b"`, `"target":"a"`), "two clusters"},
		"a guest twice":       {edit("[101]", "[100]"), "twice"},
		"no guests":           {edit("[101]", "[]"), "no guests"},
		"not replicated":      {edit("[101]", "[7]"), "not replicated"},
		"a strange bridge":    {edit("vmbr9", "x,tag=1"), "network"},
		"an unknown field":    {edit(`{"name"`, `{"force":true,"name"`), "form"},
		"a strange isolation": {edit(`{"name"`, `{"isolated":"../x","name"`), "bridge"},
	} {
		if err := create(apitest.Call(t, s.k, tc.body)); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.e.start(apitest.Call(t, s.k, `{"kind":"failback"}`, "id", s.planID)); err == nil {
		t.Error("an unknown kind starts")
	}
}

func TestRights(t *testing.T) {
	s := standing(t)
	apitest.Exec(t, s.k, `INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['automation.view', 'automation.manage', 'connection.view', 'vm.migrate']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'MSP', 'msp', now(), now()), ('iaas', 'iaas', 'IaaS', 'iaas', now(), now())`)
	add := func(user, tenant string, global []string, on map[string][]string) {
		apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%s', '%s@example.test', 'user', now(), now())`, user, user),
			fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, user, tenant))
		give := func(role, scope, target string, permissions []string) {
			apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('%s', '%s', now(), now())`, role, role))
			for _, p := range permissions {
				apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('%s', '%s')`, role, p))
			}
			apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%s', '%s', '%s', '%s', nullif('%s', ''), '%s', now())`, role, user, role, scope, target, tenant))
		}
		give(user+"-all", "global", "", global)
		for conn, permissions := range on {
			give(user+"-"+conn, "connection", conn, permissions)
		}
	}
	add("viewer", "default", []string{"automation.view"}, map[string][]string{"a": {"connection.view"}, "b": {"connection.view"}})
	add("half", "default", []string{"automation.view"}, map[string][]string{"a": {"connection.view"}})
	add("operator", "default", []string{"automation.manage", "connection.view"}, map[string][]string{"a": {"vm.migrate"}, "b": {"vm.migrate"}})
	add("source-only", "default", []string{"automation.manage", "connection.view"}, map[string][]string{"a": {"vm.migrate"}})
	add("target-only", "default", []string{"automation.manage", "connection.view"}, map[string][]string{"b": {"vm.migrate"}})
	add("mover", "default", []string{"automation.view", "connection.view", "vm.migrate"}, nil)
	add("other-msp", "msp", []string{"automation.view", "automation.manage", "connection.view", "vm.migrate"}, nil)
	add("other-iaas", "iaas", []string{"automation.view", "automation.manage", "connection.view", "vm.migrate"}, nil)
	call := func(user, body string, params ...string) *api.Call {
		c := apitest.Call(t, s.k, body, params...)
		if c.Caller.UserID = user; strings.HasPrefix(user, "other-") {
			c.Caller.Tenant = strings.TrimPrefix(user, "other-")
		}
		return c
	}
	r := s.rest(s.begin(`{"kind":"rehearsal","pause":true}`))
	see, act := []string{"viewer", "mover"}, []string{"operator"}
	waiting := func() {
		apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'waiting', ending = false WHERE id = '`+r.ID+`'`)
	}
	closed := func() { apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'done'`) }
	for _, tc := range []struct {
		name string
		want []string
		do   func(user string) error
	}{
		{"list", see, func(u string) error {
			c := call(u, "")
			if err := list(c); err != nil {
				return err
			}
			if !strings.Contains(c.W.(*httptest.ResponseRecorder).Body.String(), `"Site"`) {
				return errors.New("not in the list")
			}
			return nil
		}},
		{"history", see, func(u string) error { return history(call(u, "", "id", s.planID)) }},
		{"check", see, func(u string) error { return check(call(u, "", "id", s.planID)) }},
		{"show", see, func(u string) error { return show(call(u, "", "id", r.ID)) }},
		{"continue", act, func(u string) error {
			waiting()
			err := s.e.goOn(call(u, `{}`, "id", r.ID))
			s.e.workers.Wait()
			apitest.Exec(t, s.k, `UPDATE site_steps SET status = 'open' WHERE kind = 'look'`)
			return err
		}},
		{"end", act, func(u string) error { waiting(); defer s.e.workers.Wait(); return s.e.end(call(u, "", "id", r.ID)) }},
		{"pause", act, func(u string) error {
			apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'running' WHERE id = '`+r.ID+`'`)
			s.e.mu.Lock()
			s.e.stops[r.ID] = func() {}
			s.e.mu.Unlock()
			return s.e.pause(call(u, "", "id", r.ID))
		}},
		{"start", act, func(u string) error {
			closed()
			err := s.e.start(call(u, `{"kind":"rehearsal"}`, "id", s.planID))
			s.e.workers.Wait()
			return err
		}},
		{"create", act, func(u string) error { return create(call(u, strings.Replace(body, "Site", "Of "+u, 1))) }},
		{"change", act, func(u string) error { closed(); return change(call(u, body, "id", s.planID)) }},
		{"remove", act, func(u string) error { closed(); return remove(call(u, "", "id", s.planID)) }},
	} {
		var may []string
		for _, user := range []string{"viewer", "half", "source-only", "target-only", "mover", "other-msp", "other-iaas", "operator"} {
			if err := tc.do(user); err == nil {
				may = append(may, user)
			}
		}
		if !slices.Equal(may, tc.want) {
			t.Errorf("%s: allowed are %q, not %q", tc.name, may, tc.want)
		}
	}
}

func TestWaits(t *testing.T) {
	s := standing(t)
	r := s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
	if out, err := s.e.waits(t.Context()); err != nil || len(out) != 0 {
		t.Errorf("at once: %v %v", out, err)
	}
	apitest.Exec(t, s.k, `UPDATE site_runs SET beat = now() AT TIME ZONE 'UTC' - interval '10 minutes'`)
	out, err := s.e.waits(t.Context())
	if err != nil || len(out["default"]) != 1 || out["default"][0].Key != r.ID || out["default"][0].Severity != "crit" {
		t.Errorf("after ten minutes: %v %v", out, err)
	}
}

// far makes one kind of call to the target fail until it is called again.
func (s *stage) far(end string) (again func()) {
	trouble(s.to, "POST", end, &lab.Trouble{Status: 500, Message: "broken"})
	return func() { trouble(s.to, "", "", nil) }
}

// The source comes back while an emergency start waits.
func TestEmergencySourceComesBack(t *testing.T) {
	for _, anyway := range []bool{false, true} {
		s := standing(t)
		again := s.far("/status/start")
		var r run
		if anyway { // a person knows that it runs
			r = s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
			r = s.goOn(r.ID, `{"do":"anyway"}`)
		} else {
			trouble(s.from, "GET", "", &lab.Trouble{Away: true})
			r = s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
			trouble(s.from, "", "", nil)
		}
		if r.Status != "waiting" || r.current().Kind != "start" {
			t.Fatalf("%v", r)
		}
		again()
		r = s.goOn(r.ID, `{"do":"go"}`)
		if ran := s.to.Guest(r.find("claim", 100).Detail.Machine).Status == "running"; ran != anyway {
			t.Errorf("the copy runs beside its source: %v, asked for: %v\n%v", ran, anyway, r)
		}
		if anyway {
			continue
		}
		// The question of the source is open again, so a person can decide.
		if r.current().Kind != "away" || !strings.Contains(text(r.Error), "on the source") {
			t.Fatalf("%v", r)
		}
		// Until then, the copy must not start with its node.
		if c := s.to.Guest(r.find("claim", 100).Detail.Machine).Config; c["onboot"] != nil {
			t.Errorf("the copy starts with its node: %v", c)
		}
		r = s.goOn(r.ID, `{"do":"anyway"}`)
		if s.to.Guest(r.find("claim", 100).Detail.Machine).Status != "running" {
			t.Errorf("a person decided: %v", r)
		}
		if c := s.to.Guest(r.find("claim", 100).Detail.Machine).Config; c["onboot"] == nil {
			t.Error("the copy that runs does not start with its node, as the guest did")
		}
	}
}

// Nobody knows whether a source that does not answer is still off.
func TestMoveSourceAway(t *testing.T) {
	s := standing(t)
	again := s.far("/status/start")
	r := s.rest(s.begin(`{"kind":"move"}`))
	if r.Status != "waiting" || r.current().Kind != "start" {
		t.Fatalf("%v", r)
	}
	again()
	trouble(s.from, "GET", "", &lab.Trouble{Away: true})
	r = s.goOn(r.ID, `{"do":"go"}`)
	if g := s.to.Guest(r.find("claim", 100).Detail.Machine); r.Status != "waiting" || g.Status == "running" || !strings.Contains(text(r.Error), "Nobody knows") {
		t.Errorf("the copy is %s: %v", g.Status, r)
	}
	trouble(s.from, "", "", nil)
	// A connection that sees only some guests gets a list without the others.
	source := *s.from.Guest(100)
	s.from.Drop(100)
	r = s.goOn(r.ID, `{"do":"go"}`)
	if g := s.to.Guest(r.find("claim", 100).Detail.Machine); r.Status != "waiting" || g.Status == "running" || !strings.Contains(text(r.Error), "nobody knows") {
		t.Errorf("without the source in the list, the copy is %s: %v", g.Status, r)
	}
	s.from.Put(100, source)
	if r = s.goOn(r.ID, `{"do":"go"}`); r.Status != "done" {
		t.Errorf("with the source: %v", r)
	}
}

// Somebody deletes a container that took over, and a new one gets its number.
func TestAnotherContainerOnTheTarget(t *testing.T) {
	s := standing(t)
	s.to.Trouble = func(m, path string, _ url.Values) *lab.Trouble {
		if m == "POST" && strings.Contains(path, "/lxc/") && strings.HasSuffix(path, "/status/start") {
			return &lab.Trouble{Status: 500, Message: "broken"}
		}
		return nil
	}
	again := func() { trouble(s.to, "", "", nil) }
	r := s.rest(s.begin(`{"kind":"move"}`))
	if r.Status != "waiting" || r.current().Kind != "start" || *r.current().VMID != 101 {
		t.Fatalf("%v", r)
	}
	again()
	n := r.find("claim", 101).Detail.Machine
	s.to.Put(n, lab.Guest{Kind: "lxc", Status: "stopped", Config: map[string]any{"hostname": "other", "net0": "name=eth0,bridge=vmbr9,hwaddr=BC:24:11:00:00:0F"}})
	r = s.goOn(r.ID, `{"do":"go"}`)
	if s.to.Guest(n).Status == "running" || !strings.Contains(text(r.Error), "another one now") {
		t.Errorf("%v", r)
	}
}

// The copy runs, and only its start at boot fails. Whoever leaves that out still
// wants the source put aside.
func TestCopyRunsWithoutBoot(t *testing.T) {
	s := standing(t)
	trouble(s.from, "GET", "", &lab.Trouble{Away: true})
	s.to.Trouble = func(m, path string, form url.Values) *lab.Trouble {
		if (m == "PUT" || m == "POST") && strings.HasSuffix(path, "/config") && form.Get("onboot") == "1" {
			return &lab.Trouble{Status: 500, Message: "broken"}
		}
		return nil
	}
	r := s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
	if r.Status != "waiting" || r.current().Kind != "start" || s.to.Guest(r.find("claim", 100).Detail.Machine).Status != "running" {
		t.Fatalf("%v", r)
	}
	trouble(s.from, "", "", nil)
	s.to.Trouble = nil
	r = s.goOn(r.ID, `{"do":"leave"}`)
	if aside := r.find("aside", 100); aside == nil || aside.Status == "skipped" || r.find("prove", 100).Status == "skipped" {
		t.Errorf("the source may come back beside its copy: %v", r)
	}
}

// Somebody pauses the run while the copy starts, and then leaves the start out.
func TestPausedStart(t *testing.T) {
	s := standing(t)
	trouble(s.from, "GET", "", &lab.Trouble{Away: true})
	started, release := make(chan struct{}, 1), make(chan struct{})
	s.to.Trouble = func(m, path string, _ url.Values) *lab.Trouble {
		if m == "POST" && strings.HasSuffix(path, "/status/start") {
			select {
			case started <- struct{}{}:
			default:
			}
			return &lab.Trouble{Until: release}
		}
		return nil
	}
	id := s.begin(`{"kind":"emergency","confirm":"Site"}`)
	<-started
	if err := s.e.pause(apitest.Call(t, s.k, "", "id", id)); err != nil {
		t.Fatal(err)
	}
	r := s.rest(id)
	close(release)
	trouble(s.from, "", "", nil)
	r = s.goOn(r.ID, `{"do":"leave"}`)
	if aside := r.find("aside", 100); aside == nil || aside.Status == "skipped" {
		t.Errorf("the source may come back beside its copy: %v", r)
	}
}

// Proxmox refuses the start, so the copy does not run and its source is left alone.
func TestRefusedStart(t *testing.T) {
	s := standing(t)
	trouble(s.from, "GET", "", &lab.Trouble{Away: true})
	again := s.far("/status/start")
	r := s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
	again()
	r = s.goOn(r.ID, `{"do":"leave"}`)
	if aside := r.find("aside", 100); aside == nil || aside.Status != "skipped" {
		t.Errorf("the source of a copy that never ran is switched off: %v", r)
	}
}

// A decision is for the step that the person saw.
func TestDecisionForAnotherStep(t *testing.T) {
	s := standing(t)
	r := s.rest(s.begin(`{"kind":"emergency","confirm":"Site"}`))
	seen := r.current().Position // the check of 100
	r = s.goOn(r.ID, `{"do":"leave"}`)
	if r.Status != "waiting" || *r.current().VMID != 101 {
		t.Fatalf("%v", r)
	}
	for _, do := range []string{"anyway", "leave", "go"} {
		err := s.e.goOn(apitest.Call(t, s.k, fmt.Sprintf(`{"do":%q,"step":%d}`, do, seen), "id", r.ID))
		if no := (*api.Refusal)(nil); !errors.As(err, &no) || no.Status != 409 {
			t.Errorf("%s for a step that is over: %v", do, err)
		}
	}
	if err := s.e.goOn(apitest.Call(t, s.k, `{"do":"anyway"}`, "id", r.ID)); err == nil {
		t.Error("a decision for no step")
	}
	if n := r.find("claim", 101).Detail.Machine; n != 0 {
		t.Errorf("machine %d took over beside its source", n)
	}
}

func TestWaitOfTheRightGroup(t *testing.T) {
	p := plan{Groups: []group{{Name: "Servers", Guests: []int{100}, Wait: 10}, {Name: "Servers", Guests: []int{101}, Wait: 300}, {Name: "Web", Guests: []int{102}}}}
	var waits []int
	for _, s := range stepsOf(p, rehearsal, false, nil) {
		if s.Kind == "wait" {
			waits = append(waits, s.Detail.Wait)
		}
	}
	if !slices.Equal(waits, []int{10, 300}) {
		t.Errorf("the waits are %v", waits)
	}
}

// Options for QEMU go past Proxmox, so a clone with them never starts.
func TestCloneWithRawOptions(t *testing.T) {
	s := standing(t)
	copies, err := replication.Copies(t.Context(), s.k.DB, "default", "a", "b")
	if err != nil {
		t.Fatal(err)
	}
	s.to.Change(copies[100].Number, func(g *lab.Guest) { g.Config["args"] = "-virtfs local,path=/srv,mount_tag=x" })
	started := false
	s.to.Trouble = func(m, path string, _ url.Values) *lab.Trouble {
		started = started || m == "POST" && strings.Contains(path, "/qemu/") && strings.HasSuffix(path, "/status/start")
		return nil
	}
	if r := s.rest(s.begin(`{"kind":"rehearsal"}`)); r.Status != "failed" || started {
		t.Errorf("it started: %v\n%v", started, r)
	}
}
