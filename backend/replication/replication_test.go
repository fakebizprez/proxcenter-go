package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	marked.Every, marked.Agile = 5*time.Millisecond, 20*time.Millisecond
	os.Exit(m.Run())
}

type stage struct {
	*testing.T
	k      *api.Kit
	e      *engine
	vault  *lab.Vault
	from   *lab.Cluster
	to     *lab.Cluster
	planID string
}

func shop() lab.Guest {
	return lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "web", "description": "The shop", "tags": "prod", "onboot": 1, "smbios1": "uuid=aaaa",
		"scsi0": "disks:vm-100-disk-0,size=4G", "scsi1": "disks:vm-100-disk-1,size=9G,backup=0", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"}}
}

const body = `{"name":"Shop","source":"a","sourceStorage":"vault","target":"b","node":"far1","storage":"disks","fetchStorage":"vault","limitMinutes":60,"schedule":{"every":30},"enabled":true,"guests":[100]}`

func ready(t *testing.T) *stage {
	t.Helper()
	k, vault := apitest.New(t), &lab.Vault{}
	s := &stage{T: t, k: k, e: engineOf(k), vault: vault, from: lab.New(t, "near1", map[string]*lab.Vault{"vault": vault}), to: lab.New(t, "far1", map[string]*lab.Vault{"vault": vault})}
	apitest.Connect(t, k, "a", s.from.URL, lab.Token)
	apitest.Connect(t, k, "b", s.to.URL, lab.Token)
	s.from.Put(100, shop())
	s.planID = s.create(body)
	return s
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

func (s *stage) create(body string) string {
	s.Helper()
	return answer[struct{ ID string }](s.T, create, apitest.Call(s.T, s.k, body)).ID
}

func (s *stage) plan() plan {
	s.Helper()
	for _, p := range answer[[]plan](s.T, list, apitest.Call(s.T, s.k, "")) {
		if p.ID == s.planID {
			return p
		}
	}
	return plan{}
}

func (s *stage) pass() {
	s.Helper()
	if err := s.e.pass(s.Context(), now()); err != nil {
		s.Fatal(err)
	}
	s.e.workers.Wait()
}

// copy asks for copies now and waits for them.
func (s *stage) copy() guest {
	s.Helper()
	if err := s.e.start(apitest.Call(s.T, s.k, `{}`, "id", s.planID)); err != nil {
		s.Fatal(err)
	}
	s.pass()
	return s.plan().Guests[0]
}

// soon lets the engine try again what it could not delete.
func (s *stage) soon() { clear(s.e.again) }

func why(g guest) string {
	if g.Last == nil || g.Last.Error == nil {
		return ""
	}
	return *g.Last.Error
}

func TestCopy(t *testing.T) {
	s := ready(t)
	s.from.Changes()
	g := s.copy()
	if g.Copy == nil || g.Copy.Machine != 90000 || g.Copy.Node != "far1" || g.Copy.Late || g.Last.Status != "done" || g.Last.By == nil {
		t.Fatalf("the guest has the copy %+v, last %+v %s", g.Copy, g.Last, why(g))
	}
	if len(g.Copy.Missing) != 1 || !strings.Contains(g.Copy.Missing[0], "scsi1") {
		t.Errorf("not in the copy are %q", g.Copy.Missing)
	}
	c := s.to.Guest(90000)
	notes := c.Config["description"].(string)
	if c.Status != "stopped" || c.Config["onboot"] != "0" || c.Config["tags"] != "proxcenter-copy;prod" || !markOf(s.planID, g.Last.ID).On(notes) || !strings.Contains(notes, "Do not start it") || !strings.HasSuffix(notes, "The shop") {
		t.Errorf("the copy is %+v", c)
	}
	if changes := s.from.Changes(); len(changes) != 1 || !strings.HasPrefix(changes[0], "POST /nodes/near1/vzdump ") {
		t.Errorf("the source got %q", changes)
	}
	if n := s.from.Guest(100); n.Status != "running" || n.Config["description"] != "The shop" {
		t.Errorf("the source is %+v", n)
	}

	// The next copy takes over before the old one goes.
	s.to.Changes()
	if g = s.copy(); g.Copy.Machine != 90001 || !slices.Equal(s.to.Numbers(), []int{90001}) || len(s.vault.Archives()) != 1 {
		t.Errorf("the second copy is %+v, there are %v and %d backups", g.Copy, s.to.Numbers(), len(s.vault.Archives()))
	}
	changes := s.to.Changes()
	if len(changes) < 2 || !strings.HasPrefix(changes[0], "POST /nodes/far1/qemu ") || changes[len(changes)-1] != "DELETE /nodes/far1/qemu/90000" {
		t.Errorf("the target got %q", changes)
	}
	var rows int
	if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE category = 'replication' AND action = 'delete'`).Scan(&rows); err != nil || rows != 2 {
		t.Errorf("%d deletions are in the audit log (%v)", rows, err)
	}
}

func TestSchedule(t *testing.T) {
	s := ready(t)
	s.pass()
	if s.plan().Guests[0].Last != nil {
		t.Error("a copy is made too early")
	}
	apitest.Exec(t, s.k, `UPDATE replication_plans SET next_at = now() AT TIME ZONE 'UTC' - interval '1 minute'`)
	s.pass()
	p := s.plan()
	if g := p.Guests[0]; g.Copy == nil || g.Last.By != nil || p.Next == nil || time.Until(p.Next.Time) < 25*time.Minute {
		t.Errorf("the schedule made %+v, the next is %v", p.Guests[0].Copy, p.Next)
	}
	apitest.Exec(t, s.k, `UPDATE replication_plans SET next_at = now() AT TIME ZONE 'UTC' - interval '1 minute', enabled = false`)
	s.pass()
	if got := s.to.Numbers(); !slices.Equal(got, []int{90000}) {
		t.Errorf("a plan that is off made %v", got)
	}
}

// What is not the copy of this plan must never be touched, whatever its number.
func TestForeign(t *testing.T) {
	s := ready(t)
	s.copy()
	// Somebody deleted the copy, and a new machine got its number.
	s.to.Drop(90000)
	s.to.Put(90000, lab.Guest{Kind: "qemu", Status: "stopped", Config: map[string]any{"name": "payroll", "description": "do not lose"}})
	s.to.Changes()
	if g := s.copy(); g.Copy.Machine != 90001 {
		t.Errorf("the copy is %+v", g.Copy)
	}
	if n := s.to.Guest(90000); n == nil || n.Config["name"] != "payroll" {
		t.Error("a foreign machine is gone")
	}
	for _, c := range s.to.Changes() {
		if strings.Contains(c, "/90000") {
			t.Errorf("a foreign machine got %s", c)
		}
	}
	if left := s.plan().Left; len(left) != 0 {
		t.Errorf("left are %q", left)
	}

	// A clone of a copy carries the mark too, but has another number.
	clone := s.to.Guest(90001)
	s.to.Put(500, *clone)
	s.copy()
	if s.to.Guest(500) == nil || s.to.Guest(90001) != nil {
		t.Errorf("there are %v", s.to.Numbers())
	}

	// A foreign backup of the same guest stays, and so does one with changed notes.
	s.vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Name: "backup/nightly", Notes: "nightly", Config: map[string]any{}})
	s.copy()
	if all := s.vault.Archives(); len(all) != 2 || !slices.ContainsFunc(all, func(a lab.Archive) bool { return a.Name == "backup/nightly" }) {
		t.Errorf("the backups are %+v", all)
	}
}

func TestRunningCopy(t *testing.T) {
	s := ready(t)
	s.copy()
	s.to.Change(90000, func(g *lab.Guest) { g.Status = "running" })
	if g := s.copy(); g.Copy.Machine != 90001 || s.to.Guest(90000).Status != "running" {
		t.Errorf("the copy is %+v", g.Copy)
	}
	if left := s.plan().Left; len(left) != 1 || !strings.Contains(left[0], "90000") {
		t.Errorf("left is %q", left)
	}
	s.to.Change(90000, func(g *lab.Guest) { g.Status = "stopped" })
	s.soon()
	s.pass()
	if left := s.plan().Left; len(left) != 0 || s.to.Guest(90000) != nil {
		t.Errorf("after it stopped, left is %q", left)
	}
}

func TestFailures(t *testing.T) {
	s := ready(t)
	s.copy()
	at := func(c *lab.Cluster, method, end string, trouble lab.Trouble) {
		s.from.Trouble, s.to.Trouble = nil, nil
		c.Trouble = func(m, path string, _ url.Values) *lab.Trouble {
			if m == method && strings.HasSuffix(path, end) {
				return &trouble
			}
			return nil
		}
	}
	for name, tc := range map[string]struct {
		c       *lab.Cluster
		method  string
		end     string
		trouble lab.Trouble
		why     string // "" when the copy is made
	}{
		"the backup fails":              {s.from, "POST", "/vzdump", lab.Trouble{Exit: "job errors"}, "job errors"},
		"the backup is refused":         {s.from, "POST", "/vzdump", lab.Trouble{Status: 403, Message: "no right"}, "no right"},
		"the backup answer is lost":     {s.from, "POST", "/vzdump", lab.Trouble{Lost: true}, ""},
		"the backup request is lost":    {s.from, "POST", "/vzdump", lab.Trouble{Away: true}, "not known"},
		"the restore fails":             {s.to, "POST", "/qemu", lab.Trouble{Exit: "no space left"}, "no space left"},
		"the restore answer is lost":    {s.to, "POST", "/qemu", lab.Trouble{Lost: true}, ""},
		"the target does not answer":    {s.to, "GET", "/content", lab.Trouble{Away: true}, "cannot read its storage"},
		"the deletion answer is lost":   {s.to, "DELETE", "", lab.Trouble{Lost: true}, ""},
		"the settings answer is lost":   {s.to, "POST", "/config", lab.Trouble{Lost: true}, ""},
		"the source does not answer":    {s.from, "GET", "/cluster/resources", lab.Trouble{Away: true}, "does not answer"},
		"the backup leaves with a note": {s.from, "POST", "/vzdump", lab.Trouble{Exit: "WARNINGS: 1"}, ""},
	} {
		before := s.plan().Guests[0].Copy
		at(tc.c, tc.method, tc.end, tc.trouble)
		g := s.copy()
		if (why(g) == "") != (tc.why == "") || !strings.Contains(why(g), tc.why) {
			t.Errorf("%s: %q", name, why(g))
		}
		if made := g.Copy.Machine != before.Machine; made != (tc.why == "") {
			t.Errorf("%s: the copy was %+v and is %+v", name, before, g.Copy)
		}
		// Whatever happened, the last good copy is there, and nothing else stays.
		s.from.Trouble, s.to.Trouble = nil, nil
		s.soon()
		s.pass()
		if got := s.to.Numbers(); !slices.Equal(got, []int{g.Copy.Machine}) || len(s.vault.Archives()) != 1 {
			t.Errorf("%s: the copy is %d, there are %v and %d backups", name, g.Copy.Machine, got, len(s.vault.Archives()))
		}
	}

	// A new machine with the number is another guest.
	other := shop()
	other.Config["smbios1"] = "uuid=bbbb"
	s.from.Put(100, other)
	was := s.plan().Guests[0].Copy.Machine
	if g := s.copy(); !strings.Contains(why(g), "new machine") || g.Copy.Machine != was || s.to.Guest(was) == nil {
		t.Errorf("another guest under the number: %q, %+v", why(g), g.Copy)
	}
	s.from.Drop(100)
	if g := s.copy(); !strings.Contains(why(g), "any more") || s.to.Guest(was) == nil {
		t.Errorf("a guest that is gone: %q", why(g))
	}
}

func TestOtherPlace(t *testing.T) {
	k, near, far := apitest.New(t), &lab.Vault{}, &lab.Vault{}
	s := &stage{T: t, k: k, e: engineOf(k), vault: near, from: lab.New(t, "near1", map[string]*lab.Vault{"vault": near}), to: lab.New(t, "far1", map[string]*lab.Vault{"vault": far})}
	apitest.Connect(t, k, "a", s.from.URL, lab.Token)
	apitest.Connect(t, k, "b", s.to.URL, lab.Token)
	s.from.Put(100, shop())
	s.planID = s.create(body)
	if g := s.copy(); !strings.Contains(why(g), "same place") || len(s.to.Numbers()) != 0 {
		t.Errorf("two storages with one name: %q", why(g))
	}
	s.pass()
	if n := len(near.Archives()); n != 0 {
		t.Errorf("%d backups stay", n)
	}
}

// The server stops while Proxmox restores. The run is not repeated, and what it
// made goes once the restore has ended.
func TestInterrupted(t *testing.T) {
	s := ready(t)
	s.copy()
	until := make(chan struct{})
	s.to.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/qemu") {
			return &lab.Trouble{Until: until}
		}
		return nil
	}
	ctx, stop := context.WithCancel(t.Context())
	if err := s.e.start(apitest.Call(t, s.k, `{}`, "id", s.planID)); err != nil {
		t.Fatal(err)
	}
	if err := s.e.pass(ctx, now()); err != nil {
		t.Fatal(err)
	}
	for !strings.Contains(fmt.Sprint(s.to.Numbers()), "90001") {
		time.Sleep(time.Millisecond)
	}
	for s.plan().Guests[0].Last.Machine == nil {
		time.Sleep(time.Millisecond)
	}
	stop()
	s.e.workers.Wait()
	g := s.plan().Guests[0]
	if g.Last.Status != "interrupted" || !strings.Contains(why(g), "stopped in the middle") || g.Copy.Machine != 90000 {
		t.Fatalf("after the stop: %+v %q %+v", g.Last, why(g), g.Copy)
	}

	// Another process starts.
	s.e = &engine{kit: s.k, holder: lease.Name(s.k.Getenv), bell: make(chan struct{}, 1), busy: map[string]bool{}, again: map[string]time.Time{}}
	s.to.Changes()
	s.pass()
	if left := s.plan().Left; len(left) != 1 || !strings.Contains(left[0], "still being") || len(s.to.Changes()) != 0 {
		t.Errorf("while it is restored, left is %q", left)
	}
	close(until)
	for s.to.Guest(90001).Config["lock"] != nil {
		time.Sleep(time.Millisecond)
	}
	s.soon()
	s.pass()
	if got := s.to.Numbers(); !slices.Equal(got, []int{90000}) || len(s.plan().Left) != 0 || len(s.vault.Archives()) != 1 {
		t.Errorf("there are %v and %d backups, left is %q", got, len(s.vault.Archives()), s.plan().Left)
	}
	if n := len(answer[[]run](t, history, apitest.Call(t, s.k, "", "id", s.planID))); n != 2 {
		t.Errorf("%d runs instead of 2", n)
	}

	// A process that dies leaves a row that nobody writes any more.
	apitest.Exec(t, s.k, `INSERT INTO replication_runs (id, plan_id, vmid, status, created_at, holder, beat, machine, machine_node, machine_state) SELECT 'dead', id, 100, 'restore', now(), 'gone#1#x', now() AT TIME ZONE 'UTC' - interval '3 minutes', 90007, 'far1', 'asked' FROM replication_plans`,
		`INSERT INTO replication_runs (id, plan_id, vmid, status, created_at, holder, beat) SELECT 'alive', id, 100, 'backup', now(), 'other#1#x', now() AT TIME ZONE 'UTC' FROM replication_plans`)
	s.to.Put(90007, lab.Guest{Kind: "qemu", Config: map[string]any{"name": "somebody's"}})
	s.pass()
	var dead, alive string
	if err := s.k.DB.QueryRow(t.Context(), `SELECT (SELECT status FROM replication_runs WHERE id = 'dead'), (SELECT status FROM replication_runs WHERE id = 'alive')`).Scan(&dead, &alive); err != nil || dead != "interrupted" || alive != "backup" {
		t.Errorf("the dead run is %s, and the other %s (%v)", dead, alive, err)
	}
	if s.to.Guest(90007) == nil {
		t.Error("a machine that got the number of a dead run is gone")
	}
}

func TestDelete(t *testing.T) {
	remove := func(s *stage, query string) error {
		c := apitest.Call(s.T, s.k, "", "id", s.planID)
		c.R.URL.RawQuery = query
		return s.e.remove(c)
	}
	s := ready(t)
	s.copy()
	if err := remove(s, ""); err != nil || len(s.to.Numbers()) != 1 || len(s.vault.Archives()) != 1 || s.plan().ID != "" {
		t.Errorf("without its copies: %v, %v", err, s.to.Numbers())
	}

	s = ready(t)
	s.copy()
	s.to.Change(90000, func(g *lab.Guest) { g.Status = "running" })
	if err := remove(s, "copies=1"); err != nil {
		t.Fatal(err)
	}
	s.pass()
	if p := s.plan(); !p.Leaving || len(p.Left) != 1 || s.to.Guest(90000) == nil || len(s.vault.Archives()) != 0 {
		t.Errorf("with a copy that runs: %+v", p)
	}
	s.to.Change(90000, func(g *lab.Guest) { g.Status = "stopped" })
	s.soon()
	s.pass()
	if s.plan().ID != "" || len(s.to.Numbers()) != 0 {
		t.Errorf("the plan is %+v, there are %v", s.plan(), s.to.Numbers())
	}

	// A guest that leaves the plan.
	s = ready(t)
	s.copy()
	without := strings.Replace(body, `[100]`, `[]`, 1)
	if err := change(apitest.Call(t, s.k, without, "id", s.planID)); err != nil {
		t.Fatal(err)
	}
	s.pass()
	if len(s.plan().Guests) != 0 || len(s.to.Numbers()) != 1 {
		t.Error("the copy of a guest that left is gone, although nobody asked for that")
	}
	if err := change(apitest.Call(t, s.k, body, "id", s.planID)); err != nil {
		t.Fatal(err)
	}
	s.copy()
	if err := change(apitest.Call(t, s.k, strings.Replace(without, `{`, `{"drop":true,`, 1), "id", s.planID)); err != nil {
		t.Fatal(err)
	}
	s.pass()
	// The copy that was left behind at first belongs to nobody, and stays.
	if got := s.to.Numbers(); len(s.plan().Guests) != 0 || !slices.Equal(got, []int{90000}) || len(s.vault.Archives()) != 1 {
		t.Errorf("after a guest left with its copies there are %v, and %d backups", got, len(s.vault.Archives()))
	}
}

func TestRecovery(t *testing.T) {
	s := ready(t)
	s.copy()
	apitest.Exec(t, s.k, `INSERT INTO site_plans (id, tenant_id, name, source_id, target_id, groups, networks, settle, shutdown, created_at, updated_at) VALUES ('sp', 'default', 'x', 'a', 'b', '[]', '[]', 1, 1, now(), now())`,
		`INSERT INTO site_runs (id, plan_id, kind, status, snapshot, created_at) VALUES ('sr', 'sp', 'rehearsal', 'interrupted', '{"source":"a","target":"b"}', now())`)
	copies, err := Copies(t.Context(), s.k.DB, "default", "a", "b")
	if err != nil || copies[100].Number != 90000 || copies[100].Origin.Notes != "The shop" || !copies[100].Origin.Boots {
		t.Fatalf("the copies are %+v (%v)", copies, err)
	}
	if err := Hold(t.Context(), s.k.DB, copies[100], "sr"); err != nil {
		t.Fatal(err)
	}
	if g := s.copy(); g.Copy.Machine != 90001 || s.to.Guest(90000) == nil {
		t.Errorf("a copy in use is replaced by %+v, there are %v", g.Copy, s.to.Numbers())
	}
	c := apitest.Call(t, s.k, "", "id", s.planID)
	if no := (*api.Refusal)(nil); !errors.As(s.e.remove(c), &no) || no.Status != 409 {
		t.Error("a plan is deleted while a recovery uses its copy")
	}
	apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'done'`)
	s.pass()
	if got := s.to.Numbers(); !slices.Equal(got, []int{90001}) {
		t.Errorf("after the recovery there are %v", got)
	}

	// A copy that takes over is nobody's copy any more.
	if copies, err = Copies(t.Context(), s.k.DB, "default", "a", "b"); err != nil {
		t.Fatal(err)
	}
	if err := Give(t.Context(), s.k.DB, copies[100], "sr"); err != nil {
		t.Fatal(err)
	}
	if err := s.e.start(apitest.Call(t, s.k, `{}`, "id", s.planID)); err == nil {
		t.Error("a guest that moved is copied")
	}
	apitest.Exec(t, s.k, `UPDATE replication_plans SET next_at = now() AT TIME ZONE 'UTC' - interval '1 minute', limit_minutes = 0`)
	s.pass()
	if got := s.to.Numbers(); !slices.Equal(got, []int{90001}) || s.plan().Guests[0].State != moved {
		t.Errorf("after the move there are %v", got)
	}
	if late, err := s.e.late(t.Context()); err != nil || len(late) != 0 {
		t.Errorf("a moved guest is late: %v %v", late, err)
	}
	if err := s.e.resume(apitest.Call(t, s.k, "", "id", s.planID, "vmid", "100")); err != nil {
		t.Fatal(err)
	}
	if g := s.copy(); g.Copy.Machine != 90000 || !slices.Equal(s.to.Numbers(), []int{90000, 90001}) {
		t.Errorf("copied again: %+v, there are %v", g.Copy, s.to.Numbers())
	}
}

func TestLate(t *testing.T) {
	s := ready(t)
	check := func(want string) {
		t.Helper()
		all, err := s.e.late(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := all["default"]; (len(got) == 1) != (want != "") || len(got) == 1 && !strings.Contains(got[0].Message, want) {
			t.Errorf("late are %+v, not %q", got, want)
		}
	}
	check("")
	apitest.Exec(t, s.k, `UPDATE replication_guests SET since = now() - interval '3 hours'`)
	check("no copy")
	s.copy()
	check("")
	apitest.Exec(t, s.k, `UPDATE replication_runs SET taken_at = now() - interval '3 hours'`)
	check("older")
	if !s.plan().Guests[0].Copy.Late {
		t.Error("the list does not say that the copy is late")
	}
}

func TestRefusals(t *testing.T) {
	s := ready(t)
	s.from.Put(101, lab.Guest{Kind: "qemu", Config: map[string]any{"name": "golden", "template": 1}})
	edit := func(old, new string) string {
		return strings.Replace(strings.Replace(body, "Shop", "Other", 1), old, new, 1)
	}
	for name, tc := range map[string]struct{ body, why string }{
		"the same guest twice":  {edit("", ""), "another plan"},
		"the same name":         {strings.Replace(body, "[100]", "[]", 1), "this name"},
		"one cluster":           {edit(`"target":"b"`, `"target":"a"`), "another cluster"},
		"a template":            {edit("[100]", "[101]"), "template"},
		"no such guest":         {edit("[100]", "[7]"), "no guest 7"},
		"no such storage":       {edit(`"storage":"disks"`, `"storage":"vault"`), "does not take the disks"},
		"no backups there":      {edit(`"fetchStorage":"vault"`, `"fetchStorage":"disks"`), "has no backups"},
		"a strange node":        {edit("far1", "../x"), "node"},
		"no such node":          {edit("far1", "far2"), "does not answer"},
		"an impossible limit":   {edit(`"limitMinutes":60`, `"limitMinutes":1`), "15 minutes"},
		"no schedule":           {edit(`{"every":30}`, `{}`), "how often"},
		"an unknown field":      {edit(`{"name"`, `{"force":true,"name"`), "form"},
		"an unknown connection": {edit(`"source":"a"`, `"source":"z"`), "not found"},
	} {
		if err := create(apitest.Call(t, s.k, tc.body)); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := change(apitest.Call(t, s.k, strings.Replace(body, `"target":"b"`, `"target":"c"`, 1), "id", s.planID)); err == nil {
		t.Error("a plan changes its cluster")
	}
}

func TestRights(t *testing.T) {
	s := ready(t)
	s.copy()
	apitest.Exec(t, s.k, `INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['automation.view', 'automation.manage', 'connection.view', 'vm.migrate']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'MSP', 'msp', now(), now()), ('iaas', 'iaas', 'IaaS', 'iaas', now(), now())`)
	// Each user has permissions over the whole tenant, and others on single clusters.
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
	add("no-plans", "default", []string{"connection.view", "vm.migrate"}, nil)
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
	all := []string{"viewer", "half", "no-plans", "operator", "source-only", "target-only", "mover", "other-msp", "other-iaas"}
	var see []string
	for _, user := range all {
		c := call(user, "")
		if list(c) != nil {
			continue
		}
		if strings.Contains(c.W.(*httptest.ResponseRecorder).Body.String(), `"Shop"`) {
			see = append(see, user)
		}
	}
	if want := []string{"viewer", "mover"}; !slices.Equal(see, want) {
		t.Errorf("the plan is seen by %q, not %q", see, want)
	}
	for name, do := range map[string]func(user string) error{
		"create": func(u string) error {
			return create(call(u, strings.Replace(strings.Replace(body, "[100]", "[]", 1), "Shop", "Of "+u, 1)))
		},
		"change": func(u string) error { return change(call(u, body, "id", s.planID)) },
		"start": func(u string) error {
			err := s.e.start(call(u, `{}`, "id", s.planID))
			apitest.Exec(t, s.k, `DELETE FROM replication_runs WHERE status = 'queued'`)
			return err
		},
		"history": func(u string) error { return history(call(u, "", "id", s.planID)) },
		"resume": func(u string) error {
			apitest.Exec(t, s.k, `UPDATE replication_guests SET state = 'moved'`)
			return s.e.resume(call(u, "", "id", s.planID, "vmid", "100"))
		},
		"remove": func(u string) error {
			c := call(u, "", "id", s.planID)
			c.R.URL.RawQuery = "copies=1"
			err := s.e.remove(c)
			apitest.Exec(t, s.k, `UPDATE replication_plans SET leaving = false, enabled = true`, `UPDATE replication_guests SET state = 'copying'`,
				`INSERT INTO replication_guests (plan_id, vmid, source_id, target_id, kind, name, since) SELECT id, 100, 'a', 'b', 'qemu', 'web', now() FROM replication_plans WHERE name = 'Shop' ON CONFLICT DO NOTHING`)
			return err
		},
	} {
		want := []string{"operator"}
		if name == "history" {
			want = []string{"viewer", "mover"}
		}
		var may []string
		for _, user := range all {
			if err := do(user); err == nil {
				may = append(may, user)
			}
		}
		if !slices.Equal(may, want) {
			t.Errorf("%s: allowed are %q, not %q", name, may, want)
		}
	}
	_ = proxmox.ErrNotFound
}

// A new container under the number of the old one must not replace its copy.
func TestAnotherContainer(t *testing.T) {
	s := ready(t)
	box := func(name, card string) lab.Guest {
		return lab.Guest{Kind: "lxc", Status: "running", Config: map[string]any{"hostname": name, "rootfs": "disks:vm-200-disk-0,size=4G", "net0": "name=eth0,bridge=vmbr0,hwaddr=" + card}}
	}
	s.from.Put(200, box("old", "BC:24:11:00:00:0A"))
	s.planID = s.create(strings.Replace(strings.Replace(body, "Shop", "Box", 1), "[100]", "[200]", 1))
	first := s.copy()
	if first.Copy == nil {
		t.Fatalf("no copy: %s", why(first))
	}
	s.from.Put(200, box("new", "BC:24:11:00:00:0B"))
	if g := s.copy(); g.Copy == nil || g.Copy.Machine != first.Copy.Machine || !strings.Contains(why(g), "new machine") {
		t.Errorf("the copy is %+v: %s", g.Copy, why(g))
	}
	if g := s.to.Guest(first.Copy.Machine); g == nil || g.Config["hostname"] != "old" {
		t.Errorf("the good copy is %+v", g)
	}
}

// While a recovery works on a guest, its plan stays, also before the recovery
// holds the copy. A copy that is being made has nobody to clean up after it.
func TestGuestsInUseStay(t *testing.T) {
	s := ready(t)
	s.copy()
	without := strings.Replace(body, "[100]", "[]", 1)
	apitest.Exec(t, s.k, `INSERT INTO site_plans (id, tenant_id, name, source_id, target_id, groups, networks, settle, shutdown, created_at, updated_at) VALUES ('sp', 'default', 'x', 'a', 'b', '[]', '[]', 1, 1, now(), now())`,
		`INSERT INTO site_runs (id, plan_id, kind, status, snapshot, created_at) VALUES ('sr', 'sp', 'move', 'waiting', '{"source":"a","target":"b"}', now())`,
		`INSERT INTO site_steps (run_id, position, kind, vmid, title, detail) VALUES ('sr', 100, 'stop', 100, 'x', '{}')`)
	refused := func(what string, err error) {
		t.Helper()
		if no := (*api.Refusal)(nil); !errors.As(err, &no) || no.Status != http.StatusConflict {
			t.Errorf("%s: %v", what, err)
		}
	}
	refused("a guest of a recovery leaves its plan", change(apitest.Call(t, s.k, without, "id", s.planID)))
	refused("the plan of a recovery is deleted", s.e.remove(apitest.Call(t, s.k, "", "id", s.planID)))
	apitest.Exec(t, s.k, `UPDATE site_runs SET status = 'done'`, `UPDATE replication_runs SET status = 'restore'`)
	refused("a guest leaves while its copy is made", change(apitest.Call(t, s.k, without, "id", s.planID)))
	apitest.Exec(t, s.k, `UPDATE replication_runs SET status = 'done'`)
	if err := change(apitest.Call(t, s.k, without, "id", s.planID)); err != nil {
		t.Errorf("a guest nobody uses: %v", err)
	}
}

// A guest whose copy took over on one cluster has not moved on another plan, but
// its copy there must not start either.
func TestMovedElsewhere(t *testing.T) {
	s := ready(t)
	third := lab.New(t, "third1", map[string]*lab.Vault{"vault": s.vault})
	apitest.Connect(t, s.k, "c", third.URL, lab.Token)
	s.planID = s.create(strings.NewReplacer("Shop", "Third", `"target":"b"`, `"target":"c"`, "far1", "third1").Replace(body))
	s.copy()
	moved := func() bool {
		all, err := Copies(t.Context(), s.k.DB, "default", "a", "c")
		if err != nil || all[100].Run == "" {
			t.Fatalf("%+v %v", all, err)
		}
		return all[100].Moved
	}
	if moved() {
		t.Error("it moved, and nobody moved it")
	}
	apitest.Exec(t, s.k, `UPDATE replication_guests SET state = 'moved' WHERE target_id = 'b'`)
	if !moved() {
		t.Error("the copy on the third cluster may start too")
	}
	// The mark of the move may not go while the other plan has a copy.
	var first string
	if err := s.k.DB.QueryRow(t.Context(), `SELECT id FROM replication_plans WHERE target_id = 'b'`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	no := (*api.Refusal)(nil)
	if !errors.As(s.e.remove(apitest.Call(t, s.k, "", "id", first)), &no) || no.Status != http.StatusConflict || !moved() {
		t.Fatal("the plan of the move is gone")
	}
	if strings.Contains(fmt.Sprint(no), "Third") {
		t.Errorf("it names a plan that the caller may not see: %v", no)
	}
}

// A recovery starts while a guest leaves its plan.
func TestRecoveryStartsMeanwhile(t *testing.T) {
	s := ready(t)
	s.copy()
	apitest.Exec(t, s.k, `INSERT INTO site_plans (id, tenant_id, name, source_id, target_id, groups, networks, settle, shutdown, created_at, updated_at) VALUES ('sp', 'default', 'x', 'a', 'b', '[]', '[]', 1, 1, now(), now())`)
	err := apitest.Behind(t, s.k, []string{LockRecoveries,
		`INSERT INTO site_runs (id, plan_id, kind, status, snapshot, created_at) VALUES ('sr', 'sp', 'move', 'running', '{"source":"a","target":"b"}', now())`,
		`INSERT INTO site_steps (run_id, position, kind, vmid, title, detail) VALUES ('sr', 100, 'stop', 100, 'x', '{}')`,
	}, func() error {
		return change(apitest.Call(t, s.k, strings.Replace(body, "[100]", "[]", 1), "id", s.planID))
	})
	if no := (*api.Refusal)(nil); !errors.As(err, &no) || no.Status != http.StatusConflict {
		t.Errorf("the guest left: %v", err)
	}
}

// The backups of a guest that moved go with its plan, and its machine stays.
func TestDeleteAfterMove(t *testing.T) {
	for _, whole := range []bool{true, false} {
		s := ready(t)
		s.copy()
		copies, err := Copies(t.Context(), s.k.DB, "default", "a", "b")
		if err != nil {
			t.Fatal(err)
		}
		if err := Give(t.Context(), s.k.DB, copies[100], "sr"); err != nil {
			t.Fatal(err)
		}
		if whole {
			c := apitest.Call(t, s.k, "", "id", s.planID)
			c.R.URL.RawQuery = "copies=1"
			err = s.e.remove(c)
		} else {
			err = change(apitest.Call(t, s.k, strings.Replace(strings.Replace(body, "[100]", "[]", 1), "{", `{"drop":true,`, 1), "id", s.planID))
		}
		if err != nil {
			t.Fatal(err)
		}
		s.pass()
		if len(s.vault.Archives()) != 0 || !slices.Equal(s.to.Numbers(), []int{90000}) {
			t.Errorf("the whole plan %v: %d backups stay, and there are %v", whole, len(s.vault.Archives()), s.to.Numbers())
		}
	}
}

// The task that made an older copy cannot be read any more.
func TestOlderCopyGoes(t *testing.T) {
	s := ready(t)
	s.copy()
	var task string
	if err := s.k.DB.QueryRow(t.Context(), `SELECT restore_task FROM replication_runs`).Scan(&task); err != nil {
		t.Fatal(err)
	}
	s.to.Trouble = func(_, path string, _ url.Values) *lab.Trouble {
		if strings.Contains(path, "/tasks/"+task+"/") {
			return &lab.Trouble{Status: 500, Message: "broken"}
		}
		return nil
	}
	s.copy()
	s.pass()
	if got := s.to.Numbers(); !slices.Equal(got, []int{90001}) {
		t.Errorf("there are %v", got)
	}
}
