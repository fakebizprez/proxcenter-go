package drills

import (
	"context"
	"encoding/json"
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
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

func TestMain(m *testing.M) {
	marked.Every, marked.Agile = 5*time.Millisecond, 20*time.Millisecond
	os.Exit(m.Run())
}

type stage struct {
	*testing.T
	k     *api.Kit
	e     *engine
	vault *lab.Vault
	lab   *lab.Cluster
}

const where = `"connection":"a","storage":"vault","node":"near1","targetStorage":"disks","settleSeconds":10`

func db() map[string]any {
	return map[string]any{"name": "db", "agent": "1", "memory": 2048, "onboot": 1, "smbios1": "uuid=aaaa", "scsi0": "disks:vm-100-disk-0,size=4G", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0", "hostpci0": "0000:01:00"}
}

func standing(t *testing.T) *stage {
	t.Helper()
	k, vault := apitest.New(t), &lab.Vault{}
	s := &stage{T: t, k: k, e: engineOf(k), vault: vault, lab: lab.New(t, "near1", map[string]*lab.Vault{"vault": vault})}
	apitest.Connect(t, k, "a", s.lab.URL, lab.Token)
	s.lab.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: db()})
	s.lab.Put(101, lab.Guest{Kind: "lxc", Status: "running", Config: map[string]any{"hostname": "web", "rootfs": "disks:vm-101-disk-0,size=4G", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02"}})
	vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 1000, Config: db()})
	vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 2000, Config: db()})
	vault.Add(lab.Archive{Kind: "lxc", VMID: 101, Time: 1500, Config: map[string]any{"hostname": "web", "rootfs": "disks:vm-101-disk-0,size=4G", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02"}})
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

func (s *stage) ask(vmid int) string {
	s.Helper()
	id := answer[struct{ ID string }](s.T, s.e.start, apitest.Call(s.T, s.k, fmt.Sprintf(`{%s,"vmid":%d}`, where, vmid))).ID
	apitest.Exec(s.T, s.k, `UPDATE drills SET settle = 0`)
	return id
}

func (s *stage) pass() {
	s.Helper()
	if err := s.e.pass(s.Context(), now()); err != nil {
		s.Fatal(err)
	}
}

func (s *stage) get(id string) drill {
	s.Helper()
	d, err := find(apitest.Call(s.T, s.k, "", "id", id))
	if err != nil {
		s.Fatal(err)
	}
	return d
}

// drill does one now.
func (s *stage) drill(vmid int) drill {
	s.Helper()
	id := s.ask(vmid)
	s.pass()
	return s.get(id)
}

func say(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s *stage) trouble(method, end string, what *lab.Trouble) {
	s.lab.Trouble = func(m, path string, _ url.Values) *lab.Trouble {
		if what != nil && m == method && strings.HasSuffix(path, end) {
			return what
		}
		return nil
	}
}

func TestDrill(t *testing.T) {
	s := standing(t)
	d := s.drill(100)
	if d.Status != proven || say(d.Proof) != marked.Agent || !strings.Contains(say(d.Note), "without hostpci0") || d.Name != "db" || d.BackupAt == nil || d.BackupAt.Unix() != 2000 || d.Machine == nil || *d.Machine != 95000 {
		t.Errorf("the drill is %+v: %s", d, say(d.Error))
	}
	if got := s.lab.Numbers(); !slices.Equal(got, []int{100, 101}) || len(s.vault.Archives()) != 3 {
		t.Errorf("there are %v", got)
	}
	changes := s.lab.Changes()
	started := slices.IndexFunc(changes, func(c string) bool { return strings.HasSuffix(c, "/95000/status/start") })
	cut := slices.IndexFunc(changes, func(c string) bool { return strings.Contains(c, "/95000/config") && strings.Contains(c, "delete=net0") })
	untied := slices.IndexFunc(changes, func(c string) bool {
		return strings.Contains(c, "/95000/config") && strings.Contains(c, "delete=hostpci0")
	})
	if started < 0 || cut < 0 || untied < 0 || cut > started || untied > started {
		t.Errorf("the machine started before it was cut off: %q", changes)
	}
	if strings.Contains(strings.Join(changes, "\n"), "/100/") || !strings.Contains(changes[0], "unique=1") {
		t.Errorf("the cluster got %q", changes)
	}
	if d = s.drill(101); d.Status != proven || say(d.Proof) != marked.Ran || d.Kind != "lxc" {
		t.Errorf("the container: %+v: %s", d, say(d.Error))
	}

	page := answer[struct{ Guests []guest }](t, guests, apitest.Call(t, s.k, ""))
	if len(page.Guests) != 2 || page.Guests[0].Proven == nil || page.Guests[0].ProvenBackup.Unix() != 2000 || page.Guests[0].Last == nil {
		t.Errorf("the page shows %+v", page.Guests)
	}
	var rows int
	if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE resource_type IN ('restore_drill', 'qemu', 'lxc')`).Scan(&rows); err != nil || rows != 4 {
		t.Errorf("%d rows are in the audit log (%v)", rows, err)
	}
}

func TestFailures(t *testing.T) {
	s := standing(t)
	for name, tc := range map[string]struct {
		method, end string
		trouble     lab.Trouble
		why         string // "" when it works all the same
	}{
		"the restore fails":          {"POST", "/qemu", lab.Trouble{Exit: "chunk is missing"}, "chunk is missing"},
		"the restore is refused":     {"POST", "/qemu", lab.Trouble{Status: 403, Message: "no right"}, "did not start"},
		"the restore answer is lost": {"POST", "/qemu", lab.Trouble{Lost: true}, ""},
		"the restore request lost":   {"POST", "/qemu", lab.Trouble{Away: true}, "did not start"},
		"the start fails":            {"POST", "/status/start", lab.Trouble{Exit: "no such device"}, "no such device"},
		"the start answer is lost":   {"POST", "/status/start", lab.Trouble{Lost: true}, ""},
		"the network cannot go":      {"POST", "/config", lab.Trouble{Status: 500, Message: "broken"}, "broken"},
		"the deletion answer lost":   {"DELETE", "", lab.Trouble{Lost: true}, ""},
	} {
		s.trouble(tc.method, tc.end, &tc.trouble)
		d := s.drill(100)
		if (d.Status == proven) != (tc.why == "") || !strings.Contains(say(d.Error), tc.why) {
			t.Errorf("%s: %s %s", name, d.Status, say(d.Error))
		}
		if got := s.lab.Numbers(); !slices.Equal(got, []int{100, 101}) {
			t.Errorf("%s: there are %v", name, got)
		}
	}
	s.trouble("", "", nil)

	// A machine that stops by itself is no proof.
	broken := db()
	s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "GET" && strings.HasSuffix(path, "/95000/config") && s.lab.Guest(95000) != nil {
			s.lab.Change(95000, func(g *lab.Guest) { g.Dies = true })
		}
		return nil
	}
	if d := s.drill(100); d.Status == proven || len(s.lab.Numbers()) != 2 {
		t.Errorf("a machine that dies: %s, there are %v", d.Status, s.lab.Numbers())
	}
	s.trouble("", "", nil)

	broken["memory"] = 1 << 20
	s.vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 3000, Config: broken})
	s.lab.Changes()
	if d := s.drill(100); d.Status != "failed" || !strings.Contains(say(d.Error), "free memory") || len(s.lab.Changes()) != 0 {
		t.Errorf("too much memory: %s %s", d.Status, say(d.Error))
	}
	if d := s.drill(777); d.Status != "failed" || !strings.Contains(say(d.Error), "no backup") {
		t.Errorf("no backup: %s %s", d.Status, say(d.Error))
	}
}

// Backups of another machine with the same number prove nothing.
func TestOtherMachine(t *testing.T) {
	s := standing(t)
	other := db()
	other["smbios1"], other["name"] = "uuid=bbbb", "other"
	s.vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 5000, Config: other})
	s.vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 6000, Notes: "proxcenter-copy plan=x run=y", Config: db()})
	if d := s.drill(100); d.Status != proven || d.BackupAt.Unix() != 2000 {
		t.Errorf("the drill took the backup from %v: %s", d.BackupAt, say(d.Error))
	}
	s.lab.Change(100, func(g *lab.Guest) { g.Config["smbios1"] = "uuid=cccc" })
	if d := s.drill(100); d.Status == proven || !strings.Contains(say(d.Error), "another machine") {
		t.Errorf("a new machine: %s %s", d.Status, say(d.Error))
	}
	s.lab.Drop(100) // the newest counts when there is nothing to compare with
	if d := s.drill(100); d.Status != proven || d.BackupAt.Unix() != 5000 || d.Name != "other" {
		t.Errorf("a guest that is gone: %+v %s", d, say(d.Error))
	}
}

// A container has no UUID, and a backup of another cluster can have its number.
func TestOtherContainer(t *testing.T) {
	s := standing(t)
	box := func(card string) map[string]any {
		return map[string]any{"hostname": "web", "memory": 512, "rootfs": "disks:vm-300-disk-0,size=4G", "net0": "name=eth0,bridge=vmbr0,hwaddr=" + card}
	}
	s.lab.Put(300, lab.Guest{Kind: "lxc", Config: box("BC:24:11:00:00:0A")})
	s.vault.Add(lab.Archive{Kind: "lxc", VMID: 300, Time: 7000, Config: box("BC:24:11:00:00:0B")})
	if d := s.drill(300); d.Status == proven || !strings.Contains(say(d.Error), "another machine") {
		t.Errorf("a backup of another container: %s %s", d.Status, say(d.Error))
	}
	s.vault.Add(lab.Archive{Kind: "lxc", VMID: 300, Time: 6000, Config: box("BC:24:11:00:00:0A")})
	if d := s.drill(300); d.Status != proven || d.BackupAt.Unix() != 6000 {
		t.Errorf("the drill took the backup from %v: %s", d.BackupAt, say(d.Error))
	}
	// Without a card, any backup under this name and number could be of another.
	bare := map[string]any{"hostname": "web", "memory": 512, "rootfs": "disks:vm-301-disk-0,size=4G"}
	s.lab.Put(301, lab.Guest{Kind: "lxc", Config: bare})
	s.vault.Add(lab.Archive{Kind: "lxc", VMID: 301, Time: 7000, Config: bare})
	if d := s.drill(301); d.Status == proven || !strings.Contains(say(d.Error), "Nothing tells") {
		t.Errorf("a container without cards: %s %s", d.Status, say(d.Error))
	}
}

// Only the machine of the drill is deleted.
func TestForeign(t *testing.T) {
	s := standing(t)
	s.trouble("DELETE", "", &lab.Trouble{Status: 500, Message: "storage is away"})
	d := s.drill(100)
	if d.Status != proven || !strings.Contains(say(d.Left), "storage is away") || s.lab.Guest(95000) == nil {
		t.Fatalf("a machine that cannot be deleted: %+v", d)
	}
	s.trouble("", "", nil)
	// Somebody deletes it by hand and uses the number for something else.
	s.lab.Put(95000, lab.Guest{Kind: "qemu", Status: "running", Config: map[string]any{"name": "payroll", "tags": "proxcenter-drill"}})
	s.lab.Changes()
	if err := s.e.remove(apitest.Call(t, s.k, "", "id", d.ID)); err != nil {
		t.Fatal(err)
	}
	if g := s.lab.Guest(95000); g == nil || g.Status != "running" || len(s.lab.Changes()) != 0 {
		t.Errorf("a foreign machine is %+v", g)
	}
	if d = s.get(d.ID); d.Left != nil {
		t.Errorf("left is %q", *d.Left)
	}

	// The plan of a drill is deleted while its machine is still there.
	plan := answer[struct{ ID string }](t, createPlan, apitest.Call(t, s.k, `{"name":"P",`+where+`,"guests":[100],"schedule":{"every":60},"enabled":true}`)).ID
	s.trouble("DELETE", "", &lab.Trouble{Status: 500, Message: "storage is away"})
	if err := s.e.runPlan(apitest.Call(t, s.k, "", "id", plan)); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, s.k, `UPDATE drills SET settle = 0`)
	s.pass()
	if err := removePlan(apitest.Call(t, s.k, "", "id", plan)); err != nil {
		t.Fatal(err)
	}
	s.trouble("", "", nil)
	clear(s.e.again)
	s.pass()
	if got := s.lab.Numbers(); !slices.Equal(got, []int{100, 101, 95000}) {
		t.Errorf("there are %v", got)
	}
}

func TestInterrupted(t *testing.T) {
	s := standing(t)
	until := make(chan struct{})
	s.trouble("POST", "/qemu", &lab.Trouble{Until: until})
	id := s.ask(100)
	ctx, crash := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.e.pass(ctx, now()) }()
	for s.get(id).Machine == nil || s.lab.Guest(95000) == nil {
		time.Sleep(time.Millisecond)
	}
	crash()
	<-done
	if d := s.get(id); d.Status != interrupted {
		t.Fatalf("after the stop the drill is %s", d.Status)
	}
	clear(s.e.again)
	s.lab.Changes()
	s.pass()
	if d := s.get(id); d.Status != interrupted || !strings.Contains(say(d.Left), "still being") || len(s.lab.Changes()) != 0 {
		t.Errorf("while it is restored: %+v", d)
	}
	close(until)
	for s.lab.Guest(95000).Config["lock"] != nil {
		time.Sleep(time.Millisecond)
	}
	clear(s.e.again)
	s.pass()
	if d := s.get(id); d.Left != nil || !slices.Equal(s.lab.Numbers(), []int{100, 101}) {
		t.Errorf("after the restore: %+v, there are %v", d, s.lab.Numbers())
	}
	s.trouble("", "", nil)

	// A process that died, and one that lives.
	apitest.Exec(t, s.k, `INSERT INTO drills (id, connection_id, vmid, storage, node, target_storage, first_number, settle, status, created_at, holder, beat) VALUES
		('dead', 'a', 100, 'vault', 'near1', 'disks', 95000, 0, 'running', now(), 'gone', now() AT TIME ZONE 'UTC' - interval '3 minutes'),
		('alive', 'a', 101, 'vault', 'near1', 'disks', 95000, 0, 'running', now(), 'other', now() AT TIME ZONE 'UTC')`)
	s.pass()
	if a, b := s.get("dead").Status, s.get("alive").Status; a != interrupted || b != running {
		t.Errorf("the dead one is %s, the other %s", a, b)
	}
}

func TestStop(t *testing.T) {
	s := standing(t)
	id := s.ask(100)
	if err := s.e.stop(apitest.Call(t, s.k, "", "id", id)); err != nil || s.get(id).Status != halted {
		t.Errorf("a drill that waits: %v %s", err, s.get(id).Status)
	}
	silent := db()
	delete(silent, "agent")
	s.vault.Add(lab.Archive{Kind: "qemu", VMID: 100, Time: 9000, Config: silent})
	id = s.ask(100)
	apitest.Exec(t, s.k, `UPDATE drills SET settle = 3000`)
	done := make(chan struct{})
	go func() { defer close(done); s.pass() }()
	for g := s.lab.Guest(95000); g == nil || g.Status != "running"; g = s.lab.Guest(95000) {
		time.Sleep(time.Millisecond)
	}
	if err := s.e.stop(apitest.Call(t, s.k, "", "id", id)); err != nil {
		t.Fatal(err)
	}
	<-done
	if d := s.get(id); d.Status != halted || !strings.Contains(say(d.Error), "Stopped by") || len(s.lab.Numbers()) != 2 {
		t.Errorf("a drill that ran: %+v, there are %v", d, s.lab.Numbers())
	}
	if err := s.e.stop(apitest.Call(t, s.k, "", "id", id)); err == nil {
		t.Error("a drill stops twice")
	}
}

func TestPlans(t *testing.T) {
	s := standing(t)
	create := func(body string) string {
		return answer[struct{ ID string }](t, createPlan, apitest.Call(t, s.k, body)).ID
	}
	id := create(`{"name":"All",` + where + `,"atOnce":1,"schedule":{"at":"02:30"},"enabled":true}`)
	last := func() (out []int) {
		for _, d := range answer[[]drill](t, list, apitest.Call(t, s.k, "")) {
			out = append(out, d.VMID)
		}
		return out
	}
	s.pass()
	if len(last()) != 0 {
		t.Error("a drill starts too early")
	}
	due := func() {
		apitest.Exec(t, s.k, `UPDATE drill_plans SET settle = 0, next_at = now() AT TIME ZONE 'UTC' - interval '1 minute'`)
		s.pass()
	}
	due()
	due()
	due()
	if got := last(); !slices.Equal(got, []int{100, 101, 100}) { // the newest first
		t.Errorf("the drills are of %v", got)
	}
	p := answer[[]plan](t, listPlans, apitest.Call(t, s.k, ""))[0]
	if p.ID != id || p.Next == nil || p.Next.Before(time.Now()) || p.Problem != nil || p.Guests != nil {
		t.Errorf("the plan is %+v", p)
	}

	s.trouble("GET", "/content", &lab.Trouble{Away: true})
	due()
	if p = answer[[]plan](t, listPlans, apitest.Call(t, s.k, ""))[0]; p.Problem == nil {
		t.Error("nobody says that the storage does not answer")
	}
	all, err := s.e.failed(t.Context())
	if err != nil || len(all["default"]) != 1 || !strings.Contains(all["default"][0].Message, "did not start") {
		t.Errorf("the alerts are %+v (%v)", all, err)
	}
	s.trouble("", "", nil)
	due()
	s.trouble("POST", "/qemu", &lab.Trouble{Exit: "chunk is missing"})
	s.drill(100)
	if all, err = s.e.failed(t.Context()); err != nil || len(all["default"]) != 1 || all["default"][0].Severity != "crit" || !strings.Contains(all["default"][0].Message, "db failed") {
		t.Errorf("the alerts are %+v (%v)", all, err)
	}
	s.trouble("", "", nil)
	s.drill(100)
	if all, err = s.e.failed(t.Context()); err != nil || len(all["default"]) != 0 {
		t.Errorf("after a drill that works the alerts are %+v (%v)", all, err)
	}

	for name, tc := range map[string]struct{ body, why string }{
		"the same name":    {`{"name":"All",` + where + `,"schedule":{"every":60}}`, "this name"},
		"no guests":        {`{"name":"X",` + where + `,"guests":[],"schedule":{"every":60}}`, "Choose guests"},
		"no schedule":      {`{"name":"X",` + where + `}`, "how often"},
		"no backups there": {`{"name":"X",` + strings.Replace(where, `"storage":"vault"`, `"storage":"disks"`, 1) + `,"schedule":{"every":60}}`, "no backups"},
		"no disks there":   {`{"name":"X",` + strings.Replace(where, `"targetStorage":"disks"`, `"targetStorage":"vault"`, 1) + `,"schedule":{"every":60}}`, "does not take disks"},
		"a strange node":   {`{"name":"X",` + strings.Replace(where, `near1`, `../x`, 1) + `,"schedule":{"every":60}}`, "node"},
		"an unknown field": {`{"name":"X","force":true,` + where + `,"schedule":{"every":60}}`, "form"},
	} {
		if err := createPlan(apitest.Call(t, s.k, tc.body)); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRights(t *testing.T) {
	s := standing(t)
	apitest.Exec(t, s.k, `INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['backup.view', 'backup.restore', 'vm.backup']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp', 'msp', 'MSP', 'msp', now(), now())`)
	grant := func(user, tenant string, scopes ...string) { // "scope|target|permission permission"
		apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%s', '%s@example.test', 'user', now(), now())`, user, user),
			fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, user, tenant))
		for i, g := range scopes {
			part, role := strings.Split(g, "|"), fmt.Sprintf("%s-%d", user, i)
			apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('%s', '%s', now(), now())`, role, role))
			for _, p := range strings.Fields(part[2]) {
				apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('%s', '%s')`, role, p))
			}
			apitest.Exec(t, s.k, fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%s', '%s', '%s', '%s', nullif('%s', ''), '%s', now())`, role, user, role, part[0], part[1], tenant))
		}
	}
	grant("viewer", "default", "global||backup.view")
	grant("local-viewer", "default", "connection|a|backup.view")
	grant("operator", "default", "connection|a|backup.view", "node|a:near1|vm.backup backup.restore")
	grant("other-node", "default", "connection|a|backup.view", "node|a:near2|vm.backup backup.restore")
	grant("no-restore", "default", "global||backup.view vm.backup")
	grant("no-backup", "default", "global||backup.view backup.restore")
	grant("blind", "default", "global||vm.backup backup.restore")
	grant("msp", "msp", "global||backup.view backup.restore vm.backup")
	call := func(user, body string, params ...string) *api.Call {
		c := apitest.Call(t, s.k, body, params...)
		if c.Caller.UserID = user; user == "msp" {
			c.Caller.Tenant = "msp"
		}
		return c
	}
	apitest.Exec(t, s.k, `INSERT INTO drills (id, connection_id, vmid, storage, node, target_storage, first_number, settle, status, created_at, picture) VALUES ('d', 'a', 100, 'vault', 'near1', 'disks', 95000, 0, 'done', now(), 'x')`)
	plan := answer[struct{ ID string }](t, createPlan, apitest.Call(t, s.k, `{"name":"P",`+where+`,"schedule":{"every":60}}`)).ID
	clean := func() { apitest.Exec(t, s.k, `DELETE FROM drills WHERE id <> 'd'`) }
	see, act := []string{"viewer", "no-restore", "no-backup"}, []string{"operator"}
	for _, tc := range []struct {
		name string
		want []string
		do   func(user string) error
	}{
		{"list", see, func(u string) error { return list(call(u, "")) }},
		{"guests", see, func(u string) error { return guests(call(u, "")) }},
		{"picture", see, func(u string) error { return screenshot(call(u, "", "id", "d")) }},
		{"plans", see, func(u string) error { return listPlans(call(u, "")) }},
		{"start", act, func(u string) error { clean(); return s.e.start(call(u, `{`+where+`,"vmid":100}`)) }},
		{"stop", act, func(u string) error {
			apitest.Exec(t, s.k, `UPDATE drills SET status = 'queued' WHERE id = 'd'`)
			return s.e.stop(call(u, "", "id", "d"))
		}},
		{"remove", act, func(u string) error { return s.e.remove(call(u, "", "id", "d")) }},
		{"create a plan", act, func(u string) error {
			return createPlan(call(u, `{"name":"`+u+`",`+where+`,"schedule":{"every":60}}`))
		}},
		{"change a plan", act, func(u string) error {
			return changePlan(call(u, `{"name":"P",`+where+`,"schedule":{"every":60}}`, "id", plan))
		}},
		{"run a plan", act, func(u string) error { clean(); return s.e.runPlan(call(u, "", "id", plan)) }},
		{"remove a plan", act, func(u string) error { return removePlan(call(u, "", "id", plan)) }},
	} {
		var may []string
		for _, user := range []string{"viewer", "local-viewer", "other-node", "no-restore", "no-backup", "blind", "msp", "operator"} {
			if err := tc.do(user); err == nil {
				may = append(may, user)
			}
		}
		if !slices.Equal(may, tc.want) {
			t.Errorf("%s: allowed are %q, not %q", tc.name, may, tc.want)
		}
	}
}

// A template never starts, so a drill says nothing about its backup.
func TestTemplate(t *testing.T) {
	s := standing(t)
	golden := map[string]any{"name": "golden", "template": 1, "smbios1": "uuid=cccc", "scsi0": "disks:base-900-disk-0,size=4G"}
	s.lab.Put(900, lab.Guest{Kind: "qemu", Config: golden})
	s.vault.Add(lab.Archive{Kind: "qemu", VMID: 900, Time: 3000, Config: golden})
	if d := s.drill(900); d.Machine != nil || !strings.Contains(say(d.Error), "template") {
		t.Errorf("the drill of a template: %+v %s", d, say(d.Error))
	}
	answer[struct{ ID string }](t, createPlan, apitest.Call(t, s.k, `{"name":"All",`+where+`,"schedule":{"at":"02:30"},"enabled":true}`))
	apitest.Exec(t, s.k, `UPDATE drill_plans SET settle = 0, next_at = now() AT TIME ZONE 'UTC' - interval '1 minute'`, `DELETE FROM drills`)
	s.pass()
	s.pass()
	for _, d := range answer[[]drill](t, list, apitest.Call(t, s.k, "")) {
		if d.VMID == 900 {
			t.Error("a plan has a drill of a template")
		}
	}
}
