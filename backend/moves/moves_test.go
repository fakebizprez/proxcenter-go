package moves

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

const (
	copyTask = "UPID:a:00000001:00000001:00000001:qmigrate:100:root@pam:"
	config   = `{"cores":1,"memory":"1024","smbios1":"uuid=AA-1","scsi0":"fast:vm-100-disk-0,size=1G"}`
	absent   = "!Configuration file 'nodes/a/qemu-server/100.conf' does not exist"
	dropped  = "-"
)

// clusters are two clusters. The guest 100 of tenant t is on node a of "one",
// and node b of "two" can take it. An answer that starts with "!" is an error,
// and "-" drops the connection. One that starts with "#" is the status of a proxy.
type clusters struct {
	kit     *api.Kit
	mu      sync.Mutex
	answers map[string]string
	calls   []string
}

func (s *clusters) set(pairs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < len(pairs); i += 2 {
		s.answers[pairs[i]] = pairs[i+1]
	}
}

// changes returns what was changed so far, and forgets it.
func (s *clusters) changes() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, c := range s.calls {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	s.calls = nil
	return strings.Join(out, "\n")
}

func newClusters(t *testing.T) *clusters {
	s := &clusters{kit: apitest.New(t), answers: map[string]string{
		"GET /one/cluster/resources":                     `[{"type":"qemu","vmid":100,"node":"a","pool":"p1","name":"web","status":"stopped"}]`,
		"GET /one/nodes/a/qemu/100/config":               config,
		"GET /one/nodes/a/qemu/100/snapshot":             `[{"name":"current"}]`,
		"GET /one/cluster/ha/resources":                  `[]`,
		"GET /one/cluster/replication":                   `[]`,
		"POST /one/nodes/a/qemu/100/remote_migrate":      `"` + copyTask + `"`,
		"GET /one/nodes/a/tasks/" + copyTask + "/status": `{"status":"stopped","exitstatus":"OK"}`,
		"PUT /one/pools/p1":                              `null`,
		"DELETE /one/nodes/a/qemu/100":                   `null`,
		"GET /one/nodes/a/storage":                       `[]`,
		"GET /two/cluster/resources":                     `[{"type":"node","node":"b","status":"online","maxmem":99999999999},{"type":"storage","node":"b","storage":"slow","status":"available"}]`,
		"GET /two/pools/p2":                              `{"members":[]}`,
		"PUT /two/pools/p2":                              `null`,
		"GET /two/nodes/b/qemu/100/config":               config,
	}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := r.Method + " " + strings.Replace(r.URL.Path, "/api2/json", "", 1)
		s.mu.Lock()
		s.calls = append(s.calls, call)
		answer, known := s.answers[call]
		if start := r.URL.Query().Get("start"); start != "" && start != "0" {
			answer, known = s.answers[call+"?start="+start]
		}
		s.mu.Unlock()
		switch {
		case answer == dropped:
			panic(http.ErrAbortHandler)
		case known && answer[0] == '#':
			status, _ := strconv.Atoi(answer[1:])
			w.WriteHeader(status)
			return
		case !known, answer[0] == '!':
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"data":null,"message":%q}`, strings.TrimPrefix(answer, "!"))
			return
		}
		_, _ = io.WriteString(w, `{"data":`+answer+`}`)
	}))
	t.Cleanup(server.Close)
	token, err := s.kit.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"one", "two"} {
		if _, err := s.kit.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ($1, $1, 'pve', $2, true, $3, now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`, id, server.URL+"/"+id, token); err != nil {
			t.Fatal(err)
		}
	}
	apitest.Exec(t, s.kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, primary_storage) VALUES ('v1', 't', 'one', 'One', 'v1', 'p1', 'fast'), ('v2', 't', 'two', 'Two', 'v2', 'p2', 'slow')`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "updatedAt") VALUES ('m', 'two', 'b', '127.0.0.1', now())`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag) VALUES ('n1', 'v1', 'net', 1)`, `INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s1', 'n1', '10.0.0.0/28', '10.0.0.1')`,
		`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('a', 'v1', 's1', 'n1', 'one', '10.0.0.3', 167772163, 'AA', 100)`)
	return s
}

// store writes the row of a move in some state, last followed long ago.
func (s *clusters) store(t *testing.T, id, status string, task any) {
	t.Helper()
	_, err := s.kit.DB.Exec(t.Context(), insertMove, id, "t", "web", "100", "100", "one", "a", "v1", "two", "b", "v2",
		map[string]string{"fast": "slow"}, map[string]string{}, false, true, "tenant", status, task, "", "someone", now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
}

// state returns the status of a move, with its error and warnings.
func (s *clusters) state(t *testing.T, id string) string {
	t.Helper()
	var out string
	if err := s.kit.DB.QueryRow(t.Context(), `SELECT status || ' ' || coalesce(error, '') || coalesce(warnings::text, '') FROM vdc_moves WHERE id = $1`, id).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (s *clusters) journey(t *testing.T) (*journey, *api.Call) {
	c := system(t.Context(), s.kit)
	from, err1 := open(c, "one", authz.DefaultTenant)
	to, err2 := open(c, "two", authz.DefaultTenant)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	return &journey{from: from, to: to, kind: "qemu", task: copyTask, node: "a", vmid: "100", landing: landing{"b", "100"}, remove: true, every: time.Millisecond, mine: always}, c
}

// longLog is a full page of a log.
var longLog = "[" + strings.Repeat(`{"t":"x"},`, 4999) + `{"t":"x"}]`

// The source is deleted only when the target surely has the same guest.
func TestSourceIsKept(t *testing.T) {
	s := newClusters(t)
	const at, there, task = "GET /one/nodes/a/qemu/100/config", "GET /two/nodes/b/qemu/100/config", "GET /one/nodes/a/tasks/" + copyTask
	for name, test := range map[string]struct {
		answers []string
		change  func(*journey)
		end     outcome
		deleted bool
		left    bool
	}{
		"complete":                      {deleted: true},
		"not on the target":             {answers: []string{there, "!no"}, left: true},
		"no answer from the target":     {answers: []string{there, dropped}, left: true},
		"nothing on the target":         {answers: []string{there, "null"}, left: true},
		"another guest on the target":   {answers: []string{there, `{"smbios1":"uuid=bb"}`}, left: true},
		"another guest on the source":   {answers: []string{at, `{"smbios1":"uuid=cc"}`}, left: true},
		"a lock of something else":      {answers: []string{at, `{"smbios1":"uuid=aa-1","lock":"backup"}`}, left: true},
		"a lock that SSH cannot remove": {answers: []string{at, `{"smbios1":"uuid=aa-1","lock":"migrate"}`}, left: true},
		"a source that is not read":     {answers: []string{at, dropped}, left: true},
		"someone else follows":          {change: func(j *journey) { j.mine = func(sure bool) bool { return !sure } }, left: true},
		"a source that shall stay":      {change: func(j *journey) { j.remove = false }, left: true},
		"a copy that failed":            {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"aborted"}`}, end: failed},
		"an exit that is not known":     {answers: []string{task + "/status", `{"status":"stopped"}`}, end: unclear},
		"an exit that was not read":     {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"unexpected status"}`}, end: unclear},
		"warnings with completion":      {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"WARNINGS: 2"}`, task + "/log", `[{"t":"migration status: completed"}]`}, deleted: true},
		"warnings without completion":   {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"WARNINGS: 2"}`, task + "/log", `[{"t":"x"}]`}, end: unclear},
		"problems late in a long log":   {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"migration problems"}`, task + "/log", longLog, task + "/log?start=5000", `[{"t":"migration status: completed"}]`}, deleted: true},
		"problems without completion":   {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"migration problems"}`, task + "/log", `[{"t":"x"}]`}, end: failed},
		"problems with completion":      {answers: []string{task + "/status", `{"status":"stopped","exitstatus":"migration problems"}`, task + "/log", `[{"t":"migration status: completed"}]`}, deleted: true},
	} {
		s.set(at, config, there, config, task+"/status", `{"status":"stopped","exitstatus":"OK"}`, task+"/log", `[]`)
		s.set(test.answers...)
		j, c := s.journey(t)
		if test.change != nil {
			test.change(j)
		}
		s.changes()
		end, _, left, err := j.watch(c)
		if deleted := strings.Contains(s.changes(), "DELETE"); err != nil || end != test.end || left != test.left || deleted != test.deleted {
			t.Errorf("%s: end %v, left %v, deleted %v, %v", name, end, left, deleted, err)
		}
	}
}

// A lost answer to the deletion is looked up, never sent again.
func TestLostDeletion(t *testing.T) {
	s := newClusters(t)
	s.set("DELETE /one/nodes/a/qemu/100", dropped)
	j, c := s.journey(t)
	if _, _, left, err := j.watch(c); !left || err != nil {
		t.Errorf("the source is there, left is %v, %v", left, err)
	}
	if calls := s.changes(); strings.Count(calls, "DELETE") != 1 {
		t.Errorf("changes:\n%s", calls)
	}
}

// When the end is not known, nothing is changed: no deletion, and no high
// availability that would start the guest again.
func TestUnclearEnd(t *testing.T) {
	s := newClusters(t)
	const task = "GET /one/nodes/a/tasks/" + copyTask
	for name, test := range map[string]struct {
		exit, log string
		end       outcome
		unclear   bool
		changes   string
	}{
		"a log without an answer":     {"migration problems", dropped, 0, true, ""},
		"a log that a proxy withheld": {"migration problems", "#596", 0, true, ""},
		"a log that is refused":       {"migration problems", "#403", unclear, false, ""},
		"warnings":                    {"WARNINGS: 1", `[{"t":"x"}]`, unclear, false, ""},
		"no exit":                     {"", `[]`, unclear, false, ""},
		"a copy that failed":          {"aborted", `[]`, failed, false, "POST /one/cluster/ha/resources"},
	} {
		s.set(task+"/status", `{"status":"stopped","exitstatus":"`+test.exit+`"}`, task+"/log", test.log, "POST /one/cluster/ha/resources", "null")
		j, c := s.journey(t)
		j.restore = restoreOf(object{"capture": object{"ha": object{"sid": "vm:100"}, "replication": []any{}, "snapshotsDeleted": []any{}}})
		s.changes()
		end, _, _, err := j.watch(c)
		if errors.Is(err, errUnclear) != test.unclear || end != test.end {
			t.Errorf("%s: %v, %v", name, end, err)
		}
		if calls := s.changes(); calls != test.changes {
			t.Errorf("%s: changes:\n%s", name, calls)
		}
	}
}

// An answer of a proxy says nothing about a copy, so the move is looked up later.
func TestProxyAnswer(t *testing.T) {
	s := newClusters(t)
	mv := newMover(s.kit)
	s.set("POST /one/nodes/a/qemu/100/remote_migrate", "#596", "GET /one/nodes/a/tasks", "[]")
	c := apitest.Call(t, s.kit, `{"targetVdcId":"v2","storageMap":{"fast":"slow"}}`, "id", "one", "type", "qemu", "node", "a", "vmid", "100")
	var no *api.Refusal
	if err := mv.move(c); !errors.As(err, &no) || !strings.Contains(fmt.Sprint(no.Body), "MOVE_START_UNCONFIRMED") {
		t.Errorf("answered with %v", err)
	}
	var status string
	if err := s.kit.DB.QueryRow(t.Context(), `SELECT status FROM vdc_moves`).Scan(&status); err != nil || status != "queued" {
		t.Errorf("the move is %s, %v", status, err)
	}
}

func TestTakeUp(t *testing.T) {
	s := newClusters(t)
	mv := newMover(s.kit)
	const tasks, log = "GET /one/nodes/a/tasks", "GET /one/nodes/a/tasks/" + copyTask + "/log"
	mine := fmt.Sprintf(`[{"type":"qmigrate","id":"100","upid":%q,"starttime":%d}]`, copyTask, time.Now().Add(-time.Hour).Unix())
	tunnel := func(node string) string {
		return `[{"t":"remote: started tunnel worker 'UPID:` + node + `:0:0:0:qmtunnel:100:root@pam:'"}]`
	}
	for name, test := range map[string]struct {
		status, want string
		task         any
		answers      []string
		changes      string
	}{
		"copied while nobody looked": {status: "copying", task: copyTask, want: `done [{"code": "ADDRESS_RELEASED", "context": {"ip": "10.0.0.3"}}]`, changes: "DELETE"},
		"a new guest on the source": {status: "copying", task: copyTask, answers: []string{"GET /one/nodes/a/qemu/100/config", `{"smbios1":"uuid=new"}`},
			want: `done [{"code": "SOURCE_LEFT"}, {"code": "ADDRESS_RELEASED", "context": {"ip": "10.0.0.3"}}]`},
		"almost done, the source is there":  {status: "finalizing", task: copyTask, want: `done [{"code": "SOURCE_LEFT"}, {"code": "ADDRESS_RELEASED", "context": {"ip": "10.0.0.3"}}]`},
		"almost done, the source is gone":   {status: "finalizing", task: copyTask, answers: []string{"GET /one/nodes/a/qemu/100/config", absent}, want: `done [{"code": "ADDRESS_RELEASED", "context": {"ip": "10.0.0.3"}}]`, changes: "PUT /one/pools/p1"},
		"almost done, the source is silent": {status: "finalizing", task: copyTask, answers: []string{"GET /one/nodes/a/qemu/100/config", dropped}, want: `finalizing `},
		"started without anyone knowing":    {status: "queued", answers: []string{tasks, mine, log, tunnel("b")}, want: `done [{"code": "ADDRESS_RELEASED", "context": {"ip": "10.0.0.3"}}]`, changes: "DELETE"},
		"another copy started":              {status: "queued", answers: []string{tasks, mine, log, tunnel("x")}, want: `failed Interrupted before the copy started; the VM was not moved`},
		"nothing started":                   {status: "queued", answers: []string{tasks, `[]`}, want: `failed Interrupted before the copy started; the VM was not moved`},
		"tasks that cannot be read":         {status: "queued", answers: []string{tasks, dropped}, want: `queued `},
	} {
		apitest.Exec(t, s.kit, `DELETE FROM guest_walls`, `INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, state, created_at, updated_at) VALUES ('one', 100, 'qemu', 'aa-1', true, 'held', now(), now())`)
		apitest.Exec(t, s.kit, `DELETE FROM vdc_moves`, `INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid) VALUES ('a', 'v1', 's1', 'n1', 'one', '10.0.0.3', 167772163, 'AA', 100) ON CONFLICT DO NOTHING`)
		s.set("GET /one/nodes/a/qemu/100/config", config, tasks, "!no", log, "[]")
		s.set(test.answers...)
		s.store(t, name, test.status, test.task)
		s.changes()
		if err := mv.takeUp(t.Context(), s.kit); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			mv.mu.Lock()
			busy := len(mv.following)
			mv.mu.Unlock()
			if busy == 0 && s.state(t, name) == test.want {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		calls := s.changes()
		if got := s.state(t, name); got != test.want || !strings.Contains(calls, test.changes) || test.changes != "DELETE" && strings.Contains(calls, "DELETE") {
			t.Errorf("%s: %s\n%s", name, got, calls)
		}
		// Its wall goes along, and the source keeps its own while it is there.
		var walls string
		if err := s.kit.DB.QueryRow(t.Context(), `SELECT string_agg(connection_id || ' ' || state, ', ' ORDER BY connection_id) FROM guest_walls`).Scan(&walls); err != nil {
			t.Fatal(err)
		}
		want := "one held"
		if strings.HasPrefix(test.want, "done") {
			if want = "two waiting"; strings.Contains(test.want, "SOURCE_LEFT") {
				want = "one held, two waiting"
			}
		}
		if walls != want {
			t.Errorf("%s: the walls are %q, want %q", name, walls, want)
		}
	}
	// Who has just looked has the move for a while, so nobody else takes it up.
	apitest.Exec(t, s.kit, `DELETE FROM vdc_moves`)
	s.set(tasks, "!no")
	s.changes()
	s.store(t, "m", "queued", nil)
	for range 2 {
		if err := newMover(s.kit).takeUp(t.Context(), s.kit); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	looked := 0
	for _, c := range s.calls {
		if c == tasks {
			looked++
		}
	}
	if looked != 1 {
		t.Errorf("looked %d times", looked)
	}
}

// A machine without a wall gets one when it comes to its first network where new guests
// are held. Otherwise a tenant would only have to make it in another datacenter.
func TestWallAtTheTarget(t *testing.T) {
	const off = `INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('%s', false)`
	for name, tt := range map[string]struct {
		from string // its network at the source
		sql  string
		want string
	}{
		"from another network":                {from: "bare", want: "two waiting"},
		"from a network without walls":        {from: "net", sql: fmt.Sprintf(off, "v1"), want: "two waiting"},
		"from a network with walls":           {from: "net", want: "none"},
		"to a datacenter where walls are off": {from: "bare", sql: fmt.Sprintf(off, "v2"), want: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newClusters(t)
			apitest.Exec(t, s.kit, `UPDATE vdcs SET sdn_zone_name = 'z'`, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag) VALUES ('n2', 'v2', 'far', 1), ('n3', 'v1', 'bare', 2)`,
				`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('s2', 'n2', '10.0.7.0/28', '10.0.7.1')`)
			if tt.sql != "" {
				apitest.Exec(t, s.kit, tt.sql)
			}
			s.store(t, "m", "finalizing", copyTask)
			if _, err := s.kit.DB.Exec(t.Context(), `UPDATE vdc_moves SET bridge_map = $1`, map[string]string{tt.from: "far"}); err != nil {
				t.Fatal(err)
			}
			s.set("GET /one/nodes/a/qemu/100/config", absent)
			mv := newMover(s.kit)
			if err := mv.takeUp(t.Context(), s.kit); err != nil {
				t.Fatal(err)
			}
			for range 200 {
				mv.mu.Lock()
				busy := len(mv.following)
				mv.mu.Unlock()
				if busy == 0 && strings.HasPrefix(s.state(t, "m"), "done") {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			var walls string
			if err := s.kit.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(connection_id || ' ' || state, ', '), 'none') FROM guest_walls`).Scan(&walls); err != nil {
				t.Fatal(err)
			}
			if state := s.state(t, "m"); !strings.HasPrefix(state, "done") || walls != tt.want {
				t.Errorf("the move is %s, and the walls are %q, want %q", state, walls, tt.want)
			}
		})
	}
}

// Of two requests at the same time only one starts a move.
func TestOneMoveAtATime(t *testing.T) {
	s := newClusters(t)
	mv := newMover(s.kit)
	const body = `{"targetVdcId":"v2","storageMap":{"fast":"slow"}}`
	s.set("GET /one/nodes/a/tasks/"+copyTask+"/status", `{"status":"running"}`)
	apitest.Exec(t, s.kit, `INSERT INTO vdc_quotas (id, vdc_id, max_vms) VALUES ('q', 'v2', 1)`)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		c := apitest.Call(t, s.kit, body, "id", "one", "type", "qemu", "node", "a", "vmid", "100")
		wg.Go(func() { errs[i] = mv.move(c) })
	}
	wg.Wait()
	started := 0
	for _, err := range errs {
		if err == nil {
			started++
			continue
		}
		var no *api.Refusal
		if !errors.As(err, &no) || no.Status != http.StatusConflict {
			t.Errorf("refused with %v", err)
		}
	}
	if n := strings.Count(s.changes(), "remote_migrate"); started != 1 || n != 1 {
		t.Errorf("%d moves and %d copies started", started, n)
	}
}

// Disks without a size count against the limits of the target.
func TestUnsizedDisk(t *testing.T) {
	s := newClusters(t)
	mv := newMover(s.kit)
	apitest.Exec(t, s.kit, `INSERT INTO vdc_quotas (id, vdc_id, max_storage_mb) VALUES ('q', 'v2', 4096)`)
	s.set("GET /one/nodes/a/qemu/100/config", `{"scsi0":"fast:vm-100-disk-0,size=1G","unused0":"fast:vm-100-disk-1"}`)
	for size, want := range map[string]int{`{"size":1073741824}`: 0, `{"size":4294967296}`: 1, `{}`: -1, "!no": -1} {
		s.set("GET /one/nodes/a/storage/fast/content/fast:vm-100-disk-1", size)
		c := apitest.Call(t, s.kit, "", "id", "one", "type", "qemu", "node", "a", "vmid", "100")
		p, blockers, err := mv.planOf(c, request{"one", "a", "100", true}, "v2", mapping{Storages: map[string]string{"fast": "slow"}}, false)
		if p != nil {
			p.hold.Release()
		}
		if (err != nil) != (want < 0) || err == nil && len(blockers) != want {
			t.Errorf("%s: %+v %v", size, blockers, err)
		}
	}
}

func TestRestoreOf(t *testing.T) {
	capture := func(id string, guest any) object {
		return object{"capture": object{"ha": object{"sid": "vm:100"}, "replication": []any{object{"id": id, "guest": guest, "target": "b"}}, "snapshotsDeleted": []any{}}}
	}
	for name, test := range map[string]struct {
		in    any
		valid bool
		mine  bool
	}{
		"its own":              {capture("100-0", 100.0), true, true},
		"of another guest":     {capture("101-0", 101.0), true, false},
		"named after another":  {capture("101-0", 100.0), true, false},
		"with an odd name":     {capture("100-0/x", 100.0), true, false},
		"with a guest as text": {capture("100-0", "100"), false, false},
		"without a capture":    {object{}, false, false},
		"not an object":        {5.0, false, false},
	} {
		r := restoreOf(test.in)
		if (r != nil) != test.valid || r != nil && r.of("qemu", "100") != test.mine {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := restoreOf(capture("100-0", 100.0)); r.of("lxc", "100") {
		t.Error("a machine passes for a container")
	}
}

// Who may move one guest may not bring high availability to another.
func TestRestoreOfAnother(t *testing.T) {
	s := newClusters(t)
	const body = `{"targetConnectionId":"two","targetNode":"b","targetStorage":"slow","targetBridge":"x","restore":{"capture":{"ha":{"sid":"vm:%d"},"replication":[],"snapshotsDeleted":[]}}}`
	for vmid, want := range map[int]string{100: "", 101: "What to restore is not of this guest"} {
		c := apitest.Call(t, s.kit, fmt.Sprintf(body, vmid), "id", "one", "type", "qemu", "node", "a", "vmid", "100")
		_, err := crossingOf(c)
		if (err == nil) != (want == "") || err != nil && err.Error() != want {
			t.Errorf("%d: %v", vmid, err)
		}
	}
}

func TestLimited(t *testing.T) {
	most := 5
	d := datacenter{policies: []policy{{Storage: "gold"}}}
	d.policies[0].IOPSRd = &most
	for _, test := range []struct {
		line, want string
		had        bool
	}{
		{"gold:x,iops=9,size=1G", "gold:x,size=1G,iops_rd=5", false},
		{"slow:x,iops=9,size=1G", "slow:x,size=1G", true},
		{"slow:x,iops=9,size=1G", "slow:x,iops=9,size=1G", false},
		{"none,media=cdrom", "none,media=cdrom", true},
	} {
		if got := limited(test.line, d.limits(), test.had); got != test.want {
			t.Errorf("%s: %s", test.line, got)
		}
	}
}

func TestRoomiest(t *testing.T) {
	nodes := []hostNode{{"b", "online", 10 << 20, 0}, {"a", "online", 12 << 20, 2 << 20}, {"c", "online", 9 << 20, 0}}
	for mb, want := range map[float64]string{1: "a", 10: "a", 11: ""} {
		if got := roomiest(nodes, mb); got != want {
			t.Errorf("%v MiB: %q", mb, got)
		}
	}
}

// The token of the target must not reach a log.
func TestEndpoint(t *testing.T) {
	s := newClusters(t)
	c := system(t.Context(), s.kit)
	conn, err := open(c, "two", "t")
	if err != nil {
		t.Fatal(err)
	}
	e, err := endpointOf(c, conn, "b")
	if err != nil || e.host != "127.0.0.1" || !strings.HasPrefix(e.text, "apitoken=PVEAPIToken=root@pam!t=x,host=127.0.0.1,port=") {
		t.Errorf("%+v %v", e, err)
	}
	print := e.text[strings.LastIndexByte(e.text, '=')+1:]
	for reported, ok := range map[string]bool{print: true, strings.ToLower(print): true, strings.Repeat("00:", 31) + "00": false} {
		s.set("GET /two/nodes/b/certificates/info", `[{"filename":"pve-ssl.pem","fingerprint":"`+reported+`"}]`)
		if _, err := endpointOf(c, conn, "b"); (err == nil) != ok {
			t.Errorf("%s: %v", reported, err)
		}
	}
	if s := fmt.Sprintf("%v %s", conn, slog.AnyValue(conn)); strings.Contains(s, "t=x") {
		t.Error("the connection shows its token")
	}
}

// A machine that the provider copies into a tenant's datacenter must fit there.
func TestTheProviderKeepsToTheLimits(t *testing.T) {
	s := newClusters(t)
	mv := newMover(s.kit)
	s.set("GET /two/nodes", `[{"node":"b"},{"node":"c"}]`, "GET /one/nodes/a/tasks/"+copyTask+"/status", `{"status":"running"}`)
	apitest.Exec(t, s.kit, `INSERT INTO vdc_quotas (id, vdc_id, max_vms) VALUES ('q', 'v2', 1)`, `INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn', 'v2', 'b')`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "updatedAt") VALUES ('m2', 'two', 'c', '127.0.0.1', now())`)
	attempt := func(node, number string) error {
		return mv.across(apitest.Call(t, s.kit, `{"targetConnectionId":"two","targetNode":"`+node+`","targetStorage":"slow","targetBridge":"vmbr0","targetVmid":"`+number+`"}`,
			"id", "one", "type", "qemu", "node", "a", "vmid", "100"))
	}
	refused := func(what, node, number, why string) {
		t.Helper()
		var no *api.Refusal
		if err := attempt(node, number); !errors.As(err, &no) || no.Status != http.StatusConflict || !strings.Contains(fmt.Sprint(no.Body), why) {
			t.Errorf("%s: %v", what, err)
		}
		if n := strings.Count(s.changes(), "remote_migrate"); n != 0 {
			t.Errorf("%s: a copy started", what)
		}
	}

	s.set("GET /two/pools/p2", `{"members":[{"type":"qemu","vmid":700,"node":"b","maxcpu":1}]}`)
	refused("a full datacenter", "b", "500", "VMs: 1/1 used")
	s.set("GET /two/pools/p2", `{"members":[]}`)
	refused("a node outside of it", "c", "500", "NODE_NOT_IN_VDC")
	s.set("POST /one/nodes/a/qemu/100/remote_migrate", "!no")
	if attempt("b", "500") == nil {
		t.Error("a refused copy counts as started")
	}
	s.changes()
	s.set("POST /one/nodes/a/qemu/100/remote_migrate", `"`+copyTask+`"`)
	if err := attempt("b", "500"); err != nil { // the refused one holds nothing
		t.Errorf("a copy that fits: %v", err)
	}
	s.changes()
	refused("another while the first still runs", "b", "501", "VMs: 1/1 used")
}

func TestMapped(t *testing.T) {
	for form, want := range map[string]string{"slow": "slow", "fast:slow": "slow", "x:y,fast:slow": "slow", "x:y": "fast", "x:y,all": "all", "all,fast:slow": "slow"} {
		if got := mapped(form, "fast"); got != want {
			t.Errorf("%q puts it on %q, want %q", form, got, want)
		}
	}
}
