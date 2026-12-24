package inventory

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func TestKept(t *testing.T) {
	var reads atomic.Int32
	gate := make(chan struct{})
	read := func(context.Context) (int, error) {
		n := int(reads.Add(1))
		<-gate
		return n, nil
	}
	k := &kept[int]{fresh: time.Hour, used: 2 * time.Hour}
	if _, _, ok := k.get(t.Context(), atOnce, read); ok {
		t.Error("a caller who does not wait got something")
	}
	// Everyone waits for that same read, and it goes on when one leaves.
	left, leave := context.WithCancel(t.Context())
	leave()
	if _, _, ok := k.get(left, normal, read); ok {
		t.Error("a caller who left got something")
	}
	var all sync.WaitGroup
	for range 5 {
		all.Go(func() {
			if v, cached, ok := k.get(t.Context(), normal, read); v != 1 || cached || !ok {
				t.Errorf("got %d, %t, %t", v, cached, ok)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	all.Wait()
	if v, cached, _ := k.get(t.Context(), normal, read); v != 1 || !cached {
		t.Errorf("got %d, %t from the copy", v, cached)
	}
	if v, cached, _ := k.get(t.Context(), anew, read); v != 2 || cached {
		t.Errorf("got %d, %t when asked to read anew", v, cached)
	}
	k.drop()
	if v, _, _ := k.get(t.Context(), normal, read); v != 3 {
		t.Errorf("got %d after a change", v)
	}
	k.mu.Lock()
	k.at = time.Now().Add(-90 * time.Minute)
	k.mu.Unlock()
	if v, cached, _ := k.get(t.Context(), normal, read); v != 3 || !cached {
		t.Errorf("got %d, %t from an old copy", v, cached)
	}
	for k.ready() && reads.Load() < 4 {
		time.Sleep(time.Millisecond)
	}
	k.mu.Lock()
	k.at = time.Now().Add(-3 * time.Hour)
	k.mu.Unlock()
	if k.ready() {
		t.Error("a copy that is too old is ready")
	}
}

func TestKeptDropsWhatIsOutdated(t *testing.T) {
	k := &kept[string]{fresh: time.Hour, used: time.Hour}
	gates := map[string]chan struct{}{"first": make(chan struct{}), "second": make(chan struct{})}
	read := func(name string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { <-gates[name]; return name, nil }
	}
	k.mu.Lock()
	first := k.start(t.Context(), read("first"))
	second := k.start(t.Context(), read("second"))
	k.mu.Unlock()
	close(gates["second"])
	<-second.done
	close(gates["first"])
	<-first.done
	if v, _, _ := k.get(t.Context(), normal, nil); v != "second" {
		t.Errorf("the read that began first won: %q", v)
	}
	gates["third"] = make(chan struct{})
	k.mu.Lock()
	third := k.start(t.Context(), read("third"))
	k.mu.Unlock()
	k.drop() // a change after the read began
	close(gates["third"])
	<-third.done
	if k.ready() {
		t.Error("what was read before a change is kept")
	}
	if _, _, ok := k.get(t.Context(), normal, func(context.Context) (string, error) { return "", errors.New("no") }); !ok || k.ready() {
		t.Error("a failure is kept")
	}
}

func resource(kind string, id float64, node string, more ...any) Row {
	r := Row{"type": kind, "vmid": id, "node": node, "status": "running", "name": "g"}
	for i := 0; i < len(more); i += 2 {
		r[more[i].(string)] = more[i+1]
	}
	return r
}

func TestCompare(t *testing.T) {
	node := func(cpu float64) Row { return Row{"type": "node", "node": "a", "status": "online", "cpu": cpu} }
	before := []Row{resource("qemu", 1, "a", "lock", "backup"), resource("qemu", 2, "a", "pool", "p", "tags", "x"), resource("lxc", 3, "a"), resource("qemu", 4, "a"), node(1), {"type": "storage", "storage": "s"}}
	now := []Row{resource("qemu", 1, "a"), resource("qemu", 2, "b"), resource("qemu", 4, "a", "uptime", 5.0), resource("qemu", 5, "a", "status", ""), node(2), {"type": "node", "node": "b"}}
	var got []string
	for _, e := range compare("c", snapshot(before), snapshot(now), now) {
		text, _ := json.Marshal(e)
		got = append(got, string(text))
	}
	want := []string{
		`{"connId":"c","event":"vm:update","lock":null,"name":"g","node":"a","status":"running","type":"qemu","vmid":1}`,
		`{"connId":"c","event":"vm:removed","node":"a","pool":"p","tags":"x","type":"qemu","vmid":2}`,
		`{"connId":"c","event":"vm:added","name":"g","node":"b","status":"running","type":"qemu","vmid":2}`,
		`{"connId":"c","event":"vm:added","name":"g","node":"a","status":"unknown","type":"qemu","vmid":5}`,
		`{"connId":"c","cpu":2,"event":"node:update","node":"a","status":"online"}`,
		`{"connId":"c","event":"vm:removed","node":"a","type":"lxc","vmid":3}`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// tenants lists the guests of a copy as "node/vmid".
func tenants(c *Cluster) []string {
	var out []string
	for _, n := range c.nodes {
		for _, g := range n["guests"].([]Row) {
			out = append(out, n["node"].(string)+"/"+vmid(g))
		}
	}
	return out
}

// copied is an inventory with a copy of cluster "c" that has these guests.
func copied(t *testing.T, all ...Row) (*Inventory, *kept[*Cluster]) {
	inv := Of(apitest.New(t))
	c := &Cluster{nodes: []Row{{"node": "a", "status": "online"}, {"node": "b", "status": "online"}}}
	placed := map[string][]Row{}
	for _, r := range all {
		placed[r["node"].(string)] = append(placed[r["node"].(string)], guest(r))
	}
	c.place(placed)
	copies := &kept[*Cluster]{fresh: time.Hour, used: time.Hour, value: c, at: time.Now()}
	inv.clusters["c"] = copies
	return inv, copies
}

func TestReconcile(t *testing.T) {
	inv, copies := copied(t, resource("qemu", 1, "a", "cpu", 0.5, "lock", "backup"), resource("qemu", 2, "a"), resource("qemu", 3, "b"))
	old := copies.value
	inv.reconcile("c", []Row{resource("qemu", 1, "a", "cpu", 0.9), resource("qemu", 2, "b", "status", "stopped"), resource("lxc", 9, "z"), {"type": "node", "node": "a"}})
	if got, want := tenants(copies.value), []string{"a/1", "b/2", "z/9"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if !slices.Equal(tenants(old), []string{"a/1", "a/2", "b/3"}) {
		t.Error("the copy someone may be reading was changed")
	}
	first := copies.value.node("a")["guests"].([]Row)[0]
	if _, locked := first["lock"]; locked || first["cpu"] != 0.5 {
		t.Errorf("got %v", first)
	}
	if copies.value.node("b")["guests"].([]Row)[0]["status"] != "stopped" || copies.value.node("z")["status"] != "unknown" {
		t.Error("a guest was not corrected")
	}
}

func TestDeletedGuestStaysAway(t *testing.T) {
	inv, copies := copied(t, resource("qemu", 1, "a"), resource("lxc", 2, "a"))
	inv.changed("DELETE", "/api/v1/connections/c/guests/qemu/a/1")
	if got := tenants(copies.value); !slices.Equal(got, []string{"a/2"}) {
		t.Errorf("got %v", got)
	}
	// Proxmox lists the guest until it is gone.
	still := []Row{resource("qemu", 1, "a"), resource("lxc", 2, "a")}
	inv.reconcile("c", still)
	if got := tenants(copies.value); !slices.Equal(got, []string{"a/2"}) {
		t.Errorf("got %v while it is being deleted", got)
	}
	inv.reconcile("c", still[1:])
	inv.reconcile("c", still) // a new one with its number
	if got := tenants(copies.value); !slices.Equal(got, []string{"a/1", "a/2"}) {
		t.Errorf("got %v after the number was used again", got)
	}
}

func TestChanged(t *testing.T) {
	inv, copies := copied(t, resource("qemu", 1, "a"))
	for _, path := range []string{"/api/v1/connections/other", "/api/v1/favorites", "/api/v1/connections/c/backup-jobs"} {
		inv.changed("PUT", path)
	}
	if !copies.ready() || inv.isDirty("c") {
		t.Error("a change of something else counts")
	}
	inv.changed("POST", "/api/v1/connections/c/guests/qemu/a/1/status/start")
	if !copies.ready() || !inv.isDirty("c") || inv.isDirty("c") {
		t.Error("a change of a guest asks for one look")
	}
	inv.changed("PATCH", "/api/v1/connections/c")
	if copies.ready() {
		t.Error("the copy of a changed connection is used")
	}
	for path, kept := range map[string]bool{"/api/v1/connections/c/nodes/a/maintenance": false, "/api/v1/connections/c/nodes/a/dns": true} {
		inv, copies := copied(t, resource("qemu", 1, "a"))
		if inv.changed("DELETE", path); copies.ready() != kept {
			t.Errorf("%s: the copy is used: %t", path, !kept)
		}
	}
}

func TestOverview(t *testing.T) {
	var reads atomic.Int32
	k := connected(t, "pve", func(w http.ResponseWriter, r *http.Request) {
		data := []any{}
		switch strings.TrimPrefix(r.URL.Path, "/api2/json") {
		case "/nodes":
			data = append(data, Row{"node": "a", "status": "online"})
		case "/cluster/resources":
			reads.Add(1)
			data = append(data, Row{"type": "node", "node": "a", "status": "online"}, resource("qemu", 1, "a"))
		}
		_ = json.NewEncoder(w).Encode(Row{"data": data})
	})
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	look := func(now bool) (int, bool) {
		before := reads.Load()
		rows, restricted, err := Of(k).Overview(apitest.Call(t, k, ""), now)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0]["id"] != "c1" {
			t.Errorf("got %v", rows)
		}
		return int(reads.Load() - before), restricted
	}
	if n, restricted := look(false); n == 0 || restricted {
		t.Errorf("the first look asked %d times, restricted: %t", n, restricted)
	}
	if n, _ := look(false); n != 0 {
		t.Errorf("a second look asked %d times", n)
	}
	if n, _ := look(true); n == 0 {
		t.Error("took what was kept for what is there now")
	}
}

// watchAs opens the events as root over HTTP and returns the lines that come.
func watchAs(t *testing.T, inv *Inventory) *bufio.Scanner {
	t.Helper()
	apitest.Exec(t, inv.Kit, `INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'root', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`)
	cookie, err := inv.Sessions.Seal("", map[string]any{"id": "root", "sid": "s1", "email": "root@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := &api.Call{Kit: inv.Kit, W: w, R: r, Caller: principal.Principal{Kind: principal.Session, UserID: "root", Tenant: "default", Connections: principal.Connections{All: true}}}
		if err := inv.events(c); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(&http.Cookie{Name: inv.Sessions.CookieName(), Value: cookie})
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	lines := bufio.NewScanner(res.Body)
	if !lines.Scan() || lines.Text() != "event: connected" {
		t.Fatalf("got %q first", lines.Text())
	}
	return lines
}

func TestEventsEndWithTheSession(t *testing.T) {
	inv := Of(apitest.New(t))
	lines := watchAs(t, inv)
	inv.poller.tell([]Row{{"event": "vm:added", "connId": "c", "node": "a", "vmid": 1}})
	for lines.Text() != "event: batch" {
		if !lines.Scan() {
			t.Fatal("the stream ended early")
		}
	}
	apitest.Exec(t, inv.Kit, `UPDATE sessions SET revoked_at = now()`)
	inv.poller.tell([]Row{{"event": "vm:added", "connId": "c", "node": "a", "vmid": 2}})
	for lines.Scan() {
		if strings.Contains(lines.Text(), `"vmid":2`) {
			t.Error("an event after the session ended")
		}
	}
	if inv.poller.watched() {
		t.Error("the poller still works for a stream that ended")
	}
}

func TestEventsEndWithTheServer(t *testing.T) {
	inv := Of(apitest.New(t))
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); inv.watch(ctx) }()
	lines := watchAs(t, inv)
	stop()
	<-done
	for lines.Scan() {
	}
}

func TestSlowWatcherIsDropped(t *testing.T) {
	p := newPoller()
	slow, fast := p.join(), p.join()
	for range waiting + 1 {
		p.tell([]Row{{}})
		<-fast.looks
	}
	select {
	case <-slow.slow:
	default:
		t.Error("someone who does not read is still served")
	}
	p.tell([]Row{{}}) // must not close it twice
	if len(fast.looks) != 1 {
		t.Error("someone who reads was dropped")
	}
	p.leave(slow)
	p.leave(fast)
	if p.watched() {
		t.Error("nobody watches")
	}
}

func TestNodesJoinDatacenters(t *testing.T) {
	inv := Of(apitest.New(t))
	apitest.Exec(t, inv.Kit,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'c', 'pve', 'https://192.0.2.1', '', now()), ('d', 'd', 'pve', 'https://192.0.2.2', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, updated_at) VALUES ('v', 'default', 'c', 'v', 'v', 'p', now()), ('w', 'default', 'd', 'w', 'w', 'p2', now())`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n', 'v', 'a'), ('o', 'v', 'old')`)
	for range 2 {
		inv.joinDatacenters(t.Context(), "c", []Row{{"node": "a"}, {"node": "b"}})
	}
	inv.joinDatacenters(t.Context(), "c", nil)
	var got []string
	if err := inv.DB.QueryRow(t.Context(), `SELECT array_agg(vdc_id || ':' || node_name ORDER BY node_name) FROM vdc_nodes`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := []string{"v:a", "v:b", "v:old"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestReadsOnlyWhatIsAsked(t *testing.T) {
	inv := Of(apitest.New(t))
	var mu sync.Mutex
	asked := map[string]int{}
	pve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[strings.TrimPrefix(r.URL.String(), "/api2/json")]++
		mu.Unlock()
		if r.URL.Path == "/api2/json/nodes" {
			_, _ = w.Write([]byte(`{"data":[{"node":"a","status":"online"},{"node":"b","status":"offline"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer pve.Close()
	conn := proxmox.Connection{ID: "c", BaseURL: pve.URL, Token: "root@pam!t=s"}
	c := inv.readCluster(t.Context(), conn, Want{})
	want := map[string]int{"/nodes": 1, "/cluster/resources?type=vm": 1, "/cluster/resources?type=node": 1, "/cluster/resources?type=storage": 1, "/cluster/ha/resources": 1, "/pools": 1, "/nodes/a/network": 1, "/nodes/a/status": 1, "/nodes/b/network": 1}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(asked, want) {
		t.Errorf("asked %v", asked)
	}
	if row := c.row(Source{ID: "c"}); row["status"] != "degraded" || row["isCluster"] != true {
		t.Errorf("got %v", row)
	}
}

func TestExposition(t *testing.T) {
	var out strings.Builder
	e := exposition{&out, func(scope string) bool { return scope == "hidden" }}
	nan := 0.0
	e.family("", "a_bytes_total", "One\\ \"two\"\nthree", []sample{{[]label{{"name", "a\\b\"c\nd"}, {"empty", ""}}, 1.5}, {nil, nan / nan}, {nil, 1e10}})
	e.family("hidden", "b", "", []sample{{nil, 1}})
	e.family("", "c", "", nil)
	e.family("", "c_total_bytes", "x", []sample{{nil, 0}})
	want := `# HELP proxcenter_a_bytes_total One\\ "two"\nthree
# TYPE proxcenter_a_bytes_total counter
proxcenter_a_bytes_total{name="a\\b\"c\nd"} 1.5
proxcenter_a_bytes_total 10000000000
# HELP proxcenter_c_total_bytes x
# TYPE proxcenter_c_total_bytes gauge
proxcenter_c_total_bytes 0
`
	if out.String() != want {
		t.Errorf("got\n%s", out.String())
	}
}

func TestCoverage(t *testing.T) {
	g := Row{"type": "qemu", "vmid": 1.0}
	free := owned{backup{group: "vm/1", at: 5}, nil}
	ours, theirs := owned{backup{group: "vm/1", at: 3}, []string{"c"}}, owned{backup{group: "vm/1", at: 9}, []string{"d"}}
	for _, tt := range []struct {
		name     string
		backups  []owned
		clusters int
		tenant   bool
		want     float64
	}{
		{"none", nil, 1, false, 0},
		{"no owner, one cluster", []owned{theirs, free, ours}, 1, false, 5},
		{"no owner, two clusters", []owned{theirs, free, ours}, 2, false, 3},
		{"of either cluster", []owned{free}, 2, false, 0},
		{"of the provider", []owned{free, ours}, 1, true, 3},
	} {
		used := map[string]bool{"c": true}
		if tt.clusters > 1 {
			used["d"] = true
		}
		got, ok := coverage{map[string][]owned{"vm/1": tt.backups}, map[string]map[string]bool{"vm/1": used}, tt.tenant}.newest("c", g)
		if got.at != tt.want || ok != (tt.want > 0) {
			t.Errorf("%s: got %v, %t", tt.name, got.at, ok)
		}
	}
}

// connected has one connection, c1, to a server that answers with f.
func connected(t *testing.T, kind string, f http.HandlerFunc) *api.Kit {
	t.Helper()
	k, s := apitest.New(t), httptest.NewTLSServer(f)
	t.Cleanup(s.Close)
	token, err := k.Keys.Encrypt("root@pam!x=1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c1', 'lab', $1, $2, true, $3, now()) RETURNING id, type)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`, kind, s.URL, token); err != nil {
		t.Fatal(err)
	}
	return k
}

// A caller who leaves while a connection is read must not bring the server
// down: the read is in a goroutine of its own, where a panic ends everything.
func TestLeavingDuringARead(t *testing.T) {
	for _, kind := range []string{"pve", "pbs"} {
		gate := make(chan struct{})
		k := connected(t, kind, func(w http.ResponseWriter, _ *http.Request) {
			<-gate
			_, _ = w.Write([]byte(`{"data": []}`))
		})
		inv, c := Of(k), apitest.Call(t, k, "")
		ctx, leave := context.WithCancel(t.Context())
		c.R = c.R.WithContext(ctx)
		time.AfterFunc(300*time.Millisecond, leave)
		if err := inv.tree(c); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v", kind, err)
		}
		close(gate)
	}
}

// A change stays known until the guests were read again.
func TestChangeIsKeptWhenAReadFails(t *testing.T) {
	var broken atomic.Bool
	var vm atomic.Value
	vm.Store("old")
	k := connected(t, "pve", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api2/json/nodes":
			_, _ = w.Write([]byte(`{"data": [{"node": "pve1", "status": "online"}]}`))
		case r.URL.Query().Get("type") == "vm" && broken.Load():
			w.WriteHeader(500)
		case r.URL.Query().Get("type") == "vm":
			_, _ = w.Write([]byte(`{"data": [{"type": "qemu", "vmid": 100, "node": "pve1", "name": "` + vm.Load().(string) + `"}]}`))
		default:
			_, _ = w.Write([]byte(`{"data": []}`))
		}
	})
	inv := Of(k)
	name := func() any {
		c, _, ok := inv.Cluster(t.Context(), Source{ID: "c1"}, normal, Want{})
		if !ok || len(c.nodes) != 1 || len(c.nodes[0]["guests"].([]Row)) != 1 {
			t.Fatalf("got %+v", c)
		}
		return c.nodes[0]["guests"].([]Row)[0]["name"]
	}
	if got := name(); got != "old" {
		t.Fatalf("got %v", got)
	}
	vm.Store("new")
	inv.mu.Lock()
	inv.dirty["c1"] = true
	inv.mu.Unlock()
	broken.Store(true)
	if got := name(); got != "old" {
		t.Errorf("got %v while the list fails", got)
	}
	broken.Store(false)
	if got := name(); got != "new" {
		t.Errorf("got %v once the list works again", got)
	}
}

// Two clusters have a guest 100, and nobody knows of which one the backup is.
// Someone who sees only one of them must not be told that it is theirs.
func TestBackupOfAnUnseenGuest(t *testing.T) {
	k := apitest.New(t)
	token, err := k.Keys.Encrypt("root@pam!x=1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt")
			SELECT id, id, type, 'https://192.0.2.1', $1, now() FROM (VALUES ('c1', 'pve'), ('c2', 'pve'), ('b1', 'pbs')) v(id, type) RETURNING id, type)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`, token); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO rbac_permissions (id, name, category, created_at) VALUES ('p1', 'node.view', 'node', now()), ('p2', 'vm.view', 'vm', now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'r', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions WHERE name IN ('node.view', 'vm.view')`,
		`DELETE FROM rbac_user_roles`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g', 'root', 'r', 'connection', 'c1', 'default', now())`)
	inv := Of(k)
	for _, id := range []string{"c1", "c2", "b1"} {
		leads := "https://192.0.2.1\nroot@pam!x=1"
		if id == "b1" {
			inv.backups[id] = &kept[[]backup]{leads: leads, fresh: time.Hour, used: time.Hour, at: time.Now(), value: []backup{{group: "vm/100", at: 5}, {group: "vm/101", at: 5}}}
			continue
		}
		c := &Cluster{nodes: []Row{{"node": "pve1", "status": "online", "guests": []Row{guest(resource("qemu", 100, "pve1"))}}}, ceph: known(""), configs: known[[]Row](nil)}
		if id == "c1" {
			c = c.with(func(g Row) Row { return g }, []Row{guest(resource("qemu", 101, "pve1"))})
		}
		inv.clusters[id] = &kept[*Cluster]{leads: leads, fresh: time.Hour, used: time.Hour, at: time.Now(), value: c}
	}
	c := apitest.Call(t, k, "")
	if err := inv.metrics(c); err != nil {
		t.Fatal(err)
	}
	got := c.W.(*httptest.ResponseRecorder).Body.String()
	for _, want := range []string{`backup_protected{connection="c1",node="pve1",vmid="100",name="g",type="qemu"} 0`, `backup_protected{connection="c1",node="pve1",vmid="101",name="g",type="qemu"} 1`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is missing", want)
		}
	}
	if strings.Contains(got, `"c2"`) {
		t.Error("the other cluster is shown")
	}
	if t.Failed() {
		t.Log(got)
	}
}
