package loadlog

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func TestMeasure(t *testing.T) {
	for name, tc := range map[string]struct {
		row    tenant.Row
		object string // "" when it is left out
	}{
		"node":          {tenant.Row{"type": "node", "node": "pve1", "status": "online"}, "node pve1"},
		"node away":     {tenant.Row{"type": "node", "node": "pve1", "status": "offline"}, ""},
		"guest":         {tenant.Row{"type": "lxc", "vmid": 101.0, "node": "pve1", "status": "running"}, "guest 101"},
		"guest off":     {tenant.Row{"type": "qemu", "vmid": 101.0, "status": "stopped"}, ""},
		"template":      {tenant.Row{"type": "qemu", "vmid": 101.0, "status": "running", "template": 1.0}, ""},
		"storage":       {tenant.Row{"type": "storage", "storage": "local", "node": "pve1", "maxdisk": 5.0}, "storage pve1/local"},
		"shared":        {tenant.Row{"type": "storage", "storage": "ceph", "node": "pve1", "maxdisk": 5.0, "shared": 1.0}, "storage /ceph"},
		"storage away":  {tenant.Row{"type": "storage", "storage": "nfs", "node": "pve1"}, ""},
		"something new": {tenant.Row{"type": "sdn", "id": "sdn/x"}, ""},
	} {
		got, ok := measure(tc.row)
		if ok != (tc.object != "") || ok && got.kind+" "+got.object != tc.object {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
	if got := since(counters{10, 10, 10, 10}, counters{15, 10, 4, 0}, true); got != (counters{5, 0, 4, 0}) {
		t.Errorf("between two readings %+v", got)
	}
	if got := since(counters{}, counters{15, 10, 4, 0}, false); got != (counters{}) {
		t.Errorf("the first reading counts %+v", got)
	}
}

type lab struct {
	sync.Mutex
	away bool
	rows []tenant.Row
	ceph any
}

func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.Lock()
	defer l.Unlock()
	if !l.away && l.ceph != nil && r.URL.Path == "/api2/json/cluster/ceph/status" {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": l.ceph})
		return
	}
	if l.away || r.URL.Path != "/api2/json/cluster/resources" {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": l.rows})
}

func (l *lab) change(f func()) {
	l.Lock()
	defer l.Unlock()
	f()
}

func recorded(t *testing.T) (*api.Kit, *lab, *recorder) {
	t.Helper()
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	l := &lab{rows: []tenant.Row{
		{"type": "node", "node": "pve1", "status": "online", "cpu": 0.5, "maxcpu": 8, "mem": 4, "maxmem": 10},
		{"type": "qemu", "vmid": 100, "node": "pve1", "name": "web", "pool": "apps", "status": "running", "cpu": 0.2, "maxcpu": 4, "mem": 100, "maxmem": 400, "netin": 1000, "netout": 0, "diskread": 0, "diskwrite": 0},
		{"type": "qemu", "vmid": 101, "node": "pve1", "name": "db", "status": "running", "cpu": 0.9, "maxcpu": 2, "mem": 300, "maxmem": 400, "netin": 5, "netout": 5, "diskread": 0, "diskwrite": 0},
		{"type": "storage", "storage": "ceph", "node": "pve1", "shared": 1, "status": "available", "disk": 3, "maxdisk": 9},
	}}
	s := httptest.NewTLSServer(l)
	t.Cleanup(s.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, sealed); err != nil {
		t.Fatal(err)
	}
	return k, l, &recorder{kit: k, last: map[string]counters{}}
}

func ask[T any](t *testing.T, do func(*api.Call) error, c *api.Call) T {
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

func call(t *testing.T, k *api.Kit, query string) *api.Call {
	c := apitest.Call(t, k, "")
	c.R.URL.RawQuery = query
	return c
}

func TestLoad(t *testing.T) {
	k, l, r := recorded(t)
	at := time.Now().UTC().Truncate(time.Hour)
	pass := func(at time.Time) {
		t.Helper()
		if err := r.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	apitest.Exec(t, k, `INSERT INTO load_hours (connection_id, kind, object, at, readings) VALUES ('c', 'guest', '7', now() - interval '500 days', 1)`)
	pass(at)
	l.change(func() {
		l.rows[1]["cpu"], l.rows[1]["mem"], l.rows[1]["netin"] = 0.6, 300, 1500
		l.rows[2]["netin"] = 2 // it started again
	})
	pass(at.Add(5 * time.Minute))
	l.change(func() { l.away = true })
	pass(at.Add(10 * time.Minute)) // a cluster that is away leaves a gap
	l.change(func() { l.away = false })

	web := ask[[]point](t, past, call(t, k, "connection=c&kind=guest&id=100"))
	if len(web) != 1 || math.Abs(web[0].CPU-0.4) > 1e-9 || web[0].CPUPeak != 0.6 || web[0].Memory != 200 || web[0].MemoryPeak != 300 || web[0].In != 500 {
		t.Errorf("the hour of web is %+v", web)
	}
	if node := ask[[]point](t, past, call(t, k, "connection=c&kind=node&id=pve1")); len(node) != 1 || node[0].CPU != 0.5 {
		t.Errorf("the hour of the node is %+v", node)
	}
	if store := ask[[]point](t, past, call(t, k, "connection=c&kind=storage&id=/ceph")); len(store) != 1 || store[0].Used != 3 || store[0].Size != 9 {
		t.Errorf("the hour of the storage is %+v", store)
	}
	for by, first := range map[string]string{"cpu": "db", "memory": "db", "network": "web"} {
		found := ask[[]busy](t, top, call(t, k, "by="+by))
		if len(found) != 2 || found[0].Name != first || found[0].Cluster != "lab" || found[0].Node != "pve1" {
			t.Errorf("the busiest by %s are %+v", by, found)
		}
	}
	var old int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM load_hours WHERE object = '7'`).Scan(&old); err != nil || old != 0 {
		t.Errorf("%d old rows are left, %v", old, err)
	}

	for query, status := range map[string]int{"connection=c&kind=guest&id=999": 404, "connection=x&kind=guest&id=100": 404, "connection=x&kind=storage&id=/ceph": 404, "connection=c&kind=other&id=1": 400, "connection=c&kind=node&id=pve1&hours=0": 400} {
		if got := refused(past(call(t, k, query))); got != status {
			t.Errorf("%s: %d, not %d", query, got, status)
		}
	}
	for _, query := range []string{"by=name", "limit=0", "hours=x"} {
		if got := refused(top(call(t, k, query))); got != 400 {
			t.Errorf("%s: %d", query, got)
		}
	}
}

// refused is the status of a refusal, or 0.
func refused(err error) int {
	var no *api.Refusal
	var hidden *tenant.Refusal
	switch {
	case errors.As(err, &no):
		return no.Status
	case errors.As(err, &hidden):
		return hidden.Status
	case errors.Is(err, proxmox.ErrNotFound):
		return http.StatusNotFound
	}
	return 0
}

func TestLoadIsNarrowed(t *testing.T) {
	k, _, r := recorded(t)
	if err := r.pass(t.Context(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('sees', 'Sees guests', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('vm.view', 'vm.view', 'vm') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('sees', 'vm.view')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('bob', 'bob@example.test', 'user', now(), now()), ('eve', 'eve@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('bob', 'default', true, now()), ('eve', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('bob', 'bob', 'sees', 'vm', 'c:pve1:qemu:100', 'default', now())`)
	as := func(user, query string) *api.Call {
		c := call(t, k, query)
		c.Caller.UserID = user
		return c
	}
	if found := ask[[]busy](t, top, as("bob", "")); len(found) != 1 || found[0].VMID != "100" {
		t.Errorf("someone with one guest sees %+v", found)
	}
	if got := refused(past(as("bob", "connection=c&kind=guest&id=101"))); got != 404 {
		t.Errorf("the guest of another: %d", got)
	}
	if got := ask[[]point](t, past, as("bob", "connection=c&kind=guest&id=100")); len(got) != 1 {
		t.Errorf("the own guest: %+v", got)
	}
	for _, query := range []string{"connection=c&kind=node&id=pve1", "connection=c&kind=storage&id=/ceph"} {
		if err := past(as("bob", query)); err == nil {
			t.Errorf("%s is told to someone with one guest", query)
		}
	}
	if err := top(as("eve", "")); err == nil {
		t.Error("someone without a role sees guests")
	}
}

func TestLoadOfCeph(t *testing.T) {
	k, l, r := recorded(t)
	at := time.Now().UTC().Truncate(time.Hour)
	state := func(health string, numbers map[string]any) {
		l.change(func() { l.ceph = map[string]any{"health": map[string]any{"status": health}, "pgmap": numbers} })
		if err := r.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	apitest.Exec(t, k, `INSERT INTO ceph_hours VALUES ('c', now() - interval '500 days', 1, 1, 1, 1, 1, 1, 1, 1)`)
	if err := r.pass(t.Context(), at); err != nil { // no Ceph yet
		t.Fatal(err)
	}
	state("HEALTH_OK", map[string]any{"bytes_used": 10, "bytes_total": 100, "read_bytes_sec": 1000, "write_bytes_sec": 400, "read_op_per_sec": 20, "write_op_per_sec": 8})
	state("HEALTH_WARN", map[string]any{"bytes_used": 20, "bytes_total": 100}) // idle
	state("HEALTH_ERR", nil)                                                   // it cannot tell
	got := ask[[]cephPoint](t, pastCeph, call(t, k, "connection=c&hours=9000"))
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	got[0].At = web.Time{}
	if want := (cephPoint{Used: 20, Size: 100, Read: 500, Written: 200, ReadOps: 10, WriteOps: 4, Unwell: 0.5}); got[0] != want {
		t.Errorf("%+v, not %+v", got[0], want)
	}
	var rows int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM ceph_hours`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("%d rows, %v", rows, err)
	}
	apitest.Exec(t, k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('bob', 'bob@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('bob', 'default', true, now())`)
	c := call(t, k, "connection=c")
	c.Caller.UserID = "bob"
	if no := (*api.Refusal)(nil); !errors.As(pastCeph(c), &no) || no.Status != http.StatusForbidden {
		t.Errorf("someone without a role: %+v", no)
	}
}
