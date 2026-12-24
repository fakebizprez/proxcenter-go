package pbs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestJobSettings(t *testing.T) {
	read := func(text string) loose.Object {
		var o loose.Object
		if err := json.Unmarshal([]byte(text), &o); err != nil {
			t.Fatal(err)
		}
		return o
	}
	for _, test := range []struct{ kind, body, want string }{
		{"prune", `{"id":"p","store":"s","schedule":"daily","keepLast":"3","keepDaily":0,"keepWeekly":"","keepYearly":null,"disable":0}`, `{"disable":false,"id":"p","keep-last":3,"schedule":"daily","store":"s"}`},
		{"verify", `{"id":"v","store":"s","outdatedAfter":0,"maxDepth":null,"ignoreVerified":"x","disable":true}`, `{"id":"v","ignore-verified":true,"max-depth":0,"store":"s"}`},
		{"sync", `{"id":"y","store":"s","remote":"r","remoteStore":"t","maxDepth":"many","ns":""}`, `{"id":"y","max-depth":null,"remote":"r","remote-store":"t","store":"s"}`},
	} {
		got, err := jobKinds[test.kind].settings(read(test.body))
		text, _ := json.Marshal(got)
		if err != nil || string(text) != test.want {
			t.Errorf("a new %s job is %s, %v, want %s", test.kind, text, err, test.want)
		}
	}
	for _, test := range []struct{ kind, body, want string }{
		{"prune", `{"store":"","schedule":"","keepLast":0,"keepDaily":7,"ns":"","comment":null}`, `{"delete":["ns","comment","keep-last"],"keep-daily":7}`},
		{"verify", `{"store":"s","schedule":"","outdatedAfter":0,"disable":false}`, `{"delete":["schedule"],"disable":false,"outdated-after":0,"store":"s"}`},
		{"tape", `{}`, `{}`},
	} {
		if text, _ := json.Marshal(jobKinds[test.kind].changed(read(test.body))); string(text) != test.want {
			t.Errorf("a changed %s job is %s, want %s", test.kind, text, test.want)
		}
	}
	for kind, j := range jobKinds {
		for _, need := range j.needs {
			if _, err := j.settings(loose.Object{}); err == nil {
				t.Errorf("a %s job without %s passes", kind, need[0])
			}
		}
	}
}

func TestReadSpan(t *testing.T) {
	const now = 1_800_000_000
	for _, test := range []struct {
		archive, from, to, want string
		window                  *span
	}{
		{"week", "", "", "week", nil},
		{"decade", "", "", "hour", nil},
		{"week", "5", "4", "week", nil},
		{"", fmt.Sprint(now - 600), fmt.Sprint(now), "hour", &span{now - 600, now}},
		{"", fmt.Sprint(now - 3600), fmt.Sprint(now), "day", &span{now - 3600, now}},
		{"", "1", "1e99", "year", &span{now - 31104000, now}},
		{"", fmt.Sprint(now + 50), fmt.Sprint(now + 90), "hour", &span{now - 1, now}},
	} {
		if got, window := readSpan(test.archive, test.from, test.to, now); got != test.want || !reflect.DeepEqual(window, test.window) {
			t.Errorf("%q from %q to %q is %s %v, want %s %v", test.archive, test.from, test.to, got, window, test.want, test.window)
		}
	}
}

func TestCut(t *testing.T) {
	list := []int{0, 1, 2, 3, 4}
	for _, test := range []struct {
		start, end float64
		want       []int
	}{{0, 2, []int{0, 1}}, {4, 9, []int{4}}, {9, 12, nil}, {-2, 0, nil}, {-2, 5, []int{3, 4}}, {math.NaN(), 2, []int{0, 1}}, {0, math.NaN(), nil}} {
		if got := cut(list, test.start, test.end); !reflect.DeepEqual(got, test.want) {
			t.Errorf("from %v to %v is %v, want %v", test.start, test.end, got, test.want)
		}
	}
}

func TestLocalTime(t *testing.T) {
	at := time.Date(2026, 3, 4, 15, 6, 7, 0, time.UTC)
	for locale, want := range map[string]string{
		"": "3/4/2026, 3:06:07 PM", "fr": "04/03/2026 15:06:07", "de": "4.3.2026, 15:06:07", "es": "4/3/2026, 15:06:07", "zh-CN": "2026/3/4 15:06:07", "zh-TW": "2026/3/4\u2009下午3:06:07", "ko": "2026. 3. 4. 오후 3:06:07",
	} {
		if got := localTime(at, locale); got != want {
			t.Errorf("%q: %q, want %q", locale, got, want)
		}
	}
	if got := localTime(at.Add(-6*time.Hour), "es"); got != "4/3/2026, 9:06:07" {
		t.Errorf("a morning in Spanish is %q", got)
	}
}

func TestIdentity(t *testing.T) {
	print := strings.Repeat("ab:", 31) + "ab"
	mine := identityOf("https://[fd00::1]:8007", print)
	for _, test := range []struct {
		storage row
		want    bool
	}{
		{row{"server": " [FD00::1] "}, true}, {row{"server": "fd00::2"}, false}, {row{"server": 5.0}, false}, {row{}, false},
		{row{"server": "other", "fingerprint": strings.ToUpper(print)}, true}, {row{"server": "other", "fingerprint": "ab"}, false},
	} {
		if got := mine.reachedBy(test.storage); got != test.want {
			t.Errorf("%v: %v", test.storage, got)
		}
	}
	if identityOf("https://a", "").reachedBy(row{"server": "b", "fingerprint": ""}) {
		t.Error("two servers without a known certificate count as one")
	}
}

func TestPick(t *testing.T) {
	at := func(n float64, from ...string) candidate {
		c := candidate{backup: backup{at: n}}
		if from != nil {
			c.from = tenant.NewSet(from...)
		}
		return c
	}
	from := map[string]candidate{"": at(9), "a": at(5, "a"), "b": at(7, "b")}
	for _, test := range []struct {
		cluster string
		shared  bool
		want    float64
		doubt   bool
	}{{"a", false, 9, false}, {"a", true, 5, false}, {"b", true, 7, false}, {"c", true, 0, true}, {"c", false, 9, false}} {
		hit, doubt := pick(from, test.cluster, test.shared)
		got := 0.0
		if hit != nil {
			got = hit.at
		}
		if got != test.want || doubt != test.doubt {
			t.Errorf("%s shared %v: %v %v", test.cluster, test.shared, got, doubt)
		}
	}
}

// standIn is a Backup Server with one datastore, "main", and a namespace for
// each of two tenants.
type standIn struct {
	http.Handler
	asked atomic.Int32
	hold  chan struct{} // when set, the list of datastores waits for it
	fail  atomic.Bool
	// broken is a namespace that cannot be read.
	broken string
}

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ns := r.URL.Query().Get("ns")
	answer := any(list{})
	switch {
	case strings.HasSuffix(r.URL.Path, "/download-decoded"):
		w.Header().Set("Content-Length", "10")
		_, _ = w.Write([]byte("half"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	case s.fail.Load(), s.broken != "" && ns == s.broken:
		http.Error(w, "no", http.StatusInternalServerError)
		return
	case strings.HasSuffix(r.URL.Path, "/admin/datastore"):
		s.asked.Add(1)
		if s.hold != nil {
			<-s.hold
		}
		answer = list{row{"store": "main"}}
	case strings.HasSuffix(r.URL.Path, "/namespace"):
		answer = list{row{"ns": "tenant-a"}, row{"ns": "tenant-b"}}
	case strings.HasSuffix(r.URL.Path, "/snapshots"):
		answer = list{row{"backup-type": "vm", "backup-id": "100", "backup-time": 1765756800, "size": 5, "comment": "of " + ns}}
	}
	_ = json.NewEncoder(w).Encode(row{"data": answer})
}

type list = []any

func connect(t *testing.T, s *standIn) (*api.Kit, server) {
	web := httptest.NewTLSServer(s)
	t.Cleanup(web.Close)
	k := apitest.New(t)
	return k, server{Kit: k, ctx: t.Context(), conn: proxmox.Connection{ID: "p", BaseURL: web.URL, Token: "t", InsecureTLS: true}}
}

func TestCacheReadsOnceAndForgets(t *testing.T) {
	stand := &standIn{hold: make(chan struct{})}
	_, s := connect(t, stand)
	c := newCache()
	type result struct {
		n    int
		kept bool
		err  error
	}
	ask := func(s server) result { found, kept, err := c.of(s); return result{len(found.backups), kept, err} }

	// The first caller leaves. The read goes on for the second.
	leaving := s
	var leave context.CancelFunc
	leaving.ctx, leave = context.WithCancel(t.Context())
	left, waited := make(chan result), make(chan result)
	go func() { left <- ask(leaving) }()
	for stand.asked.Load() == 0 {
		select {
		case r := <-left:
			t.Fatalf("the server was not asked: %v", r.err)
		case <-time.After(time.Millisecond):
		}
	}
	go func() { waited <- ask(s) }()
	leave()
	if r := <-left; !errors.Is(r.err, context.Canceled) {
		t.Errorf("a caller who left got %+v", r)
	}
	close(stand.hold)
	if r := <-waited; r != (result{3, false, nil}) {
		t.Errorf("the second caller got %+v", r)
	}
	if r := ask(s); r != (result{3, true, nil}) || stand.asked.Load() != 1 {
		t.Errorf("a third caller got %+v after %d reads", r, stand.asked.Load())
	}
	c.forget(s)
	if r := ask(s); r != (result{3, false, nil}) || stand.asked.Load() != 2 {
		t.Errorf("after a deletion a caller got %+v after %d reads", r, stand.asked.Load())
	}

	// An old copy serves while a new one cannot be read, and a very old one does
	// not.
	stand.fail.Store(true)
	age := func(by time.Duration) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.entries[s.key()].contents.read = time.Now().Add(-by)
	}
	age(10 * time.Minute)
	if r := ask(s); r != (result{3, true, nil}) {
		t.Errorf("an old copy gave %+v", r)
	}
	age(time.Hour)
	if r := ask(s); r.err == nil {
		t.Errorf("a very old copy gave %+v", r)
	}
	other := s
	other.conn.BaseURL += "/other"
	if r := ask(other); r.err == nil {
		t.Errorf("a server that moved gave the copy of the old one: %+v", r)
	}
}

// The same for a read that somebody asked for with noCache.
func TestForgetWhileReadingAnew(t *testing.T) {
	stand := &standIn{hold: make(chan struct{})}
	_, s := connect(t, stand)
	c := newCache()
	done := make(chan error)
	go func() { _, err := c.read(s); done <- err }()
	for stand.asked.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	c.forget(s)
	close(stand.hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(c.entries) != 0 {
		t.Error("the list from before the deletion was kept")
	}
}

// Everyone sees only the guests where they may see backups, and a tenant only
// the backups of its own namespace.
func TestFreshnessShows(t *testing.T) {
	k, s := connect(t, &standIn{})
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(row{"data": list{row{"type": "qemu", "vmid": 100, "node": "n", "pool": "pool"}, row{"type": "qemu", "vmid": 101, "node": "n"}}})
	}))
	t.Cleanup(cluster.Close)
	tenantStage(t, k, s.conn.BaseURL, cluster.URL)
	apitest.Exec(t, k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('u', 'u@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u', 'default', true, now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('backup.view', 'backup.view', 'backup') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('viewer', 'Viewer', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'viewer', id FROM rbac_permissions WHERE name = 'backup.view'`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('u', 'u', 'viewer', 'vm', 'c:n:qemu:101', 'default', now())`)
	a := &area{kept: newCache()}
	for _, test := range []struct{ user, tenant, want string }{{"root", "default", "100 101"}, {"u", "default", "101"}, {"root", "a", "100 in tenant-a"}} {
		c := apitest.Call(t, k, "")
		c.Caller.UserID, c.Caller.Tenant = test.user, test.tenant
		if err := a.freshness(c); err != nil {
			t.Fatal(test, err)
		}
		var answer struct {
			Data struct{ Guests []machineRow }
		}
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, g := range answer.Data.Guests {
			text := g.VMID
			if test.tenant != "default" && g.Namespace != nil {
				text += " in " + *g.Namespace
			}
			got = append(got, text)
		}
		if strings.Join(got, " ") != test.want {
			t.Errorf("%s of %s sees %q, want %q", test.user, test.tenant, got, test.want)
		}
	}
}

// tenantStage has the Backup Server p and the cluster c, where the tenant a has
// the namespace tenant-a and the pool "pool".
func tenantStage(t *testing.T, k *api.Kit, server, cluster string) {
	t.Helper()
	token, err := k.Keys.Encrypt("root@pam!t:secret")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, fmt.Sprintf(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('p', 'p', 'pbs', '%s', true, '%s', now()), ('c', 'c', 'pve', '%s', true, '%s', now()) RETURNING id, type)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c WHERE type = 'pve'`, server, token, cluster, token),
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('a', 'a', 'A', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 'a', 'c', 'V', 'v', 'pool')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn', 'v', 'n')`,
		`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('n', 'v', 'p', 'main', 'tenant-a')`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('a', 'root', 'role_super_admin', 'global', 'a', now())`)
}

// Why a datastore cannot be read can name the namespace of another tenant.
func TestTenantWarnings(t *testing.T) {
	stand := &standIn{broken: "tenant-b"}
	k, s := connect(t, stand)
	tenantStage(t, k, s.conn.BaseURL, "https://127.0.0.1:1")
	a := &area{kept: newCache()}
	for tenant, told := range map[string]bool{"a": false, "default": true} {
		for name, do := range map[string]func(*api.Call) error{"list": a.list, "freshness": a.freshness} {
			c := apitest.Call(t, k, "", "id", "p")
			c.Caller.Tenant = tenant
			if err := do(c); err != nil {
				t.Fatal(tenant, name, err)
			}
			body := c.W.(*httptest.ResponseRecorder).Body.String()
			if !strings.Contains(body, "Failed to fetch datastore 'main'") || strings.Contains(body, "tenant-b") != told {
				t.Errorf("%s of %s: %s", name, tenant, body)
			}
		}
	}
}

// A read that began before a deletion must not bring the backup back.
func TestForgetWhileReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCache()
		s := server{conn: proxmox.Connection{ID: "p"}, ctx: t.Context()}
		old := &entry{reading: make(chan struct{})}
		c.entries[s.key()] = old
		got := make(chan int)
		go func() { found, _, _ := c.of(s); got <- len(found.backups) }()
		synctest.Wait()
		c.forget(s)
		c.mu.Lock()
		old.contents = contents{backups: make([]backup, 1), read: time.Now()}
		close(old.reading)
		c.mu.Unlock()
		if n := <-got; n != 1 {
			t.Errorf("the caller who waited got %d backups", n)
		}
		if c.entries[s.key()] != nil {
			t.Error("the old list was kept")
		}
	})
}

func TestItem(t *testing.T) {
	theirs := []tenant.Namespace{{Datastore: "main", Namespace: "a/b"}}
	for _, test := range []struct {
		id, query string
		allowed   []tenant.Namespace
		want      item
		status    int
	}{
		{"main/vm/100/5", "", nil, item{"main", "", "vm", "100", "5"}, 0},
		{"main/a/b/vm/100/5", "", theirs, item{"main", "a/b", "vm", "100", "5"}, 0},
		{"main/vm/100/5", "?ns=a/b", theirs, item{"main", "a/b", "vm", "100", "5"}, 0},
		{"main/a/b/vm/100/5", "?ns=c", theirs, item{}, 403},
		{"main/a/vm/100/5", "", theirs, item{}, 403},
		{"main/vm/100/5", "", theirs, item{}, 403},
		{"other/a/b/vm/100/5", "", theirs, item{}, 403},
		{"main/vm/100/5", "", []tenant.Namespace{}, item{}, 403},
		{"vm/100/5", "", nil, item{}, 400},
		{"../vm/100/5", "", nil, item{}, 400},
	} {
		r := httptest.NewRequest("GET", "/"+test.query, nil)
		r.SetPathValue("backupId", test.id)
		got, no := server{allowed: test.allowed}.item(&api.Call{R: r}, "short")
		if test.status == 0 && (no != nil || got != test.want) || test.status != 0 && (no == nil || no.status != test.status) {
			t.Errorf("%s%s for %v: %+v %+v", test.id, test.query, test.allowed, got, no)
		}
	}
}

// A download that breaks off must not look like a whole file.
func TestDownloadBreaksOff(t *testing.T) {
	k, s := connect(t, &standIn{})
	token, err := k.Keys.Encrypt("root@pam!t:secret")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('p', 'p', 'pbs', '%s', true, '%s', now())`, s.conn.BaseURL, token))
	c := apitest.Call(t, k, "", "id", "p", "backupId", "main/vm/100/5")
	c.R.URL.RawQuery = "file=qemu-server.conf.blob"
	defer func() {
		if r := recover(); r != http.ErrAbortHandler {
			t.Errorf("the download ended with %v", r)
		}
	}()
	t.Errorf("the download ended as if it were whole: %v", download(c))
}
