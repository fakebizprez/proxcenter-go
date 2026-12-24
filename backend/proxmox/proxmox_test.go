package proxmox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func TestTimeoutsFromEnv(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"": 8 * time.Second, "12000": 12 * time.Second, "  15000  ": 15 * time.Second, "0.5": 500 * time.Microsecond, "1e3": time.Second,
		"abc": 8 * time.Second, "12_000": 8 * time.Second, "0": 8 * time.Second, "-5000": 8 * time.Second, "Infinity": 8 * time.Second, "NaN": 8 * time.Second, " ": 8 * time.Second,
		"1e300": 4294967295 * time.Millisecond,
	} {
		var log bytes.Buffer
		got := TimeoutsFromEnv(func(name string) string {
			if name == "PVE_TIMEOUT_MS" {
				return raw
			}
			return ""
		}, slog.New(slog.NewTextHandler(&log, nil)))
		if got != (Timeouts{want, 30 * time.Second, 15 * time.Second, 45 * time.Second}) {
			t.Errorf("%q gives %+v", raw, got)
		}
		if warned := log.Len() > 0; warned != (raw != "" && want == 8*time.Second) {
			t.Errorf("%q: warned is %t", raw, warned)
		}
	}
}

func TestMissingSettings(t *testing.T) {
	c := newClient()
	for want, conn := range map[string]Connection{"missing baseUrl": {Token: token}, "missing apiToken": {BaseURL: "https://h"}} {
		for _, server := range []string{"pve", "pbs"} {
			if _, err := c.do(t.Context(), server, conn, Request{}); err == nil || err.Error() != server+"Fetch: "+want {
				t.Error(err)
			}
		}
	}
	if _, err := c.PVE(t.Context(), Connection{BaseURL: "https://h", Token: token}, Request{Path: "/../../..//evil"}); err != errClimbs {
		t.Error(err)
	}
	if _, err := c.PVE(t.Context(), Connection{BaseURL: "https://h", Token: token}, Request{Body: make(chan int)}); err == nil {
		t.Error("an impossible body was sent")
	}
}

func TestEnvelope(t *testing.T) {
	s := listenHTTP(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"data":[1],"total":300000}`) })
	conn := Connection{BaseURL: s, Token: token}
	c := newClient()
	if got, err := c.PVE(t.Context(), conn, Request{Path: "/x", Envelope: true}); err != nil || string(got) != `{"data":[1],"total":300000}` {
		t.Errorf("%s, %v", got, err)
	}
	if got, err := Get[[]int](t.Context(), c, conn, "/x"); err != nil || !slices.Equal(got, []int{1}) {
		t.Errorf("%v, %v", got, err)
	}
	if _, err := Get[string](t.Context(), c, conn, "/x"); err == nil {
		t.Error("the wrong type was accepted")
	}
}

func listenHTTP(t *testing.T, h http.HandlerFunc) string {
	k := newCluster(t)
	k.up(t, "x", h)
	return "http://" + k.nodes["x"]
}

func TestPBSErrorText(t *testing.T) {
	for in, want := range map[string]string{
		`PBS 400 /admin/datastore/ds/snapshots?backup-type=vm&ns=a%2Fb: failed to delete snapshot - "cannot remove protected snapshot"`: `failed to delete snapshot - "cannot remove protected snapshot"`,
		`PBS 403 /admin/datastore/ds/snapshots: {"data":null,"message":"permission check failed\n"}`:                                    "permission check failed",
		`PBS 500 /x: {"data":null}`: `{"data":null}`,
		`PBS 500 /x: `:              `PBS 500 /x: `,
		"PBS 500 /x: a\nb":          "a\nb",
		"PBS timeout after 8ms /x":  "PBS timeout after 8ms /x",
		"boom":                      "boom",
	} {
		if got := PBSErrorText(errors.New(in)); got != want {
			t.Errorf("%q gives %q, want %q", in, got, want)
		}
	}
}

func TestWaitForTask(t *testing.T) {
	const upid = "UPID:pve1:000BF9C8:005C7EA2:6AEB315D:qmclone:99293:root@pam!root:"
	const running = `{"data":{"status":"running"}}`
	stopped := func(exit string) string { return `{"data":{"status":"stopped","exitstatus":"` + exit + `"}}` }
	fast := TaskWait{Interval: time.Millisecond, Timeout: 5 * time.Second}
	warn := fast
	warn.AcceptWarnings = true
	brief := TaskWait{Interval: 2 * time.Millisecond, Timeout: 5 * time.Millisecond}

	var answers, paths []string
	at := listenHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		a := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		var code int
		if n, _ := fmt.Sscanf(a, "%d ", &code); n == 1 {
			w.WriteHeader(code)
		}
		if a == "reset" {
			reset(w, r)
			return
		}
		_, _ = io.WriteString(w, a)
	})
	conn := Connection{BaseURL: at, Token: token}
	c := newClient()
	for _, tc := range []struct {
		name    string
		answers []string
		wait    TaskWait
		err     string
		looks   int // 0 for any
	}{
		{"ends well", []string{running, stopped("OK")}, fast, "", 2},
		{"warnings", []string{stopped("WARNINGS: 1")}, fast, "PVE task failed: WARNINGS: 1", 1},
		{"accepted warnings", []string{stopped("WARNINGS: 1")}, warn, "", 1},
		{"fails", []string{stopped("clone failed: no space left")}, warn, "PVE task failed: clone failed: no space left", 1},
		{"no exit status", []string{`{"data":{"status":"stopped"}}`}, fast, "PVE task failed: unknown error", 1},
		{"cannot be read for a while", []string{"reset", "596 broken pipe", `{"data":null}`, running, stopped("OK")}, fast, "", 5},
		{"refused", []string{"400 no such task"}, fast, "no such task", 1},
		{"runs too long", []string{running}, brief, "PVE task timed out after 0s", 0},
		{"never read", []string{"500 busy"}, brief, "PVE task timed out after 0s (last poll failed: PVE 500 ", 0},
	} {
		answers, paths = tc.answers, nil
		err := c.WaitForTask(t.Context(), conn, "pve2", upid, tc.wait)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.looks != 0 && len(paths) != tc.looks {
			t.Errorf("%s: looked %d times", tc.name, len(paths))
		}
		if want := "/api2/json/nodes/pve1/tasks/" + Escape(upid) + "/status"; paths[0] != want {
			t.Errorf("%s: asked %s", tc.name, paths[0])
		}
	}

	answers, paths = []string{"400 no such task", running, stopped("failed")}, nil
	if exit, ended, err := c.WaitForTaskStopped(t.Context(), conn, "pve2", upid, fast); exit != "failed" || !ended || err != nil {
		t.Errorf("%q, %t, %v", exit, ended, err)
	}
	if !strings.HasPrefix(paths[0], "/api2/json/nodes/pve2/") {
		t.Errorf("asked %s", paths[0])
	}
	answers = []string{running}
	if _, ended, err := c.WaitForTaskStopped(t.Context(), conn, "pve2", upid, brief); ended || err != nil {
		t.Errorf("%t, %v", ended, err)
	}
	ctx, leave := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer leave()
	if err := c.WaitForTask(ctx, conn, "pve2", upid, TaskWait{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("after the caller left: %v", err)
	}
	if TaskNode("not a task") != "" || TaskNode("UPID::x") != "" {
		t.Error("a node was read from something else")
	}
}

func TestManagementIP(t *testing.T) {
	for _, tc := range []struct {
		list     string
		ip       string
		verified bool
	}{
		{`[{"iface":"vmbr0","type":"bridge","address":"10.0.0.2"},{"iface":"mgmt","type":"OVSIntPort","address":"192.168.1.2","gateway":"192.168.1.1"}]`, "192.168.1.2", true},
		{`[{"iface":"eth0","address":"10.0.0.2"},{"iface":"vmbr0","address":"192.168.1.2"},{"iface":"vmbr1","address":"172.16.0.2"}]`, "192.168.1.2", true},
		{`[{"iface":"eth0","address":"10.0.0.2"},{"iface":"vmbr2","address":"172.16.0.2"}]`, "172.16.0.2", false},
		{`[{"iface":"eth0","address":"10.0.0.2"},{"iface":"x","type":"OVSBridge","address":"172.16.0.2"}]`, "172.16.0.2", false},
		{`[{"iface":"nic0","type":"eth","active":1},{"iface":"vmbr0.4000","type":"vlan","address":"10.100.5.2"},{"iface":"b","address":"10.100.5.3"}]`, "10.100.5.2", false},
		{`[{"iface":"lo","address":"127.0.0.1","gateway":"x"},{"iface":"eth0","address":"10.0.0.2","gateway":""},{"address":7},null]`, "10.0.0.2", false},
		{`[]`, "", false},
		{`null`, "", false},
	} {
		var list []Interface
		if err := json.Unmarshal([]byte(tc.list), &list); err != nil {
			t.Fatal(err)
		}
		if ip, verified := ManagementIP(list); ip != tc.ip || verified != tc.verified {
			t.Errorf("%s gives %s, %t", tc.list, ip, verified)
		}
	}
	got := NodeAddresses([]Interface{
		{"address": "127.0.0.1/8", "address6": "::1/128"},
		{"address": "192.168.1.2/24", "address6": "2001:db8::2/64"},
		{"address": "10.20.0.2", "address6": "fe80::2/64"},
		{"address": "192.168.1.2/24"}, nil,
	})
	if !slices.Equal(got, []string{"192.168.1.2", "2001:db8::2", "10.20.0.2"}) {
		t.Errorf("addresses %q", got)
	}
}

func exec(t *testing.T, db *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := db.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func addConnection(t *testing.T, db *pgxpool.Pool, id, tenant, kind, sealed string) {
	t.Helper()
	// The provider's clusters must be in its pool, in the same transaction.
	err := pgx.BeginFunc(t.Context(), db, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ($1, $2, 'n', $3, 'https://10.0.0.1:8006', $4, now())`, id, tenant, kind, sealed)
		if err == nil && tenant == "default" && kind == "pve" {
			_, err = tx.Exec(t.Context(), `INSERT INTO provider_connections (connection_id) VALUES ($1)`, id)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func addTenants(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	exec(t, db, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('msp-1', 'm1', 'M', 'msp', now(), now()), ('msp-2', 'm2', 'M', 'msp', now(), now()), ('iaas-1', 'i1', 'I', 'iaas', now(), now()), ('iaas-2', 'i2', 'I', 'iaas', now(), now())`)
}

func TestDatabase(t *testing.T) {
	db := pgtest.New(t)
	addTenants(t, db)
	t.Run("load", func(t *testing.T) { testLoad(t, db) })
	t.Run("nodes", func(t *testing.T) { testNodes(t, db) })
}

func testLoad(t *testing.T, db *pgxpool.Pool) {
	ring, err := secret.NewKeyring("a secret", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := ring.Encrypt("root@pam!t=s")
	if err != nil {
		t.Fatal(err)
	}
	l := &Loader{DB: db, Secrets: ring}
	for id, tenant := range map[string]string{"own": "msp-1", "pool": "default"} {
		addConnection(t, db, id, tenant, "pve", sealed)
		addConnection(t, db, id+"-pbs", tenant, "pbs", sealed)
	}
	for tenant, enabled := range map[string]bool{"iaas-1": true, "iaas-2": false} {
		exec(t, db, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ($1, $1, 'pool', 'v', 'v', 'p', $2)`, tenant, enabled)
		exec(t, db, `INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ($1 || '1', $1, 'pve1'), ($1 || '2', $1, 'pve2')`, tenant)
	}

	grant := func(permission, target string) (g authz.Grants) {
		g.Add(authz.Scope{Type: authz.ScopeConnection, Target: target}, permission)
		return g
	}
	var node authz.Grants
	node.Add(authz.Scope{Type: authz.ScopeNode, Target: "own:pve1"}, "connection.view")
	none := authz.Grants{}
	for _, tc := range []struct {
		name     string
		who      Caller
		id       string
		pve, pbs bool
	}{
		{"the owner", User("msp-1", none), "own", true, true},
		{"another tenant", User("msp-2", authz.SuperAdmin()), "own", false, false},
		{"a job of another tenant", System("msp-2"), "own", false, false},
		{"a tenant without a virtual datacenter", User("msp-1", none), "pool", false, false},
		{"a tenant with one", User("iaas-1", none), "pool", true, false},
		{"a job for it", System("iaas-1"), "pool", true, false},
		{"a tenant whose virtual datacenter is off", User("iaas-2", none), "pool", false, false},
		{"the provider's own", User("default", none), "pool", true, true},
		{"the provider without a grant", User("default", none), "own", false, false},
		{"the provider with a grant on one node", User("default", node), "own", false, false},
		{"the provider with a grant elsewhere", User("default", grant("connection.view", "pool")), "own", false, false},
		{"the provider who may see connections", User("default", grant("connection.view", "own")), "own", true, false},
		{"the provider who may see backups", User("default", grant("backup.view", "own-pbs")), "own", false, true},
		{"a super admin", User("default", authz.SuperAdmin()), "own", true, true},
		{"a job of the provider", System("default"), "own", true, true},
		{"nobody", Caller{}, "own", false, false},
		{"a job for nobody", System(""), "own", false, false},
		{"a connection that does not exist", System("default"), "gone", false, false},
	} {
		check := func(got Connection, err error, id, message string, allowed bool) {
			t.Helper()
			if allowed {
				if err != nil || got.ID != id || got.Token != "root@pam!t=s" || got.BaseURL != "https://10.0.0.1:8006" {
					t.Errorf("%s: %+v, %v", tc.name, got, err)
				}
			} else if !errors.Is(err, ErrNotFound) || err.Error() != message+id || !reflect.DeepEqual(got, Connection{}) {
				t.Errorf("%s: %+v, %v", tc.name, got, err)
			}
		}
		got, err := l.PVE(t.Context(), tc.who, tc.id)
		check(got, err, tc.id, "Connection not found: ", tc.pve)
		got, err = l.PBS(t.Context(), tc.who, tc.id+"-pbs")
		check(got, err, tc.id+"-pbs", "PBS Connection not found: ", tc.pbs)
	}

	// Only a user of a virtual datacenter must not see the nodes.
	for _, tc := range []struct {
		who  Caller
		id   string
		want []string
	}{{User("iaas-1", none), "pool", []string{"pve1", "pve2"}}, {System("iaas-1"), "pool", nil}, {User("msp-1", none), "own", nil}, {User("default", none), "pool", nil}} {
		if got, err := l.PVE(t.Context(), tc.who, tc.id); err != nil || !slices.Equal(got.HideHosts, tc.want) {
			t.Errorf("%+v: hides %q, %v", tc.who, got.HideHosts, err)
		}
	}

	if got, err := l.PBSUnchecked(t.Context(), "own-pbs"); err != nil || got.ID != "own-pbs" {
		t.Error(err)
	}
	wantError := func(err error, want string) {
		t.Helper()
		if err == nil || !strings.HasPrefix(err.Error(), want) || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), sealed) {
			t.Errorf("error %v, want %s", err, want)
		}
	}
	job := System("default")
	_, err = l.PVE(t.Context(), job, "")
	wantError(err, "Missing connection id")
	_, err = l.PBSUnchecked(t.Context(), "")
	wantError(err, "Missing PBS connection id")
	_, err = l.PVE(t.Context(), job, "default")
	wantError(err, "Default connection is not configured")
	_, err = l.PBS(t.Context(), job, "own")
	wantError(err, "Connection own is not a PBS connection")

	exec(t, db, `UPDATE "Connection" SET "apiTokenEnc" = '' WHERE id = 'own'`)
	_, err = l.PVE(t.Context(), job, "own")
	wantError(err, "Connection own has no apiTokenEnc")
	exec(t, db, `UPDATE "Connection" SET "apiTokenEnc" = $1 WHERE id = 'own'`, strings.Replace(sealed, ".", ".A", 1))
	_, err = l.PVE(t.Context(), job, "own")
	wantError(err, "open the API token of connection own")
	exec(t, db, `UPDATE "Connection" SET "baseUrl" = '' WHERE id = 'own-pbs'`)
	_, err = l.PBS(t.Context(), job, "own-pbs")
	wantError(err, "PBS Connection own-pbs has no baseUrl")
	exec(t, db, `UPDATE "Connection" SET "apiTokenEnc" = $1`, sealed)

	ca := issue(t, certOptions{cn: "ca", ca: true})
	pem := toPEM(ca.cert)
	for _, tc := range []struct {
		kind, pem, print string
		name             bool
		want             *Trust
	}{
		{ClusterCA, pem, "AA", false, &Trust{ClusterCA, pem, "AA", false}},
		{ClusterCA, pem, "", true, &Trust{ClusterCA, pem, fingerprint(ca.cert), true}},
		{Certificate, pem, "AA", false, &Trust{Certificate, pem, "AA", true}},
		{"other", pem, "AA", true, nil},
		{ClusterCA, "", "AA", true, nil},
	} {
		exec(t, db, `UPDATE "Connection" SET tls_trust_kind = $1, tls_trust_pem = nullif($2, ''), tls_trust_fingerprint = nullif($3, ''), tls_check_name = $4, "insecureTLS" = $4, "behindProxy" = $4 WHERE id = 'own'`, tc.kind, tc.pem, tc.print, tc.name)
		got, err := l.PVE(t.Context(), job, "own")
		if err != nil || !reflect.DeepEqual(got.Trust, tc.want) || got.InsecureTLS != tc.name || got.BehindProxy != tc.name {
			t.Errorf("%+v, %v, want %+v", got, err, tc.want)
		}
	}
	exec(t, db, `UPDATE "Connection" SET tls_trust_kind = $1, tls_trust_pem = 'garbage', tls_trust_fingerprint = NULL WHERE id = 'own'`, Certificate)
	_, err = l.PVE(t.Context(), job, "own")
	wantError(err, "read the trusted certificate of connection own")

	gone, leave := context.WithCancel(t.Context())
	leave()
	if _, err := l.PVE(gone, job, "own"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a failed lookup gives %v", err)
	}
}

func testNodes(t *testing.T, db *pgxpool.Pool) {
	addConnection(t, db, "disc", "msp-1", "pve", "x")
	answers := map[string]string{}
	at := listenHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		a := answers[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		if a == "" {
			w.WriteHeader(500)
		}
		_, _ = io.WriteString(w, a)
	})
	c := New(db, quiet, newClient().timeouts)
	conn := Connection{BaseURL: at, Token: token}
	discover := func(want ...string) {
		t.Helper()
		if got := c.DiscoverNodeIPs(t.Context(), conn, "disc"); !slices.Equal(got, want) {
			t.Errorf("found %q, want %q", got, want)
		}
		if got, err := c.storedNodeIPs(t.Context(), "disc"); err != nil || !slices.Equal(got, want) {
			t.Errorf("stored %q, %v, want %q", got, err, want)
		}
	}
	rows := func() (n int) {
		if err := db.QueryRow(t.Context(), `SELECT count(*) FROM "ManagedHost" WHERE "connectionId" = 'disc' AND tenant_id = 'msp-1' AND id ~ '^c[a-z0-9]{24}$'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	bridge := func(ip string) string { return `{"data":[{"iface":"vmbr0","type":"bridge","address":"` + ip + `"}]}` }
	vlan := `{"data":[{"iface":"vmbr0.4000","type":"vlan","address":"10.100.5.9"}]}`

	discover() // nothing answers
	answers["/nodes"] = `{"data":[{"node":"pve1"},{"node":"pve2"},{"x":1}]}`
	discover() // no address at all, so nothing is stored
	if rows() != 0 {
		t.Error("rows without an address")
	}
	// pve1 is down: its cluster link is a guess, which comes last.
	answers["/cluster/status"] = `{"data":[{"type":"cluster","name":"lab"},{"type":"node","name":"pve1","ip":"10.100.5.1"},{"type":"node","name":"pve2","ip":"10.100.5.2"}]}`
	answers["/nodes/pve2/network"] = bridge("10.0.0.2")
	discover("10.0.0.2", "10.100.5.1")
	// A new guess replaces an old one.
	answers["/nodes/pve1/network"] = vlan
	discover("10.0.0.2", "10.100.5.9")
	// The real address replaces the guess.
	answers["/nodes/pve1/network"] = bridge("10.0.0.1")
	discover("10.0.0.1", "10.0.0.2")
	// A guess never replaces a real address, nor does silence.
	answers["/nodes/pve1/network"] = vlan
	delete(answers, "/nodes/pve2/network")
	discover("10.0.0.1", "10.0.0.2")
	delete(answers, "/cluster/status")
	discover("10.0.0.1", "10.0.0.2")
	if rows() != 2 {
		t.Errorf("%d rows", rows())
	}
	// A node that left goes away. A host that is switched off is not used.
	answers["/nodes"] = `{"data":[{"node":"pve1"}]}`
	discover("10.0.0.1")
	if rows() != 1 {
		t.Errorf("%d rows", rows())
	}
	exec(t, db, `UPDATE "ManagedHost" SET enabled = false`)
	if got, err := c.storedNodeIPs(t.Context(), "disc"); err != nil || len(got) != 0 {
		t.Errorf("%q, %v", got, err)
	}
	// Without a connection row nothing can be stored, but the answer stands.
	if got := c.DiscoverNodeIPs(t.Context(), conn, "gone"); !slices.Equal(got, []string{"10.100.5.9"}) {
		t.Errorf("found %q", got)
	}
}

func TestEstablishTrust(t *testing.T) {
	const cluster = "8e5ba621-68b4-4c32-bc58-46b38687fd72"
	authority := func(id string) *testCert {
		return issue(t, certOptions{cn: "Proxmox Virtual Environment", issuerOrg: pveAuthority, issuerOU: id, ca: true})
	}
	ca := authority(cluster)
	node := issue(t, certOptions{cn: "pve1", by: ca, names: []string{"127.0.0.1", "pve1"}})
	impostor := issue(t, certOptions{cn: "pve1", by: authority(cluster), names: []string{"127.0.0.1"}})
	pbs := issue(t, certOptions{cn: "pbs", names: []string{"pbs"}})
	serve := func(c *testCert, refuse bool) *tlsServer {
		return serveTLS(t, c, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api2/json/nodes":
				_, _ = io.WriteString(w, `{"data":[{"node":"pve2","status":"offline"},{"node":"pve1","status":"online"}]}`)
			case refuse:
				http.Error(w, `{"data":null}`, 403)
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"pem": "garbage"}, {"pem": toPEM(c.cert)}, {"pem": toPEM(ca.cert)}}})
			}
		})
	}
	c := newClient()
	establish := func(s *tlsServer, r TrustRequest) (*Trust, *Confirmation) {
		t.Helper()
		r.BaseURL, r.Token = s.url, token
		trust, err := c.EstablishTrust(t.Context(), r)
		var ask *ConfirmationRequired
		if errors.As(err, &ask) {
			return trust, &ask.View
		}
		if err != nil {
			t.Error(err)
		}
		return trust, nil
	}
	nodePrint, caPrint, pbsPrint := fingerprint(node.cert), fingerprint(ca.cert), fingerprint(pbs.cert)

	// A new address: the operator sees the certificate before the token leaves.
	s := serve(node, false)
	trust, ask := establish(s, TrustRequest{})
	if trust != nil || ask == nil || ask.Authority != nil || ask.Kind != ClusterCA || !ask.NameMatches || ask.Fingerprint != nodePrint ||
		!ask.Presented.PVENode || ask.Presented.SelfSigned || *ask.Presented.ClusterID != cluster || len(s.seen()) != 0 {
		t.Errorf("%+v, %+v, calls %q", trust, ask, s.seen())
	}
	body, _ := json.Marshal((&ConfirmationRequired{*ask}).Body())
	if want := `{"error":"The server certificate is not trusted yet: confirm its fingerprint","code":"tls_confirmation_required","tls":{"address":"` + s.url + `","nameMatches":true,"presented":{"commonName":"pve1",`; !strings.HasPrefix(string(body), want) {
		t.Errorf("body %s", body)
	}
	// Confirmed: the cluster's authority is kept. Any spelling will do.
	want := &Trust{ClusterCA, toPEM(ca.cert), caPrint, true}
	if trust, _ = establish(s, TrustRequest{Confirmed: strings.ToLower(nodePrint)}); !reflect.DeepEqual(trust, want) {
		t.Errorf("%+v", trust)
	}
	if calls := s.seen(); len(calls) != 2 || !strings.HasPrefix(calls[1], "GET /api2/json/nodes/pve1/certificates/info ") {
		t.Errorf("calls %q", calls)
	}
	// The token is in use: the authority is shown at once, and confirms too.
	if _, ask = establish(s, TrustRequest{TokenInUse: true}); ask == nil || ask.Authority == nil || ask.Fingerprint != caPrint {
		t.Errorf("%+v", ask)
	}
	if trust, _ = establish(s, TrustRequest{TokenInUse: true, Confirmed: caPrint}); !reflect.DeepEqual(trust, want) {
		t.Errorf("%+v", trust)
	}
	// Not in use: the authority's fingerprint confirms nothing.
	s = serve(node, false)
	if _, ask = establish(s, TrustRequest{Confirmed: caPrint}); ask == nil || len(s.seen()) != 0 {
		t.Errorf("%+v, calls %q", ask, s.seen())
	}
	// Another certificate than the one confirmed gets no token.
	s, before := serve(impostor, false), "AA:BB"
	if _, ask = establish(s, TrustRequest{Confirmed: nodePrint, Previous: &before}); ask == nil || *ask.ChangedFrom != before || ask.Fingerprint != fingerprint(impostor.cert) || len(s.seen()) != 0 {
		t.Errorf("%+v, calls %q", ask, s.seen())
	}
	if _, ask = establish(s, TrustRequest{Confirmed: caPrint, TokenInUse: true}); ask == nil || !ask.AuthorityUnreadable {
		t.Errorf("%+v", ask)
	}
	// A Backup Server, and a node whose authority the token cannot read.
	s = serve(pbs, false)
	if trust, _ = establish(s, TrustRequest{PBS: true, Confirmed: pbsPrint}); !reflect.DeepEqual(trust, trustCertificate(pbs.cert)) || len(s.seen()) != 0 {
		t.Errorf("%+v, calls %q", trust, s.seen())
	}
	if _, ask = establish(s, TrustRequest{PBS: true}); ask.Kind != Certificate || !ask.Presented.SelfSigned || ask.NameMatches || ask.Presented.ClusterID != nil {
		t.Errorf("%+v", ask)
	}
	if trust, _ = establish(serve(node, true), TrustRequest{Confirmed: nodePrint}); !reflect.DeepEqual(trust, trustCertificate(node.cert)) {
		t.Errorf("%+v", trust)
	}

	for _, tc := range []struct {
		trust Trust
		pem   string
		host  string
		want  bool
	}{
		{*want, toPEM(node.cert), "127.0.0.1", true},
		{*want, toPEM(node.cert), "10.9.9.9", false},
		{Trust{ClusterCA, want.PEM, caPrint, false}, toPEM(node.cert), "10.9.9.9", true},
		{*want, toPEM(impostor.cert), "127.0.0.1", false},
		{*trustCertificate(pbs.cert), toPEM(pbs.cert), "anything", true},
		{*trustCertificate(pbs.cert), toPEM(node.cert), "127.0.0.1", false},
		{*trustCertificate(pbs.cert), "", "x", false},
		{Trust{ClusterCA, "garbage", "", false}, toPEM(node.cert), "x", false},
	} {
		if got := tc.trust.Vouches(tc.pem, tc.host); got != tc.want {
			t.Errorf("%s for %s: %t", tc.trust.Fingerprint, tc.host, got)
		}
	}

	if v, err := want.View(); err != nil || v.Fingerprint != caPrint || !v.SelfSigned {
		t.Errorf("%+v, %v", v, err)
	}
	if _, err := (Trust{PEM: "garbage"}).View(); err == nil {
		t.Error("garbage has a view")
	}

	for address, message := range map[string]string{
		"http://10.0.0.1:8006": "The address must start with https://",
		"not a url":            "Invalid address: not a url",
		"https://127.0.0.1:1":  "Unable to reach 127.0.0.1:1: connect ECONNREFUSED 127.0.0.1:1",
	} {
		var e *ProbeError
		if _, err := ProbeTLS(t.Context(), address); !errors.As(err, &e) || err.Error() != message {
			t.Errorf("%s: %v", address, err)
		}
	}
	if got := NormalizeFingerprint("ab:cd-ef 01"); got != "AB:CD:EF:01" || NormalizeFingerprint("") != "" {
		t.Error(got)
	}
}

func TestTenantURLRefusal(t *testing.T) {
	never := func(context.Context, string) ([]string, error) {
		t.Error("an address was looked up")
		return nil, nil
	}
	const blocked = `Connection address "%s" is not allowed: %s`
	for address, want := range map[string]string{
		"https://10.42.0.101:8006":           "",
		"https://[fd12::1]:8006/":            "",
		"203.0.113.10:8006":                  "",
		"https://127.0.0.1:8006":             fmt.Sprintf(blocked, "127.0.0.1", "loopback address"),
		"http://[::1]:8080":                  fmt.Sprintf(blocked, "::1", "loopback address"),
		"169.254.169.254":                    fmt.Sprintf(blocked, "169.254.169.254", "link-local address (cloud metadata range)"),
		"https://0.0.0.0:8006":               fmt.Sprintf(blocked, "0.0.0.0", "unspecified address"),
		"https://[::]":                       fmt.Sprintf(blocked, "::", "unspecified address"),
		"https://[fe80::1]":                  fmt.Sprintf(blocked, "fe80::1", "link-local address"),
		"https://[fd00:ec2::254]":            fmt.Sprintf(blocked, "fd00:ec2::254", "cloud metadata address"),
		"https://[::ffff:127.0.0.1]:8006":    fmt.Sprintf(blocked, "127.0.0.1", "loopback address"),
		"https://[0:0:0:0:0:ffff:a9fe:a9fe]": fmt.Sprintf(blocked, "169.254.169.254", "link-local address (cloud metadata range)"),
		"https://2130706433":                 fmt.Sprintf(blocked, "127.0.0.1", "loopback address"),
		"https://0x7f.1":                     fmt.Sprintf(blocked, "127.0.0.1", "loopback address"),
		"https://x@127.1":                    fmt.Sprintf(blocked, "127.0.0.1", "loopback address"),
		"https://LOCALHOST:8006":             fmt.Sprintf(blocked, "localhost", "loopback address"),
		"https://pve.localhost:8006":         fmt.Sprintf(blocked, "pve.localhost", "loopback address"),
		"http://metadata.google.internal/":   fmt.Sprintf(blocked, "metadata.google.internal", "cloud metadata address"),
		"https://":                           `Connection address "https://" is not a valid URL`,
		"http://exa mple":                    `Connection address "http://exa mple" is not a valid URL`,
		"ftp://127.0.0.1":                    `Connection address "ftp://127.0.0.1" is not a valid URL`,
		"https://１２７.0.0.1":                  `Connection address "https://１２７.0.0.1" is not a valid URL`,
	} {
		if got := TenantURLRefusal(t.Context(), address, never); got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
	lookup := func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "good.example.net":
			return []string{"203.0.113.10", "10.0.0.5"}, nil
		case "rebind.example.net":
			return []string{"198.51.100.7", "127.0.0.1"}, nil
		case "zone.example.net":
			return []string{"fe80::1%eth0"}, nil
		case "empty.invalid":
			return nil, nil
		}
		return nil, errors.New("not found")
	}
	for host, want := range map[string]string{
		"good.example.net":   "",
		"rebind.example.net": fmt.Sprintf(blocked, "rebind.example.net", "it resolves to 127.0.0.1, a loopback address"),
		"zone.example.net":   fmt.Sprintf(blocked, "zone.example.net", "it resolves to fe80::1%eth0, a link-local address"),
		"empty.invalid":      `Connection address "empty.invalid" does not resolve from this server`,
		"nowhere.invalid":    `Connection address "nowhere.invalid" does not resolve from this server`,
	} {
		if got := TenantURLRefusal(t.Context(), " https://"+host+":8006 ", lookup); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}

func TestIPs(t *testing.T) {
	check := func(name string, f func(string) bool, want bool, values string) {
		for _, v := range strings.Split(values, "|") {
			if f(v) != want {
				t.Errorf("%s(%q) is %t", name, v, !want)
			}
		}
	}
	check("IsPrivateIP", IsPrivateIP, true, "10.0.0.5|172.16.4.1|172.31.255.1|192.168.1.10|100.64.0.1|127.0.0.1|169.254.1.1|0.0.0.0|0.1.2.3|::1|fe80::1|FE80::1|fd00::1|fc00::1|[fe80::1]|fe80::1%eth0|::ffff:10.0.0.5|::ffff:7f00:1|::ffff:0a00:0005|::ffff:c0a8:0101|::|ff02::1")
	check("IsPrivateIP", IsPrivateIP, false, "8.8.8.8|1.1.1.1|203.0.113.10|172.32.0.1|172.15.0.1|224.0.0.1|2606:4700:4700::1111|::ffff:8.8.8.8|::ffff:0808:0808|pve.example.com|pve.lan||not-an-ip|999.1.1.1")
	check("isSearchableIP", isSearchableIP, true, "10.42.0.151|8.8.8.8|192.168.1.10/24|2001:db8::10/64|fd00::10")
	check("isSearchableIP", isSearchableIP, false, "127.0.0.1|169.254.1.2|0.0.0.0|224.0.0.1|239.255.255.250|255.255.255.255|::1|::|fe80::1|ff02::1||pve.local|999.1.1.1|not-an-ip")
	check("ValidCIDR", ValidCIDR, true, "10.10.50.0/24|0.0.0.0/0|192.168.1.1/32|172.16.0.0/12|255.255.255.255/31|2001:db8::/32|::/0|::1/128|fd00:10:50::/64|2001:DB8:0:0:0:0:0:1/128|1:2:3:4:5:6:7:8/64|1:2:3:4:5:6:7::/112|::ffff:10.0.0.1/96|1:2:3:4:5:6:10.0.0.1/128|64:ff9b::192.0.2.33/96")
	check("ValidCIDR", ValidCIDR, false, "10.0.0.1::/64|1:2:192.168.1.1::/64|::10.0.0.1:1/96|10.10.50.0|2001:db8::1|pve.lan/24||/24|10.10.50.0/|10.10.50.0/33|10.10.50.0/-1|10.10.50.0/+24|10.10.50.0/024|2001:db8::/129|10.0.0.0/24/8|10.0.0.0/2a|"+
		"256.0.0.0/8|10.0.0/8|10.0.0.0.1/8|10.0.0.01/8|10..0.0/8|1::2::3/64|:1::/64|1:::2/64|1:2:3:4:5:6:7/64|1:2:3:4:5:6:7:8:9/64|1:2:3:4:5:6:7:8::/64|12345::/64|2001:db8::g/64|fe80::1%eth0/64|10.0.0.1::1/64|::ffff:1.2.3/96|[2001:db8::]/32| 10.10.50.0/24|10.10.50.0/24 ")
	for in, want := range map[string]string{
		"https://10.0.0.1:8006": "10.0.0.1", "https://pve.example.com:8006": "pve.example.com", "https://user:pass@host.example:8006": "host.example",
		"https://[fd00::1]:8006": "fd00::1", "10.0.0.5": "10.0.0.5", "10.0.0.5:22": "10.0.0.5", "[fd00::1]:22": "fd00::1", "fd00::1": "fd00::1", "pve.lan": "pve.lan", "pve.lan:22": "pve.lan", "": "", "[": "[",
	} {
		if got := Hostname(in); got != want {
			t.Errorf("Hostname(%q) is %q, want %q", in, got, want)
		}
	}
	if blockedAddress(netip.MustParseAddr("100.64.0.1")) != "" {
		t.Error("a private address is blocked")
	}
}

func TestHypervisorClient(t *testing.T) {
	s := serveTLS(t, issue(t, certOptions{cn: "x"}), func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto+r.Header.Get("Accept-Encoding"))
	})
	res, err := HypervisorClient(true).Get(s.url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if body, _ := io.ReadAll(res.Body); string(body) != "HTTP/1.1identity" {
		t.Errorf("sent %s", body)
	}
	if res, err := HypervisorClient(false).Get(s.url); err == nil {
		_ = res.Body.Close()
		t.Error("a certificate nobody vouches for was accepted")
	}
}

func TestPathsCannotClimb(t *testing.T) {
	for path, want := range map[string]bool{
		"/nodes/a/qemu/1/snapshot/..": true, "/nodes/a/%2E%2e/b": true, "/nodes/./a": true, `/nodes/a\..\b`: true, "/a/..?x=1": true, "/a/..#b": true,
		"/nodes/a/qemu/1": false, "/a/..b/c": false, "/a/...": false, "/a?path=/../b": false, "/a/%2F..": false,
	} {
		_, err := newCall("PVE", Connection{BaseURL: "https://h", Token: token}, Request{Path: path}, time.Second, time.Second)
		if (err == errClimbs) != want {
			t.Errorf("%s: %v, want refused %v", path, err, want)
		}
	}
}

func TestStreamsCannotClimb(t *testing.T) {
	var asked atomic.Bool
	at := listen(t, func(c net.Conn) {
		asked.Store(true)
		_ = readRequest(c)
		_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	})
	c := newClient()
	for path, refused := range map[string]bool{"/nodes/a/storage/../file-restore/list": true, "/nodes/%2e%2E/storage/x": true, "/nodes/a/storage/x..y/list": false} {
		asked.Store(false)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+at+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.Transport(Connection{}).RoundTrip(r)
		if err == nil {
			_ = res.Body.Close()
		}
		if (err == errClimbs) != refused || asked.Load() == refused {
			t.Errorf("%s: %v, server asked %t", path, err, asked.Load())
		}
	}
}
