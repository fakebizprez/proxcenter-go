package nodes

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// cluster stands in for Proxmox and keeps the changes it gets.
type cluster struct {
	*api.Kit
	mu      sync.Mutex
	answers map[string]string // the data, by path; everything else gives null
	changes []string
	asked   func(path string) // called for each read
}

// newCluster has two nodes, a guest on each, and the user ann, who holds every
// permission on the node pve1 only.
func newCluster(t *testing.T) *cluster {
	c := &cluster{Kit: apitest.New(t), answers: map[string]string{
		"/nodes":              `[{"node":"pve1","status":"online"},{"node":"pve2","status":"online"}]`,
		"/cluster/resources":  `[{"type":"qemu","vmid":100,"node":"pve1","pool":"apps"},{"type":"qemu","vmid":200,"node":"pve2","pool":"other"}]`,
		"/nodes/pve1/network": `[{"iface":"vmbr0","type":"bridge","address":"10.0.0.11","gateway":"10.0.0.1"}]`,
	}}
	pve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		c.mu.Lock()
		if r.Method != http.MethodGet {
			c.changes = append(c.changes, strings.TrimSpace(r.Method+" "+path+" "+string(body)))
		}
		answer, asked := c.answers[path], c.asked
		c.mu.Unlock()
		if asked != nil {
			asked(path)
		}
		if answer == "" {
			answer = "null"
		}
		_, _ = io.WriteString(w, `{"data":`+answer+`}`)
	}))
	t.Cleanup(pve.Close)
	if err := c.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := c.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt")
		VALUES ('c1', 'c1', 'pve', $1, $2, now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`, pve.URL, sealed); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, c.Kit,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('p1', 'node.view', 'node'), ('p2', 'node.manage', 'node'), ('p3', 'storage.upload', 'storage') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_all', 'Everything', true, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_all', id FROM rbac_permissions`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('ann', 'ann', 'r_all', 'node', 'c1:pve1', 'default', now())`)
	return c
}

// call runs a handler and returns the status and body of its answer.
func (c *cluster) call(t *testing.T, ctx context.Context, user string, do func(*api.Call) error, body string, params ...string) (int, string) {
	t.Helper()
	call := apitest.Call(t, c.Kit, body, append([]string{"id", "c1", "node", "pve1"}, params...)...)
	call.R = call.R.WithContext(ctx)
	call.Caller = principal.Principal{Kind: principal.Session, UserID: user, Tenant: "default", Connections: principal.Connections{All: true}}
	err := do(call)
	var refusal *api.Refusal
	if errors.As(err, &refusal) {
		return refusal.Status, encoded(refusal.Body)
	}
	if err != nil {
		return 0, err.Error()
	}
	w := call.W.(*httptest.ResponseRecorder)
	return w.Code, w.Body.String()
}

func (c *cluster) changed() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.changes
	c.changes = nil
	return out
}

// Node refuses all of this to someone who holds only one node, so the harness
// has nothing to compare it with.
func TestReplicationOfOneNode(t *testing.T) {
	c := newCluster(t)
	manage := func(do func(*request) error) func(*api.Call) error { return onNode("node.manage", do) }
	for _, tt := range []struct {
		name   string
		do     func(*request) error
		body   string
		job    string
		status int
		change string
	}{
		{"add", addReplication, `{"guest":100,"target":"pve1"}`, "", 200, "POST /cluster/replication id=100-0&target=pve1&type=local"},
		{"add to another node", addReplication, `{"guest":100,"target":"pve2"}`, "", 403, ""},
		{"add for a guest elsewhere", addReplication, `{"guest":200,"target":"pve1"}`, "", 403, ""},
		{"change", changeReplication, `{"jobId":"100-0","rate":5}`, "", 200, "PUT /cluster/replication/100-0 rate=5"},
		{"change elsewhere", changeReplication, `{"jobId":"200-0","rate":5}`, "", 403, ""},
		{"delete", deleteReplicationJob, "", "100-0", 200, "DELETE /cluster/replication/100-0"},
		{"delete elsewhere", deleteReplicationJob, "", "200-0", 403, ""},
		{"run", runReplication, "", "100-0", 200, "POST /nodes/pve1/replication/100-0/schedule_now"},
		{"run elsewhere", runReplication, "", "200-0", 403, ""},
	} {
		status, body := c.call(t, t.Context(), "ann", manage(tt.do), tt.body, "jobId", tt.job)
		if got := strings.Join(c.changed(), "; "); status != tt.status || got != tt.change {
			t.Errorf("%s: %d %s, changed %q", tt.name, status, body, got)
		}
	}

	view := onNode("node.view", replication)
	if status, body := c.call(t, t.Context(), "ann", view, ""); status != 200 || strings.Contains(body, "pve2") {
		t.Errorf("a node the user may not see is offered as a target: %d %s", status, body)
	}
	if status, body := c.call(t, t.Context(), "root", view, ""); status != 200 || !strings.Contains(body, `"nodes":[{"node":"pve2","online":true,"status":"online"}]`) {
		t.Errorf("the targets are missing: %d %s", status, body)
	}
}

// A list that was cut short because its reader left must not be shown to
// others.
func TestListOfSomeoneWhoLeft(t *testing.T) {
	c := newCluster(t)
	lists := &nodeLists{kept: map[string]nodeList{}}
	ctx, leave := context.WithCancel(t.Context())
	c.asked = func(path string) {
		if path == "/nodes/pve1/network" {
			leave()
			<-ctx.Done()
		}
	}
	c.call(t, ctx, "root", lists.show, "")
	c.mu.Lock()
	c.asked = nil
	c.mu.Unlock()
	if status, body := c.call(t, t.Context(), "root", lists.show, ""); status != 200 || !strings.Contains(body, `"ip":"10.0.0.11"`) {
		t.Errorf("%d %s", status, body)
	}
}

// hangUp listens on a port, and ends the first connection after it called f.
func hangUp(t *testing.T, f func()) (port string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		if conn, err := l.Accept(); err == nil {
			f()
			_ = conn.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port
}

func TestSensorsOfSomeoneWhoLeft(t *testing.T) {
	c := newCluster(t)
	ctx, leave := context.WithCancel(t.Context())
	port := hangUp(t, leave)
	apitest.Exec(t, c.Kit, `UPDATE "Connection" SET "sshEnabled" = true, "sshAuthMethod" = 'password', "sshPassEnc" = "apiTokenEnc"`,
		`INSERT INTO "ManagedHost" (id, "connectionId", node, ip, "sshAddress", "sshPort", "createdAt", "updatedAt") VALUES ('h', 'c1', 'pve1', '10.0.0.1', '127.0.0.1', `+port+`, now(), now())`)
	sensors := &sensorCache{kept: map[string]sensorReading{}}
	c.call(t, ctx, "root", sensors.show, "")
	if len(sensors.kept) != 0 {
		t.Errorf("kept %v", sensors.kept)
	}
}

func TestSecretsOfAScan(t *testing.T) {
	const password = " p&ss wörd "
	for _, message := range []string{
		"PVE 595 /nodes/a/scan/cifs?server=s&password=p%26ss+w%C3%B6rd: gone",
		"login with p&ss wörd failed", "login with '" + password + "' failed",
	} {
		if got := withoutSecret(message, password); strings.Contains(got, "wörd") || strings.Contains(got, "w%C3") {
			t.Errorf("%q still has the password", got)
		}
	}
}

func TestProgressOfAFailedUpload(t *testing.T) {
	u := newUploads()
	up := startUpload(t, u, 100<<20, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"no room on pve1"}`)
	}))
	part := strings.Repeat("x", 1<<20)
	for i := range 100 {
		<-u.give(t, up, i, part)
		u.mu.Lock()
		failed, p := up.failed != nil, *u.progress[up.key.progressKey]
		u.mu.Unlock()
		if failed {
			if p.Status != "error" || p.Error != "no room on (host)" {
				t.Errorf("the page still sees %+v", p)
			}
			return
		}
	}
	t.Error("the upload did not fail")
}

// The routes tie an upload to its user, and end it when bytes are missing.
func TestUploadRoutes(t *testing.T) {
	c := newCluster(t)
	apitest.Exec(t, c.Kit, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('ann2', 'ann', 'r_all', 'storage', 'c1:local', 'default', now())`)
	files := newUploads()
	ask := func(user string, do func(*api.Call) error, body string, header ...string) (int, string) {
		return c.call(t, t.Context(), user, func(call *api.Call) error {
			call.R.Header.Set("X-Upload-Id", "u")
			for i := 0; i < len(header); i += 2 {
				call.R.Header.Set(header[i], header[i+1])
			}
			return do(call)
		}, body, "storage", "local")
	}
	if status, body := ask("ann", files.receive, "abc", "X-Chunk-Index", "0", "X-Total-Size", "6"); status != 200 {
		t.Fatal(status, body)
	}
	if status, _ := ask("root", files.stop, ""); status != 404 {
		t.Error("someone else stops the upload:", status)
	}
	if status, _ := ask("root", files.receive, "", "X-Finalize", "1"); status != 400 {
		t.Error("someone else ends the upload:", status)
	}
	if status, _ := ask("root", files.receive, "def", "X-Chunk-Index", "1", "X-Total-Size", "6"); status != 409 {
		t.Error("someone else goes on with the upload:", status)
	}
	if status, body := ask("ann", files.receive, "", "X-Finalize", "1"); status != 400 || !strings.Contains(body, "Only 3 of 6 bytes arrived") {
		t.Error("an upload with missing bytes ends well:", status, body)
	}
	if got := c.changed(); slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "def") }) {
		t.Error("a part of someone else reached Proxmox:", got)
	}
	if len(files.running) != 0 {
		t.Error("the upload is still there")
	}
}
