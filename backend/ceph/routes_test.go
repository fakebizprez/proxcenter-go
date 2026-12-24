package ceph

import (
	"encoding/json"
	"errors"
	"io"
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
}

// newCluster has an OSD on each of two nodes, and the user ann, who holds every
// permission on the node pve1 only.
func newCluster(t *testing.T) *cluster {
	c := &cluster{Kit: apitest.New(t), answers: map[string]string{
		"/nodes":                      `[{"node":"pve1","status":"online"},{"node":"pve2","status":"online"}]`,
		"/cluster/status":             `[{"type":"node","name":"pve1","online":1},{"type":"node","name":"pve2","online":1}]`,
		"/nodes/pve1/ceph/cmd-safety": `{"safe":true}`,
		"/nodes/pve1/ceph/osd": `{"root":{"children":[{"type":"root","children":[
			{"type":"host","name":"pve1","children":[{"id":1,"type":"osd","status":"up","in":1}]},
			{"type":"host","name":"pve2","children":[{"id":2,"type":"osd","status":"up","in":1}]}]}]}}`,
	}}
	pve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.Method != http.MethodGet {
			c.changes = append(c.changes, strings.TrimSpace(r.Method+" "+path+" "+string(body)))
		}
		answer := c.answers[path]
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
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('p1', 'node.view', 'node'), ('p2', 'node.manage', 'node'), ('p3', 'storage.admin', 'storage'), ('p4', 'connection.view', 'connection') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r_all', 'Everything', true, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_all', id FROM rbac_permissions`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('ann', 'ann', 'r_all', 'node', 'c1:pve1', 'default', now())`)
	return c
}

// call runs a handler and returns the status and body of its answer, and the
// changes it made.
func (c *cluster) call(t *testing.T, user string, do func(*api.Call) error, body string, params ...string) (int, string, []string) {
	t.Helper()
	call := apitest.Call(t, c.Kit, body, append([]string{"id", "c1", "node", "pve1"}, params...)...)
	call.Caller = principal.Principal{Kind: principal.Session, UserID: user, Tenant: "default", Connections: principal.Connections{All: true}}
	c.mu.Lock()
	c.changes = nil
	c.mu.Unlock()
	err := do(call)
	c.mu.Lock()
	defer c.mu.Unlock()
	changes := c.changes
	var refusal *api.Refusal
	if errors.As(err, &refusal) {
		text, _ := json.Marshal(refusal.Body)
		return refusal.Status, string(text), changes
	}
	if err != nil {
		return 0, err.Error(), changes
	}
	w := call.W.(*httptest.ResponseRecorder)
	return w.Code, w.Body.String(), changes
}

// Node refuses all of this to someone who holds only one node, so the harness
// has nothing to compare the answers with.
func TestOneNode(t *testing.T) {
	c := newCluster(t)
	act := ofOSD(actOnOSD, nil)
	for _, tt := range []struct {
		name, user string
		do         func(*api.Call) error
		body       string
		params     []string
		status     int
		says       string
		change     string
	}{
		{"an OSD of the node", "ann", act, `{"action":"out"}`, []string{"osdid", "1"}, 200, `"osd":1`, "POST /nodes/pve1/ceph/osd/1/out"},
		{"an OSD of another node", "ann", act, `{"action":"out","force":true}`, []string{"osdid", "2"}, 400, "osd.2 is not hosted by pve1", ""},
		{"the same for the whole cluster", "root", act, `{"action":"in"}`, []string{"osdid", "2"}, 200, `"osd":2`, "POST /nodes/pve1/ceph/osd/2/in"},
		{"another node", "ann", act, `{"action":"in"}`, []string{"osdid", "2", "node", "pve2"}, 403, "", ""},
		{"destroy one of another node", "ann", ofOSD(destroyOSD, found), "", []string{"osdid", "2"}, 400, "osd.2 is not hosted by pve1", ""},
		{"a service of the node", "ann", ofNode("storage.admin", service, found), `{"action":"stop","service":"osd.1"}`, nil, 200, `"service":"osd.1"`, "POST /nodes/pve1/ceph/stop service=osd.1"},
		{"a pool of the cluster", "ann", onCluster("storage.admin", deletePool, found), "", []string{"pool", "vms"}, 403, "", ""},
	} {
		status, body, changes := c.call(t, tt.user, tt.do, tt.body, tt.params...)
		if got := strings.Join(changes, "; "); status != tt.status || !strings.Contains(body, tt.says) || got != tt.change {
			t.Errorf("%s: %d %s, changed %q", tt.name, status, body, got)
		}
	}
}

// Ceph is asked before an OSD stops, whatever its number looks like.
func TestStopAsks(t *testing.T) {
	c := newCluster(t)
	c.answers["/nodes/pve1/ceph/cmd-safety"] = `{"safe":false}`
	stop := ofNode("storage.admin", service, found)
	for name, want := range map[string]int{"osd.1": 409, "osd.99999999999999999999": 400} {
		for _, action := range []string{"stop", "restart"} {
			if status, body, changes := c.call(t, "root", stop, `{"action":"`+action+`","service":"`+name+`"}`); status != want || len(changes) > 0 {
				t.Errorf("%s %s: %d %s, changed %q", action, name, status, body, changes)
			}
		}
	}
}

// A host whose name cannot go into a command is refused before anything else.
func TestNooutOfOddHost(t *testing.T) {
	c := newCluster(t)
	c.answers["/nodes/pve1/ceph/osd"] = `{"root":{"children":[{"type":"host","name":"pve1.a;b","children":[{"id":1,"type":"osd","status":"down","in":1}]}]}}`
	for name, do := range map[string]func(*request) error{"set": setNoout, "clear": clearNoout} {
		status, body, changes := c.call(t, "root", ofNode("node.manage", do, found), "")
		if status != 400 || !strings.Contains(body, "Invalid CRUSH host name") || !slices.Equal(changes, nil) {
			t.Errorf("%s: %d %s, changed %q", name, status, body, changes)
		}
	}
}
