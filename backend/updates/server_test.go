package updates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// vault is a Backup Server that changes with what it is told.
type vault struct {
	*stage
	mu       sync.Mutex
	booted   time.Time
	other    bool // another machine answers over SSH
	packages []pack
	kernel   bool
	upgrade  string
	fails    bool
	tasks    int // how often a backup is still running when somebody asks
	broken   string
	did      []string
}

func newVault(t *testing.T) *vault {
	s := newStage(t)
	v := &vault{stage: s, booted: time.Now().Add(-time.Hour), packages: []pack{{"curl", "1", "2"}, {"proxmox-backup-server", "4.0.1", "4.1.0"}}, kernel: true, upgrade: "UNKNOWN"}
	server := httptest.NewTLSServer(http.HandlerFunc(v.answer))
	t.Cleanup(server.Close)
	sealed, err := s.k.Keys.Encrypt("root@pam!t:secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.k.DB.Exec(t.Context(), `INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('b', 'vault', 'pbs', $1, true, $2, now())`, server.URL, sealed); err != nil {
		t.Fatal(err)
	}
	s.r.shell = v.shell
	return v
}

func (v *vault) version() string {
	for _, p := range v.packages {
		if p.Name == "proxmox-backup-server" {
			return p.Old
		}
	}
	return "4.1.0"
}

func (v *vault) answer(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	reply := func(x any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": x}) }
	switch what := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api2/json"); what {
	case "GET /nodes/localhost/status":
		reply(map[string]any{"uptime": int(time.Since(v.booted).Seconds()) + 1})
	case "GET /nodes/localhost/tasks":
		rows := []any{map[string]any{"worker_type": "termproxy"}}
		if v.tasks > 0 {
			v.tasks--
			rows = append(rows, map[string]any{"worker_type": "backup", "worker_id": "vm/100"})
		}
		reply(rows)
	case "POST /nodes/localhost/apt/update":
		reply("UPID:vault:1:")
	case "GET /nodes/localhost/tasks/UPID:vault:1:/status":
		reply(map[string]any{"status": "stopped", "exitstatus": "OK"})
	case "GET /nodes/localhost/apt/update":
		reply(append([]pack{}, v.packages...))
	case "GET /status/datastore-usage":
		row := map[string]any{"store": "main"}
		if v.broken != "" {
			row["error"] = v.broken
		}
		reply([]any{row})
	default:
		v.t.Errorf("nobody answers %s", what)
		http.Error(w, "", http.StatusNotFound)
	}
}

func (v *vault) shell(_ context.Context, _ proxmox.Connection, node string, _ bool, c nodessh.Command) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if node != theServer {
		return "", errors.New("this is no node")
	}
	switch c.Op {
	case nodessh.OpServer:
		up := time.Since(v.booted).Seconds()
		if v.other {
			up += 5000
		}
		return fmt.Sprintf("%s\n%.2f 1.00\n", v.version(), up), nil
	case nodessh.OpUpgradeStatus:
		return v.upgrade + "\n---SEPARATOR---\nE: broken\n---SEPARATOR---\n" + map[bool]string{true: "YES", false: "NO"}[v.kernel && len(v.packages) == 0], nil
	case nodessh.OpUpgrade:
		v.did = append(v.did, "upgrade")
		if v.upgrade = "FAILED"; !v.fails {
			v.upgrade, v.packages = "COMPLETED", nil
		}
		return "", nil
	case nodessh.OpReboot:
		v.did, v.booted, v.kernel = append(v.did, "reboot"), time.Now().Add(2*time.Minute), false
		// The clock of the test cannot wait a minute, so the server started later than now.
		v.booted = time.Now().Add(-time.Second)
		return "", errors.New("the connection is gone")
	}
	return "", errors.New("no such command")
}

func (v *vault) expect(id, status, problem, did string) {
	v.t.Helper()
	one := v.settled(id)
	v.mu.Lock()
	defer v.mu.Unlock()
	if got := strings.Join(v.did, " "); one.Status != status || !strings.Contains(one.Problem, problem) || got != did {
		v.t.Errorf("the run is %s with %q after %q, not %s with %q after %q", one.Status, one.Problem, got, status, problem, did)
	}
	v.did = nil
}

const updateIt = `{"connection":"b","kind":"backup-server","restart":true}`

func TestUpdateOfABackupServer(t *testing.T) {
	v := newVault(t)
	v.tasks = 3
	id := v.start(updateIt)
	v.expect(id, done, "", "upgrade reboot")
	if n := v.settled(id).Nodes[0]; n.Before != "4.0.1" || n.After != "4.1.0" || n.Packages != 2 || n.State != finished {
		t.Errorf("%+v", n)
	}
	var waited int
	if err := v.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM cluster_run_lines WHERE text = 'Waiting for: backup vm/100.'`).Scan(&waited); err != nil || waited != 1 {
		t.Errorf("the log says %d times that a backup runs, %v", waited, err)
	}
	v.expect(v.start(updateIt), done, "", "")
	v.kernel, v.booted = true, time.Now().Add(-time.Hour)
	v.expect(v.start(`{"connection":"b","kind":"backup-server"}`), done, "", "")
	v.expect(v.start(updateIt), done, "", "reboot")
}

func TestBackupServerThatIsNotWell(t *testing.T) {
	for name, tt := range map[string]struct {
		set          func(*vault)
		problem, did string
	}{
		"another machine":     {func(v *vault) { v.other = true }, "Another machine answers over SSH", ""},
		"a new main version":  {func(v *vault) { v.packages[1].New = "5.0.1" }, "Backup Server 5.0.1, a new main version", ""},
		"it installs already": {func(v *vault) { v.upgrade = "RUNNING" }, "already installing", ""},
		"a backup never ends": {func(v *vault) { v.tasks = 1 << 30 }, "still at work", ""},
		"the updates fail":    {func(v *vault) { v.fails = true }, "E: broken", "upgrade"},
		"a datastore is gone": {func(v *vault) { v.broken = "not mounted" }, "main (not mounted)", "upgrade reboot"},
	} {
		t.Run(name, func(t *testing.T) {
			v := newVault(t)
			tt.set(v)
			id := v.start(updateIt)
			v.expect(id, failed, tt.problem, tt.did)
			v.press(v.r.end, id, "{}")
			v.expect(id, ended, "", "")
		})
	}
	// A run goes on where it stopped, and restarts nothing twice.
	v := newVault(t)
	v.broken = "not mounted"
	id := v.start(updateIt)
	v.expect(id, failed, "not mounted", "upgrade reboot")
	v.mu.Lock()
	v.broken = ""
	v.mu.Unlock()
	v.press(v.r.resume, id, "")
	v.expect(id, done, "", "")
}

func TestPreviewOfABackupServer(t *testing.T) {
	v := newVault(t)
	v.tasks = 1
	c := apitest.Call(t, v.k, "")
	c.R.URL.RawQuery = "connection=b"
	if err := v.r.previewServer(c); err != nil {
		t.Fatal(err)
	}
	const want = `{"data":{"version":"4.0.1","packages":2,"leap":"","restart":false,"tasks":["backup vm/100"],"problem":""}}`
	if got := strings.TrimSpace(c.W.(*httptest.ResponseRecorder).Body.String()); got != want || len(v.did) != 0 {
		t.Errorf("%s after %q", got, v.did)
	}
	if err := v.r.start(apitest.Call(t, v.k, `{"connection":"c","kind":"backup-server"}`)); err == nil {
		t.Error("a cluster is updated as a Backup Server")
	}
}

func TestRightsOnABackupServer(t *testing.T) {
	v := newVault(t)
	apitest.Exec(t, v.k,
		`INSERT INTO rbac_permissions (id, name, category) SELECT p, p, 'x' FROM unnest(ARRAY['automation.view', 'node.view', 'vm.view', 'backup.view', 'automation.execute', 'node.manage']) p ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) SELECT r, r, now(), now() FROM unnest(ARRAY['see', 'run']) r`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'see', p FROM unnest(ARRAY['automation.view', 'node.view', 'vm.view', 'backup.view']) p`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'run', p FROM unnest(ARRAY['automation.execute', 'node.manage']) p`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT u, u || '@example.test', 'user', now(), now() FROM unnest(ARRAY['see', 'cluster', 'run']) u`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT u, 'default', true, now() FROM unnest(ARRAY['see', 'cluster', 'run']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) SELECT u, u, 'see', 'global', 'default', now() FROM unnest(ARRAY['see', 'cluster', 'run']) u`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('c2', 'cluster', 'run', 'connection', 'c', 'default', now()), ('r2', 'run', 'run', 'global', NULL, 'default', now())`)
	for user, want := range map[string]bool{"see": false, "cluster": false, "run": true} {
		c := apitest.Call(t, v.k, "")
		c.Caller.UserID = user
		if err := mayRun(c, backup, "b", false); (err == nil) != want {
			t.Errorf("%s: %v", user, err)
		}
	}
}
