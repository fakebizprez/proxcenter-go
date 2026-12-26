package tasks

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// TestSaysWhatItCouldNotRead asks for the tasks of a cluster that answers a part of the
// questions. An empty list must not look like one of a cluster where nothing happens,
// and a tenant hears that something is missing, but not from which host.
func TestSaysWhatItCouldNotRead(t *testing.T) {
	k := apitest.New(t)
	Register(k)
	refused := map[string]bool{}
	start := time.Now().Add(-time.Minute).Unix()
	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		if refused[path] {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"message":"pve1: no quorum"}`)
			return
		}
		task := map[string]any{"upid": "UPID:pve1:1:2:3:qmstart:100:root@pam:", "node": "pve1", "type": "qmstart", "id": "100", "user": "root@pam", "starttime": start}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"/nodes":             []any{map[string]any{"node": "pve1", "status": "online"}, map[string]any{"node": "pve2", "status": "online"}},
			"/cluster/resources": []any{map[string]any{"type": "qemu", "vmid": 100, "node": "pve1", "name": "web-01", "pool": "apps"}},
			"/cluster/tasks":     []any{task}, "/nodes/pve1/tasks": []any{task}, "/nodes/pve2/tasks": []any{},
		}[path]})
	}))
	defer pve.Close()
	apitest.Connect(t, k, "c1", pve.URL, "root@pam!t:x")
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled) VALUES ('v', 'acme', 'c1', 'Apps', 'apps', 'apps', true)`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('v', 'v', 'pve1')`,
		`INSERT INTO users (id, email, name, role, created_at, updated_at) VALUES ('anna', 'anna@example.test', 'Anna', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('anna', 'acme', true, now())`,
		`INSERT INTO rbac_permissions (id, name, category, created_at) VALUES ('p', 'connection.view', 'connection', now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r', 'r', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r', id FROM rbac_permissions WHERE name = 'connection.view'`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('anna', 'anna', 'r', 'global', 'acme', now())`)

	const all, own = "/cluster/tasks", "/nodes/pve1/tasks"
	for _, tt := range []struct {
		name, refused   string
		route           string
		provider, owner string // what each of them hears that is missing
	}{
		{"everything answers", "", "events", "", ""},
		{"everything answers", "", "events/archive", "", ""},
		{"everything answers", "", "tasks/running", "", ""},
		{"a list of the cluster that the hosts have too", all, "events", "", ""},
		{"no list", all + " /nodes", "events", "c1/", "c1/"},
		{"no list", all + " /nodes", "tasks/running", "c1/", "c1/"},
		{"no list of a host", all + " " + own, "events", "c1/pve1", "c1/"},
		{"no list of a host that the tenant does not have", all + " /nodes/pve2/tasks", "events", "c1/pve2", ""},
		{"no guests", "/cluster/resources", "events", "", "c1/"}, // the provider sees tasks without the names
		{"no guests", "/cluster/resources", "events/archive", "", "c1/"},
		{"no guests", "/cluster/resources", "tasks/running", "", "c1/"},
	} {
		clear(refused)
		for path := range strings.FieldsSeq(tt.refused) {
			refused[path] = true
		}
		for who, want := range map[string]string{"root": tt.provider, "anna": tt.owner} {
			w := apitest.Ask(t, k, who, "GET", "/api/v1/"+tt.route, "")
			var answer struct {
				Data []any
				Meta struct {
					Unavailable []struct{ ConnectionName, Node string }
				}
			}
			if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || w.Code != 200 {
				t.Fatalf("%s, %s for %s: %d %s", tt.name, tt.route, who, w.Code, w.Body)
			}
			got := ""
			for _, u := range answer.Meta.Unavailable {
				got += u.ConnectionName + "/" + u.Node
			}
			if got != want {
				t.Errorf("%s, %s for %s: %q is missing, want %q", tt.name, tt.route, who, got, want)
			}
			if (len(answer.Data) == 0) != (tt.refused != "" && want == "c1/" || want == "c1/pve1") {
				t.Errorf("%s, %s for %s: %d tasks", tt.name, tt.route, who, len(answer.Data))
			}
		}
	}
}
