package changelog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// stand is a cluster whose answers a test changes. An empty one is a failure.
type stand struct {
	sync.Mutex
	says map[string]string
}

func (s *stand) set(pairs ...string) {
	s.Lock()
	defer s.Unlock()
	for i := 0; i < len(pairs); i += 2 {
		s.says[pairs[i]] = pairs[i+1]
	}
}

func lab(t *testing.T) (*api.Kit, *stand) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	cluster := &stand{says: map[string]string{
		"/cluster/resources":               `[{"type":"node","node":"a","status":"online"},{"type":"node","node":"b","status":"online"},{"type":"qemu","vmid":100,"node":"a","name":"web","pool":"front"},{"type":"lxc","vmid":200,"node":"b","name":"dns"},{"type":"storage","storage":"local"}]`,
		"/cluster/tasks":                   `[]`,
		"/storage":                         `[{"storage":"local","type":"dir","digest":"1"}]`,
		"/pools":                           `[{"poolid":"front"}]`,
		"/cluster/backup":                  `[]`,
		"/cluster/ha/resources":            `[]`,
		"/access/users":                    `[{"userid":"root@pam","enable":1,"keys":"x"}]`,
		"/access/groups":                   `[]`,
		"/access/roles":                    `[]`,
		"/access/acl":                      `[{"path":"/","ugid":"ada@pve","roleid":"PVEAdmin","type":"user","propagate":1}]`,
		"/cluster/firewall/rules":          `[{"pos":0,"type":"in","action":"ACCEPT","enable":1,"dport":"22"}]`,
		"/cluster/firewall/aliases":        `[]`,
		"/cluster/options":                 `{"keyboard":"en-us"}`,
		"/cluster/firewall/options":        `{"enable":1}`,
		"/cluster/firewall/groups":         `[{"group":"web","digest":"1"}]`,
		"/cluster/firewall/groups/web":     `[{"pos":0,"type":"in","action":"ACCEPT","enable":1,"macro":"HTTP"}]`,
		"/cluster/firewall/ipset":          `[{"name":"office"}]`,
		"/cluster/firewall/ipset/office":   `[{"cidr":"10.0.0.0/8"},{"cidr":"10.1.0.0/16","nomatch":1}]`,
		"/nodes/a/network":                 `[{"iface":"vmbr0","type":"bridge","active":1,"cidr":"10.0.0.1/24"}]`,
		"/nodes/b/network":                 `[]`,
		"/nodes/a/dns":                     `{"dns1":"1.1.1.1"}`,
		"/nodes/b/dns":                     `{"dns1":"1.1.1.1"}`,
		"/nodes/a/qemu/100/config":         `{"cores":2,"memory":"2048","digest":"1","description":"the password is swordfish","meta":"ctime=1"}`,
		"/nodes/a/qemu/100/firewall/rules": `[]`,
		"/nodes/b/lxc/200/config":          `{"hostname":"dns","lxc":[["lxc.apparmor.profile","x"]]}`,
		"/nodes/b/lxc/200/firewall/rules":  `[]`,
		"/nodes/b/qemu/100/firewall/rules": `[]`,
		"/nodes/a/qemu/101/config":         `{"cores":1}`,
		"/nodes/a/qemu/101/firewall/rules": `[]`,
	}}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cluster.Lock()
		defer cluster.Unlock()
		text := cluster.says[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		if r.Method != http.MethodGet {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		if text == "" {
			http.Error(w, "", http.StatusNotImplemented)
			return
		}
		_, _ = io.WriteString(w, `{"data":`+text+`}`)
	}))
	t.Cleanup(s.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, sealed); err != nil {
		t.Fatal(err)
	}
	return k, cluster
}

// lines returns what a pass wrote, as texts.
func lines(t *testing.T, k *api.Kit, after int64) (out []string, last int64) {
	t.Helper()
	all, err := Find(t.Context(), k, map[string]string{"c": "lab"}, time.Now().Add(-time.Hour), time.Now().Add(9*time.Hour), "", "", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	last = after
	for _, c := range all {
		if c.ID <= after {
			continue
		}
		last = max(last, c.ID)
		text := c.Action + " " + c.Kind + " " + c.Object
		for _, f := range c.Fields {
			if f.Hidden {
				text += fmt.Sprintf("; %s", f.Key)
			} else {
				text += fmt.Sprintf("; %s: %q to %q", f.Key, f.Before, f.After)
			}
		}
		if len(c.Who) > 0 {
			text += " by " + strings.Join(c.Who, ", ")
		}
		out = append(out, text)
	}
	return out, last
}

func TestWatch(t *testing.T) {
	k, cluster := lab(t)
	w := &watch{kit: k}
	at, last := time.Now().UTC().Truncate(time.Second), int64(0)
	pass := func(name string, want ...string) {
		t.Helper()
		at = at.Add(10 * time.Minute)
		if err := w.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
		var got []string
		got, last = lines(t, k, last)
		left := map[string]int{}
		for _, g := range got {
			left[g]++
		}
		for _, l := range want {
			left[l]--
		}
		for text, n := range left {
			if n > 0 {
				t.Errorf("%s: %q is one too many", name, text)
			} else if n < 0 {
				t.Errorf("%s: %q is missing in %q", name, text, got)
			}
		}
	}
	pass("the first reading")
	pass("nothing changed")

	cluster.set("/nodes/a/qemu/100/config", `{"cores":4,"memory":"2048","digest":"2","description":"the password is tuna","meta":"ctime=2"}`,
		"/cluster/tasks", fmt.Sprintf(`[{"id":"100","type":"qmconfig","user":"ada@pve","endtime":%d},{"id":"100","type":"vncproxy","user":"eve@pve"},{"id":"100","type":"qmconfig","user":"old@pve","endtime":1},{"id":"200","type":"vzconfig","user":"eve@pve"},{"id":"100","type":"qmmove","user":"bob@pve","tokenid":"ci"}]`, at.Unix()+5))
	pass("a guest", `changed guest 100; cores: "2" to "4"; description by ada@pve, bob@pve!ci`)

	cluster.set("/cluster/tasks", `[]`, "/storage", `[{"storage":"local","type":"dir","digest":"2"},{"storage":"nfs","type":"nfs","server":"10.0.0.9"}]`,
		"/access/acl", `[{"path":"/","ugid":"ada@pve","roleid":"Administrator","type":"user","propagate":1}]`,
		"/cluster/firewall/rules", `[{"pos":0,"type":"in","action":"DROP","enable":0,"dport":"22"},{"pos":1,"type":"in","action":"DROP","enable":0,"dport":"22"}]`,
		"/cluster/firewall/options", `{"enable":0}`,
		"/cluster/firewall/ipset/office", `[{"cidr":"10.1.0.0/16","nomatch":1},{"cidr":"10.0.0.0/8"},{"cidr":"192.168.0.0/16"}]`,
		"/nodes/a/network", `[{"iface":"vmbr0","type":"bridge","cidr":"10.0.0.2/24"}]`)
	pass("the cluster",
		`added storage nfs; server: "" to "10.0.0.9"; storage: "" to "nfs"; type: "" to "nfs"`,
		`added permission ada@pve has Administrator on /; path: "" to "/"; propagate: "" to "1"; roleid: "" to "Administrator"; type: "" to "user"; ugid: "" to "ada@pve"`,
		`removed permission ada@pve has PVEAdmin on /; path: "/" to ""; propagate: "1" to ""; roleid: "PVEAdmin" to ""; type: "user" to ""; ugid: "ada@pve" to ""`,
		`added firewall-rule (off) in DROP dport=22; action: "" to "DROP"; dport: "" to "22"; enable: "" to "0"; type: "" to "in"`,
		`added firewall-rule (off) in DROP dport=22 (2); action: "" to "DROP"; dport: "" to "22"; enable: "" to "0"; type: "" to "in"`,
		`removed firewall-rule in ACCEPT dport=22; action: "ACCEPT" to ""; dport: "22" to ""; enable: "1" to ""; type: "in" to ""`,
		`changed firewall-options ; enable: "1" to "0"`,
		`changed firewall-set office; addresses: "!10.1.0.0/16\n10.0.0.0/8" to "!10.1.0.0/16\n10.0.0.0/8\n192.168.0.0/16"`,
		`changed network a/vmbr0; cidr: "10.0.0.1/24" to "10.0.0.2/24"`)

	// What does not answer did not change.
	cluster.set("/storage", "", "/nodes/a/network", "", "/nodes/a/dns", "", "/nodes/a/qemu/100/config", "", "/cluster/firewall/groups/web", "", "/access/roles", "")
	pass("half of it is away")
	cluster.set("/cluster/resources", "")
	pass("all of it is away")

	cluster.set("/cluster/resources", `[{"type":"node","node":"a","status":"online"},{"type":"node","node":"b","status":"online"},{"type":"node","node":"c","status":"offline"},{"type":"qemu","vmid":100,"node":"b","name":"web"},{"type":"qemu","vmid":101,"node":"a","name":"new"},{"type":"qemu","vmid":300,"node":"c","name":"far"}]`,
		"/nodes/b/qemu/100/config", `{"cores":4,"memory":"2048","description":"the password is tuna"}`, "/nodes/b/qemu/100/firewall/rules", `[{"type":"in","action":"DROP","enable":1}]`,
		"/access/roles", `[{"roleid":"Mine","privs":"VM.Audit"}]`)
	pass("moved, made and deleted", `changed guest 100; firewall rules: "" to "in DROP"; node: "a" to "b"; pool: "front" to ""`,
		`added guest 101; cores: "" to "1"; node: "" to "a"`,
		`removed guest 200; hostname: "dns" to ""; lxc: "[[\"lxc.apparmor.profile\",\"x\"]]" to ""; node: "b" to ""`,
		`added role Mine; privs: "" to "VM.Audit"; roleid: "" to "Mine"`)

	// Node c was there all the time, and is read for the first time now.
	cluster.set("/nodes/c/network", `[{"iface":"vmbr0","type":"bridge"}]`, "/nodes/c/dns", `{"dns1":"1.1.1.1"}`, "/nodes/c/qemu/300/config", `{"cores":1}`, "/nodes/c/qemu/300/firewall/rules", `[]`)
	pass("a node that comes back")
	cluster.set("/nodes/c/network", `[{"iface":"vmbr0","type":"bridge"},{"iface":"vmbr1","type":"bridge"}]`, "/nodes/c/qemu/300/config", `{"cores":2}`)
	pass("and is changed", `added network c/vmbr1; type: "" to "bridge"`, `changed guest 300; cores: "1" to "2"`)

	var secrets int
	if err := k.DB.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM change_objects WHERE fields::text ~ 'swordfish|tuna') + (SELECT count(*) FROM change_log WHERE fields::text ~ 'swordfish|tuna|sha256')`).Scan(&secrets); err != nil || secrets != 0 {
		t.Errorf("%d rows with secrets, %v", secrets, err)
	}
	w.cleaned = time.Time{}
	at = at.Add(keep)
	if err := w.pass(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	var old int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM change_log WHERE at < $1`, at.Add(-keep)).Scan(&old); err != nil || old != 0 {
		t.Errorf("%d old lines, %v", old, err)
	}
}

func TestRoute(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', 'https://pve', '', now()), ('d', 'other', 'pve', 'https://d', '', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('connection.view', 'connection.view', 'x') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('viewer', 'viewer', false, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('viewer', 'connection.view')`,
		`INSERT INTO users (id, email, role, created_at, updated_at) SELECT v, v || '@example.test', 'user', now(), now() FROM unnest(ARRAY['one', 'node', 'none']) v`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT v, 'default', true, now() FROM unnest(ARRAY['one', 'node', 'none']) v`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('one', 'one', 'viewer', 'connection', 'c', 'default', now()), ('node', 'node', 'viewer', 'node', 'c:pve1', 'default', now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO change_log (connection_id, at, since, kind, object, name, action, fields, who) SELECT c, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', 'guest', n::text, 'g', 'changed', '[]', '{}' FROM unnest(ARRAY['c', 'd']) c, generate_series(1, 3) n`)
	ask := func(user, tenant, query string) (count int, more bool, status int) {
		c := apitest.Call(t, k, "")
		c.Caller.UserID, c.Caller.Tenant, c.R.URL.RawQuery = user, tenant, query
		if err := list(c); err != nil {
			if !api.IsRefusal(err) {
				var refused *api.Refusal
				if !errors.As(err, &refused) {
					t.Fatal(err)
				}
				return 0, false, refused.Status
			}
			return 0, false, 403
		}
		var out struct {
			Data []Change
			More bool
		}
		if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, one := range out.Data {
			if user == "one" && one.Connection != "c" {
				t.Errorf("%s sees %+v", user, one)
			}
		}
		return len(out.Data), out.More, 0
	}
	for _, tc := range []struct {
		user, tenant, query string
		count               int
		more                bool
		status              int
	}{
		{"root", "default", "", 6, false, 0},
		{"root", "default", "connection=d", 3, false, 0},
		{"root", "default", "connection=d&object=2&kind=guest", 1, false, 0},
		{"root", "default", "limit=4", 4, true, 0},
		{"root", "default", "limit=4&before=3", 2, false, 0},
		{"root", "default", "limit=x", 0, false, 400},
		{"root", "default", "before=x", 0, false, 400},
		{"root", "default", "connection=no", 0, false, 403},
		{"one", "default", "", 3, false, 0},
		{"one", "default", "connection=d", 0, false, 403},
		{"node", "default", "", 0, false, 0},
		{"none", "default", "", 0, false, 403},
		{"root", "acme", "", 0, false, 403},
	} {
		if count, more, status := ask(tc.user, tc.tenant, tc.query); count != tc.count || more != tc.more || status != tc.status {
			t.Errorf("%s in %s with %q: %d %v %d", tc.user, tc.tenant, tc.query, count, more, status)
		}
	}
}
