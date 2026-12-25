package alerts

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func TestMeasure(t *testing.T) {
	node := tenant.Row{"cpu": 0.955, "mem": 50.0, "maxmem": 100.0, "disk": 1.0, "maxdisk": 4.0, "uptime": 129600.0}
	for _, tc := range []struct {
		metric, what string
		up           bool
		value        float64
		ok           bool
	}{
		{"cpu", "node", true, 95.5, true}, {"cpu", "node", false, 95.5, false}, {"memory", "node", true, 50, true}, {"disk", "guest", true, 25, true}, {"uptime", "node", true, 1.5, true},
		{"node_offline", "node", false, 1, true}, {"node_offline", "node", true, 0, true}, {"node_offline", "guest", false, 0, false},
		{"vm_stopped", "guest", true, 0, true}, {"vm_stopped", "node", false, 0, false}, {"other", "node", true, 0, false},
	} {
		if value, text, ok := measure(tc.metric, node, tc.what, "x", tc.up); ok != tc.ok || ok && (value != tc.value || !strings.Contains(text, "x")) {
			t.Errorf("%+v: %v %q %v", tc, value, text, ok)
		}
	}
	if _, _, ok := measure("disk", tenant.Row{"disk": 0.0, "maxdisk": 4.0}, "guest", "x", true); ok {
		t.Error("a virtual machine has a disk use")
	}
	if _, _, ok := measure("memory", tenant.Row{"mem": 1.0}, "node", "x", true); ok {
		t.Error("a share of nothing")
	}
	for operator, want := range map[string][3]bool{"gt": {false, false, true}, "gte": {false, true, true}, "lt": {true, false, false}, "lte": {true, true, false}, "eq": {false, true, false}, "neq": {true, false, true}, "": {}} {
		if got := [3]bool{reaches(89, operator, 90), reaches(90, operator, 90), reaches(91, operator, 90)}; got != want {
			t.Errorf("%q: %v", operator, got)
		}
	}
}

// lab is a stand-in for the resources of a cluster.
type lab struct {
	sync.Mutex
	away bool
	rows []map[string]any
}

func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.Lock()
	defer l.Unlock()
	if l.away || r.URL.Path != "/api2/json/cluster/resources" {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": l.rows})
}

func (l *lab) set(i int, key string, v any) {
	l.Lock()
	defer l.Unlock()
	l.rows[i][key] = v
}

func watched(t *testing.T) (*api.Kit, *lab, *watch) {
	t.Helper()
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	l := &lab{rows: []map[string]any{
		{"type": "node", "node": "pve1", "status": "online", "cpu": 0.95, "maxcpu": 4, "mem": 1, "maxmem": 10},
		{"type": "qemu", "vmid": 100, "node": "pve1", "name": "web", "pool": "apps", "status": "running", "cpu": 0.97},
		{"type": "qemu", "vmid": 101, "node": "pve1", "name": "db", "status": "running", "cpu": 0.1},
		{"type": "qemu", "vmid": 900, "node": "pve1", "name": "golden", "status": "stopped", "template": 1},
	}}
	s := httptest.NewTLSServer(l)
	s.Config.ErrorLog = nil
	t.Cleanup(s.Close)
	sealed, err := k.Keys.Encrypt("root@pam!t=secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, sealed); err != nil {
		t.Fatal(err)
	}
	return k, l, newWatch(k, func(context.Context) (bool, error) { return true, nil })
}

func ruleRow(id, tenant, metric, operator string, threshold float64, duration int, scope, target string) string {
	return fmt.Sprintf(`INSERT INTO alert_rules (id, tenant_id, name, metric, operator, threshold, duration, severity, scope_type, scope_target, created_at, updated_at)
		VALUES ('%s', '%s', 'Rule %s', '%s', '%s', %v, %d, 'critical', '%s', nullif('%s', ''), now(), now())`, id, tenant, id, metric, operator, threshold, duration, scope, target)
}

// open lists the alerts of a state as "tenant fingerprint".
func inState(t *testing.T, k *api.Kit, status string) (out []string) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(array_agg(tenant_id || ' ' || fingerprint ORDER BY tenant_id, fingerprint), '{}') FROM frontend_alerts WHERE status = $1`, status).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWatch(t *testing.T) {
	k, l, w := watched(t)
	apitest.Exec(t, k, ruleRow("busy", "default", "cpu", "gt", 90, 2, "all", ""))
	at := now()
	pass := func(later time.Duration) {
		t.Helper()
		at = at.Add(later)
		if err := w.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	want := func(what, status string, prints ...string) {
		t.Helper()
		if got := inState(t, k, status); !slices.Equal(got, prints) && len(got)+len(prints) > 0 {
			t.Errorf("%s: %s are %q, not %q", what, status, got, prints)
		}
	}
	const node, web = "default rule:busy:c:node:pve1", "default rule:busy:c:qemu:100"
	pass(0)
	pass(time.Minute)
	want("too early", "active")
	pass(time.Minute)
	want("after two minutes", "active", node, web)

	// A new process does not end them while it counts the minutes again.
	w = newWatch(k, w.take)
	pass(time.Minute)
	want("after a restart", "active", node, web)

	apitest.Exec(t, k, `UPDATE frontend_alerts SET status = 'acknowledged', acknowledged_by = 'Ada' WHERE entity_id = '100'`)
	l.Lock()
	l.away = true
	l.Unlock()
	pass(time.Minute)
	want("a silent cluster", "active", node)
	want("a silent cluster", "acknowledged", web)
	l.Lock()
	l.away = false
	l.Unlock()

	l.set(0, "cpu", 0.2)
	pass(time.Minute)
	want("a calm node", "resolved", node)
	want("a calm node", "acknowledged", web)
	l.set(0, "cpu", 0.99)
	for range 3 {
		pass(time.Minute)
	}
	want("too soon again", "active")
	pass(2 * time.Minute)
	want("later", "active", node)

	apitest.Exec(t, k, `UPDATE alert_rules SET enabled = false`)
	pass(time.Minute)
	want("without the rule", "resolved", node, web)
	want("without the rule", "active")
	var occurrences int
	if err := k.DB.QueryRow(t.Context(), `SELECT occurrences FROM frontend_alerts WHERE entity_id = 'pve1'`).Scan(&occurrences); err != nil || occurrences != 2 {
		t.Errorf("it opened %d times, %v", occurrences, err)
	}
}

func TestWatchScopes(t *testing.T) {
	k, l, w := watched(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('msp', 'msp', 'Other', 'msp', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c', 'One', 'one', 'apps')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1')`,
		// A tenant sees its own guests, and never a node or the guests of others.
		ruleRow("own", "acme", "cpu", "gte", 0, 0, "all", ""), ruleRow("spy", "acme", "node_offline", "gte", 0, 0, "all", ""), ruleRow("aim", "acme", "cpu", "gte", 0, 0, "vm", "c/101"),
		ruleRow("none", "msp", "cpu", "gte", 0, 0, "all", ""),
		ruleRow("one", "default", "cpu", "gte", 0, 0, "vm", "c/101"), ruleRow("here", "default", "memory", "gte", 0, 0, "node", "c/pve1"), ruleRow("away", "default", "cpu", "gte", 0, 0, "connection", "d"),
		ruleRow("off", "default", "vm_stopped", "eq", 1, 0, "all", ""), ruleRow("gone", "default", "node_offline", "eq", 1, 0, "all", ""))
	at := now()
	if err := w.pass(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	if got, want := inState(t, k, "active"), []string{"acme rule:own:c:qemu:100", "default rule:here:c:node:pve1", "default rule:one:c:qemu:101"}; !slices.Equal(got, want) {
		t.Errorf("open: %q", got)
	}
	l.set(2, "status", "stopped")
	l.Lock()
	l.away = true
	l.Unlock()
	for range 2 {
		if err := w.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	if got := inState(t, k, "active"); !slices.Contains(got, "default rule:gone:c:cluster:c") || len(got) != 4 {
		t.Errorf("open while the cluster is away: %q", got)
	}
	l.Lock()
	l.away = false
	l.Unlock()
	if err := w.pass(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	if got := inState(t, k, "active"); slices.Contains(got, "default rule:gone:c:cluster:c") || !slices.Contains(got, "default rule:off:c:qemu:101") || slices.Contains(got, "default rule:one:c:qemu:101") {
		t.Errorf("open afterwards: %q", got)
	}
	// Another process may have the lease.
	w.take = func(context.Context) (bool, error) { return false, nil }
	apitest.Exec(t, k, `DELETE FROM alert_rules`)
	if err := w.pass(t.Context(), at); err != nil || len(inState(t, k, "resolved")) != 2 {
		t.Errorf("without the lease: %q %v", inState(t, k, "resolved"), err)
	}
}

// answerOf calls a route as root and returns the answer.
func answerOf(t *testing.T, k *api.Kit, do func(*api.Call) error, body string) (string, error) {
	t.Helper()
	c := apitest.Call(t, k, body)
	err := do(c)
	return c.W.(*httptest.ResponseRecorder).Body.String(), err
}

func TestMessages(t *testing.T) {
	k, l, w := watched(t)
	var (
		mu    sync.Mutex
		got   []map[string]any
		fails = false
	)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fails {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		got = append(got, v)
	}))
	defer hook.Close()
	letters, port := mailServer(t)
	setup := fmt.Sprintf(`{"email": {"enabled": true, "host": "127.0.0.1", "port": %d, "security": "none", "user": "ada", "password": "mail-secret", "from": "ProxCenter <pc@example.test>", "to": ["a@example.test", "b@example.test"]},
		"webhooks": [{"name": "Chat", "url": "%s/hook-secret"}], "severity": "warning", "resolved": true}`, port, hook.URL)
	out, err := answerOf(t, k, changeMessages, setup)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := k.DB.QueryRow(t.Context(), `SELECT value::text FROM settings WHERE key = 'alert_messages'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	read, err := answerOf(t, k, showMessages, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{out, stored, read} {
		if strings.Contains(text, "mail-secret") || strings.Contains(text, "hook-secret") {
			t.Errorf("a secret shows in %s", text)
		}
	}
	if !strings.Contains(read, `"hasPassword":true`) || !strings.Contains(read, `"host":"127.0.0.1:`) {
		t.Errorf("read %s", read)
	}

	apitest.Exec(t, k, ruleRow("busy", "default", "cpu", "gt", 90, 0, "vm", "c/100"), ruleRow("quiet", "default", "cpu", "gt", 90, 0, "node", "c/pve1"),
		`INSERT INTO alert_silences (id, tenant_id, fingerprint, silenced_by) VALUES ('s', 'default', 'rule:quiet:c:node:pve1', 'user')`)
	at := now()
	pass := func() {
		t.Helper()
		if err := w.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	pass() // nothing new
	if len(got) != 1 || got[0]["title"] != `ProxCenter: Processor use of web is 97 % (rule "Rule busy")` || strings.Contains(fmt.Sprint(got[0]), "pve1") {
		t.Fatalf("messages %v", got)
	}
	letter := <-letters
	for _, want := range []string{"AUTH PLAIN", "MAIL FROM:<pc@example.test>", "RCPT TO:<a@example.test>", "RCPT TO:<b@example.test>", "Subject: ProxCenter: Processor use of web", "- Critical, lab: Processor use"} {
		if !strings.Contains(letter, want) {
			t.Errorf("the letter has no %q:\n%s", want, letter)
		}
	}

	// What fails is sent later, but not for ever.
	mu.Lock()
	fails = true
	mu.Unlock()
	l.set(1, "cpu", 0.1)
	pass()
	<-letters
	mu.Lock()
	fails = false
	mu.Unlock()
	pass()
	if len(got) != 2 || !strings.HasPrefix(fmt.Sprint(got[1]["title"]), "ProxCenter: ended:") {
		t.Errorf("messages %v", got)
	}
	w.post.waiting["gone"] = []message{{at: at}}
	fails = true
	var chat string
	if err := k.DB.QueryRow(t.Context(), `SELECT value->'webhooks'->0->>'id' FROM settings WHERE key = 'alert_messages'`).Scan(&chat); err != nil {
		t.Fatal(err)
	}
	w.post.waiting[chat] = []message{{at: at.Add(-2 * time.Hour)}, {at: at}}
	pass()
	if len(w.post.waiting) != 1 || len(w.post.waiting[chat]) != 1 {
		t.Errorf("still waiting: %v", w.post.waiting)
	}

	out, err = answerOf(t, k, tryMessages, "")
	if err != nil || !strings.Contains(out, `"success":true`) || !strings.Contains(out, `it answered 502`) {
		t.Errorf("test: %s %v", out, err)
	}
	<-letters
	hook.Close()
	if out, _ = answerOf(t, k, tryMessages, ""); strings.Contains(out, "hook-secret") {
		t.Errorf("an error shows the secret of an address: %s", out)
	}
	<-letters
}

func TestTheSetupOfMessages(t *testing.T) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	const good = `{"email": {"enabled": true, "host": "mail.example.test", "security": "tls", "user": "ada", "password": "pw", "from": "a@example.test", "to": ["b@example.test"]}, "webhooks": [{"name": "Chat", "url": "https://chat.example.test/x"}]}`
	if _, err := answerOf(t, k, changeMessages, good); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := k.DB.QueryRow(t.Context(), `SELECT value->'webhooks'->0->>'id' FROM settings WHERE key = 'alert_messages'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	without := strings.Replace(good, `"password": "pw", `, ``, 1)
	keep := strings.Replace(without, `{"name": "Chat", "url": "https://chat.example.test/x"}`, `{"name": "Room", "id": "`+id+`"}`, 1)
	if _, err := answerOf(t, k, changeMessages, keep); err != nil {
		t.Error(err)
	}
	m, err := loadMessages(t.Context(), k.DB)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := k.Keys.Decrypt(m.Mail.Password)
	address, _ := k.Keys.Decrypt(m.Hooks[0].URL)
	if password != "pw" || address != "https://chat.example.test/x" || m.Hooks[0].Name != "Room" || m.Mail.Port != 587 {
		t.Errorf("kept %q %q %+v", password, address, m)
	}
	for name, body := range map[string]string{
		"another server gets the password": strings.Replace(without, "mail.example.test", "evil.example.test", 1),
		"no encryption":                    strings.Replace(without, `"tls"`, `"none"`, 1),
		"no recipient":                     strings.Replace(good, `["b@example.test"]`, `[]`, 1),
		"a recipient with a header":        strings.Replace(good, `["b@example.test"]`, `["b@example.test\r\nBcc: c@example.test"]`, 1),
		"a sender with a header":           strings.Replace(good, `"a@example.test"`, `"a@example.test\r\nBcc: c@example.test"`, 1),
		"a file":                           strings.Replace(good, "https://chat.example.test/x", "file:///etc/passwd", 1),
		"no address":                       strings.Replace(good, `, "url": "https://chat.example.test/x"`, ``, 1),
		"an unknown field":                 `{"mail": {}}`,
		"an unknown severity":              `{"severity": "bad"}`,
		"no object":                        `[]`,
	} {
		if _, err := answerOf(t, k, changeMessages, body); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// Only a super admin of the provider sets this up.
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`, `DELETE FROM rbac_user_roles`)
	for name, do := range map[string]func(*api.Call) error{"read": showMessages, "change": changeMessages, "test": tryMessages} {
		if _, err := answerOf(t, k, do, good); err == nil {
			t.Errorf("anyone may %s", name)
		}
	}
	apitest.Exec(t, k, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('root', 'root', 'role_super_admin', 'global', 'acme', now())`)
	c := apitest.Call(t, k, good)
	c.Caller.Tenant = "acme"
	if err := changeMessages(c); err == nil {
		t.Error("another tenant may change it")
	}
}

// mailServer takes letters. Each comes with the commands before it.
func mailServer(t *testing.T) (<-chan string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	out := make(chan string, 10)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r, all, inside := bufio.NewReader(conn), strings.Builder{}, false
				say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
				say("220 test")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					all.WriteString(line)
					switch word := strings.ToUpper(strings.TrimSpace(line)); {
					case inside:
						if word == "." {
							inside = false
							out <- all.String()
							say("250 ok")
						}
					case strings.HasPrefix(word, "EHLO"):
						say("250-test\r\n250 AUTH PLAIN")
					case strings.HasPrefix(word, "AUTH"):
						say("235 ok")
					case word == "DATA":
						inside = true
						say("354 go")
					case word == "QUIT":
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return out, l.Addr().(*net.TCPAddr).Port
}

func TestOthers(t *testing.T) {
	k, _, w := watched(t)
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`)
	found, failing := map[string][]Finding{"default": {{Key: "p:100", Severity: "warn", Message: "The copy is old", Source: "lab", Kind: "qemu", ID: "100", Name: "web"}}, "acme": {{Key: "p:7", Severity: "crit", Message: "None", Source: "lab", Kind: "qemu", ID: "7", Name: "x"}}}, false
	Also(k, "replication", func(context.Context) (map[string][]Finding, error) {
		if failing {
			return nil, errors.New("away")
		}
		return found, nil
	})
	at := now()
	pass := func() {
		t.Helper()
		at = at.Add(10 * time.Minute)
		if err := w.pass(t.Context(), at); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	both := []string{"acme replication:p:7", "default replication:p:100"}
	if got := inState(t, k, "active"); !slices.Equal(got, both) {
		t.Errorf("the alerts are %q", got)
	}
	failing = true
	pass()
	if got := inState(t, k, "active"); !slices.Equal(got, both) {
		t.Errorf("after a failed check the alerts are %q", got)
	}
	failing = false
	delete(found, "acme")
	pass()
	if got := inState(t, k, "resolved"); !slices.Equal(got, both[:1]) {
		t.Errorf("ended are %q", got)
	}
	if got := inState(t, k, "active"); !slices.Equal(got, both[1:]) {
		t.Errorf("still open are %q", got)
	}
}
