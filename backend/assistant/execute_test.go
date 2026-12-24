package assistant

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
)

// lab is a server with one cluster, on which one guest runs.
type lab struct {
	*api.Kit
	mu     sync.Mutex
	name   string // of the guest
	reboot func(w http.ResponseWriter)
	asked  int // to reboot it
}

func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var data any
	switch path := strings.TrimPrefix(r.URL.Path, "/api2/json"); path {
	case "/nodes":
		data = []any{row{"node": "pve1", "status": "online"}}
	case "/cluster/resources":
		data = []any{row{"type": "qemu", "vmid": 100, "name": l.name, "node": "pve1", "status": "running"}, row{"type": "node", "node": "pve1", "status": "online"}}
	case "/nodes/pve1/qemu/100/status/reboot":
		l.asked++
		if l.reboot != nil {
			l.reboot(w)
			return
		}
		data = "UPID:pve1:1:1:1:qmreboot:100:root@pam:"
	}
	_ = json.NewEncoder(w).Encode(row{"data": data})
}

func newLab(t *testing.T) *lab {
	l := &lab{Kit: apitest.New(t), name: "web"}
	if err := l.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewTLSServer(l)
	t.Cleanup(s.Close)
	token, err := l.Keys.Encrypt("root@pam!x=1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c1', 'lab', 'pve', $1, true, $2, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, s.URL, token); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, l.Kit, `INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'root', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`,
		`INSERT INTO settings (key, tenant_id, value) VALUES ('ai_actions', 'default', '{"enabled": true, "actions": {"reboot": true, "snapshot": true}, "maxPerConversation": 5}')`)
	guests.Register(l.Kit)
	Register(l.Kit)
	return l
}

// card signs an action on the guest for root in the conversation c.
func (l *lab) card(t *testing.T, id string, change func(*card)) card {
	t.Helper()
	s, err := newSigner(l.Keys.Pepper())
	if err != nil {
		t.Fatal(err)
	}
	n := 100
	c := card{ID: id, Kind: "reboot", Tier: "disruptive", Target: target{Conn: "c1", Cluster: "lab", Node: "pve1", VMID: &n, GuestKind: "qemu", Name: "web"}, Params: row{}, Expires: time.Now().Add(time.Minute).UnixMilli()}
	if change != nil {
		change(&c)
	}
	if c, err = s.sign(c, binding{"root", "default", "c"}); err != nil {
		t.Fatal(err)
	}
	return c
}

func (l *lab) confirm(t *testing.T, c card) (int, row) {
	t.Helper()
	return l.confirmIn(t, t.Context(), c)
}

func (l *lab) confirmIn(t *testing.T, ctx context.Context, c card) (int, row) {
	t.Helper()
	body, err := json.Marshal(row{"card": c, "conversationId": "c", "confirmed": true})
	if err != nil {
		t.Fatal(err)
	}
	token, err := l.Sessions.Seal("", map[string]any{"id": "root", "sid": "s1", "email": "root@example.test"}, l.Sessions.Absolute())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, "POST", "/api/v1/ai/actions/execute", strings.NewReader(string(body)))
	r.Header.Set("Cookie", l.Sessions.CookieName()+"="+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	l.Answer(w, r)
	var answer row
	_ = json.Unmarshal(w.Body.Bytes(), &answer)
	return w.Code, answer
}

func (l *lab) count(t *testing.T, sql string) (n int) {
	t.Helper()
	if err := l.DB.QueryRow(t.Context(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Nothing in the memory of the server keeps two clicks apart, so this also says
// what two servers do.
func TestAnActionRunsOnce(t *testing.T) {
	l := newLab(t)
	l.reboot = func(w http.ResponseWriter) {
		time.Sleep(50 * time.Millisecond)
		_, _ = w.Write([]byte(`{"data": "UPID:pve1:1:1:1:qmreboot:100:root@pam:"}`))
	}
	c := l.card(t, "a1", nil)
	got := make([]int, 8)
	var all sync.WaitGroup
	for i := range got {
		all.Go(func() { got[i], _ = l.confirm(t, c) })
	}
	all.Wait()
	slices.Sort(got)
	if want := []int{200, 409, 409, 409, 409, 409, 409, 409}; !slices.Equal(got, want) {
		t.Errorf("the answers are %v, want %v", got, want)
	}
	if l.asked != 1 {
		t.Errorf("Proxmox was asked %d times to reboot", l.asked)
	}
	if n := l.count(t, `SELECT count(*) FROM audit_logs WHERE action = 'ai.action' AND status = 'success'`); n != 1 {
		t.Errorf("%d rows say that it ran", n)
	}
	if n := l.count(t, `SELECT count(*) FROM audit_logs WHERE details->>'actionId' = 'a1' AND details->>'via' = 'assistant' AND action <> 'ai.action'`); n != 1 {
		t.Errorf("%d rows of the route name the action", n)
	}
	if n := l.count(t, `SELECT count(*) FROM scheduler_leases WHERE name LIKE 'ai-%'`); n != 0 {
		t.Errorf("%d claims are left", n)
	}
}

// The most a conversation may do holds for cards confirmed at the same time.
func TestTheMostOfAConversation(t *testing.T) {
	l := newLab(t)
	got := make([]int, 7)
	var all sync.WaitGroup
	for i := range got {
		c := l.card(t, fmt.Sprint("b", i), nil)
		all.Go(func() { got[i], _ = l.confirm(t, c) })
	}
	all.Wait()
	slices.Sort(got)
	if want := []int{200, 200, 200, 200, 200, 429, 429}; !slices.Equal(got, want) || l.asked != 5 {
		t.Errorf("the answers are %v and Proxmox was asked %d times, want %v and 5", got, l.asked, want)
	}
}

// Nobody knows whether Proxmox did what it answered with an error.
func TestAnActionThatFailedDoesNotRunAgain(t *testing.T) {
	l := newLab(t)
	l.reboot = func(w http.ResponseWriter) { http.Error(w, "timeout", http.StatusGatewayTimeout) }
	c := l.card(t, "a2", nil)
	if status, answer := l.confirm(t, c); status < 500 || answer["code"] != "route-refused" {
		t.Errorf("the first answer is %d %v", status, answer)
	}
	l.reboot = nil
	if status, answer := l.confirm(t, c); status != http.StatusConflict || answer["code"] != "already-executed" {
		t.Errorf("the second answer is %d %v", status, answer)
	}
	if l.asked != 1 {
		t.Errorf("Proxmox was asked %d times", l.asked)
	}
}

// An action whose row was lost must not run a second time.
func TestAnActionWithoutARowDoesNotRunAgain(t *testing.T) {
	l := newLab(t)
	apitest.Exec(t, l.Kit, `CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''full''; END'`,
		`CREATE TRIGGER no BEFORE INSERT ON audit_logs FOR EACH ROW WHEN (NEW.action = 'ai.action') EXECUTE FUNCTION no()`)
	c := l.card(t, "a3", nil)
	first, answer := l.confirm(t, c)
	asked := l.asked
	apitest.Exec(t, l.Kit, `DROP TRIGGER no ON audit_logs`)
	second, _ := l.confirm(t, c)
	if first != 200 || second != http.StatusConflict || asked != 1 || l.asked != 1 {
		t.Errorf("the answers are %d %v and %d, and Proxmox was asked %d times", first, answer, second, l.asked)
	}
}

// The action goes on when the browser leaves, and its row says so.
func TestLeavingDoesNotStopAnAction(t *testing.T) {
	l := newLab(t)
	ctx, leave := context.WithCancel(t.Context())
	l.reboot = func(w http.ResponseWriter) {
		leave()
		time.Sleep(50 * time.Millisecond)
		_, _ = w.Write([]byte(`{"data": "UPID:pve1:1:1:1:qmreboot:100:root@pam:"}`))
	}
	c := l.card(t, "a6", nil)
	l.confirmIn(t, ctx, c)
	if n := l.count(t, `SELECT count(*) FROM audit_logs WHERE action = 'ai.action' AND status = 'success'`); n != 1 {
		t.Errorf("%d rows say that it ran", n)
	}
	if status, _ := l.confirm(t, c); status != http.StatusConflict || l.asked != 1 {
		t.Errorf("the second answer is %d, and Proxmox was asked %d times", status, l.asked)
	}
	if n := l.count(t, `SELECT count(*) FROM scheduler_leases WHERE name LIKE 'ai-%'`); n != 0 {
		t.Errorf("%d claims are left", n)
	}
}

// What the inventory keeps may be minutes old, and the number of a guest can go
// to another one.
func TestChecksTheGuestThatIsThereNow(t *testing.T) {
	l := newLab(t)
	if status, answer := l.confirm(t, l.card(t, "a4", nil)); status != 200 {
		t.Fatalf("the first answer is %d %v", status, answer)
	}
	l.mu.Lock()
	l.name = "payroll"
	l.mu.Unlock()
	if status, answer := l.confirm(t, l.card(t, "a5", nil)); status != http.StatusConflict || answer["code"] != "target-changed" {
		t.Errorf("the answer is %d %v", status, answer)
	}
	if l.asked != 1 {
		t.Errorf("Proxmox was asked %d times", l.asked)
	}
}

// A path is made of what a card says, so what a card may hold decides where it
// can lead.
func TestTheRequestOfACard(t *testing.T) {
	n := 100
	guest := target{Conn: "c/1", Node: "pve1", VMID: &n, GuestKind: "qemu", Name: "web"}
	for _, tt := range []struct {
		kind   string
		params row
		want   string
	}{
		{"start", nil, "POST /api/v1/connections/c%2F1/guests/qemu/pve1/100/start null"},
		{"snapshot", row{"name": "x1"}, `POST /api/v1/guests/c%2F1%3Aqemu%3Apve1%3A100/snapshots {"name":"x1"}`},
		{"migrate", row{"target": "pve2", "online": false}, `POST /api/v1/connections/c%2F1/guests/qemu/pve1/100/migrate {"online":true,"target":"pve2"}`},
		{"backup_add", row{"jobId": "../x"}, `POST /api/v1/connections/c%2F1/backup-jobs/..%2Fx/guests {"vmid":100}`},
		{"maintenance", row{"mode": "enter"}, "POST /api/v1/connections/c%2F1/nodes/pve1/maintenance null"},
		{"maintenance", row{"mode": "exit"}, "DELETE /api/v1/connections/c%2F1/nodes/pve1/maintenance null"},
		{"drs_apply", row{}, "  null"},
	} {
		method, path, body := approved{card: card{Kind: tt.kind, Target: guest, Params: tt.params}}.request()
		raw, _ := json.Marshal(body)
		if got := method + " " + path + " " + string(raw); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.kind, got, tt.want)
		}
	}
}
