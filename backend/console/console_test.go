package console

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/socket"
)

func call(user, tenant, web string) *api.Call {
	return &api.Call{Caller: principal.Principal{Kind: principal.Session, UserID: user, Tenant: tenant, SessionID: web}}
}

func TestTake(t *testing.T) {
	owner := call("u1", "default", "s1")
	for name, who := range map[string]*api.Call{
		"another user": call("u2", "default", "s2"), "another web session": call("u1", "default", "s2"), "another tenant": call("u1", "acme", "s1"),
	} {
		s := newConsoles()
		id := s.keep(owner, &pass{kind: screen})
		if s.take(who, id, screen) != nil {
			t.Errorf("%s took the console", name)
		}
		if s.take(owner, id, screen) == nil {
			t.Errorf("%s spoiled the console of its owner", name)
		}
	}
	s := newConsoles()
	id := s.keep(owner, &pass{kind: shell})
	if s.take(owner, id, screen) != nil {
		t.Error("a shell was taken for a screen")
	}
	if s.take(owner, id, shell) == nil || s.take(owner, id, shell) != nil {
		t.Error("a shell can be taken once")
	}
	id = s.keep(owner, &pass{kind: spice})
	first, second := s.take(owner, id, spice), s.take(owner, id, spice)
	if first == nil || first != second {
		t.Error("SPICE has several channels")
	}
	s.forget(first)
	if s.take(owner, id, spice) != nil {
		t.Error("a channel was opened after the rights were gone")
	}
	for _, k := range []kind{screen, spice} {
		id, late := s.keep(owner, &pass{kind: k}), time.Now().Add(-time.Second)
		s.open[id].until = late
		if s.take(owner, id, k) != nil {
			t.Error("a console was taken after its time")
		}
	}
	s.open["old"] = &pass{}
	s.keep(owner, &pass{})
	if s.open["old"] != nil {
		t.Error("an old console stays in memory")
	}
}

func TestLook(t *testing.T) {
	k := apitest.New(t)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Keys.Encrypt("root@pam!t=1")
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'root', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ('c1', 'lab', 'pve', 'https://127.0.0.1:1', true, '`+sealed+`', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`)
	token, err := k.Sessions.Seal("", map[string]any{"id": "root", "sid": "s1", "email": "root@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := apitest.Call(t, k, "")
	c.Caller.SessionID = "s1"
	c.R = httptest.NewRequest(http.MethodGet, "/", nil).WithContext(t.Context())
	c.R.Header.Set("Cookie", k.Sessions.CookieName()+"="+token)

	quick := socket.Watch{Longest: 5 * time.Second, Again: []time.Duration{0}}
	check := func(name string, to target, want string) {
		t.Helper()
		one := &pass{target: to, user: "root", tenant: "default", web: "s1"}
		err := quick.Look(t.Context(), one.look(c))
		var gone *socket.Withdrawn
		if errors.As(err, &gone); want == "" && err != nil || want != "" && (gone == nil || gone.Cause != want) {
			t.Errorf("%s: %#v, want %q", name, err, want)
		}
	}
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t2', 't2', 'Two', 'msp', now(), now())`,
		`INSERT INTO rbac_permissions (id, name, category) VALUES ('p1', 'node.console', 'node') ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('r1', 'One', true, now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r1', id FROM rbac_permissions WHERE name = 'node.console'`)
	node, guest := target{conn: "c1", node: "pve1"}, target{"c1", "pve1", "qemu", "100"}
	check("a shell", node, "")
	check("a guest", guest, "")
	check("a connection that is gone", target{conn: "gone", node: "pve1"}, "connection_removed")
	apitest.Exec(t, k, `UPDATE rbac_user_roles SET role_id = 'r1', scope_type = 'node', scope_target = 'c1:pve2' WHERE id = 'root'`)
	check("a grant on the node", target{conn: "c1", node: "pve2"}, "")
	check("a grant that is gone", node, "permission_removed")
	apitest.Exec(t, k, `UPDATE user_tenants SET tenant_id = 't2' WHERE user_id = 'root'`)
	check("another tenant", node, "tenant_changed")
	apitest.Exec(t, k, `UPDATE user_tenants SET tenant_id = 'default'`, `UPDATE sessions SET revoked_at = now()`)
	check("a session that ended", node, "session_ended")
	apitest.Exec(t, k, `UPDATE users SET enabled = false`)
	check("a disabled user", node, "account_disabled")
	k.DB.Close()
	check("a lost database", node, socket.Unverified)
}

func TestReadSPICE(t *testing.T) {
	good := map[string]any{"host": "ticket", "tls-port": "61000", "proxy": "http://pve1:3129", "ca": `a\nb`, "host-subject": "OU=x,CN=pve1.lab,O=y"}
	got, err := readSPICE(good, "https://[2001:db8::1]:8006")
	if want := (spiceConfig{"ticket", "[2001:db8::1]:3129", 61000, "a\nb", "pve1.lab"}); err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	for _, bad := range []any{"a\r\nX: y", "a b", "", nil} {
		if _, err := readSPICE(map[string]any{"host": bad, "port": 1.0}, "https://pve1:8006"); err == nil {
			t.Errorf("took the ticket %q", bad)
		}
	}
}

func TestHide(t *testing.T) {
	one := &pass{secret: "PVEVNC:1::a+b/=", conn: proxmox.Connection{}}
	if got := hide(errors.New(`Get "https://x/?vncticket=`+proxmox.Escape(one.secret)+`": refused`), one); got != `Get "https://x/?vncticket=***": refused` {
		t.Error(got)
	}
}

// quiet is a console that shows nothing and counts what it gets once its rights
// are gone.
type quiet struct {
	closed chan struct{}
	late   *atomic.Int64
}

func (q quiet) send(context.Context, websocket.MessageType, []byte) error {
	select {
	case <-q.closed:
		return errors.New("closed")
	default:
		q.late.Add(1)
		return nil
	}
}

func (q quiet) receive(context.Context) (websocket.MessageType, []byte, error) {
	<-q.closed
	return 0, nil, errors.New("closed")
}

func (q quiet) close() { close(q.closed) }

// A page that ignores the end of its console types into nothing.
func TestNothingAfterWithdrawal(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'root', now(), now())`)
	usual.Every = 100 * time.Millisecond
	defer func() { usual = socket.Usual }()
	s := newConsoles()
	defer s.stop()
	there := quiet{make(chan struct{}), new(atomic.Int64)}
	base := apitest.Call(t, k, "")
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		browser, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		c := &api.Call{Kit: base.Kit, W: w, R: r.WithContext(context.WithoutCancel(r.Context())), Caller: base.Caller}
		s.between(c, browser, there, &pass{user: "root", tenant: "default", target: target{conn: "c1", node: "n"}}, func(context.Context) error { return &socket.Withdrawn{Cause: "permission_removed"} })
		close(done)
	}))
	defer server.Close()
	page, _, err := websocket.Dial(t.Context(), server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer page.CloseNow()
	go func() {
		for page.Write(context.Background(), websocket.MessageText, []byte("x")) == nil {
			time.Sleep(time.Millisecond)
		}
	}()
	select {
	case <-there.closed:
	case <-time.After(3 * time.Second):
		t.Error("the console is still open at Proxmox")
	}
	_ = page.CloseNow()
	<-done
	if there.late.Load() == 0 {
		t.Error("nothing got through before")
	}
}
