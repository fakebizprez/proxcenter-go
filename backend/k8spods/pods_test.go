package k8spods

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/socket"
)

var shop = target{"shop", "web-1", "web"}

const exec = "GET /api/v1/namespaces/shop/pods/web-1/exec"

// answers plays the cluster's side of a command.
func answers(play func(ctx context.Context, c *websocket.Conn)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		play(r.Context(), c)
	}
}

func say(c *websocket.Conn, channel byte, text string) {
	_ = c.Write(context.Background(), websocket.MessageBinary, append([]byte{channel}, text...))
}

const success = `{"status":"Success"}`

func stage(t *testing.T) (*api.Kit, *k8stest.Server) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	s.Register(t, k, "c2")
	return k, s
}

func client(t *testing.T, k *api.Kit) *k8s.Client {
	cl, err := k8s.Find(t.Context(), k, "default", "c1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := cl.Client()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestRun(t *testing.T) {
	k, s := stage(t)
	cl := client(t, k)
	for _, tt := range []struct {
		name string
		play func(ctx context.Context, c *websocket.Conn)
		want result
	}{
		{"well", func(_ context.Context, c *websocket.Conn) {
			say(c, stdout, "ab")
			say(c, stderr, "hush")
			say(c, stdout, "cd")
			say(c, status, success)
		}, result{out: []byte("abcd")}},
		{"too much", func(ctx context.Context, c *websocket.Conn) {
			say(c, stdout, "abcde")
			_, _, _ = c.Read(ctx)
		}, result{out: []byte("abcd"), code: -1, cut: true}},
		{"breaks off", func(_ context.Context, c *websocket.Conn) { say(c, stdout, "ab") }, result{out: []byte("ab"), code: -1}},
		{"never ends", func(ctx context.Context, c *websocket.Conn) { _, _, _ = c.Read(ctx) }, result{code: -1, failure: late}},
		{"a status that is none", func(_ context.Context, c *websocket.Conn) { say(c, status, "x") }, result{code: -1, failure: "exec failed"}},
		{"an exit code that is none", func(_ context.Context, c *websocket.Conn) {
			say(c, status, `{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"0"}]}}`)
		}, result{code: -1}},
	} {
		s.Answer(exec, answers(tt.play))
		got := run(t.Context(), cl, shop, []string{"x"}, 4, time.Second)
		if string(got.out) != string(tt.want.out) || got.code != tt.want.code || got.cut != tt.want.cut || got.failure != tt.want.failure {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
	// A cluster cannot send the command somewhere else.
	s.Answer(exec, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://127.0.0.1:1/x", http.StatusFound)
	})
	if got := run(t.Context(), cl, shop, []string{"x"}, 4, time.Second); got.failure != unreachable {
		t.Errorf("a redirect: %+v", got)
	}
}

func TestClean(t *testing.T) {
	for path, want := range map[string]string{"/": "/", "/a//b/./c/": "/a/b/c", "/../../etc": "/etc", "/a/../..": "/", "": "", "a": "", "/a\x00": "", "/" + strings.Repeat("é", 4095): "/" + strings.Repeat("é", 4095), "/" + strings.Repeat("é", 4096): "", "/-rf; $(x)": "/-rf; $(x)"} {
		if got := clean(path); got != want {
			t.Errorf("%.20q: %.20q, want %.20q", path, got, want)
		}
	}
	if got := disposition("/a/x\r\n\"\\é😀"); got != `attachment; filename="x_______"; filename*=UTF-8''x%0D%0A%22%5C%C3%A9%F0%9F%98%80` {
		t.Error(got)
	}
}

func TestValid(t *testing.T) {
	for _, bad := range []target{{"", "a", "a"}, {"a", "", "a"}, {"a", "a", ""}, {"a.b", "a", "a"}, {"a", "a..b", "a"}, {"a", "a/b", "a"}, {"a", "a", "a.b"}, {"a", "a", "a\n"}, {strings.Repeat("a", 64), "a", "a"}} {
		if bad.valid() {
			t.Errorf("%q passes", bad)
		}
	}
	if !(target{"a-1", "a.b-c", "0"}).valid() {
		t.Error("a good name is refused")
	}
}

func TestInput(t *testing.T) {
	for in, want := range map[string]string{
		"0:1:x": "\x00x", "0::": "\x00", "0:": "", "0": "", "": "", "2:x": "", "1:80:24:": "\x04" + `{"Width":80,"Height":24}`, "1:80": "", "1:-1:5:": "", "1:1000:5:": "", "1:80:\"x\":": "",
	} {
		if got := string(input([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if input([]byte("0:1:"+strings.Repeat("é", maxInput-4))) == nil || input([]byte("0:1:"+strings.Repeat("x", maxInput-3))) != nil {
		t.Error("the limit is wrong")
	}
}

// What one cluster says about an image does not count for another.
func TestShellsStayInTheirCluster(t *testing.T) {
	k, s := stage(t)
	s.Put(t, "/api/v1/namespaces/shop/pods/web-1", `{"status":{"containerStatuses":[{"name":"web","imageID":"i@1","state":{"running":{}}},{"name":"a b","imageID":"i@2","state":{"running":{}}}]}}`)
	var probes atomic.Int64
	s.Answer(exec, answers(func(_ context.Context, c *websocket.Conn) { probes.Add(1); say(c, status, success) }))
	known := new(shells)
	for i, id := range []string{"c1", "c1", "c2"} {
		c := apitest.Call(t, k, `{"pods":[{"namespace":"shop","pod":"web-1"}]}`, "id", id)
		if err := known.ask(c); err != nil {
			t.Fatal(err)
		}
		if got := c.W.(*httptest.ResponseRecorder).Body.String(); strings.TrimSpace(got) != `{"shells":{"shop/web-1/web":"sh"}}` {
			t.Errorf("%s: %s", id, got)
		}
		if want := []int64{1, 1, 2}[i]; probes.Load() != want {
			t.Errorf("%s: %d probes, want %d", id, probes.Load(), want)
		}
	}
}

func TestTake(t *testing.T) {
	call := func(user, tenant, session string) *api.Call {
		return &api.Call{Caller: principal.Principal{Kind: principal.Session, UserID: user, Tenant: tenant, SessionID: session}}
	}
	mine := func() *terminal { return &terminal{user: "u1", tenant: "default", web: "s1", opened: time.Now()} }
	owner, s := call("u1", "default", "s1"), newTerminals()
	id := s.keep(mine())
	for _, who := range []*api.Call{call("u2", "default", "s1"), call("u1", "acme", "s1"), call("u1", "default", "s2")} {
		if s.take(who, id) != nil {
			t.Errorf("%+v took the terminal", who.Caller)
		}
	}
	if s.take(owner, id) == nil || s.take(owner, id) != nil {
		t.Error("a terminal can be taken once")
	}
	old := mine()
	id = s.keep(old)
	old.opened = old.opened.Add(-lifetime - time.Second)
	if s.take(owner, id) != nil {
		t.Error("a terminal was taken after its time")
	}
	s.keep(old)
	for range maxWaiting + 5 {
		s.keep(mine())
	}
	if len(s.waiting) != maxWaiting || slices.Contains(slices.Collect(func(yield func(*terminal) bool) {
		for _, w := range s.waiting {
			if !yield(w) {
				return
			}
		}
	}), old) {
		t.Errorf("%d terminals wait", len(s.waiting))
	}
}

func TestPlaces(t *testing.T) {
	s := newTerminals()
	var open []*terminal
	for i := range maxTotal {
		one := &terminal{user: string(rune('a' + i/maxPerUser))}
		if err := s.begin(one); err != nil {
			t.Fatal(err)
		}
		open = append(open, one)
	}
	if s.begin(&terminal{user: "a"}) == nil || s.begin(&terminal{user: "z"}) == nil {
		t.Error("there is always room")
	}
	s.end(open[0])
	if err := s.begin(&terminal{user: "z"}); err != nil {
		t.Error(err)
	}
}

// How a terminal ends besides what TestPodTerminals of the harness shows.
func TestEnd(t *testing.T) {
	k, s := stage(t)
	apitest.Exec(t, k, `INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ('s1', 'root', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`)
	token, err := k.Sessions.Seal("", map[string]any{"id": "root", "sid": "s1", "email": "root@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var inPod atomic.Int64
	s.Answer(exec, answers(func(ctx context.Context, c *websocket.Conn) {
		inPod.Add(1)
		defer inPod.Add(-1)
		say(c, stdout, "ready")
		for {
			if _, _, err := c.Read(ctx); err != nil {
				return
			}
		}
	}))
	for _, tt := range []struct {
		name   string
		change func(s *terminals)
		before []string
		during func(s *terminals)
		want   string
		code   websocket.StatusCode
	}{
		{"idle", func(s *terminals) { s.idle = 200 * time.Millisecond }, nil, nil, "idle", idleTooLong},
		{"too long", func(s *terminals) { s.longest = 300 * time.Millisecond }, nil, nil, "max_duration", openTooLong},
		{"the server stops", nil, nil, func(s *terminals) { s.stop() }, "error", websocket.StatusGoingAway},
		{"turned off before", nil, []string{`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('k8s.podAccess', 'default', '{"enabled":false}', now())`}, nil, "revoked pod_access_disabled", socket.AccessWithdrawn},
		{"the cluster is gone before", nil, []string{`DELETE FROM settings`, `DELETE FROM kubernetes_clusters WHERE id = 'c1'`}, nil, "revoked cluster_removed", socket.AccessWithdrawn},
		{"nobody can tell", func(s *terminals) { s.watch.Again = []time.Duration{0} }, []string{`ALTER TABLE kubernetes_clusters RENAME TO gone`}, nil, "revoked unverified", socket.AccessWithdrawn},
	} {
		apitest.Exec(t, k, tt.before...)
		all := newTerminals()
		if tt.change != nil {
			tt.change(all)
		}
		id := all.keep(&terminal{target: shop, cluster: "c1", clusterName: "c1", shell: "sh", user: "root", email: "root@example.test", tenant: "default", web: "s1", opened: time.Now()})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := apitest.Call(t, k, "", "session", id)
			c.W, c.R, c.Caller.SessionID = w, r, "s1"
			c.R.SetPathValue("session", id)
			if err := all.connect(c); err != nil {
				t.Error(err)
			}
		}))
		page, _, err := websocket.Dial(t.Context(), server.URL, &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {k.Sessions.CookieName() + "=" + token}}})
		if err != nil {
			t.Fatal(err)
		}
		for {
			_, _, err = page.Read(t.Context())
			if err != nil {
				break
			}
			if tt.during != nil {
				tt.during(all)
			}
		}
		if got := websocket.CloseStatus(err); got != tt.code {
			t.Errorf("%s: %v, want %d", tt.name, err, tt.code)
		}
		server.Close()
		all.stop()
		all.running.Wait()
		var got string
		if err := k.DB.QueryRow(t.Context(), `SELECT concat_ws(' ', details::jsonb->>'reason', details::jsonb->>'cause') FROM audit_logs WHERE action = 'console.close' ORDER BY timestamp DESC LIMIT 1`).Scan(&got); err != nil || got != tt.want {
			t.Errorf("%s: the row says %q, want %q (%v)", tt.name, got, tt.want, err)
		}
		if all.total != 0 || len(all.open) != 0 {
			t.Errorf("%s: a place is still taken", tt.name)
		}
	}
	for range 100 {
		if inPod.Load() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("%d terminals are still open in the pod", inPod.Load())
}
