package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// kbTerm is one copy of ProxCenter with the stage of the Kubernetes scenarios.
type kbTerm struct{ *Side }

// open asks for a terminal and returns the path of its WebSocket.
func (s kbTerm) open(t testing.TB, as, namespace, pod string) string {
	t.Helper()
	body := encode(obj{"namespace": namespace, "pod": pod, "container": "web"})
	req, _ := http.NewRequest("POST", s.URL+s.fill(kbOne)+"/exec", strings.NewReader(body))
	req.Header.Set("Origin", s.URL)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.client(as).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var answer struct{ SessionID string }
	if json.Unmarshal(raw, &answer); answer.SessionID == "" {
		t.Fatalf("%s: no terminal for %s: %d %s", s.Name, as, res.StatusCode, raw)
	}
	return "/api/internal/ws/k8s-exec/" + answer.SessionID
}

func (s kbTerm) dial(t testing.TB, as, path string, header http.Header) (*websocket.Conn, int) {
	t.Helper()
	if header == nil {
		header = http.Header{"Origin": {s.URL}}
	}
	c, res, err := websocket.Dial(t.Context(), s.URL+path, &websocket.DialOptions{HTTPClient: &http.Client{Jar: s.client(as).Jar}, HTTPHeader: header})
	if err != nil {
		if res == nil {
			t.Fatal(err)
		}
		return nil, res.StatusCode
	}
	return c, res.StatusCode
}

func (s kbTerm) gives(run KubeRun) {
	k := kbKube(s.Side)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.exec = func(_ string, command []string) KubeRun {
		if len(command) > 1 {
			return KubeRun{} // the look whether there is a shell
		}
		return run
	}
}

// shown is what came until the terminal ended, with how it ended.
func kbShown(ctx context.Context, c *websocket.Conn) string {
	ctx, cancel := context.WithTimeout(ctx, 85*time.Second)
	defer cancel()
	var text strings.Builder
	for {
		kind, data, err := c.Read(ctx)
		if err != nil {
			return fmt.Sprintf("%q, then %s", text.String(), coClose(err))
		}
		if kind != websocket.MessageBinary {
			text.WriteString("(as text) ")
		}
		text.Write(data)
	}
}

type kbDialog struct {
	name string
	play func(t testing.TB, s kbTerm, say func(string, ...any))
}

func kbDialogs() []kbDialog {
	talk := func(as string, run KubeRun, lines ...string) func(testing.TB, kbTerm, func(string, ...any)) {
		return func(t testing.TB, s kbTerm, say func(string, ...any)) {
			s.gives(run)
			c, _ := s.dial(t, as, s.open(t, as, "shop", "web-2-a"), nil)
			time.Sleep(200 * time.Millisecond) // or Node drops what comes too early
			for _, line := range lines {
				if err := c.Write(t.Context(), websocket.MessageText, []byte(line)); err != nil {
					say("cannot write")
				}
			}
			say("%s", kbShown(t.Context(), c))
		}
	}
	return []kbDialog{
		{"a terminal", talk("admin", KubeRun{Echo: true}, "1:80:24:", "0:6:hello\n", "x", "2", "0:nothing", "1:0:24:", "1:80:1000:", "1:a:b:", "0:3:a:b", "0:"+strings.Repeat("9", 5)+":"+strings.Repeat("x", 64<<10), "0:6:été\n", "0:4:exit")},
		{"a terminal of a member", talk("member", KubeRun{Echo: true}, "0:4:exit")},
		{"a command that fails", talk("admin", KubeRun{Stdout: "one\r\n", Stderr: "two", Exit: 3})},
		{"a runtime that fails", talk("admin", KubeRun{Failure: "no such thing"})},
		{"a cluster that refuses", talk("admin", KubeRun{Refused: 403})},
		{"a cluster that fails", talk("admin", KubeRun{Refused: 500})},
		{"a page that closes", func(t testing.TB, s kbTerm, say func(string, ...any)) {
			s.gives(KubeRun{Echo: true})
			c, _ := s.dial(t, "admin", s.open(t, "admin", "shop", "web-2-a"), nil)
			_, data, _ := c.Read(t.Context())
			say("got %q", data)
			_ = c.Close(websocket.StatusNormalClosure, "done")
		}},
		{"an id used twice", func(t testing.TB, s kbTerm, say func(string, ...any)) {
			path := s.open(t, "admin", "shop", "web-2-a")
			first, _ := s.dial(t, "admin", path, nil)
			_, data, _ := first.Read(t.Context())
			second, _ := s.dial(t, "admin", path, nil)
			say("got %q, and the second time %s", data, kbShown(t.Context(), second))
			_ = first.Close(websocket.StatusNormalClosure, "")
		}},
		{"an id nobody has", func(t testing.TB, s kbTerm, say func(string, ...any)) {
			c, _ := s.dial(t, "admin", "/ws/k8s-exec/11111111-2222-3333-4444-555555555555", nil)
			say("%s", kbShown(t.Context(), c))
		}},
		{"a page of another site", func(t testing.TB, s kbTerm, say func(string, ...any)) {
			path := s.open(t, "admin", "shop", "web-2-a")
			for _, h := range []http.Header{{"Origin": {"https://evil.example"}}, {"Origin": {s.URL}, "Sec-Fetch-Site": {"same-site"}}, {"Origin": {"null"}}} {
				_, status := s.dial(t, "admin", path, h)
				say("answered with %d", status)
			}
		}},
		{"too many", func(t testing.TB, s kbTerm, say func(string, ...any)) {
			var open []*websocket.Conn
			for range 5 {
				c, _ := s.dial(t, "admin", s.open(t, "admin", "shop", "web-2-a"), nil)
				_, _, _ = c.Read(t.Context())
				open = append(open, c)
			}
			c, _ := s.dial(t, "admin", s.open(t, "admin", "shop", "web-2-a"), nil)
			say("%s", kbShown(t.Context(), c))
			for _, c := range open {
				_ = c.Close(websocket.StatusNormalClosure, "")
			}
			time.Sleep(200 * time.Millisecond)
			c, _ = s.dial(t, "admin", s.open(t, "admin", "shop", "web-2-a"), nil)
			_, data, _ := c.Read(t.Context())
			say("after that %q", data)
			_ = c.Close(websocket.StatusNormalClosure, "")
		}},
		{"rights that end", func(t testing.TB, s kbTerm, say func(string, ...any)) {
			// All at once, because Node looks once a minute.
			users := []string{"admin", "member", "owner", "all", "off"}
			said := make([]string, len(users))
			var wait sync.WaitGroup
			for i, as := range users {
				ns, pod := "shop", "web-2-a"
				if as == "owner" {
					ns, pod = "side", "lone"
				}
				c, _ := s.dial(t, as, s.open(t, as, ns, pod), nil)
				wait.Go(func() { said[i] = kbShown(t.Context(), c) })
			}
			time.Sleep(time.Second)
			tnSQL(`UPDATE sessions SET revoked_at = now() AT TIME ZONE 'UTC' WHERE user_id = '{{admin id}}'`, `DELETE FROM rbac_user_roles WHERE user_id = 'member'`,
				`DELETE FROM k8s_project_namespaces WHERE id = 'pn2'`, `UPDATE users SET enabled = false WHERE id = 'off'`,
				`UPDATE rbac_user_roles SET role_id = 'kb_view' WHERE user_id = 'all'`)(t, s.Side)
			wait.Wait()
			for i, as := range users {
				say("%s: %s", as, said[i])
			}
		}},
	}
}

// run plays a dialog and returns what the page saw, what the pod got and the
// rows it left.
func (s kbTerm) run(t testing.TB, d kbDialog) []string {
	k := kbKube(s.Side)
	k.mu.Lock()
	k.streams = nil
	k.mu.Unlock()
	if _, err := s.DB.Exec(t.Context(), `DELETE FROM audit_logs`); err != nil {
		t.Fatal(err)
	}
	var lines []string
	d.play(t, s, func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) })
	time.Sleep(500 * time.Millisecond) // the rows come after
	rows, err := s.DB.Query(t.Context(), `SELECT concat_ws(' ', action, category, resource_type, replace(resource_id, $1, 'cluster'), resource_name, status, tenant_id, user_email, details::jsonb - 'durationSeconds') FROM audit_logs ORDER BY 1`, s.variables["cluster"])
	if err != nil {
		t.Fatal(err)
	}
	var row string
	for rows.Next() {
		_ = rows.Scan(&row)
		lines = append(lines, "row: "+row)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	slices.Sort(k.streams)
	return append(lines, "in the pod: "+strings.Join(k.streams, " | "))
}

// Terminals are played on both sides at once. A recording cannot hold them.
func TestPodTerminals(t *testing.T) {
	t.Parallel()
	lab := NewLab(t).For(t, "k8s-exec")
	sides := map[string]kbTerm{}
	var mu sync.Mutex
	t.Run("start", func(t2 *testing.T) {
		for name, front := range map[string]Front{"node": nil, "go": goServer} {
			t2.Run(name, func(t2 *testing.T) {
				t2.Parallel()
				l := lab
				if front == nil {
					l = lab.Original()
				}
				s := l.Start(t, name, front)
				Observe(t, s, kbStage("member", "owner", "acme", "elsewhere"))
				tnSQL(`UPDATE rbac_user_roles SET scope_target = 'p-side' WHERE user_id = 'owner'`)(t, s)
				for _, as := range []string{"all", "off"} {
					tnSQL(`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at) SELECT '`+as+`', 'default', '`+as+`@example.test', password, '`+as+`', 'viewer', 'credentials', true, now(), now() FROM users WHERE id = 'member'`,
						`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('`+as+`', 'default', true, now())`,
						`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g-`+as+`', '`+as+`', 'r_all', 'k8s_cluster', '{{cluster}}', 'default', now())`)(t, s)
					Observe(t, s, signIn(as, as+"@example.test"))
				}
				mu.Lock()
				sides[name] = kbTerm{s}
				mu.Unlock()
			})
		}
	})
	if t.Failed() {
		return
	}
	for _, d := range kbDialogs() {
		t.Run(d.name, func(t *testing.T) {
			var node, port []string
			var both sync.WaitGroup
			both.Go(func() { node = sides["node"].run(t, d) })
			both.Go(func() { port = sides["go"].run(t, d) })
			both.Wait()
			if !slices.Equal(node, port) {
				t.Errorf("Node:\n  %s\nGo:\n  %s", strings.Join(node, "\n  "), strings.Join(port, "\n  "))
			} else {
				t.Log("\n  " + strings.Join(port, "\n  "))
			}
		})
	}
}
