package gateway

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func newGateway(t *testing.T, node http.HandlerFunc) *Gateway {
	t.Helper()
	upstream := httptest.NewServer(node)
	t.Cleanup(upstream.Close)
	g, err := New(upstream.URL, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestPassesRequestsThroughUnchanged(t *testing.T) {
	var got *http.Request
	var body string
	g := newGateway(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "from node")
	})
	r := httptest.NewRequest("PUT", "http://pve.example.test:3000/api/v1/x/a%2Fb//c?q=1;2&bad=%zz", strings.NewReader("payload"))
	r.Header.Set("Cookie", "session=s")
	r.Header.Set("Origin", "http://pve.example.test:3000")
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)

	if w.Code != http.StatusTeapot || w.Body.String() != "from node" || len(w.Header()["Set-Cookie"]) != 2 {
		t.Errorf("response changed: %d %q %v", w.Code, w.Body, w.Header())
	}
	if got.Method != "PUT" || got.RequestURI != "/api/v1/x/a%2Fb//c?q=1;2&bad=%zz" || body != "payload" {
		t.Errorf("request changed: %s %s %q", got.Method, got.RequestURI, body)
	}
	if got.Host != "pve.example.test:3000" || got.Header.Get("Cookie") != "session=s" || got.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("headers changed: %s %v", got.Host, got.Header)
	}
}

func TestForwardedFor(t *testing.T) {
	var got []string
	g := newGateway(t, func(_ http.ResponseWriter, r *http.Request) { got = r.Header["X-Forwarded-For"] })
	for _, tt := range []struct{ peer, sent, want string }{
		{"203.0.113.9:5000", "", "203.0.113.9"},
		{"203.0.113.9:5000", "10.0.0.1", "10.0.0.1, 203.0.113.9"},
		{"[::ffff:203.0.113.9]:5000", "", "203.0.113.9"},
		{"127.0.0.1:5000", "198.51.100.4", "198.51.100.4"},
		{"[::1]:5000", "", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tt.peer
		if tt.sent != "" {
			r.Header.Set("X-Forwarded-For", tt.sent)
		}
		g.ServeHTTP(httptest.NewRecorder(), r)
		if strings.Join(got, "|") != tt.want {
			t.Errorf("peer %s sent %q: Node saw %q, want %q", tt.peer, tt.sent, got, tt.want)
		}
	}
}

func TestOnlyRegisteredRoutesReachGo(t *testing.T) {
	g := newGateway(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "node") })
	g.Handle("GET /api/v1/things/{id}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "go "+r.PathValue("id"))
	}))
	g.HandlePath("/api/v1/acts/{id}/{action}", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "go") }))
	g.KeepInNode("/api/v1/acts/{id}/clone")
	for request, want := range map[string]string{
		"POST /api/v1/acts/7/start":    "go",
		"POST /api/v1/acts/7/clone":    "node",
		"GET /api/v1/acts/a%2Fb/clone": "node",
		"GET /api/v1/things/7":         "go 7",
		"POST /api/v1/things/7":        "node",
		"GET /api/v1/things":           "node",
		"GET /api/v1//things/7":        "node",
		"GET /api/v1/things/7/":        "node",
		"GET /api/v1/x/../other":       "node",
		"GET /api/v1/things/%2e%2E":    "node",
		"GET /api/v1/things/.%2E":      "node",
		"GET /api/v1/things/%2e":       "node",
		"GET /api/v1/things/a%2F..":    "go a/..",
	} {
		method, target, _ := strings.Cut(request, " ")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(method, target, nil))
		if w.Code != 200 || w.Body.String() != want {
			t.Errorf("%s: %d %q, want %q", request, w.Code, w.Body, want)
		}
	}
}

func TestAFixedPrefixGoesFirst(t *testing.T) {
	g := newGateway(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "node") })
	g.Prefer("/jobs/lists/")
	for _, pattern := range []string{"/jobs/{id}/start", "/jobs/lists/{id}", "/jobs/{id}", "/jobs/lists", "GET /jobs/lists/{id}/start"} {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, pattern+" "+r.PathValue("id")) })
		if strings.HasPrefix(pattern, "/") {
			g.HandlePath(pattern, h)
		} else {
			g.Handle(pattern, h)
		}
	}
	for target, want := range map[string]string{
		"/jobs/lists/start": "/jobs/lists/{id} start", "/jobs/7/start": "/jobs/{id}/start 7", "/jobs/lists/7/start": "GET /jobs/lists/{id}/start 7",
		"/jobs/lists": "/jobs/lists ", "/jobs/7": "/jobs/{id} 7", "/jobs/lists/7/stop": "node", "/jobs/lists/": "node",
	} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if w.Body.String() != want {
			t.Errorf("%s: %q, want %q", target, w.Body, want)
		}
	}
}

func TestStreamsWithoutBuffering(t *testing.T) {
	release := make(chan struct{})
	g := newGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		<-release
	})
	front := httptest.NewServer(g)
	defer front.Close()
	defer close(release)
	client := http.Client{Timeout: 5 * time.Second}
	res, err := client.Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if line, err := bufio.NewReader(res.Body).ReadString('\n'); err != nil || line != "data: 1\n" {
		t.Errorf("got %q, %v before Node finished", line, err)
	}
}

func TestPassesWebSocketUpgrades(t *testing.T) {
	g := newGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.URL.Path != "/ws/console/s1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.CopyN(conn, rw, 4)
	})
	front := httptest.NewServer(g)
	defer front.Close()
	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET /ws/console/s1 HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("no upgrade: %v %v", res, err)
	}
	fmt.Fprint(conn, "ping")
	echo := make([]byte, 4)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "ping" {
		t.Errorf("echo %q, %v", echo, err)
	}
}

func TestNodeDown(t *testing.T) {
	g, err := New("http://127.0.0.1:1", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "Bad gateway") {
		t.Errorf("got %d %q", w.Code, w.Body)
	}
}

func TestRefusesUnsafeNodeURL(t *testing.T) {
	for _, u := range []string{"", "node:3000", "https://127.0.0.1", "http://10.0.0.5:3000", "http://node.example.test", "http://127.0.0.1/base", "http://u:p@127.0.0.1"} {
		if _, err := New(u, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%q was accepted", u)
		} else if strings.Contains(err.Error(), ":p@") {
			t.Errorf("the error shows a password: %v", err)
		}
	}
}

func TestHandlePathTakesEveryMethod(t *testing.T) {
	g := newGateway(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	g.HandlePath("/api/v1/x", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, tt := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/v1/x", 200}, {"HEAD", "/api/v1/x", 200}, {"PUT", "/api/v1/x", 200}, {"OPTIONS", "/api/v1/x", 200},
		{"GET", "/api/v1/x/", http.StatusTeapot}, {"GET", "/api/v1/xy", http.StatusTeapot}, {"GET", "/api/v1/x/1", http.StatusTeapot},
	} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(tt.method, tt.path, nil))
		if w.Code != tt.want {
			t.Errorf("%s %s: %d, want %d", tt.method, tt.path, w.Code, tt.want)
		}
	}
}

func TestEncodedSlashStaysInTheParameter(t *testing.T) {
	g := newGateway(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	g.HandlePath("/files/{name}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.PathValue("name")) }))
	for path, want := range map[string]string{"/files/..%2F..%2Fetc": "../../etc", "/files/a%2Fb": "a/b", "/files/a": "a", "/files/../a": "", "/files//a": ""} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Body.String() != want || (want == "") != (w.Code == http.StatusTeapot) {
			t.Errorf("%s: %d %q, want %q", path, w.Code, w.Body, want)
		}
	}
}

// A parameter that is ".." would climb up in an address made from it.
func TestEncodedDotsGoToNode(t *testing.T) {
	var sent string
	g := newGateway(t, func(w http.ResponseWriter, r *http.Request) { sent = r.RequestURI; w.WriteHeader(http.StatusTeapot) })
	g.HandlePath("/jobs/{id}/log", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for path, toNode := range map[string]bool{"/jobs/%2e%2E/log": true, "/jobs/.%2e/log": true, "/jobs/%2e/log": true, "/jobs/..a/log": false, "/jobs/a%2e%2e/log": false, "/jobs/%2e%2e%2e/log": false} {
		sent = ""
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if (w.Code == http.StatusTeapot) != toNode || toNode && sent != path {
			t.Errorf("%s: %d, Node saw %q", path, w.Code, sent)
		}
	}
}

func TestOnChange(t *testing.T) {
	g := newGateway(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/node/refused" {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	g.HandlePath("/go", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) }))
	var got []string
	g.OnChange(func(method, path string) { got = append(got, method+" "+path) })
	for _, call := range []string{"GET /go", "POST /go", "GET /node", "DELETE /node", "POST /node/refused", "OPTIONS /node"} {
		method, path, _ := strings.Cut(call, " ")
		g.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil))
	}
	if want := []string{"POST /go", "DELETE /node"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestHandleTree(t *testing.T) {
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	defer node.Close()
	g, err := New(node.URL, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	g.HandleTree("/tree/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for path, want := range map[string]int{"/tree/a": 200, "/tree/a/": 200, "/tree/a%2Fb": 200, "/tree/%2e%2e/a": 200, "/tree": 418, "/trees/a": 418} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
}

// Node decides by this header whether its cookies are secure, and whether
// kubectl may send its token.
func TestForwardedProto(t *testing.T) {
	var got string
	g := newGateway(t, func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Forwarded-Proto") })
	for _, tt := range []struct{ address, sent, want string }{
		{"https://pc.example.test/", "", "https"}, {"https://pc.example.test/", "http", "https"},
		{"http://pc.example.test/", "", ""}, {"http://pc.example.test/", "https", "https"},
	} {
		r := httptest.NewRequest("GET", tt.address, nil)
		if tt.sent != "" {
			r.Header.Set("X-Forwarded-Proto", tt.sent)
		}
		if g.ServeHTTP(httptest.NewRecorder(), r); got != tt.want {
			t.Errorf("%s with %q: %q", tt.address, tt.sent, got)
		}
	}
}
