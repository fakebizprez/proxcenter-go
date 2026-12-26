package edge

import (
	"bufio"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/harness/acmetest"
	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func newEdge(values map[string]string, next http.HandlerFunc) *Edge {
	return New(slog.New(slog.DiscardHandler), env(values), func() bool { return false }, next)
}

func TestNodeVectors(t *testing.T) {
	var node struct {
		Hosts []struct {
			In  string
			Out *string
		}
		Behind []struct {
			Proto, SSL string
			Out        bool
		}
		Ports []struct {
			In  string
			Out int
		}
		Shared []struct {
			Env          map[string]string
			Host, Origin string
			Applies      bool
			Target       *struct {
				Host string
				Port int
			}
		}
		Relay []struct{ Name, Hex, Answer string }
	}
	vectors.Load(t, &node)
	for _, h := range node.Hosts {
		if got := hostOf(h.In); h.Out == nil && got != "" || h.Out != nil && got != *h.Out {
			t.Errorf("%q: %q", h.In, got)
		}
	}
	for _, b := range node.Behind {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-Proto", b.Proto)
		r.Header.Set("X-Forwarded-Ssl", b.SSL)
		if behindHTTPS(r) != b.Out {
			t.Errorf("%+v", b)
		}
	}
	for _, p := range node.Ports {
		if got := PublicPort(p.In); got != p.Out {
			t.Errorf("%s: %d, want %d", p.In, got, p.Out)
		}
	}
	for _, v := range node.Shared {
		s := newShared(env(v.Env), func() bool { return false })
		s.answers, s.checked = true, time.Now().Add(time.Hour)
		r := httptest.NewRequest("GET", "/a%2Fb?c=d", nil)
		r.Host = v.Host
		want := ""
		if v.Applies {
			want = v.Origin + "/a%2Fb?c=d"
			if s.dial != net.JoinHostPort(v.Target.Host, strconv.Itoa(v.Target.Port)) {
				t.Errorf("%v: asks %s", v.Env, s.dial)
			}
		}
		if got := s.redirect(r); got != want {
			t.Errorf("%v %s: %q, want %q", v.Env, v.Host, got, want)
		}
	}

	l, err := listenRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One proxy is trusted. What Node adds to the header is the peer here.
		_, _ = io.WriteString(w, audit.ClientAddress(r, 1))
	})}
	go func() { _ = s.Serve(l) }()
	defer s.Close()
	for _, c := range node.Relay {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := hex.DecodeString(c.Hex)
		_, _ = conn.Write(raw)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		var got string
		if in := bufio.NewReader(conn); strings.HasPrefix(c.Answer, "proxcenter") || c.Answer == "" {
			all, _ := io.ReadAll(in)
			got = string(all)
		} else if res, err := http.ReadResponse(in, nil); err == nil {
			all, _ := io.ReadAll(res.Body)
			got = string(all)
		}
		_ = conn.Close()
		want := c.Answer
		if i := strings.LastIndex(want, ", "); i >= 0 {
			want = want[i+2:]
		}
		if got != want {
			t.Errorf("%s: %q, want %q", c.Name, got, c.Answer)
		}
	}
}

func TestRedirectToHTTPS(t *testing.T) {
	e := newEdge(nil, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	ask := func(target, host string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", target, nil)
		r.Host = host
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		e.Plain().ServeHTTP(w, r)
		return w
	}
	if w := ask("/", "pc"); w.Code != http.StatusTeapot {
		t.Errorf("without a policy: %d", w.Code)
	}
	e.SetPolicy(Policy{Redirect: true, Port: 8443, HSTS: "max-age=1"})
	if w := ask("/a%2Fb?x=%zz", "pc:3000"); w.Code != 308 || w.Header().Get("Location") != "https://pc:8443/a%2Fb?x=%zz" {
		t.Errorf("%d %s", w.Code, w.Header().Get("Location"))
	}
	e.SetPolicy(Policy{Redirect: true, Port: 443, HSTS: "max-age=1"})
	if w := ask("//evil.test/", "pc"); w.Header().Get("Location") != "https://pc//evil.test/" {
		t.Errorf("%s", w.Header().Get("Location"))
	}
	for _, target := range []string{"/.well-known/acme-challenge/x", "/api/health", "/api/health/live", "/api/internal/console/consume", "/k8s-relay/a", "/ws/shell/x"} {
		if w := ask(target, "pc"); w.Code != http.StatusTeapot || w.Header().Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	for _, target := range []string{"/api/healthy", "/api/internals", "/.well-known/acme-challenge"} {
		if w := ask(target, "pc"); w.Code != 308 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	if ask("/", "").Code != http.StatusTeapot || ask("/", "pc", "X-Forwarded-Proto", "https").Code != http.StatusTeapot {
		t.Error("a redirect that leads nowhere")
	}
}

func TestSharedAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		if l, err = net.Listen("tcp", "[::1]:0"); err != nil {
			t.Skip(err)
		}
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	lost := false
	s := newShared(env(map[string]string{"HA_ENABLED": "true", "VIP": host, "APP_URL": "https://pc:" + port}), func() bool { return lost })
	to := func(target string) string {
		r := httptest.NewRequest("GET", target, nil)
		r.Host = "10.0.0.41"
		return s.redirect(r)
	}
	if got := to("/home"); !strings.HasSuffix(got, ":"+port+"/home") || strings.Contains(host, ":") && !strings.HasPrefix(got, "https://[") {
		t.Errorf("%q", got)
	}
	for _, target := range []string{"/api/health", "/api/v1/ha/status", "/.well-known/acme-challenge/x", "/api/acme/challenge/x", "/_next/static/x.js", "/ws/console/x"} {
		if got := to(target); got != "" {
			t.Errorf("%s goes to %s", target, got)
		}
	}
	lost = true
	if to("/home") != "" {
		t.Error("an administrator cannot enter the recovery key")
	}
	lost = false
	_ = l.Close()
	if to("/home") == "" {
		t.Error("the address is asked for every request")
	}
	s.checked = time.Time{}
	if to("/home") != "" {
		t.Error("a redirect to an address where nobody answers")
	}
}

// pair makes a certificate for a name.
func pair(t *testing.T, name string) Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Certificate{Pair: tls.Certificate{Certificate: [][]byte{acmetest.NewAuthority("Lab").Sign(key.Public(), 1, name)}, PrivateKey: key}, Served: name}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestHTTPS(t *testing.T) {
	stay := make(chan struct{})
	e := newEdge(nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stay" {
			w.WriteHeader(200)
			_ = http.NewResponseController(w).Flush()
			<-stay
		}
		_, _ = io.WriteString(w, cmp.Or(r.Proto, "none"))
	})
	e.SetPolicy(Policy{Port: 443, HSTS: "max-age=5"})
	port := freePort(t)
	if err := e.OpenSecure(port, tls.VersionTLS12, pair(t, "first")); err != nil {
		t.Fatal(err)
	}
	if e.OpenSecure(port, tls.VersionTLS12, pair(t, "first")) == nil {
		t.Error("HTTPS opens twice")
	}
	address := "https://127.0.0.1:" + strconv.Itoa(port)
	client := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	}
	open := client()
	streaming, err := open.Get(address + "/stay")
	if err != nil {
		t.Fatal(err)
	}
	e.ChangeCertificate(pair(t, "second"))
	res, err := client().Get(address)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	if name := res.TLS.PeerCertificates[0].Subject.CommonName; name != "second" || string(body) != "HTTP/1.1" || res.Header.Get("Strict-Transport-Security") != "max-age=5" {
		t.Errorf("%s, %s, %v", name, body, res.Header)
	}
	if e.State().Served != "second" {
		t.Errorf("%+v", e.State())
	}
	close(stay)
	if rest, err := io.ReadAll(streaming.Body); err != nil || string(rest) != "HTTP/1.1" {
		t.Errorf("the new certificate ends a stream: %q, %v", rest, err)
	}
	e.CloseSecure()
	if _, err := client().Get(address); err == nil || e.State().Listening {
		t.Error("HTTPS stays open")
	}
	if err := e.OpenSecure(port, tls.VersionTLS13, pair(t, "third")); err != nil {
		t.Error(err)
	}
	e.Close()
}

func TestCloseEndsStreams(t *testing.T) {
	e := newEdge(map[string]string{"PROXCENTER_LISTEN": "127.0.0.1:" + strconv.Itoa(freePort(t))}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	if _, err := e.Open(); err != nil {
		t.Fatal(err)
	}
	res, err := http.Get("http://" + e.address())
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	start := time.Now()
	e.Close()
	if took := time.Since(start); took < grace || took > grace+2*time.Second {
		t.Errorf("closing takes %v", took)
	}
}

// TestUnfinishedBodies has clients that begin to send something and stop. Whatever the
// server does with it, their connection ends. One that goes on sending, or waits for an
// answer, is left alone.
func TestUnfinishedBodies(t *testing.T) {
	const patience = 400 * time.Millisecond
	ended := make(chan error, 1)
	e := newEdge(nil, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/refused":
			w.WriteHeader(http.StatusForbidden)
			return
		case "/late":
			time.Sleep(2 * patience) // it is busy, and the client has sent everything
		}
		raw, err := io.ReadAll(r.Body)
		if r.URL.Path == "/slow" { // work that goes on after the body
			select {
			case <-r.Context().Done():
				err = r.Context().Err()
			case <-time.After(2 * patience):
			}
		}
		ended <- err
		_, _ = io.WriteString(w, strconv.Itoa(len(raw)))
	})
	e.patience = patience
	server := httptest.NewUnstartedServer(nil)
	server.Config = e.server(e.Plain())
	server.Start()
	defer server.Close()
	open := func(t *testing.T, head string) net.Conn {
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, "POST "+head); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	for name, head := range map[string]string{
		"read":     "/read HTTP/1.1\r\nHost: px\r\nContent-Length: 1000000\r\n\r\na=",
		"chunks":   "/read HTTP/1.1\r\nHost: px\r\nTransfer-Encoding: chunked\r\n\r\n2\r\na=\r\n",
		"not read": "/refused HTTP/1.1\r\nHost: px\r\nContent-Length: 1000\r\n\r\na=",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			if _, err := io.ReadAll(open(t, head)); err != nil {
				t.Errorf("the connection stays open: %v", err)
			}
			if took := time.Since(start); took < patience/2 || took > 5*time.Second {
				t.Errorf("it ended after %s", took)
			}
			if strings.HasPrefix(head, "/read") {
				if err := <-ended; err == nil {
					t.Error("half a body counts as a whole one")
				}
			}
		})
	}
	t.Run("one that goes on", func(t *testing.T) {
		const parts = 16
		conn := open(t, "/read HTTP/1.1\r\nHost: px\r\nConnection: close\r\nContent-Length: "+strconv.Itoa(parts<<10)+"\r\n\r\n")
		for range parts {
			time.Sleep(patience / 8)
			if _, err := conn.Write(make([]byte, 1<<10)); err != nil {
				t.Fatal(err)
			}
		}
		if raw, err := io.ReadAll(conn); err != nil || !strings.HasSuffix(string(raw), strconv.Itoa(parts<<10)) {
			t.Errorf("%q %v", raw, err)
		}
		<-ended
	})
	for _, path := range []string{"/slow", "/late"} {
		t.Run("work that takes longer "+path, func(t *testing.T) {
			raw, err := io.ReadAll(open(t, path+" HTTP/1.1\r\nHost: px\r\nConnection: close\r\nContent-Length: 2\r\n\r\na="))
			if err != nil || !strings.HasSuffix(string(raw), "\r\n2") {
				t.Errorf("%q %v", raw, err)
			}
			if err := <-ended; err != nil {
				t.Error(err)
			}
		})
	}
}
