// Package edge has the listeners of the server: plain HTTP, HTTPS with a
// certificate that can change while it runs, and those for the load balancer
// of a high availability install. Ported from start.js, proxy-relay.js,
// src/lib/ha and the address redirect of src/proxy.ts in legacy/frontend.
//
// Intended differences from Node:
//
//   - The peer that the load balancer names takes the place of the address of
//     the connection. Node adds it to X-Forwarded-For, with the same result.
//   - A write from a page of another site to the address of a node is sent on
//     to the shared address before it is refused.
//   - The shared address can be an IPv6 address.
package edge

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultListen is where the server listens without a setting.
const DefaultListen = "127.0.0.1:3000"

// Ports the load balancer hands its connections to, on this host only.
const (
	relayPort       = 13000
	secureRelayPort = 18443
)

// grace is how long open requests get to end. Streams and consoles never end
// by themselves.
const grace = 3 * time.Second

// Policy is what plain HTTP and HTTPS answer with. It comes from the settings.
type Policy struct {
	Redirect bool // plain HTTP to HTTPS
	Port     int  // of HTTPS, as browsers see it
	HSTS     string
}

// Certificate is what HTTPS shows.
type Certificate struct {
	Pair tls.Certificate
	// Served tells certificates with their chains apart.
	Served string
}

// State is what the HTTPS listener does now.
type State struct {
	Listening  bool
	Port       int
	MinVersion uint16
	Served     string
}

// Edge holds the listeners.
type Edge struct {
	log    *slog.Logger
	getenv func(string) string
	next   http.Handler
	shared *shared
	// patience is how long a client may let the server wait for a body, see inTime.
	patience time.Duration
	policy   atomic.Pointer[Policy]
	current  atomic.Pointer[tls.Certificate]

	mu     sync.Mutex
	plain  *http.Server
	secure *http.Server
	state  State
}

// New returns the listeners of a server, none of which is open. next answers
// what gets through. lost says that the stored secrets cannot be read: then an
// administrator repairs this very node.
func New(log *slog.Logger, getenv func(string) string, lost func() bool, next http.Handler) *Edge {
	e := &Edge{log: log, getenv: getenv, next: next, shared: newShared(getenv, lost), patience: 30 * time.Second}
	e.policy.Store(&Policy{Port: 443})
	return e
}

func (e *Edge) highlyAvailable() bool { return e.getenv("HA_ENABLED") == "true" }

func (e *Edge) address() string { return cmp.Or(e.getenv("PROXCENTER_LISTEN"), DefaultListen) }

// SetPolicy changes how requests are answered.
func (e *Edge) SetPolicy(p Policy) { e.policy.Store(&p) }

// Plain returns the handler for plain HTTP.
func (e *Edge) Plain() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if to := e.toHTTPS(r); to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusPermanentRedirect)
			return
		}
		e.serve(w, r)
	})
}

func (e *Edge) secured() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hsts := e.policy.Load().HSTS; hsts != "" {
			w.Header().Set("Strict-Transport-Security", hsts)
		}
		e.serve(w, r)
	})
}

func (e *Edge) serve(w http.ResponseWriter, r *http.Request) {
	if to := e.shared.redirect(r); to != "" {
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
		return
	}
	e.next.ServeHTTP(w, r)
}

// within reports whether a path is one of roots, or below one. A root that ends
// with a slash does not count itself.
func within(path string, roots ...string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		if strings.HasSuffix(root, "/") {
			return strings.HasPrefix(path, root)
		}
		return path == root || strings.HasPrefix(path, root+"/")
	})
}

// target is the path and query of a request, as they were sent.
func target(r *http.Request) string {
	if strings.HasPrefix(r.RequestURI, "/") {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

// toHTTPS returns where a request on plain HTTP goes instead, or "".
//
// A certificate authority and the health check of a container ask in plain
// HTTP. The kubectl relay refuses by itself, because its client would already
// have sent its token. No WebSocket follows a redirect, and a proxy may hand
// one on without saying that it came over HTTPS.
func (e *Edge) toHTTPS(r *http.Request) string {
	p := e.policy.Load()
	if !p.Redirect || within(r.URL.EscapedPath(), "/.well-known/acme-challenge/", "/api/health", "/api/internal", "/k8s-relay/", "/ws/") || behindHTTPS(r) {
		return ""
	}
	host := hostOf(r.Host)
	if host == "" {
		return ""
	}
	if p.Port != 443 {
		host += ":" + strconv.Itoa(p.Port)
	}
	return "https://" + host + target(r)
}

// behindHTTPS reports whether a reverse proxy took the request over HTTPS. To
// send it there again would never end.
func behindHTTPS(r *http.Request) bool {
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	switch strings.ToLower(strings.TrimSpace(first)) {
	case "https":
		return true
	case "http":
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on")
}

// hostOf takes the port off a Host header. An IPv6 address keeps its brackets.
func hostOf(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end >= 0 {
			return host[:end+1]
		}
		return ""
	}
	name, _, _ := strings.Cut(host, ":")
	return name
}

func (e *Edge) server(h http.Handler) *http.Server {
	idle := 2 * time.Minute
	if ms, err := strconv.Atoi(e.getenv("KEEP_ALIVE_TIMEOUT")); err == nil && ms > 0 {
		idle = time.Duration(ms) * time.Millisecond
	}
	return &http.Server{
		Handler: e.inTime(h), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: idle,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}, // HTTP/1.1 only: consoles need it
		ErrorLog:     slog.NewLogLogger(e.log.Handler(), slog.LevelWarn),
	}
}

// Open starts plain HTTP. What it returns gets the error that ends it.
func (e *Edge) Open() (<-chan error, error) {
	l, err := net.Listen("tcp", e.address())
	if err != nil {
		return nil, err
	}
	s := e.server(e.Plain())
	e.mu.Lock()
	e.plain = s
	e.mu.Unlock()
	failed := make(chan error, 1)
	go func() {
		if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()
	// HTTPS on the same port wins: the load balancer uses the usual ports then.
	if e.highlyAvailable() && e.getenv("TLS_PORT") != strconv.Itoa(relayPort) {
		e.relay(relayPort, func(l net.Listener) { _ = s.Serve(l) })
	}
	return failed, nil
}

// relay takes connections from the load balancer. Without it the load balancer
// uses the usual port, and only the addresses of the clients are lost.
func (e *Edge) relay(port int, serve func(net.Listener)) {
	l, err := listenRelay(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		e.log.Error("cannot listen for the load balancer", "port", port, "error", err)
		return
	}
	go serve(l)
}

// State returns what HTTPS does now.
func (e *Edge) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state
}

// OpenSecure starts HTTPS, which must not be open.
func (e *Edge) OpenSecure(port int, minVersion uint16, c Certificate) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.Listening {
		return errors.New("HTTPS is already open")
	}
	host, _, err := net.SplitHostPort(e.address())
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	e.current.Store(&c.Pair)
	config := &tls.Config{MinVersion: minVersion, NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return e.current.Load(), nil }}
	s := e.server(e.secured())
	serve := func(l net.Listener) {
		if err := s.Serve(tls.NewListener(l, config)); !errors.Is(err, http.ErrServerClosed) {
			e.log.Error("HTTPS ended", "error", err)
		}
	}
	go serve(l)
	if e.highlyAvailable() {
		e.relay(secureRelayPort, serve)
	}
	e.secure, e.state = s, State{true, port, minVersion, c.Served}
	e.log.Info("HTTPS is open", "address", l.Addr().String())
	return nil
}

// ChangeCertificate changes the certificate for new connections. Those that
// are open go on.
func (e *Edge) ChangeCertificate(c Certificate) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.current.Store(&c.Pair)
	e.state.Served = c.Served
	e.log.Info("the certificate of HTTPS has changed")
}

// CloseSecure ends HTTPS, once the open requests are done or after a moment.
func (e *Edge) CloseSecure() {
	e.mu.Lock()
	s := e.secure
	e.secure, e.state = nil, State{}
	e.mu.Unlock()
	end(s)
}

// Close ends all listeners.
func (e *Edge) Close() {
	var wg sync.WaitGroup
	wg.Go(e.CloseSecure)
	e.mu.Lock()
	plain := e.plain
	e.plain = nil
	e.mu.Unlock()
	end(plain)
	wg.Wait()
}

func end(s *http.Server) {
	if s == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if s.Shutdown(ctx) != nil {
		_ = s.Close()
	}
}

// PublicPort is the port of HTTPS as browsers see it. Only APP_URL knows it:
// the port mapping of a container hides it from the listener.
func PublicPort(appURL string) int {
	if u, err := url.Parse(appURL); err == nil {
		if n, err := strconv.Atoi(u.Port()); err == nil && (u.Scheme != "http" || n != 80) { // the usual port counts as none
			return n
		}
	}
	return 443
}
