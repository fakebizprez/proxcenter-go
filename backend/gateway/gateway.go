// Package gateway puts the Go server in front of Node. Go answers the routes
// it has taken over, and everything else goes to Node unchanged, including
// WebSockets and live streams.
package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

// Gateway is the front HTTP handler. Register routes with Handle before
// serving.
type Gateway struct {
	routes  *http.ServeMux
	first   map[string]*http.ServeMux // by prefix, see Prefer
	node    *httputil.ReverseProxy
	changed []func(method, path string)
	trees   []tree
}

// New returns a gateway in front of the Node server at nodeURL.
//
// Node must be on a loopback address. It adds the address of any other peer to
// X-Forwarded-For, which would make every request look like it came from Go.
func New(nodeURL string, log *slog.Logger) (*Gateway, error) {
	u, err := url.Parse(nodeURL)
	if err != nil {
		return nil, fmt.Errorf("Node URL: %w", err)
	}
	if u.Scheme != "http" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("Node URL %q: want http://host:port", u.Redacted())
	}
	if ip, err := netip.ParseAddr(u.Hostname()); u.Hostname() != "localhost" && (err != nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("Node URL %q: Node must be on a loopback address", u.Redacted())
	}
	return &Gateway{
		routes: http.NewServeMux(),
		first:  map[string]*http.ServeMux{},
		node: &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) { rewrite(r, u.Host) },
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     4 * time.Second, // below Node's own 5 s
				DisableCompression:  true,            // pass bodies through as they are
			},
			FlushInterval: -1,
			ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelWarn),
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if r.Context().Err() != nil {
					return // the client left
				}
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				log.Error("node is not answering", "method", r.Method, "path", r.URL.Path, "error", err)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"Bad gateway"}`))
			},
		},
	}, nil
}

// Handle takes a route over from Node. The pattern needs a method, because the
// methods of one path can move at different times.
func (g *Gateway) Handle(pattern string, h http.Handler) {
	method, _, ok := strings.Cut(pattern, " ")
	if !ok || method == "" {
		panic(fmt.Sprintf("gateway: pattern %q names no method", pattern))
	}
	g.routesOf(strings.TrimPrefix(pattern, method+" ")).Handle(pattern, h)
}

// HandlePath takes over a path with all its methods, which is needed once
// Node's version of the route is deleted.
func (g *Gateway) HandlePath(path string, h http.Handler) {
	if !strings.HasPrefix(path, "/") {
		panic(fmt.Sprintf("gateway: path %q does not start with /", path))
	}
	g.routesOf(path).Handle(path, h)
}

// Prefer has the paths below a prefix that ends with / go before those with a
// parameter in its place, as in Node. ServeMux refuses to choose between
// /things/lists/{id} and /things/{id}/start. Call it before the paths below the
// prefix are registered.
func (g *Gateway) Prefer(prefix string) {
	if g.first[prefix] == nil {
		g.first[prefix] = http.NewServeMux()
	}
}

// routesOf returns where a path is registered.
func (g *Gateway) routesOf(path string) *http.ServeMux {
	for prefix, routes := range g.first {
		if strings.HasPrefix(path, prefix) {
			return routes
		}
	}
	return g.routes
}

// KeepInNode leaves a path with Node although a pattern Go has taken over, such
// as /things/{id}/{action}, also matches it.
func (g *Gateway) KeepInNode(path string) { g.HandlePath(path, g.node) }

// KeepMethodInNode leaves one method of a path with Node, given as "GET /path",
// although Go has taken over the others. GET takes HEAD with it.
func (g *Gateway) KeepMethodInNode(pattern string) { g.Handle(pattern, g.node) }

// HandleTree takes over everything under a prefix that ends in a slash, in
// whatever form the path was sent. The handler must judge the path itself.
func (g *Gateway) HandleTree(prefix string, h http.Handler) {
	g.trees = append(g.trees, tree{prefix, h})
}

type tree struct {
	prefix string
	http.Handler
}

// OnChange calls f after each request that changed something, whether Go or
// Node answered it. Whoever keeps a copy of what a cluster holds needs to know.
func (g *Gateway) OnChange(f func(method, path string)) { g.changed = append(g.changed, f) }

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		g.serve(w, r)
		return
	}
	method, path, seen := r.Method, r.URL.Path, &status{ResponseWriter: w, code: http.StatusOK}
	g.serve(seen, r)
	if seen.code < http.StatusBadRequest {
		for _, f := range g.changed {
			f(method, path)
		}
	}
}

// status remembers how a request was answered.
type status struct {
	http.ResponseWriter
	code int
}

func (s *status) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach what is below.
func (s *status) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request) {
	for _, t := range g.trees {
		if strings.HasPrefix(r.URL.EscapedPath(), t.prefix) {
			t.ServeHTTP(w, r)
			return
		}
	}
	// An unusual path goes to Node as it is. ServeMux would redirect it.
	// The path is judged as it was sent: a parameter may hold an encoded slash.
	// An encoded dot segment counts as one, as in Node: as a parameter it would
	// climb up in the address of a call to Proxmox.
	if sent := r.URL.EscapedPath(); path.Clean(sent) == sent && !climbs(sent) {
		for _, routes := range []*http.ServeMux{g.routesOf(sent), g.routes} {
			if _, pattern := routes.Handler(r); pattern != "" {
				routes.ServeHTTP(w, r)
				return
			}
		}
	}
	g.node.ServeHTTP(w, r)
}

// climbs reports whether a path has a segment "." or "..", also an encoded one.
func climbs(sent string) bool {
	return slices.ContainsFunc(strings.Split(sent, "/"), func(part string) bool {
		part = strings.ReplaceAll(strings.ToLower(part), "%2e", ".")
		return part == "." || part == ".."
	})
}

func rewrite(r *httputil.ProxyRequest, host string) {
	r.Out.URL.Scheme = "http"
	r.Out.URL.Host = host
	r.Out.URL.RawQuery = r.In.URL.RawQuery // keep what Go would drop as malformed
	r.Out.Host = r.In.Host                 // Node compares it with Origin

	// ReverseProxy drops these. Node reads them by position from the right, so
	// they pass through and the peer is added the way Node adds it itself.
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		if v := r.In.Header[name]; v != nil {
			r.Out.Header[name] = append([]string(nil), v...)
		}
	}
	if r.In.TLS != nil { // Node only sees that Go calls it in plain HTTP
		r.Out.Header.Set("X-Forwarded-Proto", "https")
	}
	peer, err := netip.ParseAddrPort(r.In.RemoteAddr)
	if err != nil {
		return
	}
	ip := peer.Addr().Unmap().WithZone("")
	if ip.IsLoopback() {
		return // a reverse proxy on this host, which already named its client
	}
	sent := strings.Join(r.In.Header["X-Forwarded-For"], ", ")
	if sent != "" {
		sent += ", "
	}
	r.Out.Header.Set("X-Forwarded-For", sent+ip.String())
}
