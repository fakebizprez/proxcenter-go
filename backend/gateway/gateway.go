// Package gateway finds the route for a request. What no route answers goes to
// one handler, also a path in an unusual form.
package gateway

import (
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
)

// Gateway is the front HTTP handler. Register routes with Handle before
// serving.
type Gateway struct {
	routes  *http.ServeMux
	first   map[string]*http.ServeMux // by prefix, see Prefer
	rest    http.Handler
	changed []func(method, path string)
	trees   []tree
}

// New returns a gateway without routes. rest answers what none of them does.
func New(rest http.Handler) *Gateway {
	return &Gateway{routes: http.NewServeMux(), first: map[string]*http.ServeMux{}, rest: rest}
}

// Handle adds a route. The pattern needs a method.
func (g *Gateway) Handle(pattern string, h http.Handler) {
	method, _, ok := strings.Cut(pattern, " ")
	if !ok || method == "" {
		panic(fmt.Sprintf("gateway: pattern %q names no method", pattern))
	}
	g.routesOf(strings.TrimPrefix(pattern, method+" ")).Handle(pattern, h)
}

// HandlePath adds a path with all its methods.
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

// HandleTree adds everything under a prefix that ends in a slash, in
// whatever form the path was sent. The handler must judge the path itself.
func (g *Gateway) HandleTree(prefix string, h http.Handler) {
	g.trees = append(g.trees, tree{prefix, h})
}

type tree struct {
	prefix string
	http.Handler
}

// OnChange calls f after each request that changed something. Whoever keeps a copy of what a cluster holds needs to know.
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
	// ServeMux would redirect an unusual path.
	// The path is judged as it was sent: a parameter may hold an encoded slash.
	// An encoded dot segment counts as one: as a parameter it would
	// climb up in the address of a call to Proxmox.
	if sent := r.URL.EscapedPath(); path.Clean(sent) == sent && !climbs(sent) {
		for _, routes := range []*http.ServeMux{g.routesOf(sent), g.routes} {
			if _, pattern := routes.Handler(r); pattern != "" {
				routes.ServeHTTP(w, r)
				return
			}
		}
	}
	g.rest.ServeHTTP(w, r)
}

// climbs reports whether a path has a segment "." or "..", also an encoded one.
func climbs(sent string) bool {
	return slices.ContainsFunc(strings.Split(sent, "/"), func(part string) bool {
		part = strings.ReplaceAll(strings.ToLower(part), "%2e", ".")
		return part == "." || part == ".."
	})
}
