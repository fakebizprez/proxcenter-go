package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestRoutes(t *testing.T) {
	g := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "rest") }))
	g.Handle("GET /api/v1/things/{id}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "route "+r.PathValue("id"))
	}))
	g.HandlePath("/api/v1/acts/{id}/{action}", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "route") }))
	for request, want := range map[string]string{
		"POST /api/v1/acts/7/start": "route",
		"POST /api/v1/acts/a%2Fb/x": "route",
		"GET /api/v1/things/7":      "route 7",
		"POST /api/v1/things/7":     "rest",
		"GET /api/v1/things":        "rest",
		"GET /api/v1//things/7":     "rest",
		"GET /api/v1/things/7/":     "rest",
		"GET /api/v1/x/../other":    "rest",
		"GET /api/v1/things/%2e%2E": "rest",
		"GET /api/v1/things/.%2E":   "rest",
		"GET /api/v1/things/%2e":    "rest",
		"GET /api/v1/things/a%2F..": "route a/..",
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
	g := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "rest") }))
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
		"/jobs/lists": "/jobs/lists ", "/jobs/7": "/jobs/{id} 7", "/jobs/lists/7/stop": "rest", "/jobs/lists/": "rest",
	} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if w.Body.String() != want {
			t.Errorf("%s: %q, want %q", target, w.Body, want)
		}
	}
}

func TestHandlePathTakesEveryMethod(t *testing.T) {
	g := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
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
	g := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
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
func TestEncodedDotsReachNoRoute(t *testing.T) {
	var sent string
	g := New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent = r.RequestURI; w.WriteHeader(http.StatusTeapot) }))
	g.HandlePath("/jobs/{id}/log", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for path, refused := range map[string]bool{"/jobs/%2e%2E/log": true, "/jobs/.%2e/log": true, "/jobs/%2e/log": true, "/jobs/..a/log": false, "/jobs/a%2e%2e/log": false, "/jobs/%2e%2e%2e/log": false} {
		sent = ""
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if (w.Code == http.StatusTeapot) != refused || refused && sent != path {
			t.Errorf("%s: %d, the rest saw %q", path, w.Code, sent)
		}
	}
}

func TestOnChange(t *testing.T) {
	g := New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other/refused" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	g.HandlePath("/go", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) }))
	var got []string
	g.OnChange(func(method, path string) { got = append(got, method+" "+path) })
	for _, call := range []string{"GET /go", "POST /go", "GET /other", "DELETE /other", "POST /other/refused", "OPTIONS /other"} {
		method, path, _ := strings.Cut(call, " ")
		g.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil))
	}
	if want := []string{"POST /go", "DELETE /other"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestHandleTree(t *testing.T) {
	g := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	g.HandleTree("/tree/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for path, want := range map[string]int{"/tree/a": 200, "/tree/a/": 200, "/tree/a%2Fb": 200, "/tree/%2e%2e/a": 200, "/tree": 418, "/trees/a": 418} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
}
