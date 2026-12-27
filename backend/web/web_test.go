package web

import (
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProtect(t *testing.T) {
	h := Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), slog.New(slog.DiscardHandler), func(r *http.Request) bool { return r.Header.Get("X-Exempt") != "" }, "https://px.example.test", "")
	for name, tt := range map[string]struct {
		method, host string
		header       map[string]string
		refused      bool
	}{
		"not a browser":              {"POST", "a", nil, false},
		"same site":                  {"POST", "a", map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		"typed by the user":          {"POST", "a", map[string]string{"Sec-Fetch-Site": "none"}, false},
		"sibling site":               {"POST", "a", map[string]string{"Sec-Fetch-Site": "same-site"}, true},
		"cross-site, own origin":     {"POST", "a", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "http://a"}, true},
		"cross-site read":            {"GET", "a", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		"own host":                   {"DELETE", "a:3000", map[string]string{"Origin": "http://A:3000"}, false},
		"own host, default port":     {"POST", "a:443", map[string]string{"Origin": "https://a"}, false},
		"other port":                 {"POST", "a:3000", map[string]string{"Origin": "http://a:3001"}, true},
		"port missing in host":       {"POST", "a", map[string]string{"Origin": "http://a:3000"}, true},
		"public address":             {"POST", "10.0.0.1:3000", map[string]string{"Origin": "https://px.example.test"}, false},
		"public address, plain http": {"POST", "10.0.0.1:3000", map[string]string{"Origin": "http://px.example.test"}, true},
		"behind a proxy":             {"POST", "10.0.0.1", map[string]string{"Origin": "https://b", "X-Forwarded-Host": "c, b"}, false},
		"IPv6":                       {"POST", "[::1]:3000", map[string]string{"Origin": "http://[::1]:3000"}, false},
		"null origin":                {"POST", "a", map[string]string{"Origin": "null"}, true},
		"look-alike":                 {"POST", "a.example", map[string]string{"Origin": "http://a.example.evil"}, true},
		"exempt":                     {"POST", "a", map[string]string{"Origin": "http://b", "X-Exempt": "1"}, false},
		"user in host":               {"POST", "evil@a", map[string]string{"Origin": "http://a"}, true},
	} {
		r := httptest.NewRequest(tt.method, "/", nil)
		r.Host = tt.host
		for k, v := range tt.header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if (w.Code == http.StatusForbidden) != tt.refused {
			t.Errorf("%s: %d", name, w.Code)
		}
		if w.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
			t.Errorf("%s: no security headers", name)
		}
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.ContentLength = MaxBody + 1
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a large body: %d", w.Code)
	}
}

func TestJSON(t *testing.T) {
	w := httptest.NewRecorder()
	JSON(w, 200, map[string]string{"a": "<b> & c"})
	if got := w.Body.String(); got != `{"a":"<b> & c"}` {
		t.Errorf("got %s", got)
	}
	w = httptest.NewRecorder()
	JSON(w, 200, math.NaN())
	if w.Code != 500 {
		t.Errorf("a value JSON cannot hold: %d", w.Code)
	}
}

func TestTime(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("", 3600))
	if got, _ := json.Marshal(Time{at}); string(got) != `"2026-01-02T02:04:05.000Z"` {
		t.Errorf("got %s", got)
	}
}

func TestForeignSocket(t *testing.T) {
	for _, tt := range []struct {
		origin, host, forwarded, site string
		foreign                       bool
	}{
		{"", "pxc.example.com", "", "", false},
		{"https://pxc.example.com", "pxc.example.com", "", "", false},
		{"https://pxc.example.com:9443", "pxc.example.com", "", "", false}, // nginx dropped the port
		{"https://pxc.example.com:9443", "pxc.example.com:8443", "", "", true},
		{"https://apps.example.com", "pxc.example.com", "", "", true},
		{"http://localhost:3899", "localhost:3000", "", "", true},
		{"https://out.example.com", "10.0.0.1:3000", "inner, out.example.com", "", false},
		{"https://own.example.com:8443", "node1", "", "", false},
		{"https://own.example.com:8443", "node1", "", "same-site", true},
		{"null", "pxc.example.com", "", "", true},
		{"null", "pxc.example.com", "", "Same-Origin", false},
		{"https://pxc.example.com@evil.example", "pxc.example.com", "", "", true},
	} {
		r := httptest.NewRequest("GET", "/ws/shell/x", nil)
		r.Host = tt.host
		for name, value := range map[string]string{"Origin": tt.origin, "X-Forwarded-Host": tt.forwarded, "Sec-Fetch-Site": tt.site} {
			if value != "" {
				r.Header.Set(name, value)
			}
		}
		if got := ForeignSocket(r, "https://own.example.com:8443"); got != tt.foreign {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}

// TestForeignOrigin is for a door that no page of another site may use, also not
// one whose name was turned to our address.
func TestForeignOrigin(t *testing.T) {
	for name, tt := range map[string]struct {
		origin  []string
		foreign bool
	}{
		"none": {nil, false}, "ours": {[]string{"https://pxc.example.test"}, false}, "ours with its port": {[]string{"https://pxc.example.test:443"}, false},
		"the app": {[]string{"http://10.0.0.5:3000"}, false}, "another": {[]string{"https://evil.example"}, true}, "the name in Host": {[]string{"https://turned.example"}, true},
		"another scheme": {[]string{"http://pxc.example.test"}, true}, "null": {[]string{"null"}, true}, "empty": {[]string{""}, true}, "two": {[]string{"https://pxc.example.test", "https://evil.example"}, true},
	} {
		r := httptest.NewRequest("POST", "https://turned.example/mcp", nil)
		if tt.origin != nil {
			r.Header["Origin"] = tt.origin
		}
		if got := ForeignOrigin(r, "https://pxc.example.test", "http://10.0.0.5:3000", ""); got != tt.foreign {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestFromOwnPage(t *testing.T) {
	for name, tt := range map[string]struct {
		header map[string]string
		own    bool
	}{
		"a link of ours":                  {map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		"another site":                    {map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
		"a sibling site":                  {map[string]string{"Sec-Fetch-Site": "same-site"}, false},
		"typed, or a letter":              {map[string]string{"Sec-Fetch-Site": "none"}, false},
		"another site that hides nothing": {map[string]string{"Sec-Fetch-Site": "cross-site", "Referer": "http://a/portal"}, false},
		"plain HTTP":                      {map[string]string{"Referer": "http://a/portal/sign-in?at=x"}, true},
		"plain HTTP, public address":      {map[string]string{"Referer": "https://px.example.test/portal"}, true},
		"plain HTTP, another site":        {map[string]string{"Referer": "http://evil.example/"}, false},
		"plain HTTP, a look-alike":        {map[string]string{"Referer": "http://a.evil.example/a"}, false},
		"nothing says where from":         {nil, false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "a"
		for k, v := range tt.header {
			r.Header.Set(k, v)
		}
		if got := FromOwnPage(r, "https://px.example.test", ""); got != tt.own {
			t.Errorf("%s: %v", name, got)
		}
	}
}
