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
