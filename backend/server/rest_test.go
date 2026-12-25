package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func TestWhatNoRouteAnswers(t *testing.T) {
	s := signinServer(t, pgtest.New(t))
	for request, want := range map[string]struct {
		status int
		text   string
	}{
		"GET /":                       {200, "<code>http://px.example</code>"},
		"GET /login?callbackUrl=%2F":  {200, "Open the ProxCenter app"},
		"GET /login?error=<script>":   {200, "The sign-in did not work"},
		"GET /api/v1/nothing":         {404, `{"error":"Not found"}`},
		"POST /":                      {404, `{"error":"Not found"}`},
		"GET /api/v1/connections/../": {404, `{"error":"Not found"}`},
	} {
		method, target, _ := strings.Cut(request, " ")
		r := httptest.NewRequest(method, "http://px.example/", nil)
		r.URL.Path, r.URL.RawQuery, _ = strings.Cut(target, "?")
		res := ask(s, r)
		body := new(strings.Builder)
		_ = res.Write(body)
		if res.StatusCode != want.status || !strings.Contains(body.String(), want.text) || strings.Contains(body.String(), "<script>") {
			t.Errorf("%s: %s", request, body)
		}
		if want.status == http.StatusOK && res.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %v", request, res.Header)
		}
	}
}
