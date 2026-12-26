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
		text   string // or where it leads
	}{
		"GET /":  {200, `Open the ProxCenter app and enter the address <code>http://px.example</code>`},
		"HEAD /": {200, ""},
		// Without the app, people go to the portal.
		"GET /?x=1":                      {200, `<a href="/portal">`},
		"GET /portal/":                   {303, "/portal"},
		"GET /login":                     {303, "/portal/sign-in"},
		"GET /login?callbackUrl=%2F":     {303, "/portal/sign-in"},
		"GET /login?error=AccessDenied":  {303, "/portal/sign-in?error=AccessDenied"},
		"GET /login?error=<script>":      {303, "/portal/sign-in?error=%3Cscript%3E"},
		"GET /login/acme":                {303, "/portal/sign-in?at=acme"},
		"GET /login/acme?error=Callback": {303, "/portal/sign-in?at=acme&error=Callback"},
		"GET /login/a/b":                 {303, "/portal/sign-in?at=a%2Fb"},
		"GET /login?callbackUrl=http%3A%2F%2Fpx.example%2Fportal%2Fmachines%3Fq%3D1&error=Callback": {303, "/portal/sign-in?error=Callback&to=%2Fportal%2Fmachines%3Fq%3D1"},
		"GET /login?callbackUrl=https%3A%2F%2Fevil.example%2Fportal":                                {303, "/portal/sign-in?to=%2Fportal"},
		"GET /api/v1/nothing":         {404, `{"error":"Not found"}`},
		"POST /":                      {404, `{"error":"Not found"}`},
		"POST /login":                 {404, `{"error":"Not found"}`},
		"GET /loginx":                 {404, `{"error":"Not found"}`},
		"GET /portal//x":              {404, `{"error":"Not found"}`},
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
		if want.status == http.StatusSeeOther && res.Header.Get("Location") != want.text {
			t.Errorf("%s leads to %s, want %s", request, res.Header.Get("Location"), want.text)
		}
		if want.status == http.StatusOK && res.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %v", request, res.Header)
		}
	}
}
