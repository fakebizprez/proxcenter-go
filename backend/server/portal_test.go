package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal"
	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// TestPortalFiles asks as somebody nobody knows, on a server that cannot read
// its stored secrets: the page that says so needs the files too.
func TestPortalFiles(t *testing.T) {
	db := pgtest.New(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, activated_at) VALUES ('0a1b2c3d', 'dek', 'nonsense', 'app-secret', 'active', now())`); err != nil {
		t.Fatal(err)
	}
	s := signinServer(t, db)
	if err := s.kit.Keys.Refresh(t.Context()); err == nil {
		t.Fatal("the keys could be read")
	}
	for path, want := range map[string]int{
		static.Address("portal.css"):     200,
		static.Address("OFL.txt"):        200,
		static.ColorAddress("#00ecb2"):   200,
		"/portal/look/../look/red.css":   404,
		static.Folder + "%2e%2e/a":       404,
		"/portal/static/../static/a/b.c": 404,
	} {
		if res := ask(s, httptest.NewRequest("GET", "http://px.example"+path, nil)); res.StatusCode != want {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
}

// TestPortalAsks looks for every route that a page of the portal may ask, with its
// method. A wrong one would only show when somebody opens that page.
func TestPortalAsks(t *testing.T) {
	s := signinServer(t, pgtest.New(t))
	cookie, err := s.kit.Sessions.Seal("", map[string]any{"id": "x", "sid": "x", "email": "x@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	there := func(route string) bool {
		method, path, _ := strings.Cut(route, " ")
		r := httptest.NewRequest("OPTIONS", "http://px.example"+strings.ReplaceAll(path, "{}", "x"), nil)
		res := ask(s, r, &http.Cookie{Name: s.kit.Sessions.CookieName(), Value: cookie})
		return slices.Contains(strings.Split(res.Header.Get("Allow"), ", "), method)
	}
	asks := portal.Asks()
	if len(asks) < 10 {
		t.Errorf("the pages ask only %q", asks)
	}
	// This one comes with docs/invites.md. Take it out here when it is there.
	const awaited = "POST /api/v1/auth/password"
	for _, route := range asks {
		if there(route) == (route == awaited) {
			t.Errorf("a page asks %s, and whether it is there is %v", route, there(route))
		}
	}
	for _, route := range []string{"GET /api/v1/nothing/{}", "PATCH /api/v1/vdcs", "POST /api/v1/vdcs/{}/usage/history"} {
		if there(route) {
			t.Errorf("%s seems to be there", route)
		}
	}
}
