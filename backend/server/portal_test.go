package server

import (
	"net/http/httptest"
	"testing"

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
