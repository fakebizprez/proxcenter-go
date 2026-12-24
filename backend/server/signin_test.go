package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func signinServer(t *testing.T, db *pgxpool.Pool) *Server {
	t.Helper()
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "NEXTAUTH_URL": "http://px.example"}
	s, err := New(Config{NodeURL: "http://127.0.0.1:1", Getenv: func(k string) string { return env[k] }}, db, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ask(s *Server, r *http.Request, cookies ...*http.Cookie) *http.Response {
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w.Result()
}

// An administrator signs in to recover the stored keys, so sign-in must work
// without them. Everything else waits.
func TestSignInWithoutKeys(t *testing.T) {
	db := pgtest.New(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, activated_at) VALUES ('0a1b2c3d', 'dek', 'nonsense', 'app-secret', 'active', now())`); err != nil {
		t.Fatal(err)
	}
	s := signinServer(t, db)
	if err := s.kit.Keys.Refresh(t.Context()); err == nil {
		t.Fatal("the keys could be read")
	}
	for path, want := range map[string]int{
		"/api/auth/csrf": 200, "/api/auth/session": 200, "/api/auth/providers": 200, "/api/health": 200,
		"/api/v1/auth/2fa/status": 503, "/api/v1/auth/providers": 503, "/api/v1/auth/setup": 503,
	} {
		if got := ask(s, httptest.NewRequest("GET", path, nil)).StatusCode; got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
}

// A user who signs out while the database is lost must not stay signed in here.
func TestSignOutAlwaysTakesTheCookie(t *testing.T) {
	db := pgtest.New(t)
	s := signinServer(t, db)
	if err := s.kit.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New(db, slog.New(slog.DiscardHandler), session.Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := sessions.Seal("", map[string]any{"id": "ann", "sid": "s1", "email": "ann@example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	form := ask(s, httptest.NewRequest("GET", "/api/auth/csrf", nil))
	var csrf struct {
		Token string `json:"csrfToken"`
	}
	if err := json.NewDecoder(form.Body).Decode(&csrf); err != nil {
		t.Fatal(err)
	}
	// Only the tables of the session and the log are gone: without any database,
	// the request already fails before it gets this far, as it does in Node.
	if _, err := db.Exec(t.Context(), `DROP TABLE sessions CASCADE; DROP TABLE audit_logs CASCADE`); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/auth/signout", strings.NewReader(url.Values{"csrfToken": {csrf.Token}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := ask(s, r, append(form.Cookies(), &http.Cookie{Name: sessions.CookieName(), Value: token})...)
	gone := false
	for _, c := range res.Cookies() {
		gone = gone || c.Name == sessions.CookieName() && c.MaxAge < 0
	}
	if res.StatusCode != http.StatusFound || !gone {
		t.Errorf("status %d, cookies %v", res.StatusCode, res.Cookies())
	}
}
