package session

import (
	"errors"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func TestRules(t *testing.T) {
	db := pgtest.New(t)
	s, err := New(db, slog.New(slog.DiscardHandler), Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO tenants (id, slug, name, created_at, updated_at) VALUES ('default', 'default', 'Provider', now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO users (id, email, role, require_2fa_enrollment, created_at, updated_at) VALUES ('u1', 'u1@example.test', 'viewer', false, now(), now()),
			('stray', 'stray@example.test', 'viewer', false, now(), now()), ('must', 'must@example.test', 'viewer', true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('u1', 'default', true, now()), ('must', 'default', true, now())`,
		`INSERT INTO sessions (id, user_id, created_at, last_seen_at) SELECT id, id, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' FROM users`,
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	own, enrolling := Rules{Own: true}, Rules{Own: true, Enrolling: true}
	for _, tt := range []struct {
		name   string
		claims map[string]any
		rules  Rules
		want   error
	}{
		{"a user", map[string]any{"id": "u1", "sid": "u1", "email": "u1@example.test"}, Rules{}, nil},
		{"no address", map[string]any{"id": "u1", "sid": "u1"}, Rules{}, errNotAuthenticated},
		{"no address, own account", map[string]any{"id": "u1", "sid": "u1"}, own, nil},
		{"no session", map[string]any{"id": "u1", "email": "u1@example.test"}, own, errNotAuthenticated},
		{"the session of another", map[string]any{"id": "u1", "sid": "stray", "email": "u1@example.test"}, own, errNotAuthenticated},
		{"no tenant, own account", map[string]any{"id": "stray", "sid": "stray", "email": "stray@example.test"}, own, nil},
		{"must enroll", map[string]any{"id": "must", "sid": "must", "email": "must@example.test", "mustEnroll2fa": true}, own, errEnroll},
		{"must enroll, and may", map[string]any{"id": "must", "sid": "must", "email": "must@example.test", "mustEnroll2fa": true}, enrolling, nil},
		// Last, because it ends the session.
		{"must enroll since", map[string]any{"id": "must", "sid": "must", "email": "must@example.test"}, enrolling, errNotAuthenticated},
	} {
		token, err := s.Seal("", tt.claims, s.Absolute())
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", s.CookieName()+"="+token)
		u, err := s.Find(r, tt.rules)
		if tt.want == nil && (err != nil || u.ID != tt.claims["id"]) || !errors.Is(err, tt.want) {
			t.Errorf("%s: %+v, %v", tt.name, u, err)
		}
		if u.Enrolling != (err == nil && u.ID == "must") {
			t.Errorf("%s: enrolling is %v", tt.name, u.Enrolling)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	token, _ := s.Seal("", map[string]any{"id": "stray", "sid": "stray", "email": "stray@example.test"}, s.Absolute())
	r.Header.Set("Cookie", s.CookieName()+"="+token)
	if u, err := s.Find(r, Rules{}); err == nil {
		t.Errorf("a user without a tenant came in as %+v", u)
	}
}
