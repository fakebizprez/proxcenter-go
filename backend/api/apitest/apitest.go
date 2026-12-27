// Package apitest lets the unit tests of an area call its handlers on a real
// database.
package apitest

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// New returns a server on an empty database, with the provider's tenant and a
// super admin called root.
func New(t *testing.T) *api.Kit {
	t.Helper()
	k := On(t, pgtest.New(t))
	Exec(t, k,
		`INSERT INTO tenants (id, slug, name, created_at, updated_at) VALUES ('default', 'default', 'Provider', now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO rbac_roles (id, name, is_system, created_at, updated_at) VALUES ('role_super_admin', 'Super Admin', true, now(), now()) ON CONFLICT DO NOTHING`,
		`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('root', 'root@example.test', 'user', now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('root', 'default', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('root', 'root', 'role_super_admin', 'global', 'default', now())`)
	return k
}

// Restart returns a server on the same database that remembers nothing.
func Restart(t *testing.T, k *api.Kit) *api.Kit {
	t.Helper()
	next := On(t, k.DB)
	if err := next.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return next
}

// On returns one more server on a database.
func On(t *testing.T, db *pgxpool.Pool) *api.Kit {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	getenv := func(name string) string { return map[string]string{"APP_SECRET": "unit-secret"}[name] }
	keys, err := keyring.New(db, log, getenv)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New(db, log, session.Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	front := gateway.New(http.NotFoundHandler())
	k, err := api.New(api.Config{DB: db, Log: log, Keys: keys, Sessions: sessions, Front: front, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Exec runs statements.
func Exec(t *testing.T, k *api.Kit, statements ...string) {
	t.Helper()
	for _, sql := range statements {
		if _, err := k.DB.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
}

// Connect adds a Proxmox VE cluster of the provider.
func Connect(t *testing.T, k *api.Kit, id, url, token string) {
	t.Helper()
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Keys.Encrypt(token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ($1, $1, 'pve', $2, true, $3, now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`, id, url, sealed); err != nil {
		t.Fatal(err)
	}
}

// Call makes a request by root. params are names and values, in turns.
func Call(t *testing.T, k *api.Kit, body string, params ...string) *api.Call {
	r := httptest.NewRequest("POST", "/", strings.NewReader(body)).WithContext(t.Context())
	for i := 0; i < len(params); i += 2 {
		r.SetPathValue(params[i], params[i+1])
	}
	return &api.Call{Kit: k, W: httptest.NewRecorder(), R: r, Caller: principal.Principal{
		Kind: principal.Session, UserID: "root", Tenant: "default", Connections: principal.Connections{All: true},
	}}
}

// Ask sends a whole request as a signed-in user, so that it goes through every
// check of its route. An empty user is nobody. headers are names and values, in
// turns.
func Ask(t *testing.T, k *api.Kit, user, method, path, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	if k.Keys.Err() != nil {
		if err := k.Keys.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		r.AddCookie(SignIn(t, k, user))
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	k.Answer(w, r)
	return w
}

// SignIn opens a session for a user and returns its cookie, for whole requests
// that k.Answer gets.
func SignIn(t *testing.T, k *api.Kit, user string) *http.Cookie {
	t.Helper()
	sid, at := rand.Text(), time.Now().UTC()
	var email string
	if err := k.DB.QueryRow(t.Context(), `WITH s AS (INSERT INTO sessions (id, user_id, created_at, last_seen_at) VALUES ($1, $2, $3, $3))
		SELECT email FROM users WHERE id = $2`, sid, user, at).Scan(&email); err != nil {
		t.Fatal(err)
	}
	token, err := k.Sessions.Seal("", map[string]any{"id": user, "sid": sid, "email": email}, k.Sessions.Absolute())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: k.Sessions.CookieName(), Value: token}
}

// Behind runs statements in a transaction, starts do, and commits only once do
// waits for that transaction. It returns the result of do.
func Behind(t *testing.T, k *api.Kit, statements []string, do func() error) error {
	t.Helper()
	done := make(chan error, 1)
	err := pgx.BeginFunc(t.Context(), k.DB, func(tx pgx.Tx) error {
		for _, sql := range statements {
			if _, err := tx.Exec(t.Context(), sql); err != nil {
				return err
			}
		}
		go func() { done <- do() }()
		return waiting(t.Context(), k)
	})
	if err != nil {
		t.Fatal(err)
	}
	return <-done
}

// waiting returns when a statement on this database waits for a lock.
func waiting(ctx context.Context, k *api.Kit) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		var is bool
		if err := k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&is); err != nil || is {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}
