// Package servertest runs the real Go server for the tests of the desktop app.
package servertest

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// SetupToken lets a test make the first user.
const SetupToken = "setup-token"

// Start starts a new server behind HTTPS, with a certificate nobody vouches
// for and without users.
func Start(t testing.TB) *httptest.Server {
	t.Helper()
	out, _ := StartWithDatabase(t)
	return out
}

// StartWithDatabase also returns the database, for what only the closed
// orchestrator writes there.
func StartWithDatabase(t testing.TB) (*httptest.Server, *pgxpool.Pool) {
	t.Helper()
	out := httptest.NewUnstartedServer(nil)
	env := map[string]string{"APP_SECRET": "unit-secret", "NEXTAUTH_SECRET": "unit-secret", "PROXCENTER_SETUP_TOKEN": SetupToken, "NEXTAUTH_URL": "https://" + out.Listener.Addr().String(), "APP_URL": "https://" + out.Listener.Addr().String()}
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	db := pgtest.New(t)
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	s, err := server.New(server.Config{NodeURL: "http://127.0.0.1:1", Getenv: func(k string) string { return env[k] }}, db, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	wait := s.Run(ctx, log)
	out.Config.Handler = s
	out.StartTLS()
	t.Cleanup(func() { out.CloseClientConnections(); out.Close(); cancel(); wait(); s.Close() })
	return out, db
}

// Code is what an authenticator app shows for a secret, some steps of half a
// minute from now. The server takes each only once, and one step off at most.
func Code(secret string, steps int64) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, time.Now().Unix()/30+steps)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:])&0x7fffffff%1000000)
}
