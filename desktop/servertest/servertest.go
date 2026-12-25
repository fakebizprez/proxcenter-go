// Package servertest runs the real Go server for the tests of the desktop app.
package servertest

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/backend/server"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// SetupToken lets a test make the first user.
const SetupToken = "setup-token"

const appSecret = "unit-secret"

// journal writes the log of a server into its test. What the server follows on its
// own, such as a move, may log once more after the test, and testing panics then.
type journal struct {
	sync.Mutex
	to io.Writer
}

func (j *journal) Write(p []byte) (int, error) {
	j.Lock()
	defer j.Unlock()
	return j.to.Write(p)
}

func output(t testing.TB) io.Writer {
	j := &journal{to: t.Output()}
	t.Cleanup(func() {
		j.Lock()
		defer j.Unlock()
		j.to = io.Discard
	})
	return j
}

// Start starts a new server behind HTTPS, with a certificate nobody vouches
// for and without users.
func Start(t testing.TB) *httptest.Server {
	t.Helper()
	out, _ := StartDB(t)
	return out
}

// StartDB is Start, and returns the database too, for what a test cannot make
// through the server.
func StartDB(t testing.TB) (*httptest.Server, *pgxpool.Pool) {
	t.Helper()
	out, kit := startKit(t, nil)
	return out, kit.DB
}

// startKit starts a server. ready gets what its routes are built on before it runs.
func startKit(t testing.TB, ready func(*api.Kit)) (*httptest.Server, *api.Kit) {
	t.Helper()
	out := httptest.NewUnstartedServer(nil)
	env := map[string]string{"APP_SECRET": appSecret, "NEXTAUTH_SECRET": appSecret, "PROXCENTER_SETUP_TOKEN": SetupToken, "NEXTAUTH_URL": "https://" + out.Listener.Addr().String(), "APP_URL": "https://" + out.Listener.Addr().String()}
	log := slog.New(slog.NewTextHandler(output(t), nil))
	db := pgtest.New(t)
	if err := seed.Run(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	s, err := server.New(server.Config{Getenv: func(k string) string {
		if k == "PROXCENTER_REPORTING_URL" { // a test sets it to have PDF files
			return os.Getenv(k)
		}
		return env[k]
	}}, db, log)
	if err != nil {
		t.Fatal(err)
	}
	if ready != nil {
		ready(s.Kit())
	}
	ctx, cancel := context.WithCancel(context.Background())
	wait := s.Run(ctx, log)
	out.Config.Handler = s
	out.StartTLS()
	t.Cleanup(func() { out.CloseClientConnections(); out.Close(); cancel(); wait(); s.Close() })
	return out, s.Kit()
}
