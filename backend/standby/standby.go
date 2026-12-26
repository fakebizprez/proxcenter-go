// Package standby lets one server at a time be in charge of a database, while
// others wait to take over. See docs/standby.md.
package standby

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

const (
	charge = "server" // the lease of the server in charge

	usualEvery = 3 * time.Second
	usualHold  = 30 * time.Second
	// The server in charge gives up well before its hold ends, so that its last
	// calls are over when another one begins.
	usualQuiet = 20 * time.Second
)

// Why the server in charge must stop.
var (
	// ErrLost says that another server may be in charge now. End at once.
	ErrLost = errors.New("another server may be in charge now")
	// ErrWanted says that somebody asked for another server. End in order.
	ErrWanted = errors.New("another server was asked to take over")
)

// Member is this server among those that share the database.
type Member struct {
	db                             *pgxpool.Pool
	log                            *slog.Logger
	name, holder, address, version string
	started                        time.Time
	every, hold, quiet             time.Duration
	others                         bool // that live, when the database last answered
	heir                           string
	stop                           context.CancelFunc
	stopped                        chan struct{}
}

// Config says what a server tells about itself.
type Config struct {
	Getenv  func(string) string
	Version string
}

// New returns this server, which is not in charge. db should be a pool of its
// own, or a busy server looks like a dead one.
func New(db *pgxpool.Pool, log *slog.Logger, c Config) (*Member, error) {
	name := strings.TrimSpace(c.Getenv("PROXCENTER_SERVER_NAME"))
	if name == "" {
		name, _ = os.Hostname()
	}
	address := strings.TrimRight(strings.TrimSpace(c.Getenv("PROXCENTER_SERVER_ADDRESS")), "/")
	if address != "" {
		u, err := url.Parse(address)
		if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("PROXCENTER_SERVER_ADDRESS is not an address such as https://px2.example.com")
		}
	}
	return &Member{db: db, log: log, name: cmp.Or(name, "proxcenter"), holder: lease.Name(c.Getenv), address: address, version: c.Version, started: time.Now(),
		every: usualEvery, hold: usualHold, quiet: usualQuiet}, nil
}

// show writes that this server lives. It is false while another process with
// the same name does.
func (m *Member) show(ctx context.Context) (bool, error) {
	tag, err := m.db.Exec(ctx, `INSERT INTO servers (name, holder, address, version, started, beat) VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, address = excluded.address, version = excluded.version, started = excluded.started, beat = excluded.beat
		WHERE servers.holder = excluded.holder OR servers.beat < now() - $6 * interval '1 millisecond'`, m.name, m.holder, m.address, m.version, m.started, m.hold.Milliseconds())
	return err == nil && tag.RowsAffected() == 1, err
}

// take puts this server in charge, or keeps it there.
func (m *Member) take(ctx context.Context) (bool, error) {
	tag, err := m.db.Exec(ctx, `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ($1, $2, (now() + $3 * interval '1 millisecond') AT TIME ZONE 'UTC')
		ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at
		WHERE scheduler_leases.holder = excluded.holder OR scheduler_leases.expires_at < now() AT TIME ZONE 'UTC'`, charge, m.holder, m.hold.Milliseconds())
	return err == nil && tag.RowsAffected() == 1, err
}

// turn is one look at the database.
func (m *Member) turn(ctx context.Context) (mine bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, max(m.every, time.Second))
	defer cancel()
	shown, err := m.show(ctx)
	if err != nil {
		return false, err
	}
	if !shown {
		return false, errSameName
	}
	return m.take(ctx)
}

var errSameName = errors.New("another server with the same name is there: give each its own PROXCENTER_SERVER_NAME. After a crash this passes within a minute")

// Wait returns when this server is in charge, or with the error of ctx.
func (m *Member) Wait(ctx context.Context) error {
	t := time.NewTicker(m.every)
	defer t.Stop()
	said := ""
	for {
		mine, err := m.turn(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if mine {
			err = m.freeJobs(ctx)
		}
		if mine && err == nil {
			m.log.Info("this server is in charge", "server", m.name)
			return nil
		}
		now := "another server is in charge, this one stands by"
		if err != nil {
			now = err.Error()
		}
		if now != said {
			m.log.Info("waiting", "server", m.name, "why", now)
			said = now
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// freeJobs takes the background jobs from a server that ended without a word. Nobody else
// can be at work once this one is in charge, and some leases last long. The other rows are
// not of a process: they say for good that something was used, such as a confirmation.
func (m *Member) freeJobs(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, max(m.every, time.Second))
	defer cancel()
	_, err := m.db.Exec(ctx, `DELETE FROM scheduler_leases WHERE name <> $1 AND holder LIKE '%#%#%'`, charge)
	if err != nil {
		return fmt.Errorf("free the jobs of the server before: %w", err)
	}
	return nil
}

// Lead keeps this server in charge until Leave. over gets ErrLost or ErrWanted
// when it must stop, and ErrLost may still follow ErrWanted.
func (m *Member) Lead() (over <-chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan error, 2)
	m.stop, m.stopped = cancel, make(chan struct{})
	go func() {
		defer close(m.stopped)
		last := time.Now()
		t := time.NewTicker(m.every)
		defer t.Stop()
		asked := false
		for {
			at := time.Now() // the hold counts from before the question
			mine, err := m.turn(ctx)
			switch {
			case ctx.Err() != nil:
				return
			case errors.Is(err, errSameName), err == nil && !mine:
				out <- ErrLost
				return
			case err == nil:
				last = at
				if heir, err := m.look(ctx); err == nil && heir != "" && !asked {
					m.heir, asked = heir, true
					out <- ErrWanted // and stay in charge until the work has ended
				}
			case m.others && time.Since(last) > m.quiet:
				out <- ErrLost
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return out
}

// look finds out whether there are others, and which of them somebody asked for.
func (m *Member) look(ctx context.Context) (heir string, err error) {
	ctx, cancel := context.WithTimeout(ctx, max(m.every, time.Second))
	defer cancel()
	others := false
	// One that is silent counts too: it may come back just when this one has lost
	// the database. It counts no more once it has left, or somebody forgets it.
	err = m.db.QueryRow(ctx, `SELECT count(*) > 0, coalesce((array_agg(holder ORDER BY wanted DESC) FILTER (WHERE wanted > now() - interval '1 minute' AND beat > now() - $2 * interval '1 millisecond'))[1], '')
		FROM servers WHERE name <> $1`, m.name, m.hold.Milliseconds()).Scan(&others, &heir)
	if err == nil {
		m.others = others
	}
	return heir, err
}

// Leave gives up being in charge, once all work has ended: to the server that
// was asked for, or to whichever comes first.
func (m *Member) Leave() {
	if m.stop != nil {
		m.stop()
		<-m.stopped
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, m.db, func(tx pgx.Tx) error {
		if m.heir != "" {
			if _, err := tx.Exec(ctx, `UPDATE scheduler_leases SET holder = $3, expires_at = (now() + $4 * interval '1 millisecond') AT TIME ZONE 'UTC'
				WHERE name = $1 AND holder = $2 AND EXISTS (SELECT 1 FROM servers WHERE holder = $3)`, charge, m.holder, m.heir, m.hold.Milliseconds()); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE servers SET wanted = NULL WHERE wanted IS NOT NULL`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM scheduler_leases WHERE name = $1 AND holder = $2`, charge, m.holder); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM servers WHERE name = $1 AND holder = $2`, m.name, m.holder)
		return err
	})
	if err != nil {
		m.log.Error("cannot tell the other servers that this one ends", "error", fmt.Sprint(err))
	}
}

// Code is in the answer of a server that stands by.
const Code = "STANDBY"

// Answer is what a server that stands by says to everyone.
func Answer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet && (r.URL.Path == "/api/health/live" || r.URL.Path == "/api/health" && r.URL.Query().Get("live") == "1") {
		_, _ = w.Write([]byte(`{"status":"alive"}`))
		return
	}
	w.Header().Set("Retry-After", "5")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"error":"This server stands by. Another one is in charge.","code":"` + Code + `","status":"standby"}`))
}
