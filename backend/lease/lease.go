// Package lease lets one process at a time do a background job. It uses the
// rows of Node's lib/scheduler/lease.ts, so Node and Go exclude each other too.
package lease

import (
	"context"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

// A Lease is a job that this process may hold.
type Lease struct {
	db           *pgxpool.Pool
	name, holder string
	time         time.Duration
}

// New returns a lease that this process does not hold yet. Take it again before
// the time runs out, or another process gets it.
func New(db *pgxpool.Pool, getenv func(string) string, name string, time time.Duration) *Lease {
	host := getenv("PROXCENTER_INSTANCE_ID")
	if host == "" {
		host, _ = os.Hostname()
	}
	return &Lease{db, name, host + "#" + strconv.Itoa(os.Getpid()) + "#" + ids.Nano(8), time}
}

// Take takes the lease, or keeps it for longer. It is false while another
// process holds it.
func (l *Lease) Take(ctx context.Context) (bool, error) {
	tag, err := l.db.Exec(ctx, `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at
		WHERE scheduler_leases.holder = excluded.holder OR scheduler_leases.expires_at < $4`, l.name, l.holder, time.Now().Add(l.time).UTC(), time.Now().UTC())
	return err == nil && tag.RowsAffected() == 1, err
}

// Release gives the lease back, for a process that stops. It does nothing to a
// lease of another process.
func (l *Lease) Release() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = l.db.Exec(ctx, `DELETE FROM scheduler_leases WHERE name = $1 AND holder = $2`, l.name, l.holder)
}

// Every calls f after a while, and then again and again, until ctx ends. A call
// that takes long delays the next one.
func Every(ctx context.Context, first, every time.Duration, f func(context.Context)) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		t.Reset(every)
		f(ctx)
	}
}
