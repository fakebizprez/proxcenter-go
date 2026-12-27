package lease

import (
	"cmp"
	"context"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

const (
	// Stale is how old a beat is when nobody works on the row any more.
	Stale = 2 * time.Minute
)

// Tests shorten them.
var (
	beatEvery = 20 * time.Second
	// quiet is how long the database may be away. It is well below Stale, so that
	// the work ends before another process takes the row for interrupted.
	quiet = 80 * time.Second
)

// Name returns a new name for this process, to write into the rows it works on. Package
// standby knows the leases of processes by its form.
func Name(getenv func(string) string) string {
	host := getenv("PROXCENTER_INSTANCE_ID")
	if host == "" {
		host, _ = os.Hostname()
	}
	return host + "#" + strconv.Itoa(os.Getpid()) + "#" + ids.Nano(8)
}

// Hold shows that this process works on a row of a table with the columns id,
// holder and beat: it writes the time into beat again and again until stop is
// called. The context ends when the row no longer has this holder, or when that
// cannot be known, so that nothing is done twice.
func Hold(ctx context.Context, db *pgxpool.Pool, table, id, holder string) (held context.Context, stop func()) {
	return HoldEvery(ctx, 0, db, table, id, holder)
}

// HoldEvery is Hold with another time between two beats, so that a test in
// another package need not wait. 0 is the usual time.
func HoldEvery(ctx context.Context, every time.Duration, db *pgxpool.Pool, table, id, holder string) (held context.Context, stop func()) {
	every = cmp.Or(every, beatEvery)
	held, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		last := time.Now()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-held.Done():
				return
			case <-t.C:
			}
			// A connection may hang instead of failing.
			at, end := context.WithTimeout(held, every)
			mine, err := Beat(at, db, table, id, holder)
			end()
			if err == nil && mine {
				last = time.Now()
			}
			if err == nil && !mine || time.Since(last) > quiet {
				cancel()
				return
			}
		}
	}()
	return held, func() { cancel(); <-done }
}

// Beat writes the time into a row and tells whether it still has the holder. Ask
// it right before something that must not happen twice.
func Beat(ctx context.Context, db *pgxpool.Pool, table, id, holder string) (bool, error) {
	tag, err := db.Exec(ctx, `UPDATE `+table+` SET beat = $3 WHERE id = $1 AND holder = $2`, id, holder, time.Now().UTC())
	return err == nil && tag.RowsAffected() == 1, err
}
