package lease

import (
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func TestOneHolder(t *testing.T) {
	db := pgtest.New(t)
	none := func(string) string { return "" }
	take := func(l *Lease, want bool) {
		t.Helper()
		if got, err := l.Take(t.Context()); err != nil || got != want {
			t.Errorf("Take = %v, %v, want %v", got, err, want)
		}
	}
	a, b := New(db, none, "job", time.Hour), New(db, none, "job", time.Hour)
	take(a, true)
	take(a, true)
	take(b, false)
	b.Release()
	take(b, false)
	a.Release()
	take(b, true)
	if _, err := db.Exec(t.Context(), `UPDATE scheduler_leases SET expires_at = now() - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	take(a, true)
	take(b, false)
}
