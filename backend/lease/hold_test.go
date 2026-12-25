package lease

import (
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// The database takes the beat and never answers, as a host does that went away.
func TestHoldEndsWithoutAnswer(t *testing.T) {
	defer func(a, b time.Duration) { beatEvery, quiet = a, b }(beatEvery, quiet)
	beatEvery, quiet = 50*time.Millisecond, 200*time.Millisecond
	db := pgtest.New(t)
	if _, err := db.Exec(t.Context(), `CREATE TABLE work (id text, holder text, beat timestamp)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO work VALUES ('w', 'me', now())`); err != nil {
		t.Fatal(err)
	}
	held, stop := Hold(t.Context(), db, "work", "w", "me")
	time.Sleep(400 * time.Millisecond)
	if held.Err() != nil {
		t.Fatal("the work ended although its row is held")
	}
	tx, err := db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `LOCK TABLE work`); err != nil {
		t.Fatal(err)
	}
	select {
	case <-held.Done():
	case <-time.After(5 * time.Second):
		t.Error("the work goes on although nobody knows whether its row is held")
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Error(err)
	}
	stop()
}
