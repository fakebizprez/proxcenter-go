package vdc

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Purge deletes the rows of a history from before a time, at most so many, or all
// when most is 0. It remembers until when something is gone, in the same statement:
// the costs of a month without its beginning would be too small, and how long a
// history is kept can be changed at any time.
func Purge(ctx context.Context, db authz.Querier, table, column string, before time.Time, most int) (deleted int64, err error) {
	name, at := pgx.Identifier{table}.Sanitize(), pgx.Identifier{column}.Sanitize()
	err = db.QueryRow(ctx, `WITH old AS (DELETE FROM `+name+` WHERE ctid = ANY(ARRAY(SELECT ctid FROM `+name+` WHERE `+at+` < $1::timestamp LIMIT nullif($2, 0))) RETURNING 1),
		mark AS (INSERT INTO history_deleted (history, until) SELECT $3, $1::timestamp WHERE EXISTS (SELECT 1 FROM old)
			ON CONFLICT (history) DO UPDATE SET until = greatest(history_deleted.until, excluded.until))
		SELECT count(*) FROM old`, before.UTC(), most, table).Scan(&deleted)
	if err != nil {
		return 0, fmt.Errorf("delete old rows of %s: %w", table, err)
	}
	return deleted, nil
}

// WholeSince is the time from which Purge deleted nothing of any history. It is zero
// while nothing was deleted.
func WholeSince(ctx context.Context, db authz.Querier) (time.Time, error) {
	var until *time.Time
	if err := db.QueryRow(ctx, `SELECT max(until) FROM history_deleted`).Scan(&until); err != nil {
		return time.Time{}, fmt.Errorf("read until when a history was deleted: %w", err)
	}
	if until == nil {
		return time.Time{}, nil
	}
	return *until, nil
}
