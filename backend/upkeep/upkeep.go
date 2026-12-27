// Package upkeep has the jobs that keep the database in order: it deletes dead
// sessions, old audit rows and old requests with a key, and moves stored secrets
// to the active data key. Ported from lib/auth/sessionSweeper.ts,
// lib/audit/retentionSweeper.ts, lib/crypto/keyring/migrate.ts and
// lib/db/vdcPbsBindings.ts in legacy/frontend/src.
package upkeep

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/compliance"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/syslog"
)

// Register adds the jobs.
func Register(k *api.Kit) {
	k.Background(func(ctx context.Context) {
		lease.Every(ctx, time.Hour, time.Hour, func(ctx context.Context) { report(ctx, k, "delete dead sessions", sessions(ctx, k)) })
	})
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "audit-retention", 3*time.Hour)
		defer l.Release()
		lease.Every(ctx, time.Minute, time.Hour, func(ctx context.Context) {
			report(ctx, k, "delete old audit rows", (&retention{kit: k, take: l.Take, rows: 1000, times: 50}).pass(ctx))
		})
	})
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "once", 3*time.Hour)
		defer l.Release()
		lease.Every(ctx, time.Minute, time.Hour, func(ctx context.Context) { report(ctx, k, "delete old requests with a key", requests(ctx, k, l.Take)) })
	})
	k.Background(func(ctx context.Context) {
		m := &mover{kit: k}
		lease.Every(ctx, time.Minute, time.Minute, func(ctx context.Context) { report(ctx, k, "move secrets to the active key", m.tick(ctx)) })
	})
}

func report(ctx context.Context, k *api.Kit, what string, err error) {
	if err != nil && ctx.Err() == nil {
		k.Log.Error("cannot "+what, "error", err)
	}
}

// sessions deletes the sessions nobody can use any more. Their rows hold the
// address and the browser of a person.
func sessions(ctx context.Context, k *api.Kit) error {
	lastUse, signIn := k.Sessions.Alive()
	tag, err := k.DB.Exec(ctx, `DELETE FROM sessions WHERE revoked_at IS NOT NULL OR last_seen_at < $1 OR created_at < $2`, lastUse, signIn)
	if err == nil && tag.RowsAffected() > 0 {
		k.Log.Info("deleted dead sessions", "sessions", tag.RowsAffected())
	}
	return err
}

// requests deletes the rows of package once that have run out. They count for
// nothing already, so this only saves room.
func requests(ctx context.Context, k *api.Kit, take func(context.Context) (bool, error)) error {
	if mine, err := take(ctx); err != nil || !mine {
		return err
	}
	_, err := k.DB.Exec(ctx, `DELETE FROM once_requests WHERE expires_at < $1`, time.Now().UTC())
	return err
}

// retention deletes audit rows that are older than the security policy says,
// once an administrator has turned that on.
type retention struct {
	kit         *api.Kit
	take        func(context.Context) (bool, error)
	rows, times int // at once, and in one pass
}

func (r *retention) pass(ctx context.Context) error {
	var on bool
	var days int
	err := r.kit.DB.QueryRow(ctx, `SELECT audit_auto_cleanup, audit_retention_days FROM security_policies WHERE id = 'default' AND tenant_id = 'default'`).Scan(&on, &days)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !on {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the security policy: %w", err)
	}
	if mine, err := r.take(ctx); err != nil || !mine {
		return err
	}
	days = max(days, compliance.ShortestRetention)
	before := time.Now().UTC().Truncate(time.Millisecond).AddDate(0, 0, -days)
	forwarded, err := r.forwarded(ctx, before)
	if err != nil {
		return err
	}
	deleted := 0
	for range r.times {
		tag, err := r.kit.DB.Exec(ctx, `DELETE FROM audit_logs WHERE id IN (SELECT id FROM audit_logs
			WHERE timestamp < $1 AND source <> 'orchestrator' OR timestamp < $2 AND source = 'orchestrator' ORDER BY timestamp LIMIT $3)`, before, forwarded, r.rows)
		if err != nil {
			return errors.Join(err, r.trace(ctx, deleted, before, days))
		}
		if deleted += int(tag.RowsAffected()); int(tag.RowsAffected()) < r.rows {
			break
		}
	}
	return r.trace(ctx, deleted, before, days)
}

// trace writes down what went, in the log it went from.
func (r *retention) trace(ctx context.Context, deleted int, before time.Time, days int) error {
	if deleted == 0 {
		return nil
	}
	r.kit.Log.Info("deleted old audit rows", "rows", deleted, "before", before)
	_, err := r.kit.Audit.Record(ctx, audit.Entry{Action: "audit_purge", Category: "security", ResourceType: "audit_logs", ResourceID: "retention", ResourceName: "Audit log retention", Tenant: "default",
		Details: map[string]any{"deleted": deleted, "cutoff": before.Format("2006-01-02T15:04:05.000Z"), "retentionDays": days}})
	return err
}

// forwarded returns until when rows of the orchestrator may go. Another job
// sends them to syslog, and none may go before that. It is nil when that job
// has not started although there is a destination.
func (r *retention) forwarded(ctx context.Context, before time.Time) (*time.Time, error) {
	saved, _, err := settings.Get(ctx, r.kit.DB, "syslog_orchestrator_cursor", "default")
	if err != nil {
		return nil, err
	}
	if cursor, ok := saved.(map[string]any); ok {
		text, _ := cursor["ts"].(string)
		if at, err := time.Parse(time.RFC3339, text); err == nil {
			if at = at.UTC(); at.Before(before) {
				return &at, nil
			}
			return &before, nil
		}
	}
	waits, err := syslog.Configured(ctx, r.kit.DB)
	if err != nil || waits {
		return nil, err
	}
	return &before, nil
}
