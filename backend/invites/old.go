package invites

import (
	"context"
	"fmt"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

const (
	leaseName  = "invites"
	sweepEvery = time.Hour
	keepDays   = 30
)

// tidy deletes what is old, again and again. Nothing depends on it, because every
// look compares the time.
func tidy(ctx context.Context, k *api.Kit) {
	l := lease.New(k.DB, k.Getenv, leaseName, 3*sweepEvery)
	defer l.Release()
	lease.Every(ctx, 2*time.Minute, sweepEvery, func(ctx context.Context) {
		if err := sweep(ctx, k, l.Take); err != nil && ctx.Err() == nil {
			k.Log.Error("cannot delete old invitations", "error", err)
		}
	})
}

// sweep deletes invitations that ended or ran out long ago, and links for a new
// password that ran out.
func sweep(ctx context.Context, k *api.Kit, take func(context.Context) (bool, error)) error {
	if held, err := take(ctx); err != nil || !held {
		return err
	}
	at := now()
	if _, err := k.DB.Exec(ctx, `DELETE FROM invites WHERE coalesce(ended_at, expires_at) < $1`, at.AddDate(0, 0, -keepDays)); err != nil {
		return fmt.Errorf("delete old invitations: %w", err)
	}
	if _, err := k.DB.Exec(ctx, `DELETE FROM password_resets WHERE expires_at < $1`, at); err != nil {
		return fmt.Errorf("delete old links for a new password: %w", err)
	}
	return nil
}
