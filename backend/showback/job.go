package showback

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// job reads the meters every few minutes, and does the rest once an hour. It writes
// nothing while no costs are shown and nothing is measured.
type job struct {
	kit *api.Kit
	// take takes or keeps the lease, and tells whether this process has it.
	take   func(context.Context) (bool, error)
	hourly time.Time // when the rest was done last
}

// work runs the job until ctx ends. One process of an install does it.
func work(ctx context.Context, k *api.Kit) {
	held := lease.New(k.DB, k.Getenv, "tenant-costs", 3*time.Minute)
	defer held.Release()
	j := &job{kit: k, take: held.Take}
	lease.Every(ctx, 40*time.Second, jobTick, func(ctx context.Context) {
		if err := j.pass(ctx, clock()); err != nil && ctx.Err() == nil {
			k.Log.Error("cannot work on the costs of virtual datacenters", "error", err)
		}
	})
}

func (j *job) pass(ctx context.Context, now time.Time) error {
	if mine, err := j.take(ctx); err != nil || !mine {
		return err
	}
	if err := count(ctx, j.kit, now); err != nil {
		return err
	}
	if now.Sub(j.hourly) < time.Hour {
		return nil
	}
	j.hourly = now
	return errors.Join(forget(ctx, j.kit, now), closeMonths(ctx, j.kit, j.take, now), warn(ctx, j.kit, j.take, now))
}

// forget deletes the hours of the meters that are as old as the oldest samples of
// the usage history.
func forget(ctx context.Context, k *api.Kit, now time.Time) error {
	s, err := vdc.LoadSampling(ctx, k.DB)
	if err != nil {
		return err
	}
	if _, err := k.DB.Exec(ctx, `DELETE FROM meter_hours WHERE hour < $1`, now.UTC().AddDate(0, 0, -s.RetentionDays)); err != nil {
		return fmt.Errorf("delete old hours of the meters: %w", err)
	}
	return nil
}
