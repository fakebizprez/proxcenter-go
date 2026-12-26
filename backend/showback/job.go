package showback

import (
	"context"
	"errors"
	"sync"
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
	(&job{kit: k, take: held.Take}).run(ctx, 40*time.Second, jobTick)
}

// run does the two parts beside each other. A meter that waited for a month of many
// vDCs, or for a mail server that does not answer, would lose time that was held.
func (j *job) run(ctx context.Context, first, every time.Duration) {
	var parts sync.WaitGroup
	for _, part := range []func(context.Context, time.Time) error{j.meters, j.others} {
		parts.Go(func() {
			lease.Every(ctx, first, every, func(ctx context.Context) {
				if err := part(ctx, clock()); err != nil && ctx.Err() == nil {
					j.kit.Log.Error("cannot work on the costs of virtual datacenters", "error", err)
				}
			})
		})
	}
	parts.Wait()
}

func (j *job) meters(ctx context.Context, now time.Time) error {
	if mine, err := j.take(ctx); err != nil || !mine {
		return err
	}
	return count(ctx, j.kit, now)
}

// others closes months and sends letters, and deletes what is too old.
func (j *job) others(ctx context.Context, now time.Time) error {
	if mine, err := j.take(ctx); err != nil || !mine {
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
	_, err = vdc.Purge(ctx, k.DB, "meter_hours", "hour", now.UTC().AddDate(0, 0, -s.RetentionDays), 0)
	return err
}
