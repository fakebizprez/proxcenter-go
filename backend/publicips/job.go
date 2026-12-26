package publicips

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const (
	every     = 5 * time.Minute
	lookEvery = time.Hour
)

// job looks at the clusters of the pools, and ends rests.
type job struct {
	*api.Kit
	lease *lease.Lease
}

func newJob(k *api.Kit) *job {
	return &job{k, lease.New(k.DB, k.Getenv, "public-addresses", 4*every)}
}

func (j *job) run(ctx context.Context) {
	defer j.lease.Release()
	lease.Every(ctx, time.Minute, every, func(ctx context.Context) {
		if err := j.pass(ctx); err != nil && ctx.Err() == nil {
			j.Log.Error("cannot look after the public addresses", "error", err)
		}
	})
}

// pass does what is due. It does nothing at all while there is no pool and no address.
func (j *job) pass(ctx context.Context) error {
	var used bool
	if err := j.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ip_pools) OR EXISTS (SELECT FROM public_ips)`).Scan(&used); err != nil || !used {
		return err
	}
	if mine, err := j.lease.Take(ctx); err != nil || !mine {
		return err
	}
	err := j.forget(ctx)
	due, readErr := pools(ctx, j.DB, `WHERE p.problem <> '' OR p.looked_at IS NULL OR p.looked_at < $1 ORDER BY p.name`, now().Add(-lookEvery))
	for _, p := range due {
		if e := lookAt(ctx, j.Kit, p.ID); e != nil {
			err = errors.Join(err, fmt.Errorf("look at the cluster of the pool %s: %w", p.Name, e))
		}
	}
	return errors.Join(err, readErr)
}

// forget ends the rests that are over, and deletes history that is older than that of
// what virtual datacenters used. It never waits for somebody who takes an address.
func (j *job) forget(ctx context.Context) error {
	if _, err := j.DB.Exec(ctx, `UPDATE public_ips SET busy = false WHERE id IN (SELECT id FROM public_ips WHERE busy AND given_back_at IS NOT NULL AND rest_until <= $1 FOR UPDATE SKIP LOCKED)`, now()); err != nil {
		return fmt.Errorf("end the rest of public addresses: %w", err)
	}
	kept, err := vdc.LoadSampling(ctx, j.DB)
	if err != nil {
		return err
	}
	_, err = j.DB.Exec(ctx, `DELETE FROM public_ips WHERE NOT busy AND given_back_at < $1`, now().AddDate(0, 0, -kept.RetentionDays))
	if err != nil {
		return fmt.Errorf("delete old rows of public addresses: %w", err)
	}
	return nil
}
