package balancers

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
)

const (
	visits  = time.Minute
	atATime = 8 // balancers that are looked at together
)

// job looks at each balancer that serves, every minute. It changes a machine only to finish
// what a person asked for: it gives it the plan that it does not have yet.
type job struct {
	*api.Kit
	lease *lease.Lease
}

func newJob(k *api.Kit) *job {
	return &job{k, lease.New(k.DB, k.Getenv, "balancers", 5*visits)}
}

func (j *job) run(ctx context.Context) {
	defer j.lease.Release()
	lease.Every(ctx, visits, visits, func(ctx context.Context) {
		if err := j.pass(ctx); err != nil && ctx.Err() == nil {
			j.Log.Error("cannot look after the balancers", "error", err)
		}
	})
}

// pass looks once at all of them. Without a balancer it asks no cluster.
func (j *job) pass(ctx context.Context) error {
	all, err := balancersOf(ctx, j.DB, `WHERE b.served_at IS NOT NULL AND b.deleting_at IS NULL ORDER BY b.id`)
	if err != nil || len(all) == 0 {
		return err
	}
	if mine, err := j.lease.Take(ctx); err != nil || !mine {
		return err
	}
	var mu sync.Mutex
	var work sync.WaitGroup
	slots := make(chan struct{}, atATime)
	for _, b := range all {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			if e := j.visit(ctx, b.ID); e != nil {
				mu.Lock()
				defer mu.Unlock()
				err = errors.Join(err, fmt.Errorf("balancer %s: %w", b.ID, e))
			}
		})
	}
	work.Wait()
	return err
}

// idle is a condition for hold: no run works on the balancer.
var idle = ` AND NOT EXISTS (SELECT FROM k8s_runs WHERE lock = '` + lockOf("") + `' || balancers.id)`

// visit looks at one balancer, unless somebody else works on it.
func (j *job) visit(ctx context.Context, id string) error {
	ctx, free, ok, err := hold(ctx, j.Kit, id, idle)
	if err != nil || !ok {
		return err
	}
	defer free()
	all, err := balancersOf(ctx, j.DB, `WHERE b.id = $1`, id)
	if err != nil || len(all) == 0 {
		return err
	}
	w, err := openWork(ctx, j.Kit, all[0])
	if err != nil {
		return err
	}
	if err = w.catchUp(ctx); w.gave || w.Seen.Machines == nil {
		w.Seen = w.look(ctx)
	}
	return errors.Join(err, w.record(ctx))
}

// catchUp gives the machines what they do not have yet. Who asked for it did so before:
// a listener was changed, or the address of a guest that was chosen as a target. While
// balancers rest after an import, it only looks.
func (w *work) catchUp(ctx context.Context) error {
	w.Seen = seen{}
	if w.platform.Paused {
		return nil
	}
	p, err := w.wanted(ctx)
	if err != nil {
		return err
	}
	if _, err := w.bring(ctx, &p, false); err != nil {
		return err
	}
	return w.clear(ctx, &p)
}
