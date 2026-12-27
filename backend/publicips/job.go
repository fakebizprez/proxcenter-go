package publicips

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

const (
	every     = 5 * time.Minute
	lookEvery = time.Hour
)

// deleting is how long Proxmox may need to delete a guest, before the job looks whether its
// number is free. Tests make it shorter.
var deleting = 30 * time.Second

// job looks at the clusters of the pools and at the cards that nobody works on, and ends
// rests.
type job struct {
	*api.Kit
	*engine
	lease *lease.Lease
	mu    sync.Mutex // it does one thing at a time
}

func newJob(k *api.Kit) *job {
	return &job{Kit: k, engine: engineOf(k), lease: lease.New(k.DB, k.Getenv, "public-addresses", 4*every)}
}

func (j *job) run(ctx context.Context) {
	defer j.lease.Release()
	do := func(what func(context.Context) error) func(context.Context) {
		return func(ctx context.Context) {
			if err := what(ctx); err != nil && ctx.Err() == nil {
				j.Log.Error("cannot look after the public addresses", "error", err)
			}
		}
	}
	var other sync.WaitGroup
	defer other.Wait()
	other.Go(func() {
		for {
			select {
			case <-held.Deleted(j.Kit):
			case <-ctx.Done():
				return
			}
			select {
			case <-time.After(deleting):
				do(j.sooner)(ctx)
			case <-ctx.Done():
				return
			}
		}
	})
	lease.Every(ctx, time.Minute, every, do(j.pass))
}

// sooner looks at the cards before it is time, because a guest was deleted. That frees
// nothing yet, but from then on it counts how long the number is free.
func (j *job) sooner(ctx context.Context) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if mine, err := j.lease.Take(ctx); err != nil || !mine {
		return err
	}
	return j.attended(ctx)
}

// pass does what is due. It does nothing at all while there is no pool and no address.
func (j *job) pass(ctx context.Context) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	var used bool
	if err := j.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM public_ip_pools) OR EXISTS (SELECT FROM public_ips) OR EXISTS (SELECT FROM public_ip_notes)`).Scan(&used); err != nil || !used {
		return err
	}
	if mine, err := j.lease.Take(ctx); err != nil || !mine {
		return err
	}
	err := errors.Join(j.forget(ctx), j.unfinished(ctx), j.attended(ctx), j.leftWalls(ctx), j.heeded(ctx))
	due, readErr := pools(ctx, j.DB, `WHERE p.problem <> '' OR p.looked_at IS NULL OR p.looked_at < $1 ORDER BY p.name`, now().Add(-lookEvery))
	for _, p := range due {
		if e := lookAt(ctx, j.Kit, p.ID); e != nil {
			err = errors.Join(err, fmt.Errorf("look at the cluster of the pool %s: %w", p.Name, e))
		}
	}
	return errors.Join(err, readErr)
}

// claim gives a card to a new piece of work when nobody else works on it.
func (e *engine) claim(ctx context.Context, p *plug) (bool, error) {
	at := now()
	p.Holder = lease.Name(e.Getenv)
	tag, err := e.DB.Exec(ctx, `UPDATE public_ip_cards SET problem = CASE WHEN holder <> '' THEN $4 ELSE problem END, holder = $2, beat = $3 WHERE id = $1 AND (holder = '' OR beat < $5)`,
		p.ID, p.Holder, at, stopped, at.Add(-lease.Stale))
	if err != nil {
		return false, fmt.Errorf("take over the card of a public address: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// again lets the review decide about a card.
func (j *job) again(ctx context.Context, p plug) error {
	mine, err := j.claim(ctx, &p)
	if err == nil && mine {
		err = j.engine.run(ctx, p, (*work).review)
	}
	if err != nil && !errors.Is(err, ErrNotYet) {
		return fmt.Errorf("look at %s: %w", p, err)
	}
	return nil
}

// unfinished looks at the cards that somebody began to work on and that nobody works on
// any more. Those of an owner are for the owner, and those at a guest whose wall rests wait.
func (j *job) unfinished(ctx context.Context) error {
	all, err := plugs(ctx, j.DB, `WHERE NOT c.owned AND (c.state <> '`+attached+`' OR c.holder <> '') AND NOT `+resting+` ORDER BY c.created_at, c.id`)
	for _, p := range all {
		if !p.Busy {
			err = errors.Join(err, j.again(ctx, p))
		}
	}
	return err
}

// attended looks at the cards that should be at their guests. Only when something is not
// as it is stored, the review looks once more and stores it, so that nobody has to wait for
// the job. The card of an owner only gets its alerts.
func (j *job) attended(ctx context.Context) error {
	all, err := plugs(ctx, j.DB, `WHERE c.state = '`+attached+`' AND c.holder = '' ORDER BY c.created_at, c.id`)
	if err != nil {
		return err
	}
	around := map[string]func() ([]object, error){} // by connection, read when it is needed
	for _, p := range all {
		if around[p.Connection] == nil {
			around[p.Connection] = sync.OnceValues(func() ([]object, error) {
				conn, err := connection(ctx, j.Kit, p.Connection)
				if err != nil {
					return nil, err
				}
				return j.residents(ctx, conn)
			})
		}
	}
	var mu sync.Mutex
	_ = each(ctx, all, func(ctx context.Context, p plug) error {
		if failed := j.attend(ctx, p, around[p.Connection]); failed != nil {
			mu.Lock()
			defer mu.Unlock()
			err = errors.Join(err, failed)
		}
		return nil // the others are looked at all the same
	})
	return err
}

func (j *job) attend(ctx context.Context, p plug, around func() ([]object, error)) error {
	w, err := j.open(ctx, p)
	if err == nil {
		w.around = around
		err = w.see(ctx)
	}
	v := verdict{Alerts: []string{cardGone}} // of an owner whose machine is not there
	switch {
	case err == nil && field(w.next, "lock") != "":
		return nil
	case err == nil && w.known():
		if v, err = w.judge(ctx); err != nil {
			return fmt.Errorf("look at %s: %w", p, err)
		}
	case proxmox.Silent(err):
		return nil // its node is off or does not answer, and nothing is proven
	case err != nil && !errors.Is(err, errGone):
		return fmt.Errorf("look at %s: %w", p, err)
	case !p.Owned:
		return j.again(ctx, p)
	}
	switch {
	case p.Owned && !slices.Equal(p.Alerts, v.Alerts):
		_, err = j.DB.Exec(ctx, `UPDATE public_ip_cards SET alerts = $2 WHERE id = $1 AND holder = ''`, p.ID, v.Alerts)
	case !p.Owned && !p.isAs(v):
		err = j.again(ctx, p)
	}
	return err
}

// resting is a condition for a guest c: its wall rests since an import. Then nothing changes
// at the guest before the provider has looked.
const resting = `EXISTS (SELECT FROM guest_walls w WHERE w.connection_id = c.connection_id AND w.vmid = c.vmid AND w.state = '` + walls.Resting + `')`

// leftWalls clears up behind a card that may send nothing any more and is not ours: one that
// the provider has settled, or the card of a copy. Otherwise the next card with this name
// would be stopped too. While a card may still send, somebody uses it, and that our row is
// gone proves nothing: an import takes rows away.
func (j *job) leftWalls(ctx context.Context) error {
	type left struct {
		Connection, Kind, Address string
		VMID                      int
	}
	rows, err := j.DB.Query(ctx, `SELECT DISTINCT a.connection_id, w.kind, a.who_id, a.vmid FROM guest_wall_addresses a JOIN guest_walls w USING (connection_id, vmid)
		WHERE a.who_kind = '`+walls.Public+`' AND (a.address IS NULL OR a.who_id = '`+stray+`') AND w.state <> '`+walls.Resting+`' AND NOT EXISTS (SELECT FROM public_ip_cards c WHERE c.ip_id = a.who_id AND c.connection_id = a.connection_id AND c.vmid = a.vmid)`)
	if err != nil {
		return fmt.Errorf("look for walls that were left behind: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[left])
	if err != nil {
		return fmt.Errorf("look for walls that were left behind: %w", err)
	}
	for _, l := range all {
		conn, failed := connection(ctx, j.Kit, l.Connection)
		var node string
		if failed == nil {
			node, failed = guests.Locate(ctx, j.Proxmox, conn, l.Kind, strconv.Itoa(l.VMID))
		}
		if failed == nil && node != "" { // otherwise the walls forget it with the guest
			failed = walls.Revoke(ctx, j.Kit, walls.Guest{Conn: conn, Kind: l.Kind, Node: node, VMID: l.VMID}, walls.For{Kind: walls.Public, ID: l.Address})
		}
		if failed != nil {
			err = errors.Join(err, fmt.Errorf("take the wall of an old card from %s/%d: %w", l.Kind, l.VMID, failed))
		}
	}
	return err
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
