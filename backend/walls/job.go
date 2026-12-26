package walls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Tests make these shorter.
var (
	First = time.Minute     // when the job looks after a start
	Every = 5 * time.Minute // how often it looks then
)

const (
	atOnce = 4              // guests of a cluster
	never  = 24 * time.Hour // a guest that did not come by then never will
)

// watch keeps the walls right: it finishes what was cut off, and follows what was
// changed elsewhere.
func (d *desk) watch(ctx context.Context) {
	l := lease.New(d.k.DB, d.k.Getenv, "walls", 4*Every)
	defer l.Release()
	lease.Every(ctx, First, Every, func(ctx context.Context) {
		mine, err := l.Take(ctx)
		if err == nil && mine {
			err = d.round(ctx)
		}
		if err != nil && ctx.Err() == nil {
			d.k.Log.Error("cannot look after the walls of guests", "error", err)
		}
	})
}

// round looks at every guest with a wall once.
func (d *desk) round(ctx context.Context) error {
	all, err := rowsOf(ctx, d.k.DB, `ORDER BY connection_id, vmid`)
	if err != nil {
		return err
	}
	clusters := map[string][]row{}
	for _, r := range all {
		clusters[r.Connection] = append(clusters[r.Connection], r)
	}
	var work sync.WaitGroup
	for id, rows := range clusters {
		work.Go(func() {
			if err := d.cluster(ctx, id, rows); err != nil && ctx.Err() == nil {
				d.k.Log.Warn("cannot look after the walls of a cluster", "connection", id, "error", err)
			}
		})
	}
	work.Wait()
	return nil
}

func (d *desk) cluster(ctx context.Context, id string, rows []row) error {
	conn, err := d.connection(ctx, id)
	if err != nil {
		return err
	}
	c, err := d.census(ctx, conn)
	if err != nil {
		return err
	}
	var work sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for _, r := range rows {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			var wakes *Wakes // that is for a person, and the page says so
			if err := d.visit(ctx, conn, c, r); err != nil && !errors.As(err, &wakes) && ctx.Err() == nil {
				d.k.Log.Warn("cannot bring the wall of a guest up to date", "connection", id, "vmid", r.VMID, "error", err)
			}
		})
	}
	work.Wait()
	return nil
}

func (d *desk) visit(ctx context.Context, conn proxmox.Connection, c census, r row) error {
	at, there := c.guests[r.VMID]
	switch {
	case !there:
		return d.missing(ctx, conn, r)
	case !c.online[at.Node]:
		return nil // nobody can ask it, and it sends nothing
	}
	g := Guest{conn, at.Kind, at.Node, r.VMID}
	if !r.made() && r.State == waiting || r.State == expects {
		_, err := d.protect(ctx, g, true)
		return err
	}
	return d.follow(ctx, g)
}

// missing forgets a guest that is gone. A list without it proves nothing: the
// number must be free, and still be free when the job looks the next time, unless
// it was deleted from here.
func (d *desk) missing(ctx context.Context, conn proxmox.Connection, r row) error {
	_, err := proxmox.Get[any](ctx, d.k.Proxmox, conn, fmt.Sprintf("/cluster/nextid?vmid=%d", r.VMID))
	var no *proxmox.StatusError
	if errors.As(err, &no) && no.Status == http.StatusBadRequest {
		return nil // somebody has it
	}
	if err != nil {
		return err
	}
	defer d.lock(Guest{Conn: conn, VMID: r.VMID})()
	switch {
	case r.Gone == nil && r.made():
		_, err = d.k.DB.Exec(ctx, `UPDATE guest_walls SET gone_at = $3 WHERE connection_id = $1 AND vmid = $2 AND gone_at IS NULL`, r.Connection, r.VMID, now())
	case r.Gone != nil, r.Created.Before(now().Add(-never)):
		_, err = d.k.DB.Exec(ctx, `DELETE FROM guest_walls WHERE connection_id = $1 AND vmid = $2 AND identity = $3 AND gone_at IS NOT DISTINCT FROM $4`, r.Connection, r.VMID, r.Identity, r.Gone)
	}
	if err != nil {
		return fmt.Errorf("forget a guest that is gone: %w", err)
	}
	return nil
}

// follow brings the wall of a guest up to date. It adds and takes away only what
// has our mark. What somebody switched off stays off, and a wall that was taken
// away altogether is only shown.
func (d *desk) follow(ctx context.Context, g Guest) (err error) {
	w, free, done, err := d.enter(ctx, g, nil, func(w *work) []string {
		if w.row == nil || w.row.State == paused || w.row.State == listed {
			return nil
		}
		return w.takes(w.has())
	})
	defer done()
	if err != nil {
		return err
	}
	if w.row == nil || loose.Truthy(w.Config["lock"]) {
		return nil
	}
	w.byJob = true
	if w.row.another(w.g.Kind, marked.Identity(w.Config)) {
		w.k.Log.Info("another guest has the number of one with a wall", "connection", w.g.Conn.ID, "vmid", w.g.VMID)
		return w.forget(ctx)
	}
	if name := nameIn(w.g.Kind, w.Config); w.row.Gone != nil || name != w.row.Name {
		if err := w.write(ctx, `gone_at = NULL, name = $4`, name); err != nil {
			return err
		}
	}
	have := w.has()
	idle := !have.any() && !w.featured()
	all := w.row.begun()
	p := w.plan(w.Config, w.Runs, have)
	defer func() { err = errors.Join(err, w.show(ctx)) }()
	if w.row.State == paused || w.row.State == listed || w.foreign() != "" || !all && (idle || w.tornDown(p)) {
		return nil
	}
	changes := w.changes(p, all)
	switch {
	case idle:
		free()
		if err = w.lower(ctx); err != nil {
			return err
		}
		return w.note(ctx, "walls.follow", changes)
	case have.Spoofing:
		err = w.claimOwn(ctx, w.Config)
	}
	if err == nil {
		err = w.makeWay(ctx)
	}
	if free(); err == nil {
		err = w.forgetOwn(ctx, w.Config)
	}
	if err == nil {
		err = w.put(ctx, all)
	}
	switch {
	case all:
		err = w.finish(ctx, err)
	case err != nil:
		err = errors.Join(err, w.write(ctx, `problem = $4`, problem(err)))
	case w.row.Problem != "":
		err = w.write(ctx, `problem = ''`)
	}
	if err != nil {
		return err
	}
	return w.note(ctx, "walls.follow", changes)
}

// show stores how the guest is now, for lists.
func (w *work) show(ctx context.Context) error {
	if w.row == nil {
		return nil // it was forgotten
	}
	if w.changed {
		at, err := w.open(ctx, w.g)
		if err != nil {
			return err
		}
		w = at
	}
	p := w.plan(w.Config, w.Runs, w.has())
	is, problems := w.state(p)
	now := &look{State: is.Whole, Spoofing: is.Spoofing, Outbound: is.Outbound, Problems: problems}
	if w.row.State == paused {
		now.Changes = w.changes(p, w.row.Up == nil)
	}
	if had := w.row.Shown; had != nil && had.State == now.State && had.Spoofing == now.Spoofing && had.Outbound == now.Outbound && slices.Equal(had.Problems, now.Problems) && slices.Equal(had.Changes, now.Changes) {
		return nil
	}
	return w.write(ctx, `shown = $4`, now)
}

// tornDown reports whether somebody took away all that a plan would have at the
// guest.
func (s *sight) tornDown(p plan) bool {
	return (p.Filters || len(p.Rules) > 0) && !s.marked()
}
