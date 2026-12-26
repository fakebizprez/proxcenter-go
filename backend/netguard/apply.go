package netguard

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Clear looks before the first write of a change. It returns a *Paused when
// somebody else has put something aside on one of the clusters, and an *Unknown
// when nobody can tell.
func (g *Guard) Clear(ctx context.Context, conns ...proxmox.Connection) error {
	var clusters []proxmox.Connection // each once
	for _, conn := range conns {
		if !slices.ContainsFunc(clusters, func(c proxmox.Connection) bool { return c.BaseURL == conn.BaseURL }) {
			clusters = append(clusters, conn)
		}
	}
	refusals, jobs := make([]error, len(clusters)), []func() error{}
	for i, conn := range clusters {
		jobs = append(jobs, func() error { refusals[i] = g.clear(ctx, conn); return nil })
	}
	_ = together(jobs)
	var first error
	for _, err := range refusals {
		var paused *Paused
		if errors.As(err, &paused) {
			return err // which says more than that another one does not answer
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// slow is a look that keeps others waiting: no network can be made while one runs
// before a write. After a refusal that took so long the same answer is given
// without a look, for rests times as long.
const (
	slow  = time.Second
	rests = 10
)

// rest is a refusal that is given again for a while.
type rest struct {
	until time.Time
	err   error
}

func (g *Guard) clear(ctx context.Context, conn proxmox.Connection) error {
	g.mu.Lock()
	r := g.resting[conn.ID]
	g.mu.Unlock()
	start := time.Now()
	if start.Before(r.until) {
		return r.err
	}
	l, err := g.Look(ctx, conn)
	if err != nil {
		err = g.unknown(conn, err, false)
	} else if l.Paused() {
		err = g.refuse(conn, l, false)
	}
	if took := time.Since(start); err != nil && took > slow {
		g.mu.Lock()
		g.resting[conn.ID] = rest{time.Now().Add(rests * took), err}
		g.mu.Unlock()
	}
	return err
}

// Apply makes a cluster use the changes that wait, when all of them are ours,
// and waits until the nodes have them. Calls for one cluster never overlap, and
// those that wait share one: it covers the changes of them all.
func (g *Guard) Apply(ctx context.Context, conn proxmox.Connection) error {
	return g.applies.do(conn.BaseURL, func() error {
		l, err := g.Look(ctx, conn)
		if err != nil {
			return g.unknown(conn, err, true)
		}
		if l.Paused() {
			return g.refuse(conn, l, true)
		}
		raw, err := g.apply(ctx, conn)
		if err != nil {
			return err
		}
		var task string
		_ = json.Unmarshal(raw, &task)
		return g.Wait(ctx, conn, task)
	})
}

// Wait waits until a task that loads the network of nodes has stopped.
func (g *Guard) Wait(ctx context.Context, conn proxmox.Connection, task string) error {
	name := proxmox.TaskNode(task)
	if name == "" {
		return nil
	}
	exit, stopped, err := g.kit.Proxmox.WaitForTaskStopped(ctx, conn, name, task, proxmox.TaskWait{Timeout: 2 * time.Minute, Interval: 1500 * time.Millisecond})
	if err == nil && (!stopped || exit != "OK") {
		g.kit.Log.Warn("the network change of a cluster did not end well", "task", task, "stopped", stopped, "exit", exit)
	}
	return err
}

// ErrConfirm says that a person must see first what waits.
var ErrConfirm = errors.New("changes of others wait, and nobody confirmed them")

// Confirm applies everything that waits, for a person who put it aside or has
// seen the list with this digest. It returns the task and what it found. It does
// not stand in the queue, because it has a list of its own.
func (g *Guard) Confirm(ctx context.Context, conn proxmox.Connection, digest string) (task string, seen Look, err error) {
	if seen, err = g.Look(ctx, conn); err != nil {
		return "", seen, err
	}
	if seen.Paused() && seen.Digest != digest {
		return "", seen, ErrConfirm
	}
	raw, err := g.apply(ctx, conn)
	if err != nil || raw == nil {
		return "", seen, err
	}
	return task, seen, json.Unmarshal(raw, &task)
}

// apply is the only place that applies the network of a cluster.
func (g *Guard) apply(ctx context.Context, conn proxmox.Connection) (json.RawMessage, error) {
	s := g.at(conn)
	s.mu.Lock()
	before := s.tick()
	s.mu.Unlock()
	raw, err := g.kit.Proxmox.PVE(ctx, conn, proxmox.Request{Method: "PUT", Path: "/cluster/sdn"})
	if err == nil {
		s.taken(before)
		g.mu.Lock()
		delete(g.resting, conn.ID)
		g.mu.Unlock()
	}
	if err == nil || proxmox.MaybeDone(err) {
		// The networks run from here on, before the nodes have loaded them.
		g.protectAll(context.WithoutCancel(ctx), conn, func(string) bool { return true })
	}
	return raw, err
}

// taken forgets what an apply took that was sent at a time. A write without an
// answer may still come, so its note stays.
func (s *site) taken(before int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	moment := s.tick()
	for _, n := range s.notes {
		if n.done != 0 && n.done <= before && !n.doubt && n.gone == 0 {
			n.gone = moment
		}
	}
	s.sweep()
}
