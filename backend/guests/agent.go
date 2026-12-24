package guests

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// agents calls the agent program that runs inside virtual machines.
//
// A node answers such calls with three workers, and one that waits for an agent
// that is not there is busy for three seconds. So Go sends a node two at a
// time, and leaves an agent that did not answer alone for a while.
type agents struct {
	slots slots
	mu    sync.Mutex
	quiet map[string]time.Time // until when an agent is left alone
}

const (
	callsPerNode = 2
	quietFor     = 10 * time.Minute
)

var (
	errQuiet = errors.New("the guest agent did not answer recently")
	errLate  = errors.New("no time was left to start the call")
)

// slots limits how many calls run at once, for each key.
type slots struct {
	mu    sync.Mutex
	byKey map[string]chan struct{}
}

// take waits for one of n slots, until a time unless that is zero. The caller
// must release the slot.
func (s *slots) take(ctx context.Context, key string, n int, until time.Time) (release func(), err error) {
	s.mu.Lock()
	if s.byKey == nil {
		s.byKey = map[string]chan struct{}{}
	}
	free := s.byKey[key]
	if free == nil {
		free = make(chan struct{}, n)
		s.byKey[key] = free
	}
	s.mu.Unlock()
	var late <-chan time.Time
	if !until.IsZero() {
		left := time.Until(until)
		if left <= 0 {
			return nil, errLate
		}
		timer := time.NewTimer(left)
		defer timer.Stop()
		late = timer.C
	}
	select {
	case free <- struct{}{}:
		return func() { <-free }, nil
	case <-late:
		return nil, errLate
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// worker waits for a slot for a call that one of the three workers of a node
// must answer.
func (a *agents) worker(ctx context.Context, g guest, until time.Time) (release func(), err error) {
	return a.slots.take(ctx, g.conn+"/"+g.node, callsPerNode, until)
}

func (a *agents) isQuiet(g guest) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Now().Before(a.quiet[g.conn+"/"+g.node+"/"+g.vmid])
}

// call sends one command, unless it cannot start before a time. mute says
// whether a failure means that the agent is not there; it does not when the
// guest is still starting, or when an agent that just answered may lack the
// command.
func (a *agents) call(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g guest, command string, mute bool, until time.Time) (json.RawMessage, error) {
	if a.isQuiet(g) {
		return nil, errQuiet
	}
	release, err := a.worker(ctx, g, until)
	if err != nil {
		return nil, err
	}
	defer release()
	answer, err := client.PVE(ctx, conn, proxmox.Request{Path: g.path("/agent/" + command)})
	key := g.conn + "/" + g.node + "/" + g.vmid
	a.mu.Lock()
	defer a.mu.Unlock()
	switch now := time.Now(); {
	case err == nil:
		delete(a.quiet, key)
	case mute && ctx.Err() == nil:
		maps.DeleteFunc(a.quiet, func(_ string, until time.Time) bool { return until.Before(now) })
		if a.quiet == nil {
			a.quiet = map[string]time.Time{}
		}
		a.quiet[key] = now.Add(quietFor)
	}
	return answer, err
}

// result reads an answer into v. Proxmox puts what the agent said in "result".
func (a *agents) result(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g guest, command string, mute bool, until time.Time, v any) error {
	raw, err := a.call(ctx, client, conn, g, command, mute, until)
	if err != nil {
		return err
	}
	var wrapped struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && len(wrapped.Result) > 0 {
		raw = wrapped.Result
	}
	return json.Unmarshal(raw, v)
}
