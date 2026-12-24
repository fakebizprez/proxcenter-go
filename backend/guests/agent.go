package guests

import (
	"context"
	"encoding/json"
	"errors"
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
	mu    sync.Mutex
	nodes map[string]chan struct{}
	quiet map[string]time.Time // until when an agent is left alone
}

const (
	callsPerNode = 2
	quietFor     = 10 * time.Minute
)

var errQuiet = errors.New("the guest agent did not answer recently")

func (a *agents) node(key string) chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.nodes == nil {
		a.nodes, a.quiet = map[string]chan struct{}{}, map[string]time.Time{}
	}
	if a.nodes[key] == nil {
		a.nodes[key] = make(chan struct{}, callsPerNode)
	}
	return a.nodes[key]
}

// call sends one command. mute says whether a failure means that the agent is
// not there; it does not when the guest is still starting, or when an agent
// that just answered may lack the command.
func (a *agents) call(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g guest, command string, mute bool) (json.RawMessage, error) {
	free := a.node(g.conn + "/" + g.node)
	key := g.conn + "/" + g.node + "/" + g.vmid
	a.mu.Lock()
	quiet := time.Now().Before(a.quiet[key])
	a.mu.Unlock()
	if quiet {
		return nil, errQuiet
	}
	select {
	case free <- struct{}{}:
		defer func() { <-free }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	answer, err := client.PVE(ctx, conn, proxmox.Request{Path: g.path("/agent/" + command)})
	a.mu.Lock()
	defer a.mu.Unlock()
	switch now := time.Now(); {
	case err == nil:
		delete(a.quiet, key)
	case mute && ctx.Err() == nil:
		for k, until := range a.quiet {
			if until.Before(now) {
				delete(a.quiet, k)
			}
		}
		a.quiet[key] = now.Add(quietFor)
	}
	return answer, err
}

// result reads an answer into v. Proxmox puts what the agent said in "result".
func (a *agents) result(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, g guest, command string, mute bool, v any) error {
	raw, err := a.call(ctx, client, conn, g, command, mute)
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
