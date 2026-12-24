// Package quota keeps the guests of a virtual datacenter within its limits.
// Ported from legacy/frontend/src/lib/vdc/quota.ts, quotaPending.ts and
// lib/gpu/vdcLock.ts.
//
// A guest that is being made joins its pool only from inside the task of
// Proxmox. Until then what it will use is kept here, so requests that arrive
// together cannot pass one limit. This works because all routes that make or
// change guests are in this process. Two servers on one database do not know of
// each other, as in Node.
//
// Intended differences from Node:
//
//   - A change of a guest or of a disk is reserved like a new guest, so changes
//     that arrive together cannot pass a limit either.
//   - A guest whose disks cannot be read refuses a request for storage. Node
//     counts only its first disk.
package quota

import (
	"context"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Amount is what guests use. Sizes are in MiB.
type Amount struct {
	VCPUs, Memory, Storage float64
	VMs                    int
	ByStorage              map[string]float64
}

// Ledger counts what guests are about to use, by a key such as a pool.
type Ledger[T any] struct {
	mu      sync.Mutex
	entries map[string]map[*Entry[T]]bool
}

// Entry is what one guest is about to use.
type Entry[T any] struct {
	VMID string
	Uses T
	ends time.Time
}

// longest is how long something counts whose task is never seen to end.
const longest = 2 * time.Hour

// Add counts something until release is called or two hours have passed.
func (l *Ledger[T]) Add(key, vmid string, uses T) (release func()) {
	e := &Entry[T]{vmid, uses, time.Now().Add(longest)}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = map[string]map[*Entry[T]]bool{}
	}
	if l.entries[key] == nil {
		l.entries[key] = map[*Entry[T]]bool{}
	}
	l.entries[key][e] = true
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.entries[key], e)
		if len(l.entries[key]) == 0 {
			delete(l.entries, key)
		}
	}
}

// List returns what counts now.
func (l *Ledger[T]) List(key string) []Entry[T] {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Entry[T]
	for e := range l.entries[key] {
		if time.Now().Before(e.ends) {
			out = append(out, *e)
		} else {
			delete(l.entries[key], e)
		}
	}
	return out
}

var reserved Ledger[Amount]

var state = struct {
	sync.Mutex
	turns map[string]*turn
}{turns: map[string]*turn{}}

type turn struct {
	free  chan struct{}
	users int
}

// Lock waits until nobody else holds the key, and holds it until unlock is
// called. Calling unlock again does nothing.
func Lock(ctx context.Context, key string) (unlock func(), err error) {
	state.Lock()
	t := state.turns[key]
	if t == nil {
		t = &turn{free: make(chan struct{}, 1)}
		state.turns[key] = t
	}
	t.users++
	state.Unlock()
	leave := func() {
		state.Lock()
		defer state.Unlock()
		if t.users--; t.users == 0 {
			delete(state.turns, key)
		}
	}
	select {
	case t.free <- struct{}{}:
		return sync.OnceFunc(func() { <-t.free; leave() }), nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

func poolKey(connection, pool string) string { return "quota:" + connection + ":" + pool }

// ReleaseAfter calls release once a task has stopped, however it ended. Without
// a task id, or when the end is not seen, what was reserved runs out by itself.
func ReleaseAfter(k *api.Kit, conn proxmox.Connection, node, task string, release func()) {
	if task == "" {
		return
	}
	if on := proxmox.TaskNode(task); on != "" {
		node = on
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), longest)
		defer cancel()
		_, stopped, err := k.Proxmox.WaitForTaskStopped(ctx, conn, node, task, proxmox.TaskWait{Timeout: longest, Interval: 10 * time.Second})
		if err == nil && stopped {
			release()
		}
	}()
}
