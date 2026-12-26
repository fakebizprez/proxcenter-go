package walls

import (
	"context"
	"strconv"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
)

// settling is firewall.Settling. Tests make it shorter.
var settling = firewall.Settling

// desk has what the walls of one server share: only one piece of work at a guest
// at a time.
type desk struct {
	k     *api.Kit
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func deskOf(k *api.Kit) *desk {
	return api.Shared(k, func() *desk { return &desk{k: k, locks: map[string]*sync.Mutex{}} })
}

// lock keeps others from the firewall of a guest. Whoever has it must not ask for
// that of another guest: two guests that do it at once would wait for each other.
func (d *desk) lock(connection string, vmid int) (unlock func()) {
	key := connection + "/" + strconv.Itoa(vmid)
	d.mu.Lock()
	l := d.locks[key]
	if l == nil {
		l = &sync.Mutex{}
		d.locks[key] = l
	}
	d.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// ask works out what a wall would change.
func (w *work) ask(ctx context.Context, on bool) question {
	q := question{plan: w.plan(w.Config, w.Runs, on)}
	q.Changes = w.changes(q.plan, true)
	q.Wakes = append(append([]string{}, w.wakes()...), w.stops(ctx, q.plan)...)
	q.Seen = w.seen(q.plan, q.Changes, q.Wakes)
	return q
}
