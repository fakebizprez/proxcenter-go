package walls

import (
	"errors"
	"strconv"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Settling is how long a change with a lost answer may still go on, see firewall.Settling.
// Tests make it shorter, also those of who uses this package.
var Settling = firewall.Settling

// desk has what the walls of one server share: only one piece of work at a guest
// at a time.
type desk struct {
	k     *api.Kit
	rooms sync.Mutex // see hold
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

// question is what would be done to a guest, for a person to look at.
type question struct {
	plan
	Changes, Wakes []string
	Seen           string
}

// ask works out what would change if the guest were to be as somebody wants it. stops
// is what stops at a guest that runs, see stops.
func (w *work) ask(want settings, stops []string) question {
	q := question{plan: w.plan(w.Config, w.Runs, want)}
	q.Changes = w.changes(q.plan, true)
	q.Wakes = append(append([]string{}, w.wakes(q.plan)...), stops...)
	q.Seen = w.seen(q.plan, q.Changes, q.Wakes)
	return q
}

// problem words an error for the page. A tenant reads it, so it names no address of
// a cluster.
func problem(err error) string {
	var lost *proxmox.ConnError
	if errors.As(err, &lost) {
		return "The cluster did not answer."
	}
	return firewall.Said(err)
}

const staysOn = "The firewall of the guest stays on, because somebody has made rules since it was switched on."
