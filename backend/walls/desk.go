package walls

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// settling is firewall.Settling. Tests make it shorter.
var settling = firewall.Settling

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

// ask works out what switching the first protection on or off would change. stops
// is what stops at a guest that runs, see stops.
func (w *work) ask(on bool, stops []string) question {
	q := question{plan: w.plan(w.Config, w.Runs, on)}
	if !on && !w.needed() {
		q.Changes = w.undoing()
		q.Seen = w.seen(q.plan, q.Changes, nil)
		return q
	}
	q.Changes = w.changes(q.plan, true)
	q.Wakes = append(append([]string{}, w.wakes(q.unheld(w.Config))...), stops...)
	q.Seen = w.seen(q.plan, q.Changes, q.Wakes)
	return q
}

// needed reports whether a feature needs the wall of a guest, whatever its switches
// say.
func (w *work) needed() bool {
	return w.row != nil && w.row.Blocked || slices.ContainsFunc(w.claims, func(c claim) bool { return c.of(w.g) && c.Who.feature() })
}

// undoing says in words what taking the wall away changes.
func (w *work) undoing() []string {
	out := []string{}
	for _, card := range w.listed() {
		out = append(out, card+" may send from every address again.")
	}
	if w.row == nil {
		return out
	}
	for _, f := range w.giveBack() {
		if f[0] == "enable" || f[0] == "delete" && slices.Contains(strings.Split(f[1], ","), "enable") {
			out = append(out, "The firewall of the guest goes off, as it was before.")
		}
	}
	if w.keepsFirewall() {
		return append(out, staysOn)
	}
	for _, card := range w.row.Switched.Cards {
		out = append(out, card+" loses its firewall, as it was before.")
	}
	return out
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
