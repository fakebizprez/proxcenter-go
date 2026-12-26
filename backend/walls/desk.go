package walls

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// Settling is how long a change with a lost answer may still go on, see firewall.Settling.
// Tests make it shorter, also those of who uses this package.
var Settling = firewall.Settling

// patience is how long work at one guest waits for work at another one. Tests make it
// shorter.
var patience = 20 * time.Second

// desk has what the walls of one server share: only one piece of work at a time is at a
// guest, and only one takes addresses of a network.
type desk struct {
	k     *api.Kit
	mu    sync.Mutex
	locks map[string]chan struct{} // whoever has put something in has the lock
}

func deskOf(k *api.Kit) *desk {
	return api.Shared(k, func() *desk { return &desk{k: k, locks: map[string]chan struct{}{}} })
}

func (d *desk) key(name string) chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.locks[name] == nil {
		d.locks[name] = make(chan struct{}, 1)
	}
	return d.locks[name]
}

func (g Guest) key() string { return g.Conn.ID + "/" + g.number() }

// lock keeps others from the firewall of a guest. Whoever has it may ask for that of
// another guest only with borrow, and for no network any more.
func (d *desk) lock(g Guest) (unlock func()) {
	l := d.key(g.key())
	l <- struct{}{}
	return func() { <-l }
}

// borrow is lock for work that has the lock of another guest already. Two that are at
// two guests with the same two networks could wait for each other, so it gives up after
// a while.
func (d *desk) borrow(ctx context.Context, g Guest) (unlock func(), err error) {
	l := d.key(g.key())
	select {
	case l <- struct{}{}:
		return func() { <-l }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(patience):
		return nil, errors.New("something else is being done to the guest")
	}
}

// networks keeps others from taking addresses of some networks, until free is called.
func (d *desk) networks(subnets []string) (free func()) {
	var all []chan struct{}
	for _, subnet := range slices.Compact(slices.Sorted(slices.Values(subnets))) { // all ask in the same order
		l := d.key("network " + subnet)
		l <- struct{}{}
		all = append(all, l)
	}
	return func() {
		for _, l := range all {
			<-l
		}
		all = nil
	}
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
	q.Changes = append(w.changes(q.plan, true), w.beside(want)...)
	q.Wakes = append(append([]string{}, w.wakes(q.plan)...), stops...)
	q.Seen = w.seen(q.plan, q.Changes, q.Wakes)
	return q
}

// beside says what an order does that no list of Proxmox shows: what people typed in is
// stored here only, and is lost with a switch or another list. What their own rules let out
// goes on.
func (w *work) beside(want settings) (out []string) {
	had, lost := w.has(), w.dropped
	if !want.Spoofing {
		lost = append(slices.Clone(lost), w.extras()...)
	}
	add := func(what string, all []string) {
		if len(all) > 0 {
			out = append(out, what+": "+strings.Join(all, ", ")+".")
		}
	}
	noted := func(what, note string) string {
		if note != "" {
			what += " (" + note + ")"
		}
		return what
	}
	if want.Blocked && !had.Blocked {
		var rules []string
		for _, r := range w.letOut() {
			rules = append(rules, "“"+RuleText(r)+"”")
		}
		if len(rules) > 0 {
			out = append(out, "What rules of people let out still goes out: "+vdc.Shortened(rules)+".")
		}
	}
	if had.Blocked && !want.Blocked {
		add("The name servers that were typed in are forgotten", had.DNS)
		if had.DNS != nil && len(had.DNS) == 0 {
			out = append(out, "It is forgotten that the guest has no name servers.")
		}
		var ways []string
		for _, a := range had.Allowed {
			ways = append(ways, noted(a.rule().target(), a.Note))
		}
		add("What the guest may reach all the same is forgotten", ways)
	}
	var given []string
	for _, c := range lost {
		given = append(given, noted(text(c.Net)+" at "+c.Card, c.Note))
	}
	add("These extra addresses are given up", given)
	return out
}

// problem words an error for the page. A tenant reads it, so it names no address of
// a cluster.
func problem(err error) string {
	var lost *proxmox.ConnError
	if errors.As(err, &lost) {
		return "The cluster did not answer."
	}
	var no *api.Refusal
	if errors.As(err, &no) {
		if body, _ := no.Body.(map[string]any); body["error"] != nil {
			return loose.Text(body["error"])
		}
	}
	return firewall.Said(err)
}

const staysOn = "The firewall of the guest stays on, because somebody has made rules since it was switched on."
