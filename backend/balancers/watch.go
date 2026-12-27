package balancers

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
)

// How a machine was when somebody looked.
const (
	serves  = "serves"
	broken  = "broken"  // HAProxy or keepalived does not run
	silent  = "silent"  // its guest agent does not answer
	off     = "off"     // or on a node that the cluster says is off
	missing = "missing" // it is gone, or another one has its number
	unseen  = "unseen"  // Proxmox does not answer
)

// glimpse is how one machine was. Only the provider reads Why.
type glimpse struct {
	How     string     `json:"how"`
	Holds   bool       `json:"holds"`   // the public address
	Runs    string     `json:"runs"`    // what HAProxy tells
	Changed bool       `json:"changed"` // by hand
	Why     string     `json:"why,omitempty"`
	Since   *time.Time `json:"since,omitempty"` // when somebody saw for the first time that it does not serve

	files []string // the certificates on its disk
	// unheard says that its node is off for the cluster. It may still run there all the same,
	// so nobody relies on it being off.
	unheard bool
}

func (g glimpse) String() string {
	out := g.How
	if g.Holds {
		out += " and has the public address"
	}
	if g.Why != "" {
		out += ": " + g.Why
	}
	return out
}

// seen is what somebody saw of a balancer last: its machines by their corner, and the
// targets by listener and number.
type seen struct {
	Machines map[string]glimpse           `json:"machines"`
	Targets  map[string]map[int]condition `json:"targets"`
	Down     *time.Time                   `json:"down,omitempty"` // since when the balancer is
}

// look asks all machines how they are. It changes nothing.
func (w *work) look(ctx context.Context) seen {
	s := seen{Machines: map[string]glimpse{}, Targets: map[string]map[int]condition{}}
	site, err := publicips.SiteOf(ctx, w.DB, w.PublicIP)
	var mu sync.Mutex
	var all sync.WaitGroup
	for _, m := range w.whole() {
		if err != nil {
			s.Machines[m.Corner] = glimpse{How: unseen, Why: err.Error()}
			continue
		}
		all.Go(func() {
			g, targets := w.glance(ctx, *m, site)
			mu.Lock()
			defer mu.Unlock()
			s.Machines[m.Corner] = g
			// Both check the targets. The one with the public address counts.
			if g.Holds || len(s.Targets) == 0 {
				maps.Copy(s.Targets, targets)
			}
		})
	}
	all.Wait()
	return s
}

// unread says how a machine is whose node did not answer for it. The rest of the cluster may
// know that the node is off, and then people have to hear of it.
func (w *work) unread(ctx context.Context, node string, err error) glimpse {
	all, no := nodesOf(ctx, w.Kit, w.conn)
	if no == nil && all[node] == "offline" {
		return glimpse{How: off, Why: "Its node is off", unheard: true}
	}
	return glimpse{How: unseen, Why: err.Error()}
}

func (w *work) glance(ctx context.Context, m machine, site publicips.Site) (glimpse, map[string]map[int]condition) {
	made := m.made(w.conn)
	config, err := made.Own(ctx, w.Proxmox)
	switch {
	case errors.Is(err, marked.ErrForeign):
		return glimpse{How: missing, Why: err.Error()}, nil
	case err != nil:
		return w.unread(ctx, made.Node, err), nil
	case config == nil:
		return glimpse{How: missing, Why: "Nobody has this number"}, nil
	}
	m.Node = made.Node
	state, err := made.State(ctx, w.Proxmox)
	if err != nil {
		return w.unread(ctx, made.Node, err), nil
	}
	if state != "running" {
		return glimpse{How: off, Why: "It is " + state}, nil
	}
	b, _ := w.box(&m)
	s, err := b.look(ctx, site.IP)
	if err != nil {
		return glimpse{How: silent, Why: err.Error()}, nil
	}
	g := glimpse{How: serves, Holds: s.Holds, Runs: s.Runs, files: slices.Collect(maps.Keys(s.Certificates))}
	switch {
	case s.Runs == "":
		g.How, g.Why = broken, "HAProxy does not run"
	case !s.AliveRuns:
		g.How, g.Why = broken, "keepalived does not run"
	case m.Has == w.Wanted: // otherwise it gets another file soon
		g.Why = m.altered(s)
		g.Changed = g.Why != ""
	}
	return g, s.Targets
}

// altered says what somebody has changed by hand in a machine, or "".
func (m *machine) altered(s sight) string {
	switch {
	case s.File != m.File:
		return "Somebody has changed the file of HAProxy"
	case s.Runs != m.Runs:
		return "HAProxy runs another file than it was given"
	case s.Alive != m.Alive:
		return "Somebody has changed the file of keepalived"
	}
	for _, whole := range s.Certificates {
		if !whole {
			return "Somebody has changed a certificate"
		}
	}
	return ""
}

// judge says how the balancer is from what was seen, and what is wrong in words for its
// tenant.
func (w *work) judge() (state, problem string) {
	count, holders := map[string]int{}, 0
	holds, late, refused, changed := false, w.Wanted == "", false, false
	all := w.whole()
	for _, m := range all {
		g := w.Seen.Machines[m.Corner]
		count[g.How]++
		if g.Holds {
			holders++
		}
		holds, changed = holds || g.Holds && g.How == serves, changed || g.Changed
		late = late || m.Has != w.Wanted && (g.How == serves || len(all) == 1)
		refused = refused || m.Refused == w.Wanted && w.Wanted != ""
	}
	switch {
	case holds && late && refused:
		return waiting, "The load balancer did not take the last change. The one before it serves. Change it again, or ask the provider."
	case holds && late:
		return waiting, lateText
	case holds && holders > 1:
		return degraded, "Both of its machines have the public address, because they do not hear each other. That ends once they do."
	case holds && count[serves] < w.Machines:
		return degraded, "One of its two machines does not serve at the moment."
	case holds && changed:
		return serving, "Somebody has changed one of its machines by hand. Renew it."
	case holds:
		return serving, ""
	case count[silent]+count[unseen] > 0 && late:
		return unknown, "The last change is not in yet, and nobody can see at the moment whether the one before it serves."
	case count[silent]+count[unseen] > 0:
		return unknown, "Nobody can see at the moment whether it serves."
	}
	return down, "It does not serve at the moment."
}

// date says since when something does not serve. While nobody can look, that stays as it
// was.
func (w *work) date(at time.Time) {
	since := func(before *time.Time, bad, unknown bool) *time.Time {
		if bad && before == nil {
			return &at
		}
		if bad || unknown {
			return before
		}
		return nil
	}
	for corner, g := range w.Seen.Machines {
		g.Since = since(w.before.Machines[corner].Since, g.How != serves && g.How != unseen, g.How == unseen)
		w.Seen.Machines[corner] = g
	}
	w.Seen.Down = since(w.before.Down, w.State == down, w.State == unknown)
}

// How a target is that was left out of the configuration, see field.now.
var (
	guestLeft    = condition{"down", "is not in this network any more"}
	addressTaken = condition{"down", "belongs to somebody else now"}
)

// missed adds the targets that were left out to what was seen. Without a new plan they are
// those from before.
func (w *work) missed() {
	in := func(id string, number int) bool {
		if w.plan == nil {
			before := w.before.Targets[id][number]
			return before != guestLeft && before != addressTaken
		}
		return slices.ContainsFunc(w.plan.Listeners, func(l listener) bool {
			return l.ID == id && slices.ContainsFunc(l.Targets, func(t target) bool { return t.ID == number })
		})
	}
	for _, l := range w.Listeners {
		for _, t := range l.Targets {
			if _, known := w.Seen.Targets[l.ID][t.ID]; known || in(l.ID, t.ID) {
				continue
			}
			if w.Seen.Targets[l.ID] == nil {
				w.Seen.Targets[l.ID] = map[int]condition{}
			}
			w.Seen.Targets[l.ID][t.ID] = map[bool]condition{true: guestLeft, false: addressTaken}[t.VMID != 0]
		}
	}
}

// record stores what was seen, and what follows from it. It does nothing when somebody has
// asked for something else meanwhile: then it is not true any more.
func (w *work) record(ctx context.Context) error {
	w.State, w.Problem = w.judge()
	at := now()
	w.CheckedAt = &at
	w.date(at)
	w.missed()
	_, err := w.DB.Exec(ctx, `UPDATE balancers SET state = $2, problem = $3, seen = $4, checked_at = $5, served_at = CASE WHEN $6 THEN coalesce(served_at, $5) ELSE served_at END WHERE id = $1 AND wanted = $7`,
		w.ID, w.State, w.Problem, w.Seen, at, w.State == serving || w.State == degraded, w.Wanted)
	if err != nil {
		return fmt.Errorf("store how a balancer is: %w", err)
	}
	return nil
}
