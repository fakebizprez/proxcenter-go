package balancers

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
)

// How a machine was when somebody looked.
const (
	serves  = "serves"
	broken  = "broken"  // HAProxy or keepalived does not run
	silent  = "silent"  // its guest agent does not answer
	off     = "off"     // or on a node that is off
	missing = "missing" // it is gone, or another one has its number
	unseen  = "unseen"  // Proxmox does not answer
)

// glimpse is how one machine was. Only the provider reads Why.
type glimpse struct {
	How   string `json:"how"`
	Holds bool   `json:"holds"` // the public address
	Runs  string `json:"runs"`  // what HAProxy tells
	Why   string `json:"why,omitempty"`

	files []string // the certificates on its disk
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
}

// look asks all machines how they are. It changes nothing.
func (w *work) look(ctx context.Context) seen {
	s := seen{Machines: map[string]glimpse{}, Targets: map[string]map[int]condition{}}
	site, err := publicips.SiteOf(ctx, w.DB, w.PublicIP)
	var mu sync.Mutex
	var all sync.WaitGroup
	for i := range w.machines {
		m := w.machines[i]
		if err != nil {
			s.Machines[m.Corner] = glimpse{How: unseen, Why: err.Error()}
			continue
		}
		all.Go(func() {
			g, targets := w.glance(ctx, m, site)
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

func (w *work) glance(ctx context.Context, m machine, site publicips.Site) (glimpse, map[string]map[int]condition) {
	made := m.made(w.conn)
	config, err := made.Own(ctx, w.Proxmox)
	switch {
	case errors.Is(err, marked.ErrForeign):
		return glimpse{How: missing, Why: err.Error()}, nil
	case err != nil:
		return glimpse{How: unseen, Why: err.Error()}, nil
	case config == nil:
		return glimpse{How: missing, Why: "Nobody has this number"}, nil
	}
	m.Node = made.Node
	state, err := made.State(ctx, w.Proxmox)
	if err != nil {
		return glimpse{How: unseen, Why: err.Error()}, nil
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
	}
	return g, s.Targets
}

// judge says how the balancer is from what was seen, and what is wrong in words for its
// tenant.
func (w *work) judge() (state, problem string) {
	count := map[string]int{}
	holds, late, refused := false, w.Wanted == "", false
	for _, m := range w.machines {
		g := w.Seen.Machines[m.Corner]
		count[g.How]++
		holds = holds || g.Holds && g.How == serves
		late = late || m.Has != w.Wanted && (g.How == serves || w.Machines == 1)
		refused = refused || m.Refused == w.Wanted && w.Wanted != ""
	}
	switch {
	case (holds || count[silent]+count[unseen] > 0) && late && refused:
		return waiting, "The load balancer did not take the last change. The one before it serves. Change it again, or ask the provider."
	case (holds || count[silent]+count[unseen] > 0) && late:
		return waiting, lateText
	case holds && count[serves] < w.Machines:
		return degraded, "One of its two machines does not serve at the moment."
	case holds:
		return serving, ""
	case count[silent]+count[unseen] > 0:
		return unknown, "Nobody can see at the moment whether it serves."
	}
	return down, "It does not serve at the moment."
}

// record stores what was seen, and what follows from it. It does nothing when somebody has
// asked for something else meanwhile: then it is not true any more.
func (w *work) record(ctx context.Context) error {
	w.State, w.Problem = w.judge()
	at := now()
	w.CheckedAt = &at
	_, err := w.DB.Exec(ctx, `UPDATE balancers SET state = $2, problem = $3, seen = $4, checked_at = $5, served_at = CASE WHEN $6 THEN coalesce(served_at, $5) ELSE served_at END WHERE id = $1 AND wanted = $7`,
		w.ID, w.State, w.Problem, w.Seen, at, w.State == serving || w.State == degraded, w.Wanted)
	if err != nil {
		return fmt.Errorf("store how a balancer is: %w", err)
	}
	return nil
}
