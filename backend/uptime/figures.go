package uptime

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Ref names a cluster, a node or a guest. ID is empty for a cluster.
type Ref struct {
	Connection string `json:"connection"`
	Kind       string `json:"kind"`
	ID         string `json:"id"`
}

// Window is a time of planned work on some objects.
type Window struct {
	From, To time.Time
	// Covers tells whether an object is part of it while it is on a node. The
	// node is empty for what has none.
	Covers func(r Ref, node string) bool
}

// Span is a time in which something was not up: "down", "maintenance" or
// "unmeasured".
type Span struct {
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	State string    `json:"state"`
}

const unmeasured = "unmeasured"

// Figures are the seconds an object spent in each state. The time before it
// was there, and after it was deleted, is in none.
type Figures struct {
	Up          int64 `json:"up"`
	Down        int64 `json:"down"`
	Maintenance int64 `json:"maintenance"`
	Unmeasured  int64 `json:"unmeasured"`
	Outages     int   `json:"outages"`
}

// Add joins the figures of two objects.
func (f Figures) Add(o Figures) Figures {
	return Figures{f.Up + o.Up, f.Down + o.Down, f.Maintenance + o.Maintenance, f.Unmeasured + o.Unmeasured, f.Outages + o.Outages}
}

func percent(part, all int64) *float64 {
	if all == 0 {
		return nil
	}
	p := float64(part) / float64(all) * 100
	return &p
}

// Availability is the time up in percent, or nil when nothing was measured.
func (f Figures) Availability() *float64 { return percent(f.Up, f.Up+f.Down) }

// Coverage is the time that was measured in percent, without planned work.
func (f Figures) Coverage() *float64 { return percent(f.Up+f.Down, f.Up+f.Down+f.Unmeasured) }

// Result is one object over a time.
type Result struct {
	Ref
	Name string `json:"name"`
	Type string `json:"type"` // of a guest: qemu or lxc
	Now  string `json:"now"`
	Figures
	Availability *float64 `json:"availability"`
	Coverage     *float64 `json:"coverage"`
	Spans        []Span   `json:"spans"`
}

// Object is something that was seen, with what was last known about it.
type Object struct {
	Ref
	State, Name, Type, Node, Pool string
	Tags                          []string
}

// Objects lists what was seen of some kinds in some connections, also what is
// gone.
func Objects(ctx context.Context, k *api.Kit, connections, kinds []string) ([]Object, error) {
	rows, err := k.DB.Query(ctx, `SELECT connection_id, kind, object, state, name, type, node, pool, tags FROM uptime_objects WHERE connection_id = ANY($1) AND kind = ANY($2)
		ORDER BY connection_id, kind, name, object`, connections, kinds)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (o Object, err error) {
		return o, row.Scan(&o.Connection, &o.Kind, &o.ID, &o.State, &o.Name, &o.Type, &o.Node, &o.Pool, &o.Tags)
	})
}

type state struct {
	since time.Time
	state string
	node  string
}

type seen struct{ from, to time.Time }

// Measure works out the figures of some objects between two times. The caller
// checks who may see them.
func Measure(ctx context.Context, k *api.Kit, objects []Object, from, to time.Time, windows []Window) ([]Result, error) {
	from, to = from.UTC(), to.UTC()
	now := time.Now().UTC()
	if to.After(now) {
		to = now
	}
	var connections, kinds, ids []string
	for _, o := range objects {
		connections, kinds, ids = append(connections, o.Connection), append(kinds, o.Kind), append(ids, o.ID)
	}
	rows, err := k.DB.Query(ctx, `SELECT s.connection_id, s.kind, s.object, s.since, s.state, s.node
		FROM unnest($1::text[], $2::text[], $3::text[]) AS w(connection_id, kind, object) JOIN uptime_states s USING (connection_id, kind, object)
		WHERE s.since < $5 AND s.since >= coalesce((SELECT max(b.since) FROM uptime_states b WHERE b.connection_id = s.connection_id AND b.kind = s.kind AND b.object = s.object AND b.since <= $4), '-infinity')
		ORDER BY s.since`, connections, kinds, ids, from, to)
	if err != nil {
		return nil, err
	}
	states := map[Ref][]state{}
	var r Ref
	var one state
	if _, err := pgx.ForEachRow(rows, []any{&r.Connection, &r.Kind, &r.ID, &one.since, &one.state, &one.node}, func() error {
		states[r] = append(states[r], one)
		return nil
	}); err != nil {
		return nil, err
	}
	rows, err = k.DB.Query(ctx, `SELECT connection_id, from_at, to_at FROM uptime_seen WHERE connection_id = ANY($1) AND to_at > $2 AND from_at < $3 ORDER BY from_at`, connections, from, to)
	if err != nil {
		return nil, err
	}
	answered := map[string][]seen{}
	var connection string
	var s seen
	if _, err := pgx.ForEachRow(rows, []any{&connection, &s.from, &s.to}, func() error {
		if now.Sub(s.to) < hole { // the next reading is still to come
			s.to = now
		}
		answered[connection] = append(answered[connection], s)
		return nil
	}); err != nil {
		return nil, err
	}
	out := make([]Result, len(objects))
	for i, o := range objects {
		out[i] = Result{Ref: o.Ref, Name: o.Name, Type: o.Type, Now: o.State}
		out[i].Figures, out[i].Spans = figure(o.Ref, states[o.Ref], answered[o.Connection], windows, from, to)
		out[i].Availability, out[i].Coverage = out[i].Figures.Availability(), out[i].Figures.Coverage()
	}
	return out, nil
}

// figure cuts the time at everything that changes, and looks at each piece.
func figure(r Ref, states []state, answered []seen, windows []Window, from, to time.Time) (f Figures, spans []Span) {
	spans = []Span{}
	cuts := []time.Time{from, to}
	cut := func(at time.Time) {
		if at.After(from) && at.Before(to) {
			cuts = append(cuts, at)
		}
	}
	for _, s := range states {
		cut(s.since)
	}
	for _, s := range answered {
		cut(s.from)
		cut(s.to)
	}
	for _, w := range windows {
		cut(w.From)
		cut(w.To)
	}
	slices.SortFunc(cuts, time.Time.Compare)
	cuts = slices.CompactFunc(cuts, time.Time.Equal)
	at, look := -1, 0
	for i := 0; i+1 < len(cuts); i++ {
		start, end := cuts[i], cuts[i+1]
		for at+1 < len(states) && !states[at+1].since.After(start) {
			at++
		}
		for look < len(answered) && !answered[look].to.After(start) {
			look++
		}
		if at < 0 || states[at].state == gone {
			continue // not there
		}
		now := states[at]
		what := now.state
		if look == len(answered) || answered[look].from.After(start) {
			what = unmeasured
		}
		if slices.ContainsFunc(windows, func(w Window) bool { return !w.From.After(start) && w.To.After(start) && w.Covers(r, now.node) }) {
			what = maintenance
		}
		long := int64(end.Sub(start).Round(time.Second) / time.Second)
		switch what {
		case up:
			f.Up += long
			continue
		case down:
			f.Down += long
		case maintenance:
			f.Maintenance += long
		default:
			f.Unmeasured += long
		}
		if last := len(spans) - 1; last >= 0 && spans[last].State == what && spans[last].To.Equal(start) {
			spans[last].To = end
			continue
		}
		spans = append(spans, Span{start, end, what})
		if what == down {
			f.Outages++
		}
	}
	return f, spans
}

// Total joins results, as a policy does.
func Total(all []Result) (f Figures) {
	for _, r := range all {
		f = f.Add(r.Figures)
	}
	return f
}

// Worst sorts results: the lowest availability first, and then by name.
func Worst(all []Result) {
	slices.SortStableFunc(all, func(a, b Result) int {
		value := func(r Result) float64 {
			if r.Availability == nil {
				return 101
			}
			return *r.Availability
		}
		return cmp.Or(cmp.Compare(value(a), value(b)), cmp.Compare(a.Name, b.Name))
	})
}
