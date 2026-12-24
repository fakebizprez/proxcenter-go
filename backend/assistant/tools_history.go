package assistant

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	mostHistories = 6 // reads of the history for one question
	shortestTrend = 3 // days of history
	oneDay        = 86400.0
)

// depth is how far back each kind of history goes, in seconds.
var depth = map[string]float64{"hour": 3600, "day": oneDay, "week": 7 * oneDay, "month": 30 * oneDay, "year": 360 * oneDay}

func (q *question) mayNode(permission string, h host) bool {
	return q.Can(permission, authz.Node(h.conn, h.name)) == nil
}

// needHost refuses who may not see the details of a node. A guest on it shows
// the node, and no more.
func (q *question) needHost(h host) error {
	if !q.mayNode("node.view", h) {
		return outOfScope("You do not have the permission to view the details of host %s.", h.name)
	}
	return nil
}

func nodePath(name string) string { return "/nodes/" + proxmox.Escape(name) }

func (g guest) path() string { return nodePath(g.node) + "/" + g.kind + "/" + proxmox.Escape(g.vmid) }

// history reads the readings Proxmox keeps. What is kept here costs nothing of
// what a question may use.
func (q *question) history(conn, path, timeframe string) ([]row, error) {
	v, err := q.readWith(conn, path+"/rrddata?timeframe="+timeframe+"&cf=AVERAGE", time.Minute, func() error {
		if !q.spend("history", mostHistories) {
			return outOfScope("History is limited to %d lookups per question and they are spent. Answer with the history already retrieved.", mostHistories)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	since := float64(time.Now().UnixMilli())/1000 - depth[timeframe]
	return keep(rowsOf(v), func(r row) bool { at, _ := finite(r["time"]); return at >= since }), nil
}

// share is a use in percent, or nothing.
func share(used, total any) (float64, bool) {
	u, ok := finite(used)
	t, sized := finite(total)
	return u / t * 100, ok && sized && t > 0
}

func brief(x float64) float64 {
	if math.Abs(x) < 10 {
		return loose.Round(x, 2)
	}
	return one(x)
}

// moment is a point where a value may be missing.
type moment struct {
	at     float64
	values []float64
	known  []bool
}

// summary says what a model needs to know of a series.
func (q *question) summary(points []moment, i int) any {
	var peak, low, last *moment
	sum, n := 0.0, 0.0
	for k := range points {
		p := &points[k]
		if !p.known[i] {
			continue
		}
		if peak == nil || p.values[i] > peak.values[i] {
			peak = p
		}
		if low == nil || p.values[i] < low.values[i] {
			low = p
		}
		last, sum, n = p, sum+p.values[i], n+1
	}
	if n == 0 {
		return nil
	}
	return o("average", brief(sum/n), "peak", brief(peak.values[i]), "peakAt", q.clock(seconds(peak.at)), "lowest", brief(low.values[i]), "last", brief(last.values[i]))
}

// thin averages neighbours until a chart has room for them.
func thin(points []moment, most int, round func(float64) float64) []point {
	groups := make([][]moment, 0, most)
	if len(points) <= most {
		for i := range points {
			groups = append(groups, points[i:i+1])
		}
	} else {
		size := float64(len(points)) / float64(most)
		for b := range most {
			groups = append(groups, points[int(float64(b)*size):int(float64(b+1)*size)])
		}
	}
	var out []point
	for _, g := range groups {
		if len(g) == 0 {
			continue
		}
		p := point{at: g[len(g)-1].at, values: make([]float64, len(g[0].values))}
		for i := range p.values {
			sum, n := 0.0, 0.0
			for _, r := range g {
				if r.known[i] {
					sum, n = sum+r.values[i], n+1
				}
			}
			if n > 0 {
				p.values[i] = round(sum / n)
			}
		}
		out = append(out, p)
	}
	return out
}

func getMetricsHistory(q *question, a args) (*result, error) {
	metric, err := a.choice("metric", "cpu", "cpu", "memory", "network", "disk_io")
	if err != nil {
		return nil, err
	}
	timeframe, err := a.choice("timeframe", "day", "hour", "day", "week", "month", "year")
	if err != nil {
		return nil, err
	}
	node, vm := a.text("node"), a.text("guest")
	if node != "" && vm != "" {
		return nil, badArgument("Pass node OR guest, not both.")
	}
	if node == "" && vm == "" {
		return nil, badArgument("Pass node (a host name) or guest (a VM or container).")
	}
	var conn, path, target, kind, in string
	used, total := "memused", "memtotal"
	if vm != "" {
		g, err := q.seen.findGuest(vm)
		if err != nil {
			return nil, err
		}
		conn, path, target, kind, in = g.conn, g.path(), g.name, "guest", g.cluster
		used, total = "mem", "maxmem"
	} else {
		if metric == "disk_io" {
			return nil, badArgument("disk_io history exists for guests only. For a host use cpu, memory or network.")
		}
		c, h, err := q.seen.findHost(node, a.text("cluster"))
		if err != nil {
			return nil, err
		}
		if err := q.needHost(h); err != nil {
			return nil, err
		}
		conn, path, target, kind, in = c.id, nodePath(h.name), h.name, "host", c.name
	}
	rows, err := q.history(conn, path, timeframe)
	if err != nil {
		return nil, err
	}

	unit, series := "%", []string{metric}
	scaled := func(factor float64, keys ...string) func(row) moment {
		return func(r row) (p moment) {
			for _, key := range keys {
				v, ok := finite(r[key])
				p.values, p.known = append(p.values, v*factor), append(p.known, ok)
			}
			return p
		}
	}
	read := scaled(100, "cpu")
	switch metric {
	case "memory":
		read = func(r row) moment {
			v, ok := share(r[used], r[total])
			return moment{values: []float64{v}, known: []bool{ok}}
		}
	case "network":
		unit, series, read = "Mbit/s", []string{"in", "out"}, scaled(8e-6, "netin", "netout")
	case "disk_io":
		unit, series, read = "MB/s", []string{"read", "write"}, scaled(1e-6, "diskread", "diskwrite")
	}
	var points []moment
	for _, r := range rows {
		p := read(r)
		p.at, _ = finite(r["time"])
		for _, ok := range p.known {
			if ok {
				points = append(points, p)
				break
			}
		}
	}
	var sum, note any = nil, "Proxmox returned no reading for this period (stopped guest or new host)."
	if len(points) > 0 {
		all := object{}
		for i, name := range series {
			all = append(all, field{name, q.summary(points, i)})
		}
		sum, note = all, missing{}
	}
	r := answer(o("target", target, "targetType", kind, "cluster", in, "metric", metric, "unit", unit, "timeframe", timeframe, "points", len(points), "summary", sum, "note", note))
	r.chart = curve(target, metric, timeframe, unit, series, thin(points, mostPoints, brief))
	return r, nil
}

// storageSight says which storages of a cluster the caller may see: with a right
// on the cluster all of them, with one on a node or a storage what belongs to it,
// and with one on guests those the guests can use. none is true when that is
// nothing.
func (q *question) storageSight(conn string) (sees func(tenant.Storage) bool, none bool, err error) {
	if q.Can("connection.view", authz.Connection(conn)) == nil {
		return func(tenant.Storage) bool { return true }, false, nil
	}
	g, err := q.Grants()
	if err != nil {
		return nil, false, err
	}
	var scopes []tenant.RoleScope
	for _, p := range []string{"connection.view", "storage.view"} {
		if s, err := q.Scope(p); err == nil && (s.HasInfraGrant(conn) || s.HasStorageGrant(conn)) {
			scopes = append(scopes, s)
		}
	}
	held := g.ScopesFor("connection.view")
	byGuest := len(held) > 0
	for _, s := range held {
		if s.Type == authz.ScopeGlobal || s.Type == authz.ScopeConnection || s.Type == authz.ScopeNode {
			byGuest = false
		}
	}
	nodes := tenant.Set{}
	for _, v := range q.seen.guests {
		if byGuest && v.conn == conn {
			nodes[v.node] = struct{}{}
		}
	}
	return func(s tenant.Storage) bool {
		for _, scope := range scopes {
			if scope.ShowsStorage(conn, s) {
				return true
			}
		}
		return len(nodes) > 0 && (s.Shared || nodes.Has(s.Node))
	}, len(scopes) == 0 && len(nodes) == 0, nil
}

// line is a straight line through readings: what it rises by a day, and where it
// is at the last of them.
func line(points []moment) (slope, last float64) {
	n := float64(len(points))
	at, value := 0.0, 0.0
	for _, p := range points {
		at, value = at+p.at, value+p.values[0]
	}
	at, value = at/n, value/n
	over, under := 0.0, 0.0
	for _, p := range points {
		over += (p.at - at) * (p.values[0] - value)
		under += (p.at - at) * (p.at - at)
	}
	if under != 0 {
		slope = over / under
	}
	return slope * oneDay, value + slope*(points[len(points)-1].at-at)
}

func forecastCapacity(q *question, a args) (*result, error) {
	name, node, in := a.text("storage"), a.text("node"), a.text("cluster")
	if name == "" && node == "" {
		return nil, badArgument("Pass storage (and node for a local storage) or node for its RAM.")
	}
	var conn, path, target string
	metric, series, used, total := "memory", "memory", "memused", "memtotal"
	if name != "" {
		metric, series, used, total = "storage", "used", "used", "total"
		var at *host
		var c cluster
		var err error
		if node != "" {
			var h host
			c, h, err = q.seen.findHost(node, in)
			at = &h
		} else {
			c, err = q.seen.findCluster(in)
		}
		if err != nil {
			return nil, err
		}
		r, err := q.findStorage(c, name, at)
		if err != nil {
			return nil, err
		}
		conn, target = c.id, r.name
		if !r.shared {
			target += " (" + r.node + ")"
		}
		path = nodePath(r.node) + "/storage/" + proxmox.Escape(r.name)
	} else {
		c, h, err := q.seen.findHost(node, in)
		if err != nil {
			return nil, err
		}
		if err := q.needHost(h); err != nil {
			return nil, err
		}
		conn, target, path = c.id, h.name, nodePath(h.name)
	}
	rows, err := q.history(conn, path, "month")
	if err != nil {
		return nil, err
	}
	var points []moment
	for _, r := range rows {
		if v, ok := share(r[used], r[total]); ok {
			at, _ := finite(r["time"])
			points = append(points, moment{at, []float64{v}, []bool{true}})
		}
	}
	span := 0.0
	if len(points) > 1 {
		span = (points[len(points)-1].at - points[0].at) / oneDay
	}
	if span < shortestTrend {
		return answer(o("target", target, "metric", metric, "note", fmt.Sprintf("Only %s days of history: too short for a trend.", js(one(span))))), nil
	}
	slope, fitted := line(points)
	now := points[len(points)-1].values[0]
	reaches := func(level float64) (in, on any) {
		if slope <= 0.001 || now >= level {
			return nil, nil
		}
		n := math.Ceil((level - now) / slope)
		return n, q.date(time.Now().Add(time.Duration(min(n, 100000)) * 24 * time.Hour))
	}
	in90, on90 := reaches(90)
	in100, on100 := reaches(100)
	quality := "irregular"
	if math.Abs(fitted-now) < 5 {
		quality = "steady"
	}
	r := answer(o("target", target, "metric", metric, "usedPctNow", one(now), "usedPctMonthAgo", one(points[0].values[0]), "trendPointsPerDay", loose.Round(slope, 2), "growing", slope > 0.001,
		"alreadyAbove90Pct", now >= 90, "reaches90PctInDays", in90, "reaches90PctOn", on90, "reaches100PctInDays", in100, "reaches100PctOn", on100, "fitQuality", quality,
		"note", "A straight line through the last 30 days: a one-off copy or deletion bends it, so treat a date months away as an order of magnitude."))
	r.chart = curve(target, metric, "month", "%", []string{series}, thin(points, mostPoints, one))
	return r, nil
}

// place is a storage on a node.
type place struct {
	name, node string
	shared     bool
}

func (q *question) findStorage(c cluster, name string, at *host) (place, error) {
	sees, none, err := q.storageSight(c.id)
	if err != nil {
		return place{}, err
	}
	var found []place
	if !none {
		v, err := q.read(c.id, "/cluster/resources?type=storage", time.Minute)
		if err != nil {
			return place{}, err
		}
		for _, r := range rowsOf(v) {
			p := place{loose.Text(r["storage"]), fleet.Text(r["node"]), fleet.IsShared(fleet.Text(r["plugintype"]), r["shared"])}
			if strings.EqualFold(p.name, name) && q.seen.host(c.id, p.node) != nil && sees(tenant.Storage{Name: p.name, Shared: p.shared, Node: p.node, Mounts: []string{p.node}}) {
				found = append(found, p)
			}
		}
	}
	for _, p := range found {
		if at != nil && p.node == at.name || at == nil && (p.shared || len(found) == 1) {
			return p, nil
		}
	}
	if len(found) > 1 {
		return place{}, outOfScope(`"%s" is a local storage on several hosts (%s): pass node.`, name, names(found, func(p place) string { return p.node }, ""))
	}
	return place{}, outOfScope(`No storage "%s" visible on %s.`, name, c.name)
}
