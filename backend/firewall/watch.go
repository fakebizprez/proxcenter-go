package firewall

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	keepFor    = 10 * time.Minute
	sampleSize = 200
	budget     = 2 * time.Minute  // no read of a series starts later
	forceEvery = 30 * time.Second // or ten times as long as the last series took
	waitFor    = 20 * time.Second // then the caller is told that it goes on
	atOnce     = 4
)

// watch answers which guests are filtered and which security groups they use.
// Only their own options and rules tell, so it keeps what it read.
type watch struct {
	kit       *api.Kit
	optionsOf *survey[options]
	groupsOf  *survey[[]string]
	wait      time.Duration
}

// options are the firewall options of a guest, nil when they cannot be read.
type options = object

func newWatch(k *api.Kit) *watch {
	w := &watch{kit: k, optionsOf: &survey[options]{keepFailed: true}, groupsOf: &survey[[]string]{}, wait: waitFor}
	k.OnChange(func(method, path string) {
		if id, ok := strings.CutPrefix(path, "/api/v1/connections/"); ok && method == http.MethodDelete && !strings.Contains(id, "/") {
			w.optionsOf.drop(id)
			w.groupsOf.drop(id)
		}
	})
	return w
}

// after does something with a guest, and then forgets what was known of it. It
// forgets after a failure too, because Proxmox may have done the change.
func (w *watch) after(forget func(conn, kind, vmid string), do func(*request) error) func(*request) error {
	return func(r *request) error {
		defer forget(r.conn.ID, r.Param("vmType"), r.Param("vmid"))
		return do(r)
	}
}

func (w *watch) options(conn, kind, vmid string) { w.optionsOf.forget(conn, kind, vmid) }
func (w *watch) rules(conn, kind, vmid string)   { w.groupsOf.forget(conn, kind, vmid) }

// cardsSet follows a change of the firewall of all cards of a guest.
func (w *watch) cardsSet(conn proxmox.Connection, kind, vmid string, on bool) {
	if !guests.CopiesOf(w.kit, conn).SetFirewall(kind, vmid, on) {
		w.options(conn.ID, kind, vmid)
	}
}

// guest is a guest of a cluster as the views list it.
type guest struct {
	kind, node, vmid string
	name, status     string
	tags             []string
	disk             float64
	offline          bool // its node is down, so nobody asks it
}

func (g guest) key() string  { return g.kind + "/" + g.vmid }
func (g guest) spot() string { return g.key() + "@" + g.node } // a guest that moved is read again
func (g guest) called() string {
	return cmp.Or(g.name, g.key())
}

// guestsOf reads the guests of a cluster, without its templates.
func guestsOf(resources []object) []guest {
	down := map[string]bool{}
	for _, r := range resources {
		if state, _ := r["status"].(string); r["type"] == "node" && state != "" && state != "online" {
			down[loose.Text(r["node"])] = true
		}
	}
	var out []guest
	for _, r := range resources {
		g := guest{kind: loose.Text(r["type"]), node: loose.Text(r["node"]), vmid: loose.Text(r["vmid"])}
		if g.kind != "qemu" && g.kind != "lxc" || r["template"] == 1.0 || r["template"] == true || !isNode(g.node) || !vmidForm.MatchString(g.vmid) {
			continue
		}
		g.name, _ = r["name"].(string)
		g.status, _ = r["status"].(string)
		g.disk, _ = r["maxdisk"].(float64)
		g.offline, g.tags = down[g.node], []string{}
		tags, _ := r["tags"].(string)
		for _, tag := range strings.FieldsFunc(tags, func(c rune) bool { return c == ';' || c == ',' }) {
			if tag = strings.TrimSpace(tag); tag != "" {
				g.tags = append(g.tags, tag)
			}
		}
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b guest) int { return cmp.Compare(a.spot(), b.spot()) })
	return slices.CompactFunc(out, func(a, b guest) bool { return a.spot() == b.spot() })
}

// sample picks at most n guests. Whether a guest is in it hardly depends on the
// others, so a new guest does not make all of them be read again.
func sample(all []guest, n int) []guest {
	if len(all) <= n {
		return all
	}
	rank := map[string]string{}
	for _, g := range all {
		sum := sha256.Sum256([]byte(g.key()))
		rank[g.spot()] = hex.EncodeToString(sum[:])
	}
	ranked := slices.SortedFunc(slices.Values(all), func(a, b guest) int { return cmp.Compare(rank[a.spot()], rank[b.spot()]) })
	picked := ranked[:n]
	slices.SortFunc(picked, func(a, b guest) int { return cmp.Compare(a.key(), b.key()) })
	return picked
}

// byTurns takes the nodes in turn, so that a busy one does not hold up all.
func byTurns(all []guest) []guest {
	turn, seen := map[string]int{}, map[string]int{}
	for _, g := range all {
		turn[g.spot()] = seen[g.node]
		seen[g.node]++
	}
	return slices.SortedStableFunc(slices.Values(all), func(a, b guest) int { return cmp.Compare(turn[a.spot()], turn[b.spot()]) })
}

// survey keeps something about every guest of each cluster, and reads what is
// missing or old. One read runs at a time on a cluster, for all who ask.
type survey[T any] struct {
	// keepFailed also keeps that a guest did not answer. Otherwise it is asked
	// again the next time.
	keepFailed bool

	mu    sync.Mutex
	conns map[string]*surveyed[T]
}

type surveyed[T any] struct {
	known  map[string]reading[T] // by spot
	writes map[string]int        // changes made to a guest here, by key
	took   time.Duration         // the last read of all guests
	readAt time.Time
	run    *run[T]
	last   *result[T]
}

type reading[T any] struct {
	value T
	at    time.Time
}

type want struct {
	force bool // read what is not quite new
	all   bool // every guest, not the sample
}

func (w want) covers(o want) bool { return (w.force || !o.force) && (w.all || !o.all) }

type run[T any] struct {
	want
	done   chan struct{}
	result *result[T]
	err    error
}

type result[T any] struct {
	guests []guest
	known  map[string]T // by spot
	readAt time.Time
}

// questions are the reads a survey needs.
type questions[T any] struct {
	list func(context.Context) ([]guest, error)
	ask  func(context.Context, guest) (T, bool)
}

// forget makes a guest be read again. A read that runs now does not keep what
// it saw before.
func (s *survey[T]) forget(conn, kind, vmid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conns[conn]
	if c == nil {
		return
	}
	key := kind + "/" + vmid
	c.writes[key]++
	maps.DeleteFunc(c.known, func(spot string, _ reading[T]) bool { return strings.HasPrefix(spot, key+"@") })
}

func (s *survey[T]) drop(conn string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, conn)
}

// get returns what is known of a cluster. When reading takes long, it returns
// the last result, or nil, and says that the read goes on.
func (s *survey[T]) get(ctx context.Context, conn string, asked want, q questions[T], wait time.Duration) (*result[T], bool, error) {
	late := time.NewTimer(wait)
	defer late.Stop()
	for {
		s.mu.Lock()
		if s.conns == nil {
			s.conns = map[string]*surveyed[T]{}
		}
		c := s.conns[conn]
		if c == nil {
			c = &surveyed[T]{known: map[string]reading[T]{}, writes: map[string]int{}, readAt: time.Now()}
			s.conns[conn] = c
		}
		r := c.run
		if r == nil {
			r = &run[T]{want: asked, done: make(chan struct{})}
			c.run = r
			// The read goes on when the first caller leaves.
			go s.read(context.WithoutCancel(ctx), c, r, q)
		}
		last := c.last
		s.mu.Unlock()
		select {
		case <-r.done:
			if r.covers(asked) {
				return r.result, false, r.err
			}
		case <-late.C:
			return last, true, nil
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

func (s *survey[T]) read(ctx context.Context, c *surveyed[T], r *run[T], q questions[T]) {
	defer func() {
		s.mu.Lock()
		c.run = nil
		s.mu.Unlock()
		close(r.done)
	}()
	all, err := q.list(ctx)
	if err != nil {
		r.err = err
		return
	}
	scope := all
	if !r.all {
		scope = sample(all, sampleSize)
	}
	started := time.Now()
	s.mu.Lock()
	oldest := keepFor
	if r.force {
		oldest = min(keepFor, max(forceEvery, 10*c.took))
	}
	var missing []guest
	before := map[string]int{}
	for _, g := range scope {
		k, ok := c.known[g.spot()]
		if !g.offline && (!ok || started.Sub(k.at) >= oldest) {
			missing = append(missing, g)
			before[g.key()] = c.writes[g.key()]
		}
	}
	s.mu.Unlock()

	found := askAll(ctx, missing, q.ask)

	s.mu.Lock()
	defer s.mu.Unlock()
	r.result = &result[T]{guests: all, known: map[string]T{}}
	answered := false
	for i, g := range missing {
		answered = answered || found[i].ok
		if !found[i].ok && !s.keepFailed {
			delete(c.known, g.spot())
			continue
		}
		// What was read before a change still answers this caller.
		r.result.known[g.spot()] = found[i].value
		if c.writes[g.key()] == before[g.key()] {
			c.known[g.spot()] = reading[T]{found[i].value, time.Now()}
		}
	}
	if answered {
		c.readAt = time.Now()
	}
	if len(missing) > 0 && len(missing) == len(scope) {
		c.took = time.Since(started)
	}
	there := map[string]bool{}
	for _, g := range all {
		there[g.spot()] = true
	}
	maps.DeleteFunc(c.known, func(spot string, _ reading[T]) bool { return !there[spot] })
	for spot, k := range c.known {
		if _, fresh := r.result.known[spot]; !fresh {
			r.result.known[spot] = k.value
		}
	}
	r.result.readAt = c.readAt
	c.last = r.result
}

type answer[T any] struct {
	value T
	ok    bool
}

func askAll[T any](ctx context.Context, missing []guest, ask func(context.Context, guest) (T, bool)) []answer[T] {
	index := map[string]int{}
	for i, g := range missing {
		index[g.spot()] = i
	}
	out := make([]answer[T], len(missing))
	queue := make(chan guest)
	var work sync.WaitGroup
	for range min(atOnce, len(missing)) {
		work.Go(func() {
			for g := range queue {
				value, ok := ask(ctx, g)
				out[index[g.spot()]] = answer[T]{value, ok}
			}
		})
	}
	for _, g := range byTurns(missing) {
		queue <- g
	}
	close(queue)
	work.Wait()
	return out
}

// reader asks the guests of one cluster, in the slots the list of guests uses.
type reader struct {
	source
	guests.Reads
}

func (w *watch) reader(r *request) reader {
	return reader{r.source(), guests.CopiesOf(w.kit, r.conn).Reads(time.Now().Add(budget))}
}

func (q reader) list(ctx context.Context) ([]guest, error) {
	resources, err := q.rows(ctx, "/cluster/resources")
	return guestsOf(resources), err
}

// get reads something about a guest. A slow answer is waited for, because
// Proxmox works on it anyway.
func (q reader) get(ctx context.Context, g guest, path string, to any) error {
	return q.Do(ctx, g.kind, g.node, g.vmid, func() error {
		raw, err := q.client.PVE(ctx, q.conn, proxmox.Request{Path: pathOf(g.kind, g.node, g.vmid) + path, Slow: true})
		if err != nil {
			return err
		}
		if raw == nil {
			return nil
		}
		return json.Unmarshal(raw, to)
	})
}

func turnedOn(o options) bool {
	n, ok := loose.Numeric(o["enable"])
	return ok && n == 1
}

// options reads the options of a guest. When they are on, its cards decide, so
// their configuration is read too unless there is a copy of it.
func (q reader) options(ctx context.Context, g guest) (options, bool) {
	var o options
	if q.get(ctx, g, "/firewall/options", &o) != nil {
		return nil, false
	}
	if _, known := q.Cards(g.kind, g.vmid); !known && turnedOn(o) {
		var config object
		if q.get(ctx, g, "/config", &config) == nil {
			q.Keep(g.kind, g.vmid, g.disk, config)
		}
	}
	return o, true
}

// groups reads which security groups the rules of a guest name. A rule that is
// off still names its group.
func (q reader) groups(ctx context.Context, g guest) ([]string, bool) {
	var rules []object
	if q.get(ctx, g, "/firewall/rules", &rules) != nil || rules == nil {
		return nil, false
	}
	found := []string{}
	for _, rule := range rules {
		if name, _ := rule["action"].(string); rule["type"] == "group" && name != "" && !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	return found, true
}

type covered struct {
	Type     string   `json:"type"`
	Node     string   `json:"node"`
	VMID     string   `json:"vmid"`
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Tags     []string `json:"tags"`
	Enabled  *bool    `json:"enabled"` // nil when nobody can tell
	Options  *bool    `json:"optionsEnabled"`
	Cards    *bool    `json:"nicFirewall"`
	Settings options  `json:"options"`
	VLANs    []int    `json:"vlans"`
	LeftOut  bool     `json:"sampledOut,omitempty"`
}

// coverage tells which guests of a cluster are filtered: those whose options
// are on and that have a card with its firewall on.
func (w *watch) coverage(r *request) error {
	q := w.reader(r)
	found, running, err := w.optionsOf.get(r.Context(), r.conn.ID, want{force: r.R.URL.Query().Get("refresh") == "1"}, questions[options]{q.list, q.options}, w.wait)
	if err != nil {
		return err
	}
	if found == nil {
		return r.JSON(http.StatusOK, object{"computing": running})
	}
	return r.JSON(http.StatusOK, coverageOf(found, q.Cards, running))
}

func coverageOf(found *result[options], cards func(kind, vmid string) (guests.Cards, bool), running bool) object {
	picked := map[string]bool{}
	measured := sample(found.guests, sampleSize)
	for _, g := range measured {
		picked[g.spot()] = true
	}
	yes, no := new(true), new(false)
	both := func(a, b *bool) *bool {
		switch {
		case a != nil && !*a || b != nil && !*b:
			return no
		case a == nil || b == nil:
			return nil
		}
		return yes
	}
	enabled, disabled := 0, 0
	rows := []covered{}
	for _, g := range found.guests {
		row := covered{Type: g.kind, Node: g.node, VMID: g.vmid, Name: g.called(), Status: cmp.Or(g.status, "unknown"), Tags: g.tags, VLANs: []int{}, LeftOut: !picked[g.spot()]}
		if o := found.known[g.spot()]; o != nil {
			row.Settings, row.Options = o, new(turnedOn(o))
		}
		if c, ok := cards(g.kind, g.vmid); ok {
			row.Cards, row.VLANs = &c.Firewall, c.VLANs
		}
		row.Enabled = both(row.Options, row.Cards)
		if !row.LeftOut && row.Enabled != nil {
			if *row.Enabled {
				enabled++
			} else {
				disabled++
			}
		}
		rows = append(rows, row)
	}
	unknown, sampled := len(measured)-enabled-disabled, len(measured) < len(found.guests)
	return object{
		"total": len(found.guests), "measured": len(measured), "enabled": enabled, "disabled": disabled, "unknown": unknown,
		"sampled": sampled, "partial": sampled || unknown > 0, "computedAt": web.Time{Time: found.readAt}, "guests": rows, "computing": running,
	}
}

type member struct {
	Type string `json:"type"`
	VMID string `json:"vmid"`
	Node string `json:"node"`
	Name string `json:"name"`
}

// usage tells which guests use each security group. Proxmox has no such list,
// and someone who deletes a group wants to know. With all=1 every guest is read.
func (w *watch) usage(r *request) error {
	q, query := w.reader(r), r.R.URL.Query()
	asked := want{force: query.Get("refresh") == "1", all: query.Get("all") == "1"}
	found, running, err := w.groupsOf.get(r.Context(), r.conn.ID, asked, questions[[]string]{q.list, q.groups}, w.wait)
	if err != nil {
		return err
	}
	if found == nil {
		return r.JSON(http.StatusOK, object{"computing": running})
	}
	return r.JSON(http.StatusOK, usageOf(found, running))
}

func usageOf(found *result[[]string], running bool) object {
	groups, measured := map[string][]member{}, 0
	inOrder := slices.SortedFunc(slices.Values(found.guests), func(a, b guest) int { return loose.CompareNatural(a.key(), b.key()) })
	for _, g := range inOrder {
		names, ok := found.known[g.spot()]
		if !ok {
			continue
		}
		measured++
		for _, name := range names {
			groups[name] = append(groups[name], member{g.kind, g.vmid, g.node, g.called()})
		}
	}
	total := len(found.guests)
	return object{
		"total": total, "measured": measured, "unread": total - measured, "partial": measured < total,
		"computedAt": web.Time{Time: found.readAt}, "groups": groups, "computing": running,
	}
}
