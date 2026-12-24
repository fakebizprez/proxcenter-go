package resources

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Row is an object as Proxmox gives it.
type Row = tenant.Row

const (
	keepReading     = time.Minute
	listPatience    = 15 * time.Second
	historyPatience = 10 * time.Second
)

// load is how busy a node was on one day, in percent.
type load struct {
	day      string
	cpu, ram []float64
}

// traffic is what went through the network of a node.
type traffic struct {
	in, out float64
	points  int
	days    map[string]*daily
}

type daily struct{ in, out []float64 }

// reading is everything the resources page needs of one cluster. Nobody may
// change it, because it is shared.
type reading struct {
	nodes, guests, storages []Row
	loads                   map[string][]*load              // by node, a day each
	traffic                 map[string]traffic              // by node
	stores                  map[string]map[string][]float64 // by node/storage and day, in percent
}

// readings keeps what was read of each cluster for a minute. A page asks for
// many histories, and several routes show the same.
type readings struct {
	kit *api.Kit
	mu  sync.Mutex
	by  map[string]*entry
}

type entry struct {
	at   time.Time
	done chan struct{}
	*reading
}

// of returns the reading of a cluster, or nil when the connection cannot be
// opened. Callers who come at the same time wait for one reading.
func (r *readings) of(ctx context.Context, id string) (*reading, error) {
	r.mu.Lock()
	maps.DeleteFunc(r.by, func(_ string, e *entry) bool { return time.Since(e.at) >= keepReading })
	e := r.by[id]
	if e == nil {
		e = &entry{at: time.Now(), done: make(chan struct{})}
		r.by[id] = e
		// Others may wait for it when this caller has left.
		go func() {
			defer close(e.done)
			e.reading = r.read(context.WithoutCancel(ctx), id)
		}()
	}
	r.mu.Unlock()
	select {
	case <-e.done:
		return e.reading, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *readings) read(ctx context.Context, id string) *reading {
	conn, err := fleet.Open(ctx, r.kit, id)
	if err != nil {
		r.kit.Log.Error("cannot open a connection", "connection", id, "error", err)
		return nil
	}
	// What cannot be read is missing from the page.
	ask := func(path string, patience time.Duration) []Row {
		data, err := r.kit.Proxmox.PVE(ctx, conn, proxmox.Request{Path: path, Timeout: patience})
		if err != nil {
			r.kit.Log.Warn("a part of the resources is missing", "connection", id, "path", path, "error", err)
			return nil
		}
		return fleet.Objects(data)
	}
	out := &reading{loads: map[string][]*load{}, traffic: map[string]traffic{}, stores: map[string]map[string][]float64{}}
	var lists sync.WaitGroup
	lists.Go(func() { out.nodes = ask("/nodes", listPatience) })
	lists.Go(func() { out.guests = ask("/cluster/resources?type=vm", listPatience) })
	lists.Go(func() { out.storages = ask("/cluster/resources?type=storage", listPatience) })
	lists.Wait()

	// Each history is one call, and a large cluster has hundreds.
	var (
		mu    sync.Mutex
		calls []func()
	)
	for _, n := range out.nodes {
		name := fleet.Text(n["node"])
		if n["status"] != "online" || name == "" {
			continue
		}
		at := "/nodes/" + proxmox.Escape(name) + "/rrddata?cf=AVERAGE&timeframe="
		calls = append(calls, func() {
			if points := ask(at+"year", historyPatience); len(points) > 0 {
				loads := loadsOf(points, fleet.Number(n["maxmem"]))
				mu.Lock()
				defer mu.Unlock()
				out.loads[name] = loads
			}
		}, func() {
			traffic := trafficOf(ask(at+"month", historyPatience))
			mu.Lock()
			defer mu.Unlock()
			out.traffic[name] = traffic
		})
	}
	seen := map[string]bool{}
	for _, s := range out.storages {
		name, node, size := fleet.Text(s["storage"]), fleet.Text(s["node"]), fleet.Number(s["maxdisk"])
		if s["status"] != "available" || size <= 0 || name == "" || node == "" {
			continue
		}
		if loose.Truthy(s["shared"]) {
			if seen[name] {
				continue
			}
			seen[name] = true
		}
		calls = append(calls, func() {
			points := ask("/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(name)+"/rrddata?cf=AVERAGE&timeframe=year", historyPatience)
			history := fillOf(points, size)
			mu.Lock()
			defer mu.Unlock()
			out.stores[node+"/"+name] = history
		})
	}
	fleet.Each(calls, func(_ int, call func()) { call() })
	return out
}

// day returns the UTC day of a point of a history.
func day(point Row) (string, bool) {
	at, ok := loose.Numeric(point["time"])
	if !ok || at <= 0 || at > 1e11 {
		return "", false
	}
	return time.Unix(int64(at), 0).UTC().Format(time.DateOnly), true
}

func days[T any](m map[string]T) []string { return slices.Sorted(maps.Keys(m)) }

// first returns the number under the first key that is there.
func first(point Row, fallback float64, keys ...string) float64 {
	for _, key := range keys {
		if v := point[key]; v != nil {
			return fleet.Number(v)
		}
	}
	return fallback
}

func loadsOf(points []Row, memory float64) []*load {
	var out []*load
	on := func(day string) *load {
		i := slices.IndexFunc(out, func(l *load) bool { return l.day == day })
		if i < 0 {
			i, out = len(out), append(out, &load{day: day})
		}
		return out[i]
	}
	for _, p := range points {
		at, ok := day(p)
		if !ok {
			continue
		}
		if cpu, ok := loose.Numeric(p["cpu"]); ok && cpu >= 0 {
			l := on(at)
			l.cpu = append(l.cpu, min(100, cpu*100))
		}
		used, size := first(p, 0, "memused", "mem"), first(p, memory, "memtotal", "maxmem")
		if ram := share(used, size); used > 0 && size > 0 && ram <= 100 {
			l := on(at)
			l.ram = append(l.ram, ram)
		}
	}
	return out
}

func trafficOf(points []Row) traffic {
	t := traffic{days: map[string]*daily{}}
	for _, p := range points {
		at, ok := day(p)
		in, sent := fleet.Number(p["netin"]), fleet.Number(p["netout"])
		if !ok || in <= 0 && sent <= 0 {
			continue
		}
		if t.days[at] == nil {
			t.days[at] = &daily{}
		}
		on := t.days[at]
		on.in, on.out = append(on.in, in), append(on.out, sent)
		t.in, t.out, t.points = t.in+in, t.out+sent, t.points+1
	}
	return t
}

func fillOf(points []Row, size float64) map[string][]float64 {
	out := map[string][]float64{}
	for _, p := range points {
		on, ok := day(p)
		used, all := fleet.Number(p["used"]), first(p, size, "total")
		if full := share(used, all); ok && used > 0 && all > 0 && full <= 100 {
			out[on] = append(out[on], full)
		}
	}
	return out
}
