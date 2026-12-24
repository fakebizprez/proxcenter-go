package resources

import (
	"context"
	"maps"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// meter reads the power of nodes from the energy counters of their processors
// (RAPL), over SSH. They count the processors and, where the platform can, the
// memory. A virtual machine has none.
type meter struct {
	kit *api.Kit
	mu  sync.Mutex
	by  map[string]measured // by connection and node
}

type measured struct {
	watts float64
	ok    bool
	until time.Time // the answer is good till then
}

// power is what the measured nodes take, and what they were thought to take.
type power struct {
	nodes, of        int // of all nodes online
	estimated, watts float64
}

const (
	powerPatience = 8 * time.Second
	nodesAtOnce   = 6 // SSH sessions to one cluster
)

func (m *meter) measure(c *api.Call, parts []part, e energy) (sum power) {
	found := make([][]measured, len(parts))
	fleet.Each(parts, func(i int, p part) {
		nodes := online(p.nodes)
		found[i] = make([]measured, len(nodes))
		slots := make(chan struct{}, nodesAtOnce)
		var all sync.WaitGroup
		for at, n := range nodes {
			all.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				found[i][at] = m.of(c.Context(), p.ID, fleet.Text(n["node"]))
			})
		}
		all.Wait()
	})
	for i, p := range parts {
		for at, n := range online(p.nodes) {
			sum.of++
			if one := found[i][at]; one.ok {
				sum.nodes++
				sum.estimated += float64(e.perCore*fleet.Number(n["cpu"])*fleet.Number(n["maxcpu"])) + float64(e.perGB*(fleet.Number(n["maxmem"])/gib))
				sum.watts += one.watts
			}
		}
	}
	return sum
}

// of returns the power of a node. A node that cannot say is left alone for a
// while.
func (m *meter) of(ctx context.Context, connection, node string) measured {
	key := connection + ":" + node
	m.mu.Lock()
	maps.DeleteFunc(m.by, func(_ string, r measured) bool { return time.Now().After(r.until) })
	r, known := m.by[key]
	m.mu.Unlock()
	if known {
		return r
	}
	watts, wait, err := m.read(ctx, connection, node)
	if ctx.Err() != nil {
		return measured{}
	}
	if err != nil {
		m.kit.Log.Warn("cannot read the power of a node", "connection", connection, "node", node, "error", err)
	}
	r = measured{watts: watts, ok: watts >= 0, until: time.Now().Add(wait)}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.by[key] = r
	return r
}

// read returns a negative power when there is none, and how long that holds.
func (m *meter) read(ctx context.Context, connection, node string) (watts float64, wait time.Duration, err error) {
	const unreachable = 5 * time.Minute
	conn, err := fleet.Open(ctx, m.kit, connection)
	if err != nil {
		return -1, unreachable, err
	}
	at, err := m.kit.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return -1, unreachable, err
	}
	result, err := m.kit.SSH.Run(ctx, conn.ID, at.Target, nodessh.Command{Op: nodessh.OpPower, Line: powerCommand, Timeout: powerPatience, AsAccount: true})
	if err != nil || !result.Success {
		return -1, unreachable, err
	}
	if watts, ok := wattsIn(result.Output); ok {
		return watts, time.Minute, nil
	}
	return -1, time.Hour, nil
}

const (
	zones     = "/sys/class/powercap/intel-rapl:*"
	readZones = "grep -H . /proc/uptime " + zones + "/name " + zones + "/energy_uj " + zones + "/max_energy_range_uj 2>/dev/null"
)

// powerCommand reads the counters twice, a second apart.
var powerCommand = nodessh.AsRoot(readZones) + "; sleep 1; " + nodessh.AsRoot(readZones) + "; true"

var (
	uptimeLine  = regexp.MustCompile(`^/proc/uptime:(\d+(?:\.\d+)?)(?:\s|$)`)
	zoneLine    = regexp.MustCompile(`^/sys/class/powercap/(intel-rapl(?::\d+)+)/(name|energy_uj|max_energy_range_uj):(.+)$`)
	packageName = regexp.MustCompile(`^package-\d+$`)
)

type zone struct {
	name          string
	energy, limit *float64 // in microjoules
}

type sample struct {
	uptime float64
	zones  map[string]*zone
	order  []string
}

func samples(output string) (all []sample) {
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if m := uptimeLine.FindStringSubmatch(line); m != nil {
			seconds, _ := strconv.ParseFloat(m[1], 64)
			all = append(all, sample{uptime: seconds, zones: map[string]*zone{}})
			continue
		}
		m := zoneLine.FindStringSubmatch(line)
		if m == nil || len(all) == 0 {
			continue
		}
		s := &all[len(all)-1]
		z := s.zones[m[1]]
		if z == nil {
			z = &zone{}
			s.zones[m[1]], s.order = z, append(s.order, m[1])
		}
		if m[2] == "name" {
			z.name = strings.TrimSpace(m[3])
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(m[3]), 64)
		if err != nil || n < 0 {
			continue
		}
		if m[2] == "energy_uj" {
			z.energy = &n
		} else {
			z.limit = &n
		}
	}
	return all
}

// wattsIn works out the power between two reads: the energy used over the time
// that passed on the node itself. The zones inside a package, such as its
// cores, are part of it and do not count again.
func wattsIn(output string) (watts float64, ok bool) {
	all := samples(output)
	if len(all) < 2 || all[1].uptime-all[0].uptime < 0.5 {
		return 0, false
	}
	seconds := all[1].uptime - all[0].uptime
	for _, id := range all[0].order {
		before, after := all[0].zones[id], all[1].zones[id]
		if after == nil || before.energy == nil || after.energy == nil {
			continue
		}
		name, limit := before.name, before.limit
		if name == "" {
			name = after.name
		}
		if limit == nil {
			limit = after.limit
		}
		if name != "dram" && !packageName.MatchString(name) {
			continue
		}
		used := *after.energy - *before.energy
		if used < 0 { // the counter began again
			if limit == nil || *limit <= *before.energy {
				continue
			}
			used += *limit
		}
		if w := used / 1e6 / seconds; w <= 2000 { // no node takes more
			watts, ok = watts+w, true
		}
	}
	return watts, ok
}
