package assistant

import (
	"cmp"
	"errors"
	"math"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const hostReserve = 10 // percent of the memory that stays with the host

func one(x float64) float64 { return loose.Round(x, 1) }

// load is what the guests of a node ask of it.
type load struct {
	host
	running, all float64 // vCPUs
	memory       float64 // GB given to running guests
	free         float64 // GB left after the reserve
}

func (h host) free() float64 { return max(0, h.memTotal-h.memUsed-h.memTotal*hostReserve/100) }

func (s snapshot) loadOf(h host) load {
	l := load{host: h, free: h.free()}
	for _, g := range s.guests {
		if g.conn != h.conn || g.node != h.name || g.template {
			continue
		}
		cpus := 0.0
		if g.vcpus != nil {
			cpus = *g.vcpus
		}
		l.all += cpus
		if g.status == "running" {
			l.running += cpus
			l.memory += g.memTotal
		}
	}
	return l
}

// times is how often something physical was given away, or null.
func times(given, physical float64) any {
	if physical <= 0 {
		return nil
	}
	return one(given / physical)
}

func coresOf(h host) float64 {
	if h.cores == nil {
		return 0
	}
	return *h.cores
}

func getCapacity(q *question, a args) (*result, error) {
	on, err := q.seen.clusterOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	size := 0.0 // of a guest to add, 0 when nobody asked
	if v := a.values["vm_memory_gb"]; v != nil && v != "" {
		size = max(0.25, float64(a.number("vm_memory_gb", 8, 0, 4096)))
	}
	clusters := q.seen.clusters
	if on != nil {
		clusters = []cluster{*on}
	}
	fits := func(l load) float64 {
		if size == 0 || l.status != "online" {
			return 0
		}
		return math.Floor(l.free / size)
	}
	sum := func(from []load, f func(load) float64) (all float64) {
		for _, l := range from {
			all += f(l)
		}
		return all
	}
	return answer(o("hostRamReservePct", hostReserve, "vmMemoryGb", when(size > 0, size), "clusters", list(clusters, func(c cluster) object {
		loads := list(keep(q.seen.hosts, func(h host) bool { return h.conn == c.id }), q.seen.loadOf)
		online := keep(loads, func(l load) bool { return l.status == "online" })
		memory, given := sum(online, func(l load) float64 { return l.memTotal }), sum(online, func(l load) float64 { return one(l.memory) })
		free := func(l load) float64 { return one(l.free) }
		// The others must take what runs on the fullest one.
		var survives any
		spare := []load{}
		if len(online) > 0 {
			full := 0
			for i, l := range online {
				if l.memUsed > online[full].memUsed {
					full = i
				}
			}
			spare = slices.Delete(slices.Clone(online), full, full+1)
			if len(online) > 1 {
				elsewhere := sum(spare, free)
				survives = o("host", online[full].name, "ok", elsewhere >= online[full].memUsed, "ramToRehomeGb", online[full].memUsed, "freeOnOthersGb", one(elsewhere))
			}
		}
		return o("cluster", c.name, "hostsOnline", len(online), "hostsTotal", len(loads),
			"cpuOvercommit", times(sum(online, func(l load) float64 { return l.running }), sum(online, func(l load) float64 { return coresOf(l.host) })),
			"memoryOvercommit", times(given, memory), "memoryOvercommitted", given > memory, "memoryFreeAfterReserveGb", one(sum(online, free)), "survivesLosingBusiestHost", survives,
			"fitsVmsOfThatSize", when(size > 0, sum(online, fits)), "fitsVmsKeepingOneHostSpare", when(size > 0, sum(spare, fits)),
			"hosts", list(loads, func(l load) object {
				return o("node", l.name, "cluster", l.cluster, "online", l.status == "online", "cores", orNull(l.cores), "vcpusAssignedRunning", l.running, "vcpusAssignedAll", l.all,
					"cpuOvercommit", times(l.running, coresOf(l.host)), "memoryTotalGb", l.memTotal, "memoryUsedGb", l.memUsed, "memoryAssignedRunningGb", one(l.memory),
					"memoryOvercommit", times(l.memory, l.memTotal), "memoryOvercommitted", l.memory > l.memTotal, "memoryFreeAfterReserveGb", one(l.free), "fitsVmsOfThatSize", when(size > 0, fits(l)))
			}))
	}), "note", "An over-commit ratio is assigned divided by physical: BELOW 1 means NOT over-committed (0.6 = 60 % of the RAM is assigned). It counts running guests only. CPU over-commit of 2 to 4 is common; RAM over-commit above 1 relies on ballooning or KSM.")), nil
}

// fit says how a guest would do on another node.
type fit struct {
	host         host
	ok           bool
	free, needed float64
	after, cpu   any
}

func (s snapshot) fit(g guest, h host, count int) fit {
	l := s.loadOf(h)
	needed, cpus := g.memTotal*float64(count), l.running
	if g.vcpus != nil {
		cpus += *g.vcpus * float64(count)
	}
	f := fit{host: h, ok: needed <= l.free, free: one(l.free), needed: one(needed), cpu: times(cpus, coresOf(h))}
	if h.memTotal > 0 {
		f.after = one((h.memUsed + needed) / h.memTotal * 100)
	}
	return f
}

func (f fit) object() object {
	return o("host", f.host.name, "fits", f.ok, "ramFreeAfterReserveGb", f.free, "ramNeededGb", f.needed, "ramUsedPctBefore", f.host.mem, "ramUsedPctAfter", f.after,
		"cpuOvercommitAfter", f.cpu, "inMaintenance", when(f.host.maintenance != "", true))
}

// movable returns the guests a move to a node can be about: those of its
// cluster that are not there yet.
func (s snapshot) movable(from []guest, to string) []guest {
	to = lower(to)
	return keep(from, func(g guest) bool {
		return !is(g.node, to) && slices.ContainsFunc(s.hosts, func(h host) bool { return is(h.name, to) && h.conn == g.conn })
	})
}

func (s snapshot) named(name string) []guest {
	name = lower(name)
	return keep(s.guests, func(g guest) bool { return name != "" && is(g.name, name) })
}

func simulateMigration(q *question, a args) (*result, error) {
	target := a.text("target")
	g, err := q.seen.findGuest(a.text("guest"))
	var no *refusal
	if errors.As(err, &no) && len(no.choices) > 0 && target != "" {
		if could := q.seen.movable(q.seen.named(a.text("guest")), target); len(could) == 1 {
			g, err = could[0], nil
		}
	}
	if err != nil {
		return nil, err
	}
	count := a.number("count", 1, 1, 50)
	answered := o("guest", g.name, "vmid", g.vmid, "currentHost", g.node, "cluster", g.cluster, "assignedRamGb", g.memTotal, "vcpus", orNull(g.vcpus), "count", count,
		"note", "RAM is checked against what the host uses now; a guest on local storage also needs its disks moved, which this does not check.")
	if target != "" {
		_, h, err := q.seen.findHost(target, g.cluster)
		if err != nil {
			return nil, err
		}
		if h.conn != g.conn {
			return nil, badArgument("The target host is in another cluster: this simulates a move within the cluster only.")
		}
		if h.name == g.node {
			return nil, badArgument("%s already runs on %s.", g.name, h.name)
		}
		return answer(append(answered, field{"target", q.seen.fit(g, h, count).object()})), nil
	}
	could := list(keep(q.seen.hosts, func(h host) bool {
		return h.conn == g.conn && h.status == "online" && h.name != g.node && h.maintenance == ""
	}), func(h host) fit { return q.seen.fit(g, h, count) })
	slices.SortStableFunc(could, func(a, b fit) int {
		if a.ok != b.ok {
			return map[bool]int{true: -1, false: 1}[a.ok]
		}
		return cmp.Compare(b.free, a.free)
	})
	return answer(append(answered, field{"candidates", list(could, fit.object)})), nil
}
