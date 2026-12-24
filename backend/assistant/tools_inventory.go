package assistant

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

func days(seconds float64) any {
	if seconds == 0 {
		return nil
	}
	return math.Floor(seconds / 86400)
}

func listHosts(q *question, a args) (*result, error) {
	on, err := q.seen.clusterOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	hosts := keep(q.seen.hosts, func(h host) bool { return on == nil || h.conn == on.id })
	r := answer(o("total", len(hosts),
		"clusters", list(q.seen.clusters, func(c cluster) object {
			return o("name", c.name, "hosts", c.hosts, "guests", c.guests, "cephHealth", textOrNull(c.ceph))
		}),
		"hosts", list(hosts, func(h host) object {
			return o("name", h.name, "cluster", h.cluster, "status", h.status, "cores", maybe(h.cores), "cpuPct", h.cpu, "memoryUsedGb", h.memUsed, "memoryTotalGb", h.memTotal, "memoryPct", h.mem,
				"maintenance", textOrNull(h.maintenance), "uptimeDays", days(h.uptime), "pveVersion", textOrNull(h.version), "kernel", textOrNull(h.kernel), "load1", orNull(h.load),
				"iowaitPct", orNull(h.wait), "swapUsedGb", orNull(h.swapUsed), "swapTotalGb", orNull(h.swapTotal), "rootfsUsedPct", orNull(h.rootfs))
		})))
	r.chart = bars("host-usage", "", "%", []string{"cpu", "memory"}, list(hosts, func(h host) chartRow { return bar(h.name, where(h.cluster), h.cpu, h.mem) }))
	return r, nil
}

func listGuests(q *question, a args) (*result, error) {
	status, err := a.choice("status", "all", "all", "running", "stopped")
	if err != nil {
		return nil, err
	}
	ha, err := a.choice("ha", "all", "all", "managed", "unmanaged")
	if err != nil {
		return nil, err
	}
	on, err := q.seen.clusterOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	node, pool, tag := strings.ToLower(a.text("node")), strings.ToLower(a.text("pool")), strings.ToLower(a.text("tag"))
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	found := keep(q.seen.guests, func(g guest) bool {
		tags := strings.FieldsFunc(text(g.tags), func(r rune) bool { return r == ';' || r == ',' })
		return (on == nil || g.conn == on.id) && fitsStatus(g, status) &&
			(node == "" || is(g.node, node)) && (pool == "" || is(text(g.pool), pool)) &&
			(ha == "all" || (g.haState != "") == (ha == "managed")) &&
			(tag == "" || slices.ContainsFunc(tags, func(t string) bool { return lower(t) == tag }))
	})
	shown := cut(found, a.number("limit", 100, 1, 500))
	return answer(o("total", len(found), "returned", len(shown), "truncated", len(found) > len(shown), "guests", list(shown, func(g guest) object {
		return o("name", g.name, "vmid", g.vmid, "type", g.label, "status", g.status, "node", g.node, "cluster", g.cluster, "vcpus", maybe(g.vcpus), "memoryGb", g.memTotal,
			"pool", maybe(g.pool), "tags", maybe(g.tags), "template", g.template, "uptimeDays", days(g.uptime), "haState", textOrNull(g.haState))
	}))), nil
}

func fitsStatus(g guest, status string) bool {
	return status == "all" || (g.status == "running") == (status == "running")
}

// rankings are what guests can be ranked by. A size of nothing was not
// reported, while a use of nothing is a reading.
var rankings = map[string]struct {
	unit  string
	value func(guest) (float64, bool)
}{
	"vcpus":        {"vCPU", func(g guest) (float64, bool) { return size(g.vcpus) }},
	"memory":       {"GB", func(g guest) (float64, bool) { return g.memTotal, g.memTotal > 0 }},
	"disk":         {"GB", func(g guest) (float64, bool) { return size(g.diskTotal) }},
	"cpu_usage":    {"%", func(g guest) (float64, bool) { return g.cpu, true }},
	"memory_usage": {"%", func(g guest) (float64, bool) { return g.mem, true }},
}

func size(v *float64) (float64, bool) {
	if v == nil || *v <= 0 {
		return 0, false
	}
	return *v, true
}

func rankGuests(q *question, a args) (*result, error) {
	metric, err := a.choice("metric", "vcpus", "vcpus", "memory", "disk", "cpu_usage", "memory_usage")
	if err != nil {
		return nil, err
	}
	status, err := a.choice("status", "all", "all", "running", "stopped")
	if err != nil {
		return nil, err
	}
	on, err := q.seen.clusterOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	by := rankings[metric]
	among := keep(q.seen.guests, func(g guest) bool {
		return !g.template && (on == nil || g.conn == on.id) && fitsStatus(g, status)
	})
	ranked := keep(among, func(g guest) bool { _, ok := by.value(g); return ok })
	slices.SortStableFunc(ranked, func(a, b guest) int {
		x, _ := by.value(a)
		y, _ := by.value(b)
		return cmp.Compare(y, x)
	})
	unknown := len(among) - len(ranked)
	ranked = cut(ranked, a.number("limit", 10, 1, 50))
	var in, note any = missing{}, missing{}
	if on != nil {
		in = on.name
	}
	if metric == "disk" {
		note = "diskGb is the disk PROVISIONED in Proxmox, not the space used inside the guest. For real consumption call get_guest_hardware on a specific guest."
	}
	rank := 0
	r := answer(o("metric", metric, "unit", by.unit, "statusFilter", status, "cluster", in, "totalConsidered", len(among), "missingMetric", unknown,
		"ranking", list(ranked, func(g guest) object {
			rank++
			return o("rank", rank, "name", g.name, "vmid", g.vmid, "type", g.label, "node", g.node, "cluster", g.cluster, "vcpus", maybe(g.vcpus), "memoryGb", g.memTotal,
				"diskGb", maybe(g.diskTotal), "cpuUsagePct", g.cpu, "memoryUsagePct", g.mem)
		}), "note", note))
	r.chart = bars("guest-ranking", metric, by.unit, []string{metric}, list(ranked, func(g guest) chartRow {
		v, _ := by.value(g)
		return bar(g.name, where(g.node, g.cluster), v)
	}))
	return r, nil
}
