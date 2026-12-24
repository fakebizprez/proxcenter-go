package resources

import (
	"cmp"
	"math"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

func round1(n float64) float64 { return loose.Round(n, 1) }
func round2(n float64) float64 { return loose.Round(n, 2) }

// Node is what one node has and how much of it is in use.
type Node struct {
	Key            string  `json:"key"`
	Connection     string  `json:"connectionId"`
	ConnectionName string  `json:"connectionName"`
	Name           string  `json:"node"`
	Online         bool    `json:"online"`
	Cores          float64 `json:"cores"`
	CPU            float64 `json:"cpuPct"`
	MemoryTotal    float64 `json:"memTotal"`
	MemoryUsed     float64 `json:"memUsed"`
	RAM            float64 `json:"ramPct"`
	VCPU           float64 `json:"vcpuAllocated"`
	Allocated      float64 `json:"ramAllocated"`
	Running        int     `json:"guestsRunning"`
	Guests         int     `json:"guestsTotal"`
}

func (n Node) ratio() float64 {
	if n.Cores > 0 {
		return round1(n.VCPU / n.Cores)
	}
	return 0
}

// Cluster is what one connection has and how much of it is in use.
type Cluster struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	NodesOnline int    `json:"nodesOnline"`
	NodesTotal  int    `json:"nodesTotal"`
	CPU         struct {
		Cores float64 `json:"cores"`
		Used  float64 `json:"usedPct"`
		VCPU  float64 `json:"vcpuAllocated"`
		Ratio float64 `json:"ratio"`
	} `json:"cpu"`
	RAM struct {
		Total     float64 `json:"total"`
		Used      float64 `json:"used"`
		Percent   float64 `json:"usedPct"`
		Allocated float64 `json:"allocated"`
		Ratio     float64 `json:"ratio"`
	} `json:"ram"`
	Storage struct {
		Used    float64 `json:"used"`
		Total   float64 `json:"total"`
		Percent float64 `json:"pct"`
	} `json:"storage"`
	Guests struct {
		Running   int `json:"running"`
		Stopped   int `json:"stopped"`
		Templates int `json:"templates"`
	} `json:"guests"`
	WithoutOne WithoutOne `json:"nPlusOne"`
	// Imbalance is how far the nodes are apart, as a standard deviation.
	Imbalance struct {
		CPU float64 `json:"cpu"`
		RAM float64 `json:"ram"`
	} `json:"imbalance"`
	Trends []Trend `json:"trends"`
}

// WithoutOne says whether a cluster can lose its largest node.
type WithoutOne struct {
	Applicable bool     `json:"applicable"`
	Largest    *string  `json:"largestNode"`
	CPU        *float64 `json:"cpuPctAfter"`
	RAM        *float64 `json:"ramPctAfter"`
	OK         *bool    `json:"ok"`
}

// Pool is one storage: a shared one of a cluster, or a local one of a node.
type Pool struct {
	Key            string   `json:"key"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Shared         bool     `json:"shared"`
	Connection     string   `json:"connectionId"`
	ConnectionName string   `json:"connectionName"`
	Node           *string  `json:"node"`
	Used           float64  `json:"used"`
	Total          float64  `json:"total"`
	Percent        float64  `json:"pct"`
	Growth         *float64 `json:"growthPctPerDay"`
	Days           *int     `json:"daysToThreshold"`
}

// Stopped is what the stopped guests would take.
type Stopped struct {
	Count int     `json:"count"`
	VCPU  float64 `json:"vcpu"`
	RAM   float64 `json:"ramBytes"`
	Disk  float64 `json:"diskBytes"`
}

func isTemplate(guest Row) bool { return guest["template"] == 1.0 || guest["template"] == true }

func nodesOf(p part) []Node {
	out := make([]Node, 0, len(p.nodes))
	for _, r := range p.nodes {
		n := Node{Connection: p.ID, ConnectionName: p.Name, Name: fleet.Text(r["node"]), Online: r["status"] == "online", Cores: fleet.Number(r["maxcpu"]), MemoryTotal: fleet.Number(r["maxmem"])}
		n.Key = p.ID + ":" + n.Name
		if n.Online {
			n.MemoryUsed, n.CPU = fleet.Number(r["mem"]), round1(fleet.Number(r["cpu"])*100)
			n.RAM = round1(share(n.MemoryUsed, n.MemoryTotal))
		}
		for _, g := range p.guests {
			if g["node"] != r["node"] || isTemplate(g) {
				continue
			}
			n.Guests++
			if g["status"] == "running" {
				n.Running++
				n.VCPU += fleet.Number(g["maxcpu"])
				n.Allocated += fleet.Number(g["maxmem"])
			}
		}
		out = append(out, n)
	}
	return out
}

func deviation(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	middle, off := mean(values), 0.0
	for _, v := range values {
		off += float64((v - middle) * (v - middle))
	}
	return round1(math.Sqrt(off / float64(len(values))))
}

// total adds up the online nodes of a cluster.
type total struct{ cores, coresUsed, memory, memoryUsed float64 }

func add(nodes []Node) (t total) {
	for _, n := range nodes {
		t.cores += n.Cores
		t.coresUsed += float64(n.CPU / 100 * n.Cores)
		t.memory += n.MemoryTotal
		t.memoryUsed += n.MemoryUsed
	}
	return t
}

// withoutOne takes away the node with the most memory, because guests that
// move cannot share memory as they share processors.
func withoutOne(online []Node, limits Thresholds) WithoutOne {
	if len(online) < 2 {
		return WithoutOne{}
	}
	largest := slices.MaxFunc(online, func(a, b Node) int { return cmp.Compare(a.MemoryTotal, b.MemoryTotal) })
	t, ok := add(online), false
	w := WithoutOne{Applicable: true, Largest: &largest.Name, OK: &ok}
	percent := func(used, left float64) *float64 {
		if left <= 0 {
			return nil
		}
		p := round1(used / left * 100)
		return &p
	}
	w.RAM, w.CPU = percent(t.memoryUsed, t.memory-largest.MemoryTotal), percent(t.coresUsed, t.cores-largest.Cores)
	ok = w.RAM != nil && w.CPU != nil && *w.RAM <= limits.RAM.Critical && *w.CPU <= limits.CPU.Critical
	return w
}

func clusterOf(p part, nodes []Node, pools []Pool, limits Thresholds, trends []Trend) Cluster {
	c := Cluster{ID: p.ID, Name: p.Name, NodesTotal: len(nodes), Trends: trends}
	online := slices.DeleteFunc(slices.Clone(nodes), func(n Node) bool { return !n.Online })
	t := add(online)
	c.NodesOnline = len(online)
	for _, n := range nodes {
		c.CPU.VCPU += n.VCPU
		c.RAM.Allocated += n.Allocated
	}
	c.CPU.Cores, c.CPU.Used = t.cores, round1(share(t.coresUsed, t.cores))
	c.RAM.Total, c.RAM.Used, c.RAM.Percent = t.memory, t.memoryUsed, round1(share(t.memoryUsed, t.memory))
	if t.cores > 0 {
		c.CPU.Ratio = round2(c.CPU.VCPU / t.cores)
	}
	if t.memory > 0 {
		c.RAM.Ratio = round2(c.RAM.Allocated / t.memory)
	}
	for _, pool := range pools {
		if pool.Connection == p.ID {
			c.Storage.Used += pool.Used
			c.Storage.Total += pool.Total
		}
	}
	c.Storage.Percent = round1(share(c.Storage.Used, c.Storage.Total))
	for _, g := range p.guests {
		switch {
		case isTemplate(g):
			c.Guests.Templates++
		case g["status"] == "running":
			c.Guests.Running++
		case g["status"] == "stopped":
			c.Guests.Stopped++
		}
	}
	c.WithoutOne = withoutOne(online, limits)
	var cpu, ram []float64
	for _, n := range online {
		cpu, ram = append(cpu, n.CPU), append(ram, n.RAM)
	}
	c.Imbalance.CPU, c.Imbalance.RAM = deviation(cpu), deviation(ram)
	return c
}

// efficiency is how much of what the running guests were given is used.
func efficiency(used, allocated, capacity float64) float64 {
	if allocated <= 0 {
		return 100
	}
	return min(100, used/(allocated/capacity*100)*100)
}

func (c Cluster) figures() figures {
	f := figures{cpu: c.CPU.Used, ram: c.RAM.Percent, storageUsed: c.Storage.Used, storageTotal: c.Storage.Total}
	of := func(used, allocated, capacity float64) float64 {
		if capacity <= 0 {
			return 100
		}
		return efficiency(used, allocated, capacity)
	}
	f.efficiency = loose.Round((of(c.CPU.Used, c.CPU.VCPU, c.CPU.Cores)+of(c.RAM.Percent, c.RAM.Allocated, c.RAM.Total))/2, 0)
	return f
}

func stoppedOf(parts []part) (s Stopped) {
	for _, p := range parts {
		for _, g := range p.guests {
			if g["status"] == "stopped" && !isTemplate(g) {
				s.Count++
				s.VCPU += fleet.Number(g["maxcpu"])
				s.RAM += fleet.Number(g["maxmem"])
				s.Disk += fleet.Number(g["maxdisk"])
			}
		}
	}
	return s
}

// growth looks at the last 90 days of a storage.
func (p *Pool) growth(history map[string][]float64, limit float64) {
	if len(history) < 7 {
		if p.Percent >= limit {
			p.Days = new(int)
		}
		return
	}
	var values []float64
	for _, day := range last(days(history), 90) {
		values = append(values, mean(history[day]))
	}
	slope := slopeOf(values)
	perDay := loose.Round(slope, 3)
	p.Growth, p.Days = &perDay, daysUntil(p.Percent, slope, limit)
}

func isShared(storage Row) bool { return storage["shared"] == 1.0 || storage["shared"] == true }

// poolsOf lists the storages, the fullest first. Every node names a shared one,
// with the same figures, so it counts once.
func poolsOf(parts []part, limits Thresholds) []Pool {
	out := []Pool{}
	for _, p := range parts {
		var own []Pool
		for _, s := range p.storages {
			name, node, size := fleet.Text(s["storage"]), fleet.Text(s["node"]), fleet.Number(s["maxdisk"])
			if s["status"] != "available" || name == "" || node == "" || size <= 0 {
				continue
			}
			pool := Pool{Key: p.ID + ":" + node + ":" + name, Name: name, Type: cmp.Or(fleet.Text(s["plugintype"]), fleet.Text(s["type"]), "unknown"), Shared: isShared(s),
				Connection: p.ID, ConnectionName: p.Name, Node: &node, Used: fleet.Number(s["disk"]), Total: size}
			if pool.Shared {
				pool.Key, pool.Node = p.ID+"::"+name, nil
			}
			if slices.ContainsFunc(own, func(o Pool) bool { return o.Key == pool.Key }) {
				continue
			}
			pool.Percent = round1(pool.Used / size * 100)
			pool.growth(p.history(s), limits.Storage.Critical)
			own = append(own, pool)
		}
		out = append(out, own...)
	}
	slices.SortStableFunc(out, func(a, b Pool) int { return cmp.Compare(b.Percent, a.Percent) })
	return out
}
