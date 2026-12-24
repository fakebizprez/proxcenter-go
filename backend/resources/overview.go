// Package resources shows how full the clusters are, how that will go on and
// what could be done about it.
//
// Intended differences from Node:
//
//   - A caller sees only the connections, nodes, guests and storages their
//     grants cover. Node shows everything of the tenant to anyone who holds
//     connection.view on any one object.
//   - The health of a day is stored, and shown, only for a caller who sees all
//     it is made of.
//   - What was read of a cluster is kept for a minute, whoever asked for it.
//     Node keeps an answer for each filter and language.
package resources

import (
	"cmp"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/resources/"
	a := &area{readings: &readings{kit: k, by: map[string]*entry{}}, power: &meter{kit: k, by: map[string]measured{}}, forecasts: newCopies(), plans: newCopies()}
	k.Path(path+"overview", map[string]api.Route{"GET": {Do: a.overview}})
	k.Path(path+"forecast-insights", map[string]api.Route{"GET": {Do: a.forecast}})
	k.Path(path+"optimization-plan", map[string]api.Route{"GET": {Do: a.plan}})
	k.Path(path+"report", map[string]api.Route{"GET": {Do: a.report}})
}

// area is what the routes keep in memory.
type area struct {
	readings         *readings
	power            *meter
	forecasts, plans *copies
}

type data struct {
	Data any `json:"data"`
}

func (a *area) overview(c *api.Call) error {
	o, _, err := a.look(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{o})
}

const gib = 1 << 30

type kpis struct {
	CPU     kpi `json:"cpu"`
	RAM     kpi `json:"ram"`
	Storage struct {
		Used  float64 `json:"used"`
		Total float64 `json:"total"`
		Trend float64 `json:"trend"`
	} `json:"storage"`
	VMs struct {
		Total   int `json:"total"`
		Running int `json:"running"`
		Stopped int `json:"stopped"`
	} `json:"vms"`
	Efficiency float64 `json:"efficiency"`
}

type kpi struct {
	Used      float64 `json:"used"` // percent
	Allocated float64 `json:"allocated"`
	Total     float64 `json:"total"`
	Trend     float64 `json:"trend"`
}

func (k kpis) figures() figures {
	return figures{cpu: k.CPU.Used, ram: k.RAM.Used, storageUsed: k.Storage.Used, storageTotal: k.Storage.Total, efficiency: k.Efficiency}
}

type guest struct {
	ID             string  `json:"id"`
	Connection     string  `json:"connId"`
	Name           string  `json:"name"`
	Node           string  `json:"node"`
	ConnectionName string  `json:"connName"`
	CPU            float64 `json:"cpu"`
	RAM            float64 `json:"ram"`
	Cores          float64 `json:"cpuAllocated"`
	Memory         float64 `json:"ramAllocated"`
	Status         string  `json:"status"`
	In             float64 `json:"netin"`
	Out            float64 `json:"netout"`
}

type idle struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Node           string  `json:"node"`
	ConnectionName string  `json:"connName"`
	VCPU           float64 `json:"vcpu"`
	RAM            float64 `json:"ramBytes"`
}

type score struct {
	Date    string  `json:"date"`
	Score   int     `json:"score"`
	CPU     float64 `json:"cpu"`
	RAM     float64 `json:"ram"`
	Storage float64 `json:"storage"`
}

// Overview is the answer of the overview, and what the other routes read.
type Overview struct {
	KPIs            kpis       `json:"kpis"`
	Trends          []Trend    `json:"trends"`
	TopCPU          []guest    `json:"topCpuVms"`
	TopRAM          []guest    `json:"topRamVms"`
	Connections     []named    `json:"connections"`
	Clusters        []Cluster  `json:"clusters"`
	Nodes           []Node     `json:"nodes"`
	Pools           []Pool     `json:"storagePools"`
	Stopped         Stopped    `json:"stoppedAllocation"`
	LargestStopped  []idle     `json:"largestStopped"`
	Scores          []score    `json:"healthScoreHistory"`
	Thresholds      Thresholds `json:"thresholds"`
	Green           *green     `json:"green"`
	GreenConfigured bool       `json:"greenConfigured"`
	*figured

	busy   float64  // the exact figure behind KPIs.CPU.Used
	guests []string // the ids of all that are shown
}

// figured is what an overview of no cluster at all lacks.
type figured struct {
	Period struct {
		Start string `json:"start"`
		End   string `json:"end"`
		Days  int    `json:"daysCount"`
	} `json:"trendsPeriod"`
	Provisioning provisioning `json:"overprovisioning"`
	Network      *network     `json:"networkMetrics"`
	Meta         meta         `json:"_meta"`
}

type network struct {
	In    float64       `json:"totalIn"`
	Out   float64       `json:"totalOut"`
	Nodes []nodeTraffic `json:"perNode"`
	Days  []dayTraffic  `json:"trends"`
	Top   []talker      `json:"topVms"`
}

type nodeTraffic struct {
	Name string  `json:"name"`
	In   float64 `json:"netin"`
	Out  float64 `json:"netout"`
}

type dayTraffic struct {
	Label string  `json:"t"`
	In    float64 `json:"netin"`
	Out   float64 `json:"netout"`
}

type talker struct {
	ID   string  `json:"id"`
	Name string  `json:"name"`
	Node string  `json:"node"`
	In   float64 `json:"netin"`
	Out  float64 `json:"netout"`
}

type meta struct {
	Connections int         `json:"connectionsCount"`
	Nodes       int         `json:"nodesCount"`
	About       []aboutNode `json:"nodesInfo"`
	Days        int         `json:"rrdDaysAvailable"`
	Trends      int         `json:"trendsCount"`
	Source      string      `json:"dataSource"`
	Filter      *string     `json:"filteredByConnection"`
	Range       struct {
		First string `json:"first"`
		Last  string `json:"last"`
	} `json:"dateRange"`
}

type aboutNode struct {
	Name   string  `json:"name"`
	Cores  float64 `json:"maxCpu"`
	Memory string  `json:"maxMem"`
	Days   int     `json:"rrdDays"`
}

func thresholds(c *api.Call) (t Thresholds, err error) {
	saved, _, err := settings.Get(c.Context(), c.DB, "resource_thresholds", c.Caller.Tenant)
	if err != nil {
		return t, err
	}
	stored, _ := saved.(Row)
	for name, l := range map[string]*Limits{"cpu": &t.CPU, "ram": &t.RAM, "storage": &t.Storage} {
		*l = Limits{Warning: 80, Critical: 90}
		of, _ := stored[name].(Row)
		if n, ok := of["warning"].(float64); ok {
			l.Warning = n
		}
		if n, ok := of["critical"].(float64); ok {
			l.Critical = n
		}
	}
	return t, nil
}

// look makes the overview of what the caller sees. found is false when the
// connection that was asked for is not the caller's to see.
func (a *area) look(c *api.Call) (o *Overview, found bool, err error) {
	v, err := newView(c)
	if err != nil {
		return nil, false, err
	}
	o = &Overview{Trends: []Trend{}, TopCPU: []guest{}, TopRAM: []guest{}, Clusters: []Cluster{}, Nodes: []Node{}, Pools: []Pool{}, LargestStopped: []idle{}, Scores: []score{}, GreenConfigured: true}
	energy, err := loadEnergy(c)
	if err != nil {
		return nil, false, err
	}
	if o.Thresholds, err = thresholds(c); err != nil {
		return nil, false, err
	}
	parts, choices, found, err := v.parts(a.readings)
	if err != nil {
		return nil, false, err
	}
	if o.Connections = choices; !found || len(choices) == 0 {
		return o, found, nil
	}
	o.figured = &figured{}
	o.fill(v, parts)
	power := a.power.measure(c, parts, energy)
	o.Green = energy.figures(o, power)
	return o, true, o.remember(v, parts)
}

// fill works out everything that needs nothing but the readings.
func (o *Overview) fill(v view, parts []part) {
	sums, history := o.addNodes(v, parts)
	guests := o.addGuests(parts)
	o.Pools = poolsOf(parts, o.Thresholds)
	for _, p := range o.Pools {
		o.KPIs.Storage.Used += p.Used
		o.KPIs.Storage.Total += p.Total
	}
	k := &o.KPIs
	cpu, ram, storage := share(sums.coresUsed, sums.cores), share(sums.memoryUsed, sums.memory), share(k.Storage.Used, k.Storage.Total)
	o.busy = cpu
	k.CPU.Used, k.CPU.Total, k.CPU.Trend = round1(cpu), sums.cores, change(history.cpu)
	k.RAM.Used, k.RAM.Total, k.RAM.Trend = round1(ram), sums.memory, change(history.ram)
	k.Storage.Trend = change(history.storage)
	k.Efficiency = loose.Round((efficiency(cpu, k.CPU.Allocated, k.CPU.Total)+efficiency(ram, k.RAM.Allocated, k.RAM.Total))/2, 0)

	now := time.Now().UTC()
	averages := average(parts)
	o.Trends = trendsOf(averages, history.storageByDay, v.locale, now)
	source := "rrd_weighted"
	if len(averages) == 0 {
		// Without a history the page shows a month as it is now.
		source = "fallback"
		for i := 29; i >= 0; i-- {
			day, full := now.AddDate(0, 0, -i), round1(storage)
			o.Trends = append(o.Trends, Trend{Label: shortDay(day, v.locale), Day: day.Format(time.DateOnly), CPU: round1(cpu), RAM: round1(ram), Storage: &full})
		}
	}
	first, last := o.Trends[0], o.Trends[len(o.Trends)-1]
	o.Period.Start, o.Period.End, o.Period.Days = first.Day, last.Day, len(o.Trends)
	o.Meta.Range.First, o.Meta.Range.Last = first.Label, last.Label
	o.Meta.Days, o.Meta.Trends, o.Meta.Source = len(averages), len(o.Trends), source
	o.Meta.Connections = len(o.Connections)
	if v.filter != "" {
		o.Meta.Connections, o.Meta.Filter = 1, &v.filter
	}

	for _, p := range parts {
		nodes := nodesOf(p)
		o.Nodes = append(o.Nodes, nodes...)
		trends := trendsOf(average([]part{p}), addStorage(map[string][]float64{}, p, nil, now), v.locale, now)
		o.Clusters = append(o.Clusters, clusterOf(p, nodes, o.Pools, o.Thresholds, trends))
	}
	slices.SortStableFunc(o.Clusters, func(a, b Cluster) int { return loose.Compare(a.Name, b.Name) })
	o.Stopped = stoppedOf(parts)
	o.Provisioning = o.provision(guests, sums, cpu)
}

// past is the history of all clusters together.
type past struct {
	cpu, ram, storage []float64
	storageByDay      map[string][]float64
}

func (o *Overview) addNodes(v view, parts []part) (sums total, h past) {
	h.storageByDay = map[string][]float64{}
	net := network{Nodes: []nodeTraffic{}, Days: []dayTraffic{}, Top: []talker{}}
	byDay := map[string]*dayTraffic{}
	o.Meta.About = []aboutNode{}
	for _, p := range parts {
		for _, n := range online(p.nodes) {
			name, cores, memory := fleet.Text(n["node"]), fleet.Number(n["maxcpu"]), fleet.Number(n["maxmem"])
			sums.cores += cores
			sums.coresUsed += float64(fleet.Number(n["cpu"]) * cores)
			sums.memory += memory
			sums.memoryUsed += fleet.Number(n["mem"])
			for _, l := range p.loads[name] {
				h.cpu, h.ram = append(h.cpu, l.cpu...), append(h.ram, l.ram...)
			}
			o.Meta.About = append(o.Meta.About, aboutNode{p.ID + ":" + name, cores, loose.Text(loose.Round(memory/gib, 0)) + " GB", len(p.loads[name])})
			t := p.traffic[name]
			if t.points == 0 {
				continue
			}
			mine := nodeTraffic{name, t.in / float64(t.points), t.out / float64(t.points)}
			net.Nodes, net.In, net.Out = append(net.Nodes, mine), net.In+mine.In, net.Out+mine.Out
			for on, d := range t.days {
				if byDay[on] == nil {
					byDay[on] = &dayTraffic{Label: shortDay(dayOf(on), v.locale)}
				}
				byDay[on].In += mean(d.in)
				byDay[on].Out += mean(d.out)
			}
		}
		addStorage(h.storageByDay, p, &h.storage, time.Now().UTC())
	}
	o.Meta.Nodes = len(o.Meta.About)
	if len(net.Nodes) > 0 {
		for _, on := range last(days(byDay), 30) {
			net.Days = append(net.Days, *byDay[on])
		}
		o.Network = &net
	}
	return sums, h
}

// addStorage adds how full the storages of a cluster were to byDay, and how
// full they are today, which also goes to now.
func addStorage(byDay map[string][]float64, p part, now *[]float64, at time.Time) map[string][]float64 {
	today := at.Format(time.DateOnly)
	stores := available(p.storages)
	for _, s := range stores {
		full := fleet.Number(s["disk"]) / fleet.Number(s["maxdisk"]) * 100
		byDay[today] = append(byDay[today], full)
		if now != nil {
			*now = append(*now, full)
		}
	}
	for _, s := range distinct(stores) {
		for on, values := range p.history(s) {
			byDay[on] = append(byDay[on], values...)
		}
	}
	return byDay
}

// change compares the second half of a series with the first.
func change(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	half := len(values) / 2
	return round1(mean(values[half:]) - mean(values[:half]))
}

// dayAverage is the use of all nodes on one day. A large node counts more.
type dayAverage struct {
	cpu, ram float64
	nodes    int
}

func average(parts []part) map[string]dayAverage {
	type weighted struct {
		cpu, cores, ram, memory float64
		withCPU, withRAM        int
	}
	sums := map[string]*weighted{}
	for _, p := range parts {
		for _, n := range online(p.nodes) {
			cores, memory := fleet.Number(n["maxcpu"]), fleet.Number(n["maxmem"])
			for _, l := range p.loads[fleet.Text(n["node"])] {
				ram := 0.0
				if len(l.ram) > 0 {
					if ram = mean(l.ram); ram < 5 {
						continue // a new node without guests
					}
				}
				if sums[l.day] == nil {
					sums[l.day] = &weighted{}
				}
				s := sums[l.day]
				if len(l.cpu) > 0 {
					s.cpu, s.cores, s.withCPU = s.cpu+float64(mean(l.cpu)*cores), s.cores+cores, s.withCPU+1
				}
				if len(l.ram) > 0 {
					s.ram, s.memory, s.withRAM = s.ram+float64(ram*memory), s.memory+memory, s.withRAM+1
				}
			}
		}
	}
	out := map[string]dayAverage{}
	for day, s := range sums {
		if s.cores <= 0 && s.memory <= 0 {
			continue
		}
		a := dayAverage{nodes: max(s.withCPU, s.withRAM)}
		if s.cores > 0 {
			a.cpu = round1(s.cpu / s.cores)
		}
		if s.memory > 0 {
			a.ram = round1(s.ram / s.memory)
		}
		out[day] = a
	}
	return out
}

// trendsOf lists every day from the first to the last with an average, at most
// a year. A day without one repeats the day before. Days on which few of the
// nodes were there say little, so they count as days without one.
func trendsOf(averages map[string]dayAverage, storage map[string][]float64, locale string, now time.Time) []Trend {
	out := []Trend{}
	if len(averages) == 0 {
		return out
	}
	all, most := days(averages), 0
	for _, a := range averages {
		most = max(most, a.nodes)
	}
	valid := slices.DeleteFunc(slices.Clone(all), func(day string) bool { return averages[day].nodes < max(3, most/2) })
	if len(valid) == 0 {
		valid = all
	}
	oldest := now.AddDate(0, 0, -horizonDays).Format(time.DateOnly)
	recent := slices.DeleteFunc(slices.Clone(valid), func(day string) bool { return day < oldest })
	if len(recent) == 0 {
		recent = last(valid, horizonDays)
	}
	counts := map[string]bool{}
	for _, day := range recent {
		counts[day] = true
	}
	t := Trend{}
	for at, end := dayOf(recent[0]), dayOf(recent[len(recent)-1]); !at.After(end); at = at.AddDate(0, 0, 1) {
		t.Label, t.Day = shortDay(at, locale), at.Format(time.DateOnly)
		if counts[t.Day] {
			t.CPU, t.RAM = averages[t.Day].cpu, averages[t.Day].ram
			if values := storage[t.Day]; len(values) > 0 {
				full := round1(mean(values))
				t.Storage = &full
			}
		}
		out = append(out, t)
	}
	return out
}

func (o *Overview) addGuests(parts []part) []guest {
	var all []guest
	k := &o.KPIs
	for _, p := range parts {
		for _, r := range p.guests {
			if r["template"] == 1.0 {
				continue
			}
			kind, vmid, status := loose.Text(r["type"]), loose.Text(r["vmid"]), fleet.Text(r["status"])
			g := guest{Connection: p.ID, Name: cmp.Or(fleet.Text(r["name"]), kind+"/"+vmid), Node: fleet.Text(r["node"]), ConnectionName: p.Name, Status: status,
				Cores: fleet.Number(r["maxcpu"]), Memory: fleet.Number(r["maxmem"]), In: fleet.Number(r["netin"]), Out: fleet.Number(r["netout"])}
			g.ID = strings.Join([]string{p.ID, kind, g.Node, vmid}, ":")
			k.VMs.Total++
			switch status {
			case "running":
				k.VMs.Running++
				k.CPU.Allocated += g.Cores
				k.RAM.Allocated += g.Memory
				g.CPU, g.RAM = loose.Round(fleet.Number(r["cpu"])*100, 0), loose.Round(share(fleet.Number(r["mem"]), g.Memory), 0)
			case "stopped":
				k.VMs.Stopped++
			}
			all, o.guests = append(all, g), append(o.guests, g.ID)
		}
	}
	top := func(status string, n int, by func(guest) float64) []guest {
		some := slices.DeleteFunc(slices.Clone(all), func(g guest) bool { return g.Status != status })
		slices.SortStableFunc(some, func(a, b guest) int { return cmp.Compare(by(b), by(a)) })
		return append([]guest{}, some[:min(n, len(some))]...)
	}
	o.TopCPU = top("running", 10, func(g guest) float64 { return g.CPU })
	o.TopRAM = top("running", 10, func(g guest) float64 { return g.RAM })
	for _, g := range top("stopped", 10, func(g guest) float64 { return g.Memory }) {
		o.LargestStopped = append(o.LargestStopped, idle{g.ID, g.Name, g.Node, g.ConnectionName, g.Cores, g.Memory})
	}
	if o.Network != nil {
		for _, g := range top("running", 5, func(g guest) float64 { return g.In + g.Out }) {
			if g.In > 0 || g.Out > 0 {
				o.Network.Top = append(o.Network.Top, talker{g.ID, g.Name, g.Node, g.In, g.Out})
			}
		}
	}
	return all
}

// provisioning compares what the running guests were given with what is there.
type provisioning struct {
	CPU struct {
		Allocated  float64 `json:"allocated"`
		Used       float64 `json:"used"`
		Physical   float64 `json:"physical"`
		Ratio      float64 `json:"ratio"`
		Efficiency float64 `json:"efficiency"`
	} `json:"cpu"`
	RAM struct { // in GiB
		Allocated  float64 `json:"allocated"`
		Used       float64 `json:"used"`
		Physical   float64 `json:"physical"`
		Ratio      float64 `json:"ratio"`
		Efficiency float64 `json:"efficiency"`
	} `json:"ram"`
	Nodes []provisionedNode `json:"perNode"`
	Top   []oversized       `json:"topOverprovisioned"`
}

type provisionedNode struct {
	Name         string  `json:"name"`
	Connection   string  `json:"connectionId"`
	CPURatio     float64 `json:"cpuRatio"`
	RAMRatio     float64 `json:"ramRatio"`
	CPUAllocated float64 `json:"cpuAllocated"`
	CPUPhysical  float64 `json:"cpuPhysical"`
	RAMAllocated float64 `json:"ramAllocated"`
	RAMPhysical  float64 `json:"ramPhysical"`
}

// oversized is a guest that could do with less.
type oversized struct {
	ID             string  `json:"id"`
	VMID           string  `json:"vmid"`
	Name           string  `json:"name"`
	Node           string  `json:"node"`
	ConnectionName string  `json:"connName"`
	Cores          float64 `json:"cpuAllocated"`
	CPU            float64 `json:"cpuUsedPct"`
	RAMGB          float64 `json:"ramAllocatedGB"`
	RAM            float64 `json:"ramUsedPct"`
	EnoughCores    float64 `json:"recommendedCpu"`
	EnoughRAMGB    float64 `json:"recommendedRamGB"`
	Savings        struct {
		CPU   float64 `json:"cpu"`
		RAMGB float64 `json:"ramGB"`
	} `json:"potentialSavings"`
}

func (o *Overview) provision(guests []guest, sums total, cpu float64) provisioning {
	p := provisioning{Nodes: []provisionedNode{}, Top: []oversized{}}
	part := func(a, b float64) float64 {
		if b > 0 {
			return a / b
		}
		return 0
	}
	used, memory, all, memoryUsed := cpu/100*sums.cores, o.KPIs.RAM.Allocated/gib, sums.memory/gib, sums.memoryUsed/gib
	p.CPU.Allocated, p.CPU.Physical, p.CPU.Used = o.KPIs.CPU.Allocated, sums.cores, round1(used)
	p.CPU.Ratio, p.CPU.Efficiency = round2(part(p.CPU.Allocated, sums.cores)), round1(part(used, p.CPU.Allocated)*100)
	p.RAM.Allocated, p.RAM.Physical, p.RAM.Used = round1(memory), round1(all), round1(memoryUsed)
	p.RAM.Ratio, p.RAM.Efficiency = round2(part(memory, all)), round1(part(memoryUsed, memory)*100)
	for _, n := range o.Nodes {
		if !n.Online {
			continue
		}
		one := provisionedNode{Name: n.Name, Connection: n.Connection, CPUPhysical: n.Cores, RAMPhysical: n.MemoryTotal / gib}
		for _, g := range guests {
			if g.Connection == n.Connection && g.Node == n.Name && g.Status == "running" {
				one.CPUAllocated += g.Cores
				one.RAMAllocated += g.Memory
			}
		}
		one.RAMAllocated /= gib
		one.CPURatio, one.RAMRatio = part(one.CPUAllocated, one.CPUPhysical), part(one.RAMAllocated, one.RAMPhysical)
		p.Nodes = append(p.Nodes, one)
	}
	for _, g := range guests {
		if g.Status != "running" {
			continue
		}
		v := oversized{ID: g.ID, VMID: g.ID[strings.LastIndexByte(g.ID, ':')+1:], Name: g.Name, Node: g.Node, ConnectionName: g.ConnectionName, Cores: g.Cores, CPU: g.CPU, RAMGB: g.Memory / gib, RAM: g.RAM}
		// Some room stays above what the guest uses now.
		v.EnoughCores = max(1, math.Ceil(v.Cores*(v.CPU/100)*1.3))
		v.EnoughRAMGB = max(1, math.Ceil(v.RAMGB*(v.RAM/100)*1.2))
		v.Savings.CPU, v.Savings.RAMGB = max(0, v.Cores-v.EnoughCores), max(0, v.RAMGB-v.EnoughRAMGB)
		if v.Savings.CPU >= 2 || v.Savings.RAMGB >= 2 {
			p.Top = append(p.Top, v)
		}
	}
	weight := func(v oversized) float64 { return float64(v.Savings.CPU*10) + v.Savings.RAMGB }
	slices.SortStableFunc(p.Top, func(a, b oversized) int { return cmp.Compare(weight(b), weight(a)) })
	p.Top = p.Top[:min(10, len(p.Top))]
	return p
}
