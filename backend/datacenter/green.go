package datacenter

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

type vdc struct {
	connection, pool string
	nodes            []string
}

// ownVDC returns the vDC of the request, when it belongs to the caller's tenant
// and one of the caller's grants reaches it. Node takes a grant on any object.
func ownVDC(c *api.Call) (vdc, error) {
	var v vdc
	if _, err := c.Scope("vm.view"); err != nil {
		return v, err
	}
	var owner string
	rows, err := c.DB.Query(c.Context(), `SELECT tenant_id, connection_id, pve_pool_name, ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id)
		FROM vdcs v WHERE id = $1`, c.Param("id"))
	if err != nil {
		return v, err
	}
	if tag, err := pgx.ForEachRow(rows, []any{&owner, &v.connection, &v.pool, &v.nodes}, func() error { return nil }); err != nil {
		return v, err
	} else if tag.RowsAffected() == 0 {
		return v, api.Refuse(http.StatusNotFound, "vDC not found")
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return v, err
	}
	if owner != c.Caller.Tenant {
		return v, api.Refuse(http.StatusForbidden, "vDC not accessible")
	}
	if c.Caller.Kind == principal.Session {
		g, err := c.Grants()
		if err != nil {
			return v, err
		}
		if !tenant.ShowsVDC(g.ScopesFor("vm.view"), v.connection, v.pool, v.nodes) {
			return v, api.Refuse(http.StatusForbidden, "vDC not accessible")
		}
	}
	return v, nil
}

// site is where a node is and what it takes to run it.
type site struct {
	*Datacenter
	tdp, ram float64 // watts per core and per GB
}

// siteOf finds the values of a node. Each comes from the node, its cluster or
// the datacenter, the first that has one.
func siteOf(ctx context.Context, db authz.Querier, connection, node string, fallback *Datacenter) (site, error) {
	var (
		ids      [2]*string
		tdp, ram *float64
	)
	err := db.QueryRow(ctx, `SELECT n.datacenter_id, g.datacenter_id, coalesce(n.tdp_per_core_w, g.tdp_per_core_w), coalesce(n.watts_per_gb_ram, g.watts_per_gb_ram)
		FROM (SELECT 1) one LEFT JOIN connection_green_config g ON g.connection_id = $1
		LEFT JOIN node_green_config n ON n.connection_id = $1 AND n.node_name = $2`, connection, node).Scan(&ids[0], &ids[1], &tdp, &ram)
	if err != nil {
		return site{}, err
	}
	s := site{Datacenter: fallback}
	for _, id := range ids {
		if id == nil {
			continue
		}
		if s.Datacenter, err = byID(ctx, db, *id); err != nil {
			return site{}, err
		}
		break // a foreign key keeps the row there
	}
	s.tdp, s.ram = s.TDPPerCoreW, s.WattsPerGBRAM
	if tdp != nil {
		s.tdp = *tdp
	}
	if ram != nil {
		s.ram = *ram
	}
	return s, nil
}

type guest struct {
	Node   string      `json:"node"`
	Pool   string      `json:"pool"`
	Status string      `json:"status"`
	Cores  json.Number `json:"maxcpu"`
	Memory json.Number `json:"maxmem"`
	CPU    json.Number `json:"cpu"`
}

func number(n json.Number) float64 { f, _ := n.Float64(); return f }

// resources asks the cluster for one kind of resource. As in Node, a cluster
// that does not answer has none.
func resources[T any](c *api.Call, conn proxmox.Connection, kind string) []T {
	found, err := proxmox.Get[[]T](c.Context(), c.Proxmox, conn, "/cluster/resources?type="+kind)
	if err != nil {
		c.Log.Warn("cannot read the resources of a cluster", "connection", conn.ID, "error", err)
	}
	return found
}

type hostedNode struct {
	Name    string  `json:"name"`
	Status  *string `json:"status"`
	VMs     int     `json:"vmCount"`
	Running int     `json:"runningVmCount"`
}

type hosting struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	LocationLabel *string       `json:"locationLabel"`
	Country       *string       `json:"country"`
	Latitude      *float64      `json:"latitude"`
	Longitude     *float64      `json:"longitude"`
	Comment       *string       `json:"comment"`
	NodeCount     int           `json:"nodeCount"`
	VMs           int           `json:"vmCount"`
	Running       int           `json:"runningVmCount"`
	Status        string        `json:"status"`
	Nodes         []*hostedNode `json:"nodes"`
}

func or[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

// ofVDC shows the sites that host a vDC, and what runs there.
func ofVDC(c *api.Call) error {
	v, err := ownVDC(c)
	if err != nil {
		return err
	}
	out := []*hosting{}
	if len(v.nodes) == 0 {
		return c.JSON(http.StatusOK, data{out})
	}
	fallback, err := ensureDefault(c)
	if err != nil {
		return err
	}
	conn, err := c.PVE(v.connection)
	if err != nil {
		return err
	}
	var at hosting // where the connection itself is, for a site that does not say
	err = c.DB.QueryRow(c.Context(), `SELECT country, latitude, longitude, "locationLabel" FROM "Connection" WHERE id = $1`, v.connection).
		Scan(&at.Country, &at.Latitude, &at.Longitude, &at.LocationLabel)
	if err != nil {
		return err
	}

	status := map[string]string{}
	for _, n := range resources[struct{ Node, Status string }](c, conn, "node") {
		status[n.Node] = n.Status
	}
	byNode := map[string]func(guest){}
	for _, name := range v.nodes {
		s, err := siteOf(c.Context(), c.DB, v.connection, name, fallback)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(out, func(h *hosting) bool { return h.ID == s.ID })
		if i < 0 {
			i = len(out)
			out = append(out, &hosting{ID: s.ID, Name: s.Name, LocationLabel: or(s.LocationLabel, at.LocationLabel), Country: or(s.Country, at.Country),
				Latitude: or(s.Latitude, at.Latitude), Longitude: or(s.Longitude, at.Longitude), Comment: s.Comment})
		}
		h, n := out[i], &hostedNode{Name: name}
		if up, ok := status[name]; ok {
			n.Status = &up
		}
		h.NodeCount++
		h.Nodes = append(h.Nodes, n)
		byNode[name] = func(g guest) {
			h.VMs++
			n.VMs++
			if g.Status == "running" {
				h.Running++
				n.Running++
			}
		}
	}
	for _, g := range resources[guest](c, conn, "vm") {
		if count := byNode[g.Node]; count != nil && g.Pool != "" && g.Pool == v.pool {
			count(g)
		}
	}
	for _, h := range out {
		h.Status = health(h.Nodes)
	}
	return c.JSON(http.StatusOK, data{out})
}

// health looks at the nodes only. A tenant may keep its guests stopped.
func health(nodes []*hostedNode) string {
	online := 0
	for _, n := range nodes {
		if n.Status != nil && *n.Status == "online" {
			online++
		}
	}
	switch online {
	case len(nodes):
		return "online"
	case 0:
		return "offline"
	}
	return "degraded"
}

// green shows the energy a vDC takes. The cost is not for the tenant to see.
func green(c *api.Call) error {
	v, err := ownVDC(c)
	if err != nil {
		return err
	}
	fallback, err := ensureDefault(c)
	if err != nil {
		return err
	}
	conn, err := c.PVE(v.connection)
	if err != nil {
		return err
	}
	sites := map[string]site{"": {fallback, fallback.TDPPerCoreW, fallback.WattsPerGBRAM}}
	var loads []load
	running := 0
	for _, g := range resources[guest](c, conn, "vm") {
		if g.Pool == "" || g.Pool != v.pool {
			continue
		}
		s, ok := sites[g.Node]
		if !ok {
			if s, err = siteOf(c.Context(), c.DB, v.connection, g.Node, fallback); err != nil {
				return err
			}
			sites[g.Node] = s
		}
		if g.Status == "running" {
			running++
		}
		loads = append(loads, load{site: s, cores: number(g.Cores), gigabytes: number(g.Memory) / (1 << 30), use: number(g.CPU), running: g.Status == "running"})
	}
	return c.JSON(http.StatusOK, struct {
		Data       metrics `json:"data"`
		Configured bool    `json:"configured"`
		VMs        int     `json:"vmCount"`
		Running    int     `json:"runningVmCount"`
	}{measure(loads, fallback), true, len(loads), running})
}

// load is one guest and where it runs.
type load struct {
	site
	cores, gigabytes, use float64 // use is from 0 to 1
	running               bool
}

type metrics struct {
	Power struct {
		Current float64 `json:"current"`
		Max     float64 `json:"max"`
		Monthly float64 `json:"monthly"`
		Yearly  float64 `json:"yearly"`
	} `json:"power"`
	CO2 struct {
		Hourly  float64 `json:"hourly"`
		Daily   float64 `json:"daily"`
		Monthly float64 `json:"monthly"`
		Yearly  float64 `json:"yearly"`
		Factor  float64 `json:"factor"`
		KmByCar float64 `json:"equivalentKmCar"`
		Trees   float64 `json:"equivalentTrees"`
	} `json:"co2"`
	Efficiency struct {
		PUE     float64 `json:"pue"`
		VMPerKW float64 `json:"vmPerKw"`
		Score   float64 `json:"score"`
	} `json:"efficiency"`
}

// measure adds up the power and CO2 of guests. The PUE and the CO2 factor shown
// are averages over the energy used.
func measure(loads []load, fallback *Datacenter) metrics {
	var watts, most, pue, energy, co2, use, running float64
	for _, l := range loads {
		cpu := 0.0
		if l.running {
			running++
			use += l.use
			cpu = l.tdp * l.cores * max(0, min(1, l.use))
		}
		memory := l.ram * l.gigabytes
		now := (cpu + memory) * l.PUE
		yearly := now * 24 * 365 / 1000
		watts += now
		most += (l.tdp*l.cores + memory) * l.PUE
		pue += l.PUE * now
		energy += yearly
		co2 += yearly * l.CO2Factor
	}
	averagePUE, factor := fallback.PUE, fallback.CO2Factor
	if watts > 0 {
		averagePUE = pue / watts
	}
	if energy > 0 {
		factor = co2 / energy
	}
	monthly, perKWh := watts*24*30/1000, co2/max(1, energy)

	var m metrics
	m.Power.Current, m.Power.Max = loose.Round(watts, 0), loose.Round(most, 0)
	m.Power.Monthly, m.Power.Yearly = loose.Round(monthly, 0), loose.Round(energy, 0)
	m.CO2.Hourly, m.CO2.Daily = loose.Round(watts/1000*perKWh, 3), loose.Round(watts*24/1000*perKWh, 2)
	m.CO2.Monthly, m.CO2.Yearly = loose.Round(monthly/max(1, energy)*co2, 1), loose.Round(co2, 0)
	m.CO2.Factor = loose.Round(factor, 3)
	m.CO2.KmByCar, m.CO2.Trees = loose.Round(co2/0.193, 0), loose.Round(co2/25, 1) // kg a car emits per km, kg a tree takes per year
	m.Efficiency.PUE = loose.Round(averagePUE, 2)
	if watts > 0 {
		m.Efficiency.VMPerKW = loose.Round(running/(watts/1000), 1)
	}
	averageUse, stopped := 0.0, 0.0
	if running > 0 {
		averageUse = use / running * 100
	}
	if len(loads) > 0 {
		stopped = (float64(len(loads)) - running) / float64(len(loads))
	}
	m.Efficiency.Score = score(averageUse, stopped, averagePUE)
	return m
}

// score is from 0 to 100. Idle and stopped guests and a high PUE lower it.
func score(use, stopped, pue float64) float64 {
	s := 100.0
	switch {
	case use < 10:
		s -= 20
	case use < 20:
		s -= 10
	case use < 30:
		s -= 5
	}
	switch {
	case stopped > 0.5:
		s -= 15
	case stopped > 0.3:
		s -= 10
	case stopped > 0.2:
		s -= 5
	}
	switch {
	case pue > 1.8:
		s -= 15
	case pue > 1.5:
		s -= 10
	case pue > 1.3:
		s -= 5
	case pue <= 1.2:
		s += 5
	}
	return math.Max(0, math.Min(100, s))
}
