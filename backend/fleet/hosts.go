package fleet

import (
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// oneDecimal rounds as Node does in these lists.
func oneDecimal(n float64) float64 { return loose.Round(n+0x1p-52, 1) }

func percent(part, whole float64) float64 {
	if whole <= 0 {
		return 0
	}
	return oneDecimal(part / whole * 100)
}

type cluster struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Status    string  `json:"status"`
	Nodes     int     `json:"nodes"`
	Online    int     `json:"nodesOnline"`
	CPU       float64 `json:"cpuUsagePct"`
	RAM       float64 `json:"ramUsagePct"`
	IsCluster bool    `json:"isCluster"`
}

// clusters lists the connections with more than one node.
func clusters(c *api.Call) error {
	scope, err := c.Scope("connection.view")
	if err != nil {
		return err
	}
	conns, err := Owned(c)
	if err != nil {
		return err
	}
	conns = slices.DeleteFunc(conns, func(conn Connection) bool { return !scope.ShowsConnection(conn.ID) })
	if len(conns) == 0 {
		return c.JSON(http.StatusOK, map[string]any{"data": []cluster{}, "error": "No PVE connections configured. Create one via POST /api/v1/connections."})
	}
	read := make([]cluster, len(conns))
	Each(conns, func(i int, conn Connection) { read[i] = readCluster(c, conn) })
	return c.JSON(http.StatusOK, map[string]any{"data": slices.DeleteFunc(read, func(k cluster) bool { return !k.IsCluster })})
}

func readCluster(c *api.Call, conn Connection) cluster {
	out := cluster{ID: conn.ID, Name: conn.Name, Status: "down"}
	open, err := Open(c.Context(), c.Kit, conn.ID)
	if err != nil {
		c.Log.Warn("cannot open a connection", "connection", conn.ID, "error", err)
		return out
	}
	var (
		both          sync.WaitGroup
		nodes, status []Row
	)
	both.Go(func() { nodes, _ = Rows(c.Context(), c.Kit, open, "/nodes") })
	both.Go(func() { status, _ = Rows(c.Context(), c.Kit, open, "/cluster/status") })
	both.Wait()
	if i := slices.IndexFunc(status, func(r Row) bool { return r["type"] == "cluster" }); i >= 0 && Text(status[i]["name"]) != "" {
		out.Name = Text(status[i]["name"])
	}
	var cpu, mem, most float64
	for _, n := range nodes {
		cpu, mem, most = cpu+Number(n["cpu"]), mem+Number(n["mem"]), most+Number(n["maxmem"])
	}
	out.Nodes, out.Online, out.IsCluster = len(nodes), online(nodes), len(nodes) > 1
	out.CPU, out.RAM = percent(cpu, float64(len(nodes))), percent(mem, most)
	switch {
	case out.Online == 0:
	case out.Online == out.Nodes:
		out.Status = "healthy"
	default:
		out.Status = "degraded"
	}
	return out
}

type host struct {
	ID             string  `json:"id"`
	Connection     string  `json:"connId"`
	ConnectionName string  `json:"connectionName"`
	Scope          string  `json:"scope"`
	Node           string  `json:"node"`
	Status         string  `json:"status"`
	CPU            float64 `json:"cpu"`
	Cores          int     `json:"cpuCores"` // Proxmox does not say in this list
	RAM            float64 `json:"ram"`
	RAMUsed        float64 `json:"ramUsed"`
	RAMMax         float64 `json:"ramMax"`
	RAMUsedText    string  `json:"ramUsedFormatted"`
	RAMMaxText     string  `json:"ramMaxFormatted"`
	Disk           float64 `json:"disk"`
	DiskUsed       float64 `json:"diskUsed"`
	DiskMax        float64 `json:"diskMax"`
	DiskUsedText   string  `json:"diskUsedFormatted"`
	DiskMaxText    string  `json:"diskMaxFormatted"`
	Uptime         float64 `json:"uptime"`
	UptimeText     string  `json:"uptimeFormatted"`
}

func hosts(c *api.Call) error {
	const permission = "node.view"
	scope, err := c.Scope(permission)
	if err != nil {
		return err
	}
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	conns, err := Owned(c)
	if err != nil {
		return err
	}
	only := c.R.URL.Query().Get("connId")
	conns = slices.DeleteFunc(conns, func(conn Connection) bool {
		return only != "" && only != "*" && conn.ID != only || !scope.MayShowGuests(conn.ID)
	})
	read := make([][]host, len(conns))
	Each(conns, func(i int, conn Connection) {
		open, err := Open(c.Context(), c.Kit, conn.ID)
		var all []Row
		if err == nil {
			all, err = Rows(c.Context(), c.Kit, open, "/cluster/resources")
		}
		if err != nil {
			c.Log.Warn("cannot list the nodes of a cluster", "connection", conn.ID, "error", err)
			return
		}
		shown, every := scope.Nodes(conn.ID, Hosting(grants, permission, conn.ID, all))
		nodes := slices.DeleteFunc(all, func(r Row) bool { return r["type"] != "node" })
		kind := "standalone"
		if len(nodes) > 1 {
			kind = "cluster"
		}
		for _, n := range nodes {
			if name := Text(n["node"]); name != "" && (every || shown.Has(name)) {
				read[i] = append(read[i], newHost(conn, kind, name, n))
			}
		}
	})
	out := append([]host{}, slices.Concat(read...)...)
	slices.SortStableFunc(out, func(a, b host) int { return loose.Compare(a.Node, b.Node) })
	up := 0
	for _, h := range out {
		if h.Status == "online" {
			up++
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{
		"hosts": out, "stats": map[string]int{"total": len(out), "online": up, "offline": len(out) - up},
	}})
}

func newHost(conn Connection, kind, name string, n Row) host {
	mem, maxmem, disk, maxdisk, uptime := Number(n["mem"]), Number(n["maxmem"]), Number(n["disk"]), Number(n["maxdisk"]), Number(n["uptime"])
	h := host{
		ID: conn.ID + ":" + name, Connection: conn.ID, ConnectionName: conn.Name, Scope: kind, Node: name, Status: Text(n["status"]),
		CPU: oneDecimal(Number(n["cpu"]) * 100), RAM: percent(mem, maxmem), RAMUsed: mem, RAMMax: maxmem, RAMUsedText: loose.Bytes(mem), RAMMaxText: loose.Bytes(maxmem),
		Disk: percent(disk, maxdisk), DiskUsed: disk, DiskMax: maxdisk, DiskUsedText: loose.Bytes(disk), DiskMaxText: loose.Bytes(maxdisk), Uptime: uptime, UptimeText: Uptime(uptime),
	}
	if h.Status == "" {
		h.Status = "unknown"
	}
	return h
}

// Uptime writes a time as people read it, in its two largest units.
func Uptime(seconds float64) string {
	s := int(seconds)
	d, h, m := s/86400, s%86400/3600, s%3600/60
	switch {
	case s <= 0:
		return "0s"
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	}
	return fmt.Sprintf("%dm", m)
}
