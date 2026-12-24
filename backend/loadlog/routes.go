package loadlog

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/inventory"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// orders are what the busiest guests can be sorted by.
var orders = map[string]string{
	"cpu":     "sum(cpu_sum * cores) / sum(readings)",
	"memory":  "sum(memory_sum) / sum(readings)",
	"network": "sum(net_in + net_out)",
	"disk":    "sum(disk_read + disk_written)",
}

// hours reads how far to look back.
func hours(c *api.Call, usual int) (int, error) {
	text := c.R.URL.Query().Get("hours")
	if text == "" {
		return usual, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || time.Duration(n)*time.Hour > keep {
		return 0, api.Refuse(http.StatusBadRequest, "hours must be from 1 to 9600")
	}
	return n, nil
}

func start(n int) time.Time {
	return time.Now().UTC().Truncate(time.Hour).Add(-time.Duration(n-1) * time.Hour)
}

type busy struct {
	Connection string  `json:"connection"`
	VMID       string  `json:"vmid"`
	Name       string  `json:"name" db:"-"`
	Kind       string  `json:"type" db:"-"`
	Cluster    string  `json:"cluster" db:"-"`
	Node       string  `json:"node" db:"-"`
	Cores      float64 `json:"cores"`  // it has
	Used       float64 `json:"used"`   // cores in use, on average
	Peak       float64 `json:"peak"`   // the highest share of its cores
	Memory     float64 `json:"memory"` // bytes, on average
	Size       float64 `json:"memorySize"`
	Network    float64 `json:"network"` // bytes in all
	Disk       float64 `json:"disk"`
}

// top lists the guests of the caller that were busiest.
func top(c *api.Call) error {
	seen, err := inventory.Of(c.Kit).Seen(c, "vm.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	by := q.Get("by")
	if by == "" {
		by = "cpu"
	}
	order := orders[by]
	if order == "" {
		return api.Refuse(http.StatusBadRequest, "by must be cpu, memory, network or disk")
	}
	n, err := hours(c, 24)
	if err != nil {
		return err
	}
	limit := 20
	if text := q.Get("limit"); text != "" {
		if limit, err = strconv.Atoi(text); err != nil || limit < 1 || limit > 200 {
			return api.Refuse(http.StatusBadRequest, "limit must be from 1 to 200")
		}
	}
	type place struct{ name, kind, cluster, node string }
	places := map[[2]string]place{}
	var connections, guests []string
	for _, cluster := range seen {
		id := loose.Text(cluster["id"])
		for _, node := range cluster["nodes"].([]tenant.Row) {
			for _, g := range node["guests"].([]tenant.Row) {
				key := [2]string{id, loose.Text(g["vmid"])}
				if _, twice := places[key]; twice {
					continue
				}
				places[key] = place{loose.Text(g["name"]), loose.Text(g["type"]), loose.Text(cluster["name"]), loose.Text(node["node"])}
				connections, guests = append(connections, id), append(guests, key[1])
			}
		}
	}
	rows, err := c.DB.Query(c.Context(), `SELECT l.connection_id, l.object, max(l.cores), sum(l.cpu_sum * l.cores) / sum(l.readings), max(l.cpu_peak),
			sum(l.memory_sum) / sum(l.readings), max(l.memory_size), sum(l.net_in + l.net_out), sum(l.disk_read + l.disk_written)
		FROM load_hours l JOIN unnest($1::text[], $2::text[]) AS mine(connection, vmid) ON l.connection_id = mine.connection AND l.object = mine.vmid
		WHERE l.kind = 'guest' AND l.at >= $3 GROUP BY l.connection_id, l.object ORDER BY `+order+` DESC, l.connection_id, l.object LIMIT $4`, connections, guests, start(n), limit)
	if err != nil {
		return fmt.Errorf("find the busiest guests: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (b busy, err error) {
		return b, row.Scan(&b.Connection, &b.VMID, &b.Cores, &b.Used, &b.Peak, &b.Memory, &b.Size, &b.Network, &b.Disk)
	})
	if err != nil {
		return fmt.Errorf("find the busiest guests: %w", err)
	}
	for i, b := range found {
		p := places[[2]string{b.Connection, b.VMID}]
		found[i].Name, found[i].Kind, found[i].Cluster, found[i].Node = p.name, p.kind, p.cluster, p.node
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]busy{}, found...)})
}

type point struct {
	At         web.Time `json:"at"`
	CPU        float64  `json:"cpu"` // share of its cores
	CPUPeak    float64  `json:"cpuPeak"`
	Memory     float64  `json:"memory"`
	MemoryPeak float64  `json:"memoryPeak"`
	MemorySize float64  `json:"memorySize"`
	Used       float64  `json:"diskUsed"`
	Size       float64  `json:"diskSize"`
	In         float64  `json:"netIn"`
	Out        float64  `json:"netOut"`
	Read       float64  `json:"diskRead"`
	Written    float64  `json:"diskWritten"`
}

// past tells the load of one node, guest or storage hour by hour. For something
// the caller may not see, it answers as for something that does not exist.
func past(c *api.Call) error {
	q := c.R.URL.Query()
	connection, kind, object := q.Get("connection"), q.Get("kind"), q.Get("id")
	n, err := hours(c, 24)
	if err != nil {
		return err
	}
	visible, err := sees(c, connection, kind, object)
	if err != nil {
		return err
	}
	if !visible {
		return api.Refuse(http.StatusNotFound, "Not found")
	}
	rows, err := c.DB.Query(c.Context(), `SELECT at, cpu_sum / readings, cpu_peak, memory_sum / readings, memory_peak, memory_size, disk_used, disk_size, net_in, net_out, disk_read, disk_written
		FROM load_hours WHERE connection_id = $1 AND kind = $2 AND object = $3 AND at >= $4 ORDER BY at`, connection, kind, object, start(n))
	if err != nil {
		return fmt.Errorf("read the load: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[point])
	if err != nil {
		return fmt.Errorf("read the load: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]point{}, found...)})
}

func sees(c *api.Call, connection, kind, object string) (bool, error) {
	permission := map[string]string{Node: "node.view", Guest: "vm.view"}[kind]
	if kind == Storage {
		// Members of a virtual datacenter see their share of a storage only.
		if err := c.NotIaaS(); err != nil {
			return false, err
		}
		node, name, ok := strings.Cut(object, "/")
		if !ok || name == "" {
			return false, nil
		}
		if _, err := c.PVE(connection); err != nil { // of this tenant
			return false, err
		}
		if c.Can("storage.view", authz.Connection(connection)) == nil {
			return true, nil
		}
		scope, err := c.Scope("storage.view")
		return err == nil && node != "" && scope.ShowsNode(connection, node), err
	}
	if permission == "" {
		return false, api.Refuse(http.StatusBadRequest, "kind must be node, guest or storage")
	}
	if kind == Node {
		if err := c.NotIaaS(); err != nil {
			return false, err
		}
	}
	seen, err := inventory.Of(c.Kit).Seen(c, permission)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(seen, func(r tenant.Row) bool { return loose.Text(r["id"]) == connection })
	if i < 0 {
		return false, nil
	}
	return slices.ContainsFunc(seen[i]["nodes"].([]tenant.Row), func(n tenant.Row) bool {
		if kind == Node {
			return loose.Text(n["node"]) == object
		}
		return slices.ContainsFunc(n["guests"].([]tenant.Row), func(g tenant.Row) bool { return loose.Text(g["vmid"]) == object })
	}), nil
}
