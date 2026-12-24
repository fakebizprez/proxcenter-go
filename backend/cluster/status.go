package cluster

import (
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

type row = map[string]any

func number(v any) float64 {
	n, _ := loose.Numeric(v)
	return n
}

func sub(r row, key string) row {
	o, _ := r[key].(row)
	return o
}

// or is the first value JavaScript takes for true, and otherwise the last.
func or(values ...any) any {
	for _, v := range values {
		if loose.Truthy(v) {
			return v
		}
	}
	return values[len(values)-1]
}

// percent rounds to one decimal. The smallest step above 1 is added as in Node.
func percent(n float64) float64 { return loose.Round(n*100+0x1p-52, 1) }

func share(used, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return percent(used / total)
}

func size(bytes float64) string {
	if bytes == 0 {
		return "0 B"
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	i := min(max(int(math.Floor(math.Log(bytes)/math.Log(1024))), 0), len(units)-1)
	s := strconv.FormatFloat(bytes/math.Pow(1024, float64(i)), 'f', 2, 64)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".") + " " + units[i]
}

// use is what the nodes of a cluster do together.
type use struct {
	CPUPercent    float64 `json:"cpuAvgPct"`
	Cores         float64 `json:"cpuCores"`
	MemoryUsed    float64 `json:"memUsed"`
	Memory        float64 `json:"memMax"`
	MemoryText    string  `json:"memUsedFormatted"`
	MemoryMaxText string  `json:"memMaxFormatted"`
	MemoryPercent float64 `json:"ramPct"`
	DiskUsed      float64 `json:"storageUsed"`
	Disk          float64 `json:"storageMax"`
	DiskText      string  `json:"storageUsedFormatted"`
	DiskMaxText   string  `json:"storageMaxFormatted"`
	DiskPercent   float64 `json:"storagePct"`
}

func cores(status row) float64 {
	info := sub(status, "cpuinfo")
	return number(info["cores"]) * number(or(info["sockets"], 1.0))
}

func usage(nodes []row) use {
	var u use
	var cpu, known float64
	for _, n := range nodes {
		if n == nil {
			continue
		}
		known++
		cpu += number(n["cpu"])
		u.Cores += cores(n)
		u.MemoryUsed += number(sub(n, "memory")["used"])
		u.Memory += number(sub(n, "memory")["total"])
		u.DiskUsed += number(sub(n, "rootfs")["used"])
		u.Disk += number(sub(n, "rootfs")["total"])
	}
	u.CPUPercent = share(cpu, known)
	u.MemoryPercent, u.DiskPercent = share(u.MemoryUsed, u.Memory), share(u.DiskUsed, u.Disk)
	u.MemoryText, u.MemoryMaxText, u.DiskText, u.DiskMaxText = size(u.MemoryUsed), size(u.Memory), size(u.DiskUsed), size(u.Disk)
	return u
}

// nodeDetails is the row of one node. status is nil when it is not known.
func nodeDetails(node, status row, err error) row {
	out := row{"name": node["node"], "cpuPct": 0, "memPct": 0}
	if s, ok := node["status"]; ok {
		out["status"] = s
	}
	if err != nil {
		return out
	}
	if id, ok := node["id"]; ok {
		out["id"] = id
	}
	memory := sub(status, "memory")
	out["ip"] = or(node["ip"], nil)
	out["cpuPct"] = percent(number(status["cpu"]))
	out["memPct"] = share(number(memory["used"]), number(memory["total"]))
	out["memUsed"], out["memTotal"] = number(memory["used"]), number(memory["total"])
	out["uptime"] = number(status["uptime"])
	out["cpuModel"], out["cpuCores"] = or(sub(status, "cpuinfo")["model"], nil), cores(status)
	out["pveVersion"], out["kernelVersion"] = or(status["pveversion"], nil), or(status["kversion"], nil)
	out["supportLevel"] = or(node["level"], "Community")
	return out
}

type guestCount struct {
	Total     int  `json:"total"`
	Running   int  `json:"running"`
	Stopped   int  `json:"stopped"`
	Templates *int `json:"templates,omitempty"`
}

func count(guests []row) guestCount {
	n := guestCount{Total: len(guests), Templates: new(int)}
	for _, g := range guests {
		switch g["status"] {
		case "running":
			n.Running++
		case "stopped":
			n.Stopped++
		}
		if g["template"] == 1.0 {
			*n.Templates++
		}
	}
	return n
}

// nameAndQuorum reads /cluster/status, which a node alone may not have.
func nameAndQuorum(name string, status []row) (string, row) {
	find := func(kind string, keys ...string) row {
		at := slices.IndexFunc(status, func(r row) bool { return r["type"] == kind })
		if at < 0 {
			at = slices.IndexFunc(status, func(r row) bool {
				return slices.ContainsFunc(keys, func(k string) bool {
					v, there := r[k]
					return there && (kind == "quorum" || loose.Truthy(v))
				})
			})
		}
		if at < 0 {
			return nil
		}
		return status[at]
	}
	if c := find("cluster", "name", "clustername", "cluster_name"); c != nil {
		name = pveform.Text(or(c["name"], c["clustername"], c["cluster_name"], name))
	}
	q := find("quorum", "quorate", "expected_votes")
	if q == nil {
		return name, nil
	}
	return name, row{"quorate": q["quorate"], "votes": q["votes"], "expected_votes": q["expected_votes"], "nodes": q["nodes"]}
}

func status(c *api.Call) error {
	conn, err := open(c, "connection.view")
	if err != nil {
		return err
	}
	ctx := c.Context()
	var (
		known, resources []row
		ceph             struct {
			Health struct{ Status json.RawMessage }
		}
		work sync.WaitGroup
	)
	// What cannot be read of these is left out.
	work.Go(func() { known, _ = proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/status") })
	work.Go(func() {
		ceph, _ = proxmox.Get[struct {
			Health struct{ Status json.RawMessage }
		}](ctx, c.Proxmox, conn, "/cluster/ceph/status")
	})
	work.Go(func() { resources, _ = proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/resources") })
	nodes, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/nodes")
	if err != nil {
		work.Wait()
		return err
	}
	statuses, details := make([]row, len(nodes)), make([]row, len(nodes))
	online := 0
	for i, n := range nodes {
		if strings.EqualFold(loose.Text(n["status"]), "online") {
			online++
		}
		if name := loose.Text(n["node"]); name != "" {
			work.Go(func() {
				s, err := proxmox.Get[row](ctx, c.Proxmox, conn, "/nodes/"+proxmox.Escape(name)+"/status")
				statuses[i], details[i] = s, nodeDetails(n, s, err)
			})
		}
	}
	work.Wait()
	details = slices.DeleteFunc(details, func(r row) bool { return r == nil })
	slices.SortFunc(details, func(a, b row) int { return loose.Compare(loose.Text(a["name"]), loose.Text(b["name"])) })

	kind := func(want string) (out []row) {
		for _, r := range resources {
			if r["type"] == want {
				out = append(out, r)
			}
		}
		return out
	}
	vms, containers := kind("qemu"), kind("lxc")
	if len(vms)+len(containers) == 0 {
		vms, containers = guestsByNode(c, conn, nodes)
	}
	lxc := count(containers)
	lxc.Templates = nil

	health := "healthy"
	if len(nodes) > 0 && online == 0 {
		health = "down"
	} else if online < len(nodes) {
		health = "degraded"
	}
	name, quorum := nameAndQuorum(conn.Name, known)
	cephHealth := ceph.Health.Status
	if nothing(cephHealth) {
		cephHealth = nil
	}
	u := usage(statuses)
	return c.JSON(http.StatusOK, data{row{
		"id": c.Param("id"), "name": name, "health": health, "cephHealth": cephHealth,
		"nodes":     row{"total": len(nodes), "online": online, "details": details},
		"resources": u, "quorum": quorum,
		"guests": row{"vms": count(vms), "lxc": lxc},
		// the older form of the same
		"cpuAvgPct": u.CPUPercent, "ramPct": u.MemoryPercent, "memUsed": u.MemoryUsed, "memMax": u.Memory,
	}})
}

// guestsByNode asks each node for its guests, for a cluster that does not list
// them. A node that does not answer counts as empty.
func guestsByNode(c *api.Call, conn proxmox.Connection, nodes []row) (vms, containers []row) {
	var work sync.WaitGroup
	found := make([][2][]row, len(nodes))
	for i, n := range nodes {
		name := loose.Text(n["node"])
		if name == "" {
			continue
		}
		for j, kind := range []string{"qemu", "lxc"} {
			work.Go(func() {
				found[i][j], _ = proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(name)+"/"+kind)
			})
		}
	}
	work.Wait()
	for _, f := range found {
		vms, containers = append(vms, f[0]...), append(containers, f[1]...)
	}
	return vms, containers
}
