package lab

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Snapshot is a state that a guest can go back to.
type Snapshot struct {
	Name, Description string
	Time              int64
	Memory            bool // it has the memory too
	Config            obj
}

// digest is what a change can name, so that it is refused when the configuration
// is another one by then.
func (g *Guest) digest() string {
	raw, _ := json.Marshal(g.Config) // it came as JSON or is text
	sum := sha1.Sum(raw)
	return hex.EncodeToString(sum[:])
}

func figure(v any) int {
	n, _ := strconv.ParseFloat(fmt.Sprint(v), 64)
	return int(n)
}

// size is what a guest counts for: its processors and its memory in bytes.
func (g *Guest) size() (cpus, memory int) {
	cpus, memory = max(1, figure(g.Config["cores"]))*max(1, figure(g.Config["sockets"])), figure(g.Config["memory"])
	if memory == 0 {
		memory = 512
	}
	return cpus, memory << 20
}

func (g *Guest) status(vmid int) obj {
	cpus, memory := g.size()
	out := obj{"status": g.Status, "qmpstatus": g.Status, "vmid": vmid, "name": g.name(), "uptime": g.uptime(), "cpus": cpus, "maxmem": memory}
	if lock := g.Config["lock"]; lock != nil {
		out["lock"] = lock
	}
	if g.Status == "running" {
		out["cpu"], out["mem"] = 0.12, memory/2
	}
	if g.Status == "running" && g.Paused {
		out["qmpstatus"] = "paused"
	}
	return out
}

// machine answers what people do with one guest: power, snapshots, larger disks,
// its screen and its load. known is false for everything else.
func (c *Cluster) machine(method, path string, vmid int, g *Guest, form url.Values, still func(string, func()) any) (answer any, known bool) {
	kind := map[string]string{"qemu": "qm", "lxc": "vz"}[g.Kind]
	parts := strings.Split(path, "/")
	if parts[0] == "snapshot" {
		return c.snapshot(method, parts[1:], vmid, g, form, still), true
	}
	runs := func(do func()) any {
		if g.Status != "running" {
			return refuse(500, "VM %d not running", vmid)
		}
		return still(kind+parts[1], do)
	}
	switch method + " " + path {
	case "POST status/start":
		if g.Status == "running" {
			return refuse(500, "VM %d already running", vmid), true
		}
		return nil, false
	case "POST status/reboot", "POST status/reset":
		return runs(g.boot), true
	case "POST status/suspend":
		return runs(func() { g.Paused = true }), true
	case "POST status/resume":
		return runs(func() { g.Paused = false }), true
	case "PUT resize":
		line, _ := g.Config[form.Get("disk")].(string)
		old, rest := "", []string{}
		for part := range strings.SplitSeq(line, ",") {
			if size, is := strings.CutPrefix(part, "size="); is {
				old = size
			} else {
				rest = append(rest, part)
			}
		}
		if line == "" {
			return refuse(500, "disk '%s' does not exist", form.Get("disk")), true
		}
		was, size := gigabytes(old), gigabytes(form.Get("size"))
		if strings.HasPrefix(form.Get("size"), "+") {
			size += was
		}
		if size < was {
			return refuse(500, "shrinking disks is not supported"), true
		}
		g.Config[form.Get("disk")] = strings.Join(append(rest, fmt.Sprintf("size=%dG", size)), ",")
		return c.task(g.Node, "resize", vmid, Trouble{}, func() {}, nil), true
	case "GET rrddata":
		out, now := []any{}, time.Now().Truncate(time.Hour)
		for i := range 24 {
			_, memory := g.size()
			row := obj{"time": now.Add(time.Duration(i-23) * time.Hour).Unix(), "maxcpu": 2, "maxmem": memory}
			if g.Status == "running" && i > 3 { // it was made four hours after the first one
				row["cpu"], row["mem"] = float64(i%7)/10, memory/4*(1+i%3)
			}
			out = append(out, row)
		}
		return out, true
	case "POST vncproxy":
		upid := c.task(g.Node, "vncproxy", vmid, Trouble{}, func() {}, nil)
		return obj{"port": "5900", "ticket": Ticket, "user": "root@pam!lab", "upid": upid}, true
	}
	return nil, false
}

// gigabytes reads a size such as "20G", "+5G" or "1T".
func gigabytes(size string) int {
	size = strings.TrimPrefix(size, "+")
	n, _ := strconv.ParseFloat(strings.TrimRight(size, "KMGT"), 64)
	switch {
	case strings.HasSuffix(size, "T"):
		n *= 1024
	case strings.HasSuffix(size, "M"):
		n /= 1024
	}
	return int(n)
}

func (c *Cluster) snapshot(method string, path []string, vmid int, g *Guest, form url.Values, still func(string, func()) any) any {
	kind := map[string]string{"qemu": "qm", "lxc": "vz"}[g.Kind]
	if len(path) == 0 && method == "GET" {
		out := []any{obj{"name": "current", "description": "You are here!", "digest": g.digest(), "running": g.Status == "running"}}
		for i, s := range g.Snapshots {
			row := obj{"name": s.Name, "description": s.Description, "snaptime": s.Time, "vmstate": map[bool]int{true: 1}[s.Memory]}
			if i > 0 {
				row["parent"] = g.Snapshots[i-1].Name
			}
			out = append(out, row)
		}
		return out
	}
	name := form.Get("snapname")
	if len(path) > 0 {
		name = path[0]
	}
	at := slices.IndexFunc(g.Snapshots, func(s Snapshot) bool { return s.Name == name })
	if len(path) == 0 && method == "POST" {
		if at >= 0 {
			return refuse(500, "snapshot name '%s' already used", name)
		}
		return still(kind+"snapshot", func() {
			g.Snapshots = append(g.Snapshots, Snapshot{Name: name, Description: form.Get("description"), Time: time.Now().Unix(), Memory: on(form.Get("vmstate")), Config: maps.Clone(g.Config)})
		})
	}
	if at < 0 {
		return refuse(500, "snapshot '%s' does not exist", name)
	}
	switch method + " " + strings.Join(path[1:], "/") {
	case "GET config":
		return maps.Clone(g.Snapshots[at].Config)
	case "PUT config":
		g.Snapshots[at].Description = form.Get("description")
		return nil
	case "POST rollback":
		return still(kind+"rollback", func() {
			g.Config, g.Status = maps.Clone(g.Snapshots[at].Config), "stopped"
			if g.Snapshots[at].Memory {
				g.boot()
			}
		})
	case "DELETE ":
		return still(kind+"delsnapshot", func() {
			g.Snapshots = slices.DeleteFunc(slices.Clone(g.Snapshots), func(s Snapshot) bool { return s.Name == name })
		})
	}
	return refuse(501, "Method '%s snapshot/%s' not implemented", method, strings.Join(path, "/"))
}
