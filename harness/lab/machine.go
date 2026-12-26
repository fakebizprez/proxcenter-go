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

// Snapshot is a state that a guest can go back to. It has its configuration and not
// its firewall.
type Snapshot struct {
	Name, Description string
	Time              int64
	Memory            bool // it has the memory too
	Config            obj

	parent string // the one before it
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

// weight is what a guest counts for: its processors and its memory in bytes.
func (g *Guest) weight() (cpus, memory int) {
	cpus, memory = max(1, figure(g.Config["cores"]))*max(1, figure(g.Config["sockets"])), figure(g.Config["memory"])
	if memory == 0 {
		memory = 512
	}
	return cpus, memory << 20
}

func (g *Guest) status(vmid int) obj {
	cpus, memory := g.weight()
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

// atOnce are the settings that a guest that runs always takes, see
// $fast_plug_option in PVE::QemuServer.
var atOnce = []string{"description", "name", "onboot", "protection", "shares", "startup", "tags"}

// follow lets a guest that runs take what does not wait for its next start.
func (g *Guest) follow() {
	if g.runs == nil {
		return
	}
	for _, key := range atOnce {
		if value, there := g.Config[key]; there {
			g.runs[key] = value
		} else {
			delete(g.runs, key)
		}
	}
	maps.DeleteFunc(g.runs, func(key string, _ any) bool { return strings.HasPrefix(key, "unused") && g.Config[key] == nil })
}

// settle takes over what waited for the next start.
func (g *Guest) settle() {
	for _, volume := range g.off {
		g.unuse(volume)
	}
	g.runs, g.off = nil, nil
}

// unuse keeps a volume that no disk has any more.
func (g *Guest) unuse(volume string) {
	for n := range 16 {
		if free := "unused" + strconv.Itoa(n); g.Config[free] == nil {
			g.Config[free] = volume
			return
		}
	}
}

// plug does what a change of the configuration does to disks: a new one gets a
// volume, one that is taken off stays as an unused one, and one that comes back is
// not unused any more.
func (g *Guest) plug(vmid int, form url.Values) {
	disk := func(key string) bool { return slices.Contains(drives, strings.TrimRight(key, "0123456789")) }
	for key := range form {
		if m := newDisk.FindStringSubmatch(form.Get(key)); disk(key) && m != nil && m[2] != "cloudinit" {
			form.Set(key, fmt.Sprintf("%s:vm-%d-disk-%d%s,size=%sG", m[1], vmid, len(g.Config), m[3], m[2]))
			continue
		}
		volume, _, _ := strings.Cut(form.Get(key), ",")
		for old, line := range g.Config {
			if disk(key) && strings.HasPrefix(old, "unused") && line == volume {
				delete(g.Config, old)
			}
		}
	}
	for key := range strings.SplitSeq(form.Get("delete"), ",") {
		line, _ := g.Config[key].(string)
		volume, _, _ := strings.Cut(line, ",")
		if !disk(key) || !strings.Contains(volume, ":") || strings.Contains(line, "media=cdrom") {
			continue
		}
		if g.runs != nil {
			g.off = append(g.off, volume)
		} else {
			g.unuse(volume)
		}
	}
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
		if on(g.Config["template"]) {
			return refuse(500, "you can't start a vm if it's a template"), true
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
			} else if !strings.HasPrefix(part, "import-from=") {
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
		return still("resize", func() {
			line := strings.Join(append(rest, fmt.Sprintf("size=%dG", size)), ",")
			if g.Config[form.Get("disk")] = line; g.runs != nil {
				g.runs[form.Get("disk")] = line
			}
		}), true
	case "POST template":
		switch {
		case g.Status == "running":
			return refuse(500, "you can't convert a VM to template if VM is running vm"), true
		case on(g.Config["template"]):
			return refuse(500, "you can't convert a template to a template"), true
		}
		return still("qmtemplate", func() { g.Config["template"] = 1 }), true
	case "GET pending":
		out := []any{}
		for _, key := range slices.Sorted(maps.Keys(g.now())) {
			row := obj{"key": key, "value": g.now()[key]}
			if next, stays := g.Config[key]; !stays {
				row["delete"] = 1
			} else if fmt.Sprint(next) != fmt.Sprint(row["value"]) {
				row["pending"] = next
			}
			out = append(out, row)
		}
		return out, true
	case "GET rrddata":
		out, now := []any{}, time.Now().Truncate(time.Hour)
		for i := range 24 {
			_, memory := g.weight()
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

// snapshot answers below snapshot, as AbstractConfig in pve-guest-common does.
func (c *Cluster) snapshot(method string, path []string, vmid int, g *Guest, form url.Values, still func(string, func()) any) any {
	kind := map[string]string{"qemu": "qm", "lxc": "vz"}[g.Kind]
	if len(path) == 0 && method == "GET" {
		out := []any{}
		for _, s := range g.Snapshots {
			row := obj{"name": s.Name, "description": s.Description, "snaptime": s.Time, "vmstate": map[bool]int{true: 1}[s.Memory]}
			if s.parent != "" {
				row["parent"] = s.parent
			}
			out = append(out, row)
		}
		now := obj{"name": "current", "description": "You are here!", "digest": g.digest(), "running": g.Status == "running"}
		if g.parent != "" {
			now["parent"] = g.parent
		}
		return append(out, now)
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
			g.Snapshots = append(g.Snapshots, Snapshot{Name: name, Description: form.Get("description"), Time: time.Now().Unix(), Memory: on(form.Get("vmstate")), Config: maps.Clone(g.Config), parent: g.parent})
			g.parent = name
		})
	}
	if at < 0 {
		return refuse(500, "snapshot '%s' does not exist", name)
	}
	s := g.Snapshots[at]
	switch method + " " + strings.Join(path[1:], "/") {
	case "GET config":
		config := maps.Clone(s.Config)
		config["snaptime"] = s.Time
		return config
	case "PUT config":
		g.Snapshots[at].Description = form.Get("description")
		return nil
	case "POST rollback":
		return still(kind+"rollback", func() {
			config := maps.Clone(s.Config)
			if delete(config, "description"); g.Config["description"] != nil {
				config["description"] = g.Config["description"]
			}
			g.Config, g.Status, g.parent = config, "stopped", name
			if s.Memory || on(form.Get("start")) {
				g.boot()
			}
		})
	case "DELETE ":
		return still(kind+"delsnapshot", func() {
			g.Snapshots = slices.DeleteFunc(slices.Clone(g.Snapshots), func(s Snapshot) bool { return s.Name == name })
			for i := range g.Snapshots {
				if g.Snapshots[i].parent == name {
					g.Snapshots[i].parent = s.parent
				}
			}
			if g.parent == name {
				g.parent = s.parent
			}
		})
	}
	return refuse(501, "Method '%s snapshot/%s' not implemented", method, strings.Join(path, "/"))
}
