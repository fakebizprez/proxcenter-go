package lab

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Quorum lets a cluster lose its quorum, or find it again. Without one it answers
// questions and changes nothing, as pmxcfs does.
func (c *Cluster) Quorum(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.split = !on
}

func (c *Cluster) lost() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.split
}

// snapshot is one of a guest. It has its configuration and not its firewall.
type snapshot struct {
	name, parent string
	notes        string
	at           int64
	config       obj
}

func (g *Guest) snapshot(name string) int {
	return slices.IndexFunc(g.snaps, func(s snapshot) bool { return s.name == name })
}

// snapshots answers below snapshot, as AbstractConfig in pve-guest-common does. The
// list is replaced and never changed, because copies of a guest share it.
func (c *Cluster) snapshots(method string, path []string, vmid int, g *Guest, form url.Values, trouble Trouble) any {
	prefix := map[string]string{"qemu": "qm", "lxc": "vz"}[g.Kind]
	call := method + " " + strings.Join(path[min(len(path), 1):], "/")
	if len(path) == 0 && method == "GET" {
		out := []any{}
		for _, s := range append(slices.Clone(g.snaps), snapshot{name: "current", parent: g.parent}) {
			row := obj{"name": s.name, "description": s.notes}
			if s.parent != "" {
				row["parent"] = s.parent
			}
			if s.at != 0 {
				row["snaptime"] = s.at
			}
			out = append(out, row)
		}
		return out
	}
	if len(path) == 0 {
		name := form.Get("snapname")
		if g.snapshot(name) >= 0 {
			return refuse(500, "snapshot name '%s' already used", name)
		}
		return c.task(g.Node, prefix+"snapshot", vmid, trouble, func() {
			g.snaps = append(slices.Clone(g.snaps), snapshot{name, g.parent, form.Get("description"), time.Now().Unix(), maps.Clone(g.Config)})
			g.parent = name
		}, nil)
	}
	at := g.snapshot(path[0])
	if at < 0 {
		return refuse(500, "snapshot '%s' does not exist", path[0])
	}
	s := g.snaps[at]
	switch call {
	case "GET config":
		config := maps.Clone(s.config)
		config["snaptime"] = s.at
		return config
	case "POST rollback":
		return c.task(g.Node, prefix+"rollback", vmid, trouble, func() {
			config := maps.Clone(s.config)
			if delete(config, "description"); g.Config["description"] != nil {
				config["description"] = g.Config["description"]
			}
			g.Config, g.Status, g.parent = config, "stopped", s.name
			if on(form.Get("start")) {
				g.boot()
			}
		}, nil)
	case "DELETE ":
		return c.task(g.Node, prefix+"delsnapshot", vmid, trouble, func() {
			g.snaps = slices.Delete(slices.Clone(g.snaps), at, at+1)
			for i := range g.snaps {
				if g.snaps[i].parent == s.name {
					g.snaps[i].parent = s.parent
				}
			}
			if g.parent == s.name {
				g.parent = s.parent
			}
		}, nil)
	}
	return refuse(501, "Method '%s snapshot/%s' not implemented", method, strings.Join(path, "/"))
}

// Wire gives a node interfaces of its own, beside those that every node has.
func (c *Cluster) Wire(node string, interfaces ...map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.sdn().node(node)
	for _, row := range interfaces {
		name := row["iface"].(string)
		n.running[name], n.staged[name] = row, row
	}
}
