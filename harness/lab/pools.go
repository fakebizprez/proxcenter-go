package lab

import (
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Pool makes a pool, or puts guests into it. As in Proxmox, one can stay in there
// although it is gone.
func (c *Cluster) Pool(name string, vmids ...int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pools == nil {
		c.pools = map[string][]int{}
	}
	c.pools[name] = append(c.pools[name], vmids...)
}

// Pools makes empty pools.
func (c *Cluster) Pools(names ...string) {
	for _, name := range names {
		c.Pool(name)
	}
}

// Members returns the numbers in a pool.
func (c *Cluster) Members(pool string) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.members(pool)
}

// members are the numbers that were put into a pool, and the guests that say that
// they are in it.
func (c *Cluster) members(pool string) []int {
	all := slices.Clone(c.pools[pool])
	for id, g := range c.guests {
		if g.Pool == pool {
			all = append(all, id)
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
}

func (c *Cluster) poolOf(vmid int, g *Guest) string {
	if g.Pool != "" {
		return g.Pool
	}
	for name, all := range c.pools {
		if slices.Contains(all, vmid) {
			return name
		}
	}
	return ""
}

// noPool refuses a pool that is not there.
func (c *Cluster) noPool(name string) any {
	if _, there := c.pools[name]; name == "" || there {
		return nil
	}
	return refuse(500, "pool '%s' does not exist", name)
}

func (c *Cluster) pool(method string, path []string, form url.Values) any {
	if len(path) == 0 && method == "GET" {
		out := []any{}
		for _, name := range slices.Sorted(maps.Keys(c.pools)) {
			out = append(out, obj{"poolid": name})
		}
		return out
	}
	name := form.Get("poolid")
	if len(path) > 0 {
		name = path[0]
	}
	_, there := c.pools[name]
	all := c.members(name)
	switch {
	case method == "POST" && there:
		return refuse(500, "create pool failed: pool '%s' already exists", name)
	case method == "POST":
		if c.pools == nil {
			c.pools = map[string][]int{}
		}
		c.pools[name] = nil
		return nil
	case !there:
		return refuse(500, "pool '%s' does not exist", name)
	case method == "GET":
		members := []any{}
		for _, id := range all {
			row := obj{"type": "qemu", "vmid": id, "id": "qemu/" + strconv.Itoa(id)}
			if g := c.guests[id]; g != nil {
				row = obj{"type": g.Kind, "vmid": id, "id": g.Kind + "/" + strconv.Itoa(id), "node": g.Node, "name": g.name(), "status": g.Status}
			}
			members = append(members, row)
		}
		return obj{"poolid": name, "members": members}
	case method == "PUT":
		for id := range strings.SplitSeq(form.Get("vms"), ",") {
			n, err := strconv.Atoi(id)
			if err != nil {
				continue
			}
			c.pools[name] = slices.DeleteFunc(slices.Clone(c.pools[name]), func(other int) bool { return other == n })
			if g := c.guests[n]; g != nil && g.Pool == name {
				g.Pool = ""
			}
			if !on(form.Get("delete")) {
				c.pools[name] = append(c.pools[name], n)
			}
		}
		return nil
	case len(all) > 0:
		return refuse(500, "delete pool failed: pool '%s' is not empty", name)
	}
	delete(c.pools, name)
	return nil
}
