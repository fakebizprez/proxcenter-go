package inventory

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Cluster is a copy of one cluster. Nothing in it changes: a correction makes a
// new one.
type Cluster struct {
	nodes   []Row // by name, each with its guests by number
	pools   []Row
	stores  []Row // each storage once for every node, as Proxmox lists them
	ceph    *part[string]
	configs *part[[]Row] // the settings of the storages
}

// Want says which parts of a cluster a caller needs. Not everyone does, and
// each costs a call.
type Want struct {
	Ceph, Storages bool
	Retry          bool // ask for the nodes again, once another node answers
}

// part is read when someone first needs it.
type part[T any] struct {
	once  sync.Once
	value atomic.Pointer[T]
}

func known[T any](v T) *part[T] {
	p := &part[T]{}
	p.once.Do(func() { p.value.Store(&v) })
	return p
}

// need has the part read, once. A caller that does not wait finds it later.
func (p *part[T]) need(ctx context.Context, how mode, read func(context.Context) T) {
	if p.value.Load() != nil {
		return
	}
	do := func() {
		p.once.Do(func() {
			v := read(context.WithoutCancel(ctx))
			p.value.Store(&v)
		})
	}
	if how == atOnce {
		go do()
		return
	}
	do()
}

// now is the part, or nothing while it is not known.
func (p *part[T]) now() (v T) {
	if known := p.value.Load(); known != nil {
		return *known
	}
	return v
}

// Cluster returns the copy of a cluster, and whether it was there. ok is false
// when it is not and the caller does not wait.
func (i *Inventory) Cluster(ctx context.Context, s Source, how mode, want Want) (c *Cluster, cached, ok bool) {
	conn, err := fleet.Open(ctx, i.Kit, s.ID)
	if err != nil {
		i.Log.Error("cannot open a connection", "connection", s.ID, "error", err)
		return &Cluster{ceph: known(""), configs: known[[]Row](nil)}, false, true
	}
	copies := copyOf(i, i.clusters, conn, freshFor, usedFor)
	read := func(ctx context.Context) (*Cluster, error) { return i.readCluster(ctx, conn, want), nil }
	c, cached, ok = copies.get(ctx, how, read)
	if !ok {
		return nil, false, false
	}
	if cached && how != atOnce && i.isDirty(s.ID) {
		if rows, err := fleet.Rows(ctx, i.Kit, conn, "/cluster/resources?type=vm"); err == nil {
			i.reconcile(s.ID, rows)
			c, _, _ = copies.get(ctx, normal, read)
		} else {
			i.mu.Lock()
			i.dirty[s.ID] = true // look again next time
			i.mu.Unlock()
			i.Log.Warn("cannot list the guests of a cluster after a change", "connection", s.ID, "error", err)
		}
	}
	if c == nil {
		return nil, false, false
	}
	if want.Ceph {
		c.ceph.need(ctx, how, func(ctx context.Context) string { return i.readCeph(ctx, conn) })
	}
	if want.Storages {
		c.configs.need(ctx, how, func(ctx context.Context) []Row { return i.list(ctx, conn, "/storage") })
	}
	return c, cached, true
}

func (i *Inventory) isDirty(id string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	was := i.dirty[id]
	delete(i.dirty, id)
	return was
}

// list reads a list, which is empty when that fails.
func (i *Inventory) list(ctx context.Context, conn proxmox.Connection, path string) []Row {
	rows, err := fleet.Rows(ctx, i.Kit, conn, path)
	if err != nil {
		i.Log.Warn("a part of the inventory is missing", "connection", conn.ID, "path", path, "error", err)
	}
	return rows
}

func (i *Inventory) readCeph(ctx context.Context, conn proxmox.Connection) string {
	status, _ := proxmox.Get[any](ctx, i.Proxmox, conn, "/cluster/ceph/status") // most clusters have none
	row, _ := status.(Row)
	if health, ok := row["health"].(Row); ok {
		return fleet.Text(health["status"])
	}
	return fleet.Text(row["health"])
}

// readCluster reads a cluster. The nodes come first: when the usual one is
// down, this is the call that finds another. What cannot be read is missing.
func (i *Inventory) readCluster(ctx context.Context, conn proxmox.Connection, want Want) *Cluster {
	c := &Cluster{ceph: &part[string]{}, configs: &part[[]Row]{}}
	nodes, err := fleet.Rows(ctx, i.Kit, conn, "/nodes")
	if err != nil && want.Retry {
		nodes, err = fleet.Rows(ctx, i.Kit, conn, "/nodes")
	}
	var online map[string]bool
	if err == nil {
		online = map[string]bool{}
	} else {
		i.Log.Warn("cannot list the nodes of a cluster", "connection", conn.ID, "error", err)
	}

	var (
		work             sync.WaitGroup
		all, managed, ha []Row
	)
	work.Go(func() { all = i.list(ctx, conn, "/cluster/resources?type=vm") })
	work.Go(func() { managed, _ = fleet.Rows(ctx, i.Kit, conn, "/cluster/ha/resources") })
	work.Go(func() { ha = i.list(ctx, conn, "/cluster/resources?type=node") })
	work.Go(func() { c.stores = i.list(ctx, conn, "/cluster/resources?type=storage") })
	work.Go(func() { c.pools = readPools(i.list(ctx, conn, "/pools")) })
	if want.Ceph {
		work.Go(func() { c.ceph.need(ctx, normal, func(ctx context.Context) string { return i.readCeph(ctx, conn) }) })
	}
	if want.Storages {
		work.Go(func() {
			c.configs.need(ctx, normal, func(ctx context.Context) []Row { return i.list(ctx, conn, "/storage") })
		})
	}
	c.nodes = make([]Row, 0, len(nodes))
	for _, n := range nodes {
		name := fleet.Text(n["node"])
		if name == "" {
			continue
		}
		if n["status"] == "online" {
			online[name] = true
		}
		c.nodes = append(c.nodes, n)
	}
	fleet.Each(c.nodes, func(_ int, n Row) { i.addNodeFacts(ctx, conn, n) })
	work.Wait()
	i.joinDatacenters(ctx, conn.ID, c.nodes)

	for _, n := range ha {
		if at := c.node(fleet.Text(n["node"])); at != nil && n["hastate"] == "maintenance" {
			at["maintenance"] = "maintenance"
		}
	}
	states := map[string]Row{}
	for _, r := range managed {
		states[fleet.Text(r["sid"])] = r
	}
	placed := map[string][]Row{}
	list := make([]map[string]any, 0, len(all))
	for _, r := range all {
		if g := guest(r); g != nil {
			if state := states[sid(g)]; state != nil {
				give(g, "hastate", state, "state")
				give(g, "hagroup", state, "group")
			}
			list = append(list, g)
			placed[g["node"].(string)] = append(placed[g["node"].(string)], g)
		}
	}
	guests.AddDiskTotals(ctx, i.Kit, conn, list, online, true)
	c.place(placed)
	return i.withoutGone(conn.ID, c)
}

func (c *Cluster) node(name string) Row {
	if at := slices.IndexFunc(c.nodes, func(n Row) bool { return n["node"] == name }); at >= 0 {
		return c.nodes[at]
	}
	return nil
}

// place puts guests on their nodes. A node the cluster did not list is unknown.
func (c *Cluster) place(guests map[string][]Row) {
	for _, n := range c.nodes {
		n["guests"] = append([]Row{}, guests[n["node"].(string)]...)
	}
	for _, name := range slices.Sorted(maps.Keys(guests)) {
		if c.node(name) == nil {
			c.nodes = append(c.nodes, Row{"node": name, "status": "unknown", "guests": guests[name]})
		}
	}
	for _, n := range c.nodes {
		sortGuests(n["guests"].([]Row))
	}
	slices.SortStableFunc(c.nodes, func(a, b Row) int { return loose.Compare(fleet.Text(a["node"]), fleet.Text(b["node"])) })
}

// addNodeFacts adds what only the node itself tells: its addresses, and its use
// of memory without the caches of the kernel.
func (i *Inventory) addNodeFacts(ctx context.Context, conn proxmox.Connection, n Row) {
	at := "/nodes/" + proxmox.Escape(n["node"].(string))
	var (
		both   sync.WaitGroup
		cards  []proxmox.Interface
		status Row
	)
	both.Go(func() {
		if rows, err := fleet.Rows(ctx, i.Kit, conn, at+"/network"); err == nil {
			for _, r := range rows {
				cards = append(cards, r)
			}
		}
	})
	if n["status"] == "online" {
		both.Go(func() {
			v, _ := proxmox.Get[any](ctx, i.Proxmox, conn, at+"/status")
			status, _ = v.(Row)
		})
	}
	both.Wait()
	if ip, _ := proxmox.ManagementIP(cards); ip != "" {
		n["ip"] = ip
	}
	n["ips"] = proxmox.NodeAddresses(cards)
	use := func(of, used, total string) {
		row, _ := status[of].(Row)
		if most := fleet.Number(row["total"]); most > 0 {
			n[used], n[total] = fleet.Number(row["used"]), most
		}
	}
	use("memory", "mem", "maxmem")
	use("swap", "swapUsed", "swapTotal")
	use("rootfs", "rootfsUsed", "rootfsTotal")
	if load, ok := status["loadavg"].([]any); ok {
		var out []float64
		for _, v := range load[:min(3, len(load))] { // texts
			if x, ok := loose.Numeric(v); ok {
				out = append(out, x)
			}
		}
		if out != nil {
			n["loadavg"] = out
		}
	}
	if wait, ok := status["wait"].(float64); ok {
		n["iowait"] = wait
	}
	give(n, "cores", n, "maxcpu")
	if cpu, _ := status["cpuinfo"].(Row); cpu != nil {
		if cores, ok := cpu["cpus"].(float64); ok {
			n["cores"] = cores
		}
	}
	if v := fleet.Text(status["pveversion"]); v != "" {
		n["pveVersion"] = v
	}
	if kernel, _ := status["current-kernel"].(Row); fleet.Text(kernel["release"]) != "" {
		n["kernel"] = kernel["release"]
	}
}

// joinDatacenters adds nodes that joined the cluster to its virtual
// datacenters, or a tenant would lose sight of guests that move there. It never
// removes one: a cluster may answer in part.
func (i *Inventory) joinDatacenters(ctx context.Context, connection string, nodes []Row) {
	names := make([]string, len(nodes))
	for at, n := range nodes {
		names[at] = n["node"].(string)
	}
	added, err := i.DB.Exec(ctx, `INSERT INTO vdc_nodes (id, vdc_id, node_name) SELECT gen_random_uuid()::text, v.id, n FROM vdcs v, unnest($2::text[]) n
		WHERE v.connection_id = $1 AND NOT EXISTS (SELECT 1 FROM vdc_nodes WHERE vdc_id = v.id AND node_name = n) ON CONFLICT DO NOTHING`, connection, names)
	if err != nil {
		i.Log.Warn("cannot add nodes to the virtual datacenters", "connection", connection, "error", err)
	} else if added.RowsAffected() > 0 {
		i.Log.Info("nodes were added to the virtual datacenters", "connection", connection, "rows", added.RowsAffected())
	}
}

func readPools(rows []Row) []Row {
	out := []Row{}
	for _, r := range rows {
		if id := fleet.Text(r["poolid"]); id != "" {
			pool := Row{"poolid": id}
			if loose.Truthy(r["comment"]) {
				pool["comment"] = loose.Text(r["comment"])
			}
			out = append(out, pool)
		}
	}
	slices.SortStableFunc(out, func(a, b Row) int { return loose.Compare(fleet.Text(a["poolid"]), fleet.Text(b["poolid"])) })
	return out
}

func give(to Row, as string, from Row, key string) {
	if v, ok := from[key]; ok {
		to[as] = v
	}
}

func vmid(r Row) string { return loose.Text(r["vmid"]) }

// sid is the name high availability has for a guest.
func sid(g Row) string {
	if g["type"] == "lxc" {
		return "ct:" + vmid(g)
	}
	return "vm:" + vmid(g)
}

// guest is a line of /cluster/resources as the tree shows it, or nil when it
// names no node.
func guest(r Row) Row {
	if fleet.Text(r["node"]) == "" {
		return nil
	}
	kind := fleet.Text(r["type"])
	g := Row{"vmid": r["vmid"], "type": "qemu", "status": "unknown", "template": r["template"] == 1.0 || r["template"] == true, "name": kind + "/" + vmid(r)}
	for _, key := range []string{"node", "cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime", "pool", "tags", "lock", "netin", "netout", "diskread", "diskwrite", "memhost"} {
		give(g, key, r, key)
	}
	give(g, "cores", r, "maxcpu")
	for _, key := range []string{"name", "type", "status"} {
		if loose.Truthy(r[key]) {
			g[key] = r[key]
		}
	}
	return g
}

// row is the cluster with its connection, as a copy anyone may change.
func (c *Cluster) row(s Source) Row {
	nodes, online := make([]Row, len(c.nodes)), 0
	for at, n := range c.nodes {
		nodes[at] = maps.Clone(n)
		guests := make([]Row, len(n["guests"].([]Row)))
		for j, g := range n["guests"].([]Row) {
			guests[j] = maps.Clone(g)
		}
		nodes[at]["guests"] = guests
		if n["status"] == "online" {
			online++
		}
	}
	status := "degraded"
	switch online {
	case 0:
		status = "offline"
	case len(nodes):
		status = "online"
	}
	return Row{
		"id": s.ID, "name": s.Name, "type": s.Type, "isCluster": len(nodes) > 1, "status": status, "sshEnabled": s.SSH, "latitude": s.Latitude, "longitude": s.Longitude,
		"locationLabel": s.Location, "pools": append([]Row{}, c.pools...), "nodes": nodes,
	}
}

// Rows returns the nodes, with their guests under "guests". They must not be
// changed.
func (c *Cluster) Rows() []Row { return c.nodes }

const goneFor = freshFor

func guestKey(kind, vmid string) string { return kind + "/" + vmid }

// forgetGuest takes a guest that is being deleted out of the copy. Proxmox
// lists it until the task ends, so it stays out for a while.
func (i *Inventory) forgetGuest(connection, kind, vmid string) {
	key := guestKey(kind, vmid)
	i.mu.Lock()
	i.gone[connection+":"+key] = time.Now().Add(goneFor)
	copies := i.clusters[connection]
	i.mu.Unlock()
	if copies != nil {
		copies.patch(func(c *Cluster) *Cluster { return i.withoutGone(connection, c) })
	}
}

// goneFrom returns the guests of a cluster that are being deleted.
func (i *Inventory) goneFrom(connection string) map[string]bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := map[string]bool{}
	for key, until := range i.gone {
		if time.Now().After(until) {
			delete(i.gone, key)
		} else if rest, ok := strings.CutPrefix(key, connection+":"); ok {
			out[rest] = true
		}
	}
	return out
}

func (i *Inventory) withoutGone(connection string, c *Cluster) *Cluster {
	gone := i.goneFrom(connection)
	if len(gone) == 0 {
		return c
	}
	return c.with(func(g Row) Row {
		if gone[guestKey(fleet.Text(g["type"]), vmid(g))] {
			return nil
		}
		return g
	}, nil)
}

// with returns the cluster with each guest changed, or left out when change
// returns nil, and with more guests.
func (c *Cluster) with(change func(Row) Row, more []Row) *Cluster {
	placed := map[string][]Row{}
	put := func(g Row) { placed[g["node"].(string)] = append(placed[g["node"].(string)], g) }
	out := *c
	out.nodes = make([]Row, len(c.nodes))
	for at, n := range c.nodes {
		out.nodes[at] = maps.Clone(n)
		for _, g := range n["guests"].([]Row) {
			if g = change(g); g != nil {
				put(g)
			}
		}
	}
	for _, g := range more {
		put(g)
	}
	out.place(placed)
	return &out
}

// moving are the facts of a guest a look at the list corrects. How much it uses
// changes all the time, and waits for the next full read.
var moving = []string{"node", "status", "name", "pool", "tags", "lock", "template"}

// reconcile corrects the guests of a copy with the list Proxmox just gave: some
// are new, some are gone, and some moved.
func (i *Inventory) reconcile(connection string, rows []Row) {
	gone := i.goneFrom(connection)
	now, listed := map[string]Row{}, map[string]bool{}
	var order []string
	for _, r := range rows {
		if r["type"] != "qemu" && r["type"] != "lxc" {
			continue
		}
		if g := guest(r); g != nil {
			key := guestKey(fleet.Text(g["type"]), vmid(g))
			if listed[key] = true; !gone[key] {
				now[key], order = g, append(order, key)
			}
		}
	}
	i.mu.Lock()
	for key := range gone {
		if !listed[key] {
			delete(i.gone, connection+":"+key) // its number may be used again
		}
	}
	copies := i.clusters[connection]
	i.mu.Unlock()
	if copies == nil {
		return
	}
	copies.patch(func(c *Cluster) *Cluster {
		if len(c.nodes) == 0 {
			return c // it could not be read
		}
		seen := map[string]bool{}
		change := func(g Row) Row {
			key := guestKey(fleet.Text(g["type"]), vmid(g))
			fresh := now[key]
			if fresh == nil || seen[key] {
				return nil
			}
			seen[key] = true
			g = maps.Clone(g)
			for _, name := range moving {
				delete(g, name)
				give(g, name, fresh, name)
			}
			return g
		}
		// The new ones are known only once every old one was looked at.
		for _, n := range c.nodes {
			for _, g := range n["guests"].([]Row) {
				if key := guestKey(fleet.Text(g["type"]), vmid(g)); now[key] != nil {
					seen[key] = true
				}
			}
		}
		var more []Row
		for _, key := range order {
			if !seen[key] {
				more = append(more, now[key])
			}
		}
		clear(seen)
		return c.with(change, more)
	})
}
