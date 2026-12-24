package dashboard

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Row is an object as Proxmox gives it.
type Row = tenant.Row

const (
	patience     = 15 * time.Second // for a cluster or backup server
	nodePatience = 10 * time.Second // for one node or datastore
	day          = 24 * 60 * 60
)

func round1(n float64) float64 { return loose.Round(n+math.Nextafter(1, 2)-1, 1) }

func percent(used, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return round1(used / total * 100)
}

// viewer decides what the caller may see. Nobody is refused here: someone
// without a permission gets empty figures.
type viewer struct {
	*api.Call
	infra  tenant.Infra
	scope  tenant.RoleScope
	grants authz.Grants
	mask   *tenant.Scope
	masked bool // an IaaS tenant
}

type source struct {
	ID, Name, Type string
	Ceph           bool
	Tenant         string
}

func newViewer(c *api.Call) (v viewer, err error) {
	v.Call = c
	if v.grants, err = c.Grants(); err != nil {
		return v, err
	}
	v.scope = tenant.ScopeOf(v.grants, "vm.view", "node.view")
	v.infra, err = c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	v.mask, v.masked = v.infra.Mask()
	return v, err
}

// connections lists the clusters and backup servers with anything to show. A
// cluster with no more than a tag or pool grant has to be asked, to know.
func (v viewer) connections() (clusters, servers []source, err error) {
	rows, err := v.DB.Query(v.Context(), `SELECT id, name, type, "hasCeph", tenant_id FROM "Connection" WHERE type IN ('pve', 'pbs') ORDER BY "createdAt" DESC, id`)
	if err != nil {
		return nil, nil, fmt.Errorf("list the connections: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[source])
	if err != nil {
		return nil, nil, fmt.Errorf("list the connections: %w", err)
	}
	reached, every := v.infra.Connections()
	for _, s := range all {
		switch {
		case s.Type == "pve":
			if (every || reached.Has(s.ID)) && v.scope.MayShowGuests(s.ID) {
				clusters = append(clusters, s)
			}
		case v.masked && len(v.mask.Backups[s.ID]) == 0, v.infra.Kind == tenant.MSP && s.Tenant != v.Caller.Tenant:
		case v.scope.ShowsConnection(s.ID):
			servers = append(servers, s)
		}
	}
	return clusters, servers, nil
}

// cluster is what one connection to Proxmox VE answered.
type cluster struct {
	source
	title     string // the name of the cluster itself
	nodes     []node
	guests    []Row
	quorum    Row
	ceph      Row
	osds      []osd
	used, max float64 // of all storages, each shared one once
	complete  bool
}

type node struct {
	name                                              string
	status                                            any
	cores, cpu, memUsed, memMax, disk, diskMax, since float64
}

func ask(ctx context.Context, k *api.Kit, conn proxmox.Connection, path string, patience time.Duration) (any, error) {
	data, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Path: path, Timeout: patience})
	if err != nil {
		k.Log.Warn("a part of the dashboard is missing", "connection", conn.ID, "path", path, "error", err)
		return nil, err
	}
	var v any
	return v, json.Unmarshal(data, &v)
}

// readCluster asks a cluster for everything the page shows of it. What cannot
// be read is missing, and the cluster is then not complete.
func (v viewer) readCluster(s source) *cluster {
	ctx := v.Context()
	conn, err := fleet.Open(ctx, v.Kit, s.ID)
	if err != nil {
		v.Log.Error("cannot open a connection", "connection", s.ID, "error", err)
		return nil
	}
	c := &cluster{source: s}
	var (
		all                               sync.WaitGroup
		nodes, resources, status, configs []Row
		failed                            [3]error
	)
	list := func(to *[]Row, failed *error, path string) {
		all.Go(func() {
			answer, err := ask(ctx, v.Kit, conn, path, patience)
			*to = rows(answer)
			if failed != nil {
				*failed = err
			}
		})
	}
	list(&nodes, &failed[0], "/nodes")
	list(&resources, &failed[1], "/cluster/resources")
	list(&status, &failed[2], "/cluster/status")
	list(&configs, nil, "/storage")
	if s.Ceph && !v.masked {
		all.Go(func() {
			answer, _ := ask(ctx, v.Kit, conn, "/cluster/ceph/status", patience)
			c.ceph, _ = answer.(Row)
		})
	}
	all.Wait()
	c.complete = failed == [3]error{}

	c.title = cmp.Or(s.Name, s.ID)
	for _, r := range status {
		if name := fleet.Text(r["name"]); r["type"] == "cluster" && name != "" {
			c.title = name
			break
		}
	}
	if at := slices.IndexFunc(status, func(r Row) bool { _, has := r["quorate"]; return has || r["type"] == "quorum" }); at >= 0 {
		c.quorum = status[at]
	}
	c.addStorages(resources, configs)
	for _, kind := range []string{"qemu", "lxc"} {
		for _, r := range resources {
			if r["type"] == kind {
				c.guests = append(c.guests, r)
			}
		}
	}
	var online map[string]bool
	if failed[0] == nil {
		online = map[string]bool{}
		for _, n := range nodes {
			if n["status"] == "online" {
				online[fleet.Text(n["node"])] = true
			}
		}
	}
	guests.AddDiskTotals(ctx, v.Kit, conn, c.guests, online, false)

	all.Go(func() {
		if at := monitorNode(c.ceph, nodes); at != "" {
			answer, _ := ask(ctx, v.Kit, conn, "/nodes/"+proxmox.Escape(at)+"/ceph/osd", patience)
			c.osds = osds(answer)
		}
	})
	c.nodes = make([]node, len(nodes))
	fleet.Each(nodes, func(i int, n Row) { c.nodes[i] = readNode(ctx, v.Kit, conn, n) })
	all.Wait()
	return c
}

func rows(v any) []Row {
	var out []Row
	list, _ := v.([]any)
	for _, item := range list {
		if row, ok := item.(Row); ok {
			out = append(out, row)
		}
	}
	return out
}

func readNode(ctx context.Context, k *api.Kit, conn proxmox.Connection, n Row) node {
	out := node{name: fleet.Text(n["node"]), status: n["status"]}
	if out.name == "" || out.status != "online" {
		return out
	}
	answer, _ := ask(ctx, k, conn, "/nodes/"+proxmox.Escape(out.name)+"/status", nodePatience)
	status, _ := answer.(Row)
	part := func(name string) Row { row, _ := status[name].(Row); return row }
	sockets := fleet.Number(part("cpuinfo")["sockets"])
	if sockets == 0 {
		sockets = 1
	}
	out.cores, out.cpu = fleet.Number(part("cpuinfo")["cores"])*sockets, fleet.Number(status["cpu"])
	out.memUsed, out.memMax = fleet.Number(part("memory")["used"]), fleet.Number(part("memory")["total"])
	out.disk, out.diskMax = fleet.Number(part("rootfs")["used"]), fleet.Number(part("rootfs")["total"])
	out.since = fleet.Number(status["uptime"])
	return out
}

func (c *cluster) addStorages(resources, configs []Row) {
	config := map[string]Row{}
	for _, r := range configs {
		config[fleet.Text(r["storage"])] = r
	}
	seen := map[string]bool{}
	for _, r := range resources {
		if r["type"] != "storage" {
			continue
		}
		name := fleet.Text(r["storage"])
		if set := config[name]; loose.Truthy(set["shared"]) || fleet.IsShared(fleet.Text(set["type"]), nil) {
			if seen[name] {
				continue
			}
			seen[name] = true
		}
		c.used += fleet.Number(r["disk"])
		c.max += fleet.Number(r["maxdisk"])
	}
}

// server is what one backup server answered.
type server struct {
	source
	stores             int
	size, used         float64
	good, failed       int // backups of the last day
	verified, verifies int
	badVerifies        int
	errors             []Row
}

func (v viewer) askServer(conn proxmox.Connection, path string, patience time.Duration, slow bool) []Row {
	data, err := v.Proxmox.PBS(v.Context(), conn, proxmox.Request{Path: path, Timeout: patience, Slow: slow})
	if err != nil {
		v.Log.Warn("a part of the dashboard is missing", "connection", conn.ID, "path", path, "error", err)
	}
	var one Row
	if json.Unmarshal(data, &one) == nil && one != nil {
		return []Row{one}
	}
	return fleet.Objects(data)
}

// readServer asks a backup server. A tenant with a virtual datacenter gets the
// backups in its namespaces only. How full the server is and what its tasks do
// is about other tenants too.
func (v viewer) readServer(s source) *server {
	conn, err := v.Loader.PBSUnchecked(v.Context(), s.ID)
	if err != nil {
		v.Log.Error("cannot open a connection", "connection", s.ID, "error", err)
		return nil
	}
	b := &server{source: s}
	var (
		both          sync.WaitGroup
		stores, tasks []Row
	)
	both.Go(func() { stores = v.askServer(conn, "/admin/datastore", patience, false) })
	if !v.masked {
		both.Go(func() {
			tasks = v.askServer(conn, "/nodes/localhost/tasks?limit=200&typefilter=backup,verify,garbage_collection", patience, false)
		})
	}
	both.Wait()
	since := float64(time.Now().Unix() - day)
	var mu sync.Mutex
	fleet.Each(stores, func(_ int, r Row) {
		name := cmp.Or(fleet.Text(r["store"]), fleet.Text(r["name"]))
		if name == "" {
			return
		}
		at := "/admin/datastore/" + proxmox.Escape(name)
		var snapshots, status []Row
		if v.masked {
			mine := false
			for _, n := range v.mask.Backups[s.ID] {
				if n.Datastore == name {
					mine = true
					snapshots = append(snapshots, v.askServer(conn, at+"/snapshots?ns="+url.QueryEscape(n.Namespace)+"&max-depth=0", 0, true)...)
				}
			}
			if !mine {
				return
			}
		} else {
			status = v.askServer(conn, at+"/status", nodePatience, false)
			snapshots = v.askServer(conn, at+"/snapshots", nodePatience, false)
		}
		mu.Lock()
		defer mu.Unlock()
		b.stores++
		for _, r := range status {
			b.size += fleet.Number(r["total"])
			b.used += fleet.Number(r["used"])
		}
		for _, r := range snapshots {
			if fleet.Number(r["backup-time"]) > since {
				b.good++ // one that failed leaves no snapshot
			}
		}
	})
	b.addTasks(tasks, since)
	return b
}

func (b *server) addTasks(tasks []Row, since float64) {
	for _, t := range tasks {
		if fleet.Number(t["starttime"]) <= since {
			continue
		}
		status, kind := fleet.Text(t["status"]), t["worker_type"]
		bad := status != "" && status != "OK"
		switch {
		case kind == "backup" && bad:
			b.failed++
		case kind == "verify":
			b.verifies++
			if bad {
				b.badVerifies++
			} else if status == "OK" {
				b.verified++
			}
		}
		if bad && len(b.errors) < 5 {
			e := Row{"server": b.Name}
			for to, from := range map[string]string{"type": "worker_type", "id": "worker_id", "status": "status", "time": "starttime"} {
				give(e, to, t, from)
			}
			b.errors = append(b.errors, e)
		}
	}
}

func give(to Row, as string, from Row, key string) {
	if v, ok := from[key]; ok {
		to[as] = v
	}
}

// board is what the page shows. seen has the nodes whose alerts are shown.
type board struct {
	viewer
	clusters []*cluster
	servers  []*server

	nodes, guests, infos, ceph []Row
	standing                   int     // clusters of more than one node
	used, max                  float64 // of all storages
	alerts                     []alert
	seen                       map[[2]string]bool
}

func show(c *api.Call) error {
	v, err := newViewer(c)
	if err != nil {
		return err
	}
	limits, err := readLimits(c)
	if err != nil {
		return err
	}
	clusters, servers, err := v.connections()
	if err != nil {
		return err
	}
	b := &board{viewer: v, clusters: make([]*cluster, len(clusters)), servers: make([]*server, len(servers)), seen: map[[2]string]bool{}, nodes: []Row{}, infos: []Row{}, ceph: []Row{}}
	var both sync.WaitGroup
	both.Go(func() { fleet.Each(clusters, func(i int, s source) { b.clusters[i] = v.readCluster(s) }) })
	both.Go(func() { fleet.Each(servers, func(i int, s source) { b.servers[i] = v.readServer(s) }) })
	both.Wait()
	if err := c.Context().Err(); err != nil {
		return err // or the alerts of what was not read would count as solved
	}

	granted := 0
	for i, s := range clusters {
		if v.scope.HasInfraGrant(s.ID) {
			granted++
		}
		if b.clusters[i] != nil {
			b.addCluster(b.clusters[i], limits)
		}
	}
	b.addClusterAlerts()
	details, pbs := b.addServers(limits)
	slices.SortStableFunc(b.alerts, func(x, y alert) int { return cmp.Compare(x.rank(), y.rank()) })
	// The stored alerts are those of the whole tenant. Someone who sees a part
	// would make the others look solved.
	if v.scope.All() {
		var unread []source
		for i, s := range clusters {
			if b.clusters[i] == nil || !b.clusters[i].complete {
				unread = append(unread, s)
			}
		}
		for i, s := range servers {
			if b.servers[i] == nil {
				unread = append(unread, s)
			}
		}
		if err := store(c, b.alerts, unread); err != nil {
			c.Log.Error("cannot store the alerts", "error", err)
		}
	}
	muted, err := readMuted(c)
	if err != nil {
		return err
	}
	alerts, counts := []alert{}, map[string]int{"crit": 0, "warn": 0, "info": 0}
	for _, a := range b.alerts {
		visible := len(b.nodes) > 0
		if a.EntityType == "node" {
			visible = b.seen[[2]string{a.Connection, a.EntityID}]
		}
		if visible && !muted[a.fingerprint()] {
			alerts = append(alerts, a)
			counts[a.Severity]++
		}
	}
	pbs["servers"], pbs["serverDetails"] = len(servers), details

	vms, containers := []Row{}, []Row{}
	for _, g := range b.guests {
		if g["type"] == "lxc" {
			containers = append(containers, g)
		} else {
			vms = append(vms, g)
		}
	}
	online := 0
	for _, n := range b.nodes {
		if n["status"] == "online" {
			online++
		}
	}
	vmsBy, containersBy := count(vms, true), count(containers, false)
	resources, cpu, memory := b.resources()
	var ceph any
	if len(b.ceph) > 0 {
		first := Row{}
		for k, v := range b.ceph[0] {
			if k != "connId" && k != "name" {
				first[k] = v
			}
		}
		ceph = first
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{
		"summary": map[string]any{
			"clusters": b.standing, "standalones": granted - b.standing, "nodes": len(b.nodes), "nodesOnline": online, "nodesOffline": len(b.nodes) - online,
			"vmsRunning": vmsBy["running"], "vmsTotal": vmsBy["total"], "lxcRunning": containersBy["running"], "lxcTotal": containersBy["total"], "cpuPct": cpu, "ramPct": memory,
		},
		"clusters": b.infos, "nodes": b.nodes, "guests": map[string]any{"vms": vmsBy, "lxc": containersBy},
		"vmList": list(vms, "qemu"), "lxcList": list(containers, "lxc"), "resources": resources, "ceph": ceph, "cephClusters": b.ceph, "pbs": pbs,
		"alerts": alerts[:min(20, len(alerts))], "alertsSummary": counts,
		"topCpu": top(vms, func(g Row) float64 { return round1(fleet.Number(g["cpu"]) * 100) }),
		"topRam": top(vms, func(g Row) float64 { return percent(fleet.Number(g["mem"]), fleet.Number(g["maxmem"])) }), "lastUpdated": web.Time{Time: time.Now().UTC()},
	}})
}

// addCluster adds what the caller may see of a cluster. A grant on a guest, tag
// or pool shows guests and nothing else, and a tenant with a virtual datacenter
// sees neither hosts nor their size, as in a cloud.
func (b *board) addCluster(c *cluster, limits limits) {
	mine := &tenant.Cluster{}
	if b.masked {
		mine = b.mask.On(c.ID)
	}
	for _, g := range c.guests {
		if b.masked && !mine.Pools.Has(fleet.Text(g["pool"])) || !tenant.CanGuest(b.grants, "vm.view", c.ID, fleet.Text(g["node"]), g) {
			continue
		}
		g["connId"], g["connection"] = c.ID, c.Name
		b.guests = append(b.guests, g)
	}
	if !b.scope.HasInfraGrant(c.ID) {
		return
	}
	if len(c.nodes) > 1 {
		b.standing++
	}
	if !b.masked {
		b.used += c.used
		b.max += c.max
	}
	shown, online := 0, 0
	for _, n := range c.nodes {
		if b.masked && !mine.Nodes.Has(n.name) {
			continue
		}
		shown++
		if n.status == "online" {
			online++
		}
		if b.masked {
			continue
		}
		memory := percent(n.memUsed, n.memMax)
		b.alerts = append(b.alerts, nodeAlerts(c, n, round1(n.cpu*100), memory, limits)...)
		if b.grants.Can("node.view", authz.Node(c.ID, n.name)) {
			b.seen[[2]string{c.ID, n.name}] = true
			b.nodes = append(b.nodes, Row{
				"connId": c.ID, "node": n.name, "name": n.name, "connection": c.Name, "connectionId": c.ID, "status": n.status, "cpuPct": round1(n.cpu * 100), "memPct": memory, "uptime": n.since,
				"_cpuCores": n.cores, "_cpuUsage": n.cpu, "_memUsed": n.memUsed, "_memMax": n.memMax, "_storageUsed": n.disk, "_storageMax": n.diskMax,
			})
		}
	}
	info := Row{"id": c.ID, "name": c.title, "isCluster": len(c.nodes) > 1, "nodes": shown, "onlineNodes": online, "quorum": nil, "cephHealth": nil}
	if c.quorum != nil {
		quorum := Row{}
		for _, key := range []string{"quorate", "votes", "expected_votes"} {
			give(quorum, key, c.quorum, key)
		}
		info["quorum"] = quorum
	}
	b.infos = append(b.infos, info)
	if c.ceph != nil {
		health, _ := c.ceph["health"].(Row)
		if loose.Truthy(health["status"]) {
			info["cephHealth"] = health["status"]
		}
		if row := cephRow(c, health); len(c.nodes) > 1 && row["osdsTotal"] != 0.0 && row["health"] != "UNKNOWN" {
			b.ceph = append(b.ceph, row)
		}
	}
}

func (b *board) addServers(limits limits) (details []Row, sums Row) {
	details = []Row{}
	errors := []Row{}
	var stores, good, failed, verified, bad int
	var size, used float64
	for _, s := range b.servers {
		if s == nil {
			continue
		}
		full := percent(s.used, s.size)
		details = append(details, Row{
			"id": s.ID, "name": s.Name, "datastores": s.stores, "totalSize": s.size, "totalUsed": s.used, "usagePct": full,
			"backups24h": s.good + s.failed, "backupsOk": s.good, "backupsError": s.failed, "verifyTotal": s.verifies, "verifyOk": s.verified, "verifyError": s.badVerifies,
		})
		b.alerts = append(b.alerts, serverAlerts(s, full, limits)...)
		errors = append(errors, s.errors...)
		stores, good, failed, verified, bad = stores+s.stores, good+s.good, failed+s.failed, verified+s.verified, bad+s.badVerifies
		size, used = size+s.size, used+s.used
	}
	return details, Row{
		"datastores": stores, "totalSize": size, "totalUsed": used, "totalSizeFormatted": loose.Bytes(size), "totalUsedFormatted": loose.Bytes(used), "usagePct": percent(used, size),
		"backups24h": Row{"total": good + failed, "ok": good, "error": failed}, "verify24h": Row{"total": verified + bad, "ok": verified, "error": bad}, "recentErrors": errors[:min(10, len(errors))],
	}
}

// resources sums up the nodes the caller sees. Someone who sees guests only
// gets the sum of those, without a comparison with the size of the cluster.
func (b *board) resources() (row Row, cpu, memory float64) {
	var cores, cpuUsed, memUsed, memMax, diskUsed, diskMax float64
	for _, n := range b.nodes {
		cores += n["_cpuCores"].(float64)
		cpuUsed += n["_cpuUsage"].(float64) * n["_cpuCores"].(float64)
		memUsed += n["_memUsed"].(float64)
		memMax += n["_memMax"].(float64)
	}
	diskUsed, diskMax = b.used, b.max
	var given struct{ cpu, memory, disk float64 }
	workloads := slices.DeleteFunc(slices.Clone(b.guests), func(g Row) bool { return g["template"] == 1.0 })
	byGuests := len(b.nodes) == 0 && len(workloads) > 0
	if byGuests {
		diskUsed, diskMax = 0, 0
	}
	for _, g := range workloads {
		most := fleet.Number(g["maxcpu"])
		given.cpu += most
		given.memory += fleet.Number(g["maxmem"])
		given.disk += max(fleet.Number(g["diskTotal"]), fleet.Number(g["maxdisk"]))
		if byGuests {
			if g["status"] == "running" {
				cpuUsed += fleet.Number(g["cpu"]) * most
			}
			cores, memUsed, memMax = cores+most, memUsed+fleet.Number(g["mem"]), memMax+fleet.Number(g["maxmem"])
			diskUsed, diskMax = diskUsed+fleet.Number(g["disk"]), diskMax+fleet.Number(g["maxdisk"])
		}
	}
	cpu, memory = percent(cpuUsed, cores), percent(memUsed, memMax)
	row = Row{
		"cpuCores": cores, "cpuPct": cpu, "memUsed": memUsed, "memMax": memMax, "memUsedFormatted": loose.Bytes(memUsed), "memMaxFormatted": loose.Bytes(memMax), "ramPct": memory,
		"storageUsed": diskUsed, "storageMax": diskMax, "storageUsedFormatted": loose.Bytes(diskUsed), "storageMaxFormatted": loose.Bytes(diskMax), "storagePct": percent(diskUsed, diskMax),
		"provCpu": given.cpu, "provMem": given.memory, "provMemFormatted": loose.Bytes(given.memory), "provDisk": given.disk, "provDiskFormatted": loose.Bytes(given.disk),
		"provCpuPct": 0, "provMemPct": 0, "provStoragePct": 0, "scope": "vm",
	}
	if !byGuests {
		row["scope"], row["provCpuPct"], row["provMemPct"], row["provStoragePct"] = "cluster", percent(given.cpu, cores), percent(given.memory, memMax), percent(given.disk, diskMax)
	}
	return row, cpu, memory
}

// count counts guests by status. Only templates of virtual machines are apart.
func count(all []Row, templates bool) map[string]int {
	out := map[string]int{"total": 0, "running": 0, "stopped": 0}
	if templates {
		out["templates"] = 0
	}
	for _, g := range all {
		if templates && g["template"] == 1.0 {
			out["templates"]++
			continue
		}
		out["total"]++
		if g["status"] == "running" || g["status"] == "stopped" {
			out[g["status"].(string)]++
		}
	}
	return out
}

func list(all []Row, kind string) []Row {
	out := make([]Row, len(all))
	for i, g := range all {
		out[i] = Row{"id": strings.Join([]string{g["connId"].(string), fleet.Text(g["node"]), loose.Text(g["vmid"])}, "-"), "connId": g["connId"], "connName": g["connection"], "type": kind, "template": g["template"] == 1.0}
		for _, key := range []string{"node", "vmid", "name", "status", "cpu", "mem", "maxmem"} {
			give(out[i], key, g, key)
		}
	}
	return out
}

// top lists the ten running guests with the highest value.
func top(all []Row, value func(Row) float64) []Row {
	out := []Row{}
	for _, g := range all {
		if g["status"] != "running" {
			continue
		}
		name := cmp.Or(fleet.Text(g["name"]), "VM "+loose.Text(g["vmid"]))
		out = append(out, Row{"name": name, "vmid": g["vmid"], "node": g["node"], "connId": g["connId"], "type": g["type"], "value": value(g)})
	}
	slices.SortStableFunc(out, func(a, b Row) int { return cmp.Compare(b["value"].(float64), a["value"].(float64)) })
	return out[:min(10, len(out))]
}
