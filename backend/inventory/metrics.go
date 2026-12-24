package inventory

import (
	"cmp"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// public is what a monitoring system reads: everything the caller may see. It
// never waits for a cluster or server, so one that was never read is missing
// the first time.
type public struct {
	*viewer
	all      []Source
	clusters []Row
	copies   []*Cluster // of clusters, in the same order
	servers  []ServerView
	cached   bool
}

func (i *Inventory) public(c *api.Call) (*public, error) {
	permission := "node.view"
	if c.Caller.Kind == principal.Token {
		permission = "" // each family has its own scope, and health needs none
	}
	v, err := newViewer(c, permission, false)
	if err != nil {
		return nil, err
	}
	from, err := v.connections(i, false)
	if err != nil {
		return nil, err
	}
	p := &public{viewer: v, all: from.all, cached: true}
	for _, s := range from.clusters {
		cluster, cached, ok := i.Cluster(c.Context(), s, atOnce, Want{Ceph: !v.masked()})
		p.cached = p.cached && cached
		if !ok {
			continue
		}
		if row, visible := v.row(s, cluster, cluster.ceph.now()); visible {
			p.clusters, p.copies = append(p.clusters, row), append(p.copies, cluster)
		}
	}
	for _, s := range from.servers {
		server, cached, ok := i.Server(c.Context(), s, atOnce, true)
		p.cached = p.cached && cached
		if ok {
			p.servers = append(p.servers, server.view(s, server.version.now()))
		}
	}
	return p, nil
}

// health tells which clusters answer.
func (i *Inventory) health(c *api.Call) error {
	p, err := i.public(c)
	if err != nil {
		return err
	}
	type connection struct {
		ID        any  `json:"connId"`
		Name      any  `json:"name"`
		Reachable bool `json:"reachable"`
		Online    int  `json:"nodesOnline"`
		Total     int  `json:"nodesTotal"`
	}
	status, connections := "ok", []connection{}
	for _, row := range p.clusters {
		var s Stats
		s.cluster(row)
		connections = append(connections, connection{row["id"], row["name"], s.Online > 0, s.Online, s.Nodes})
		if s.Online == 0 {
			status = "degraded"
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"status": status, "tenantId": c.Caller.Tenant, "cached": p.cached, "connections": connections}})
}

// label is a name and its value. An empty one is left out.
type label struct{ name, value string }

type sample struct {
	labels []label
	value  float64
}

// exposition writes metrics in the text format of Prometheus.
type exposition struct {
	w    io.Writer
	hide func(scope string) bool
}

var (
	helpText   = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelValue = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
)

func (e exposition) family(scope, name, help string, samples []sample) {
	if len(samples) == 0 || e.hide(scope) {
		return
	}
	kind := "gauge"
	if strings.HasSuffix(name, "_bytes_total") {
		kind = "counter" // it starts again with the guest
	}
	_, _ = fmt.Fprintf(e.w, "# HELP proxcenter_%s %s\n# TYPE proxcenter_%s %s\n", name, helpText.Replace(help), name, kind)
	for _, s := range samples {
		// One bad figure makes Prometheus refuse the whole answer.
		if math.IsNaN(s.value) || math.IsInf(s.value, 0) {
			continue
		}
		var labels []string
		for _, l := range s.labels {
			if l.value != "" {
				labels = append(labels, l.name+`="`+labelValue.Replace(l.value)+`"`)
			}
		}
		text := ""
		if len(labels) > 0 {
			text = "{" + strings.Join(labels, ",") + "}"
		}
		_, _ = fmt.Fprintf(e.w, "proxcenter_%s%s %s\n", name, text, strconv.FormatFloat(s.value, 'f', -1, 64))
	}
}

// thing is a node, guest, storage or server with the labels of its metrics.
type thing struct {
	labels []label
	row    Row
}

// metric is a figure every thing of a kind has. value returns false for a
// thing without it.
type metric struct {
	name, help string
	value      func(Row) (float64, bool)
}

func (e exposition) each(scope string, things []thing, metrics []metric) {
	for _, m := range metrics {
		var samples []sample
		for _, t := range things {
			if v, ok := m.value(t.row); ok {
				samples = append(samples, sample{t.labels, v})
			}
		}
		e.family(scope, m.name, m.help, samples)
	}
}

func number(key string) func(Row) (float64, bool) {
	return func(r Row) (float64, bool) { return fleet.Number(r[key]), true }
}

func round(key string) func(Row) (float64, bool) {
	return func(r Row) (float64, bool) { return loose.Round(fleet.Number(r[key]), 4), true }
}

// ratio is 0 for a node that is down, which has no total.
func ratio(used, total float64) float64 {
	if total <= 0 {
		return 0
	}
	return loose.Round(used/total, 4)
}

func share(used, total string) func(Row) (float64, bool) {
	return func(r Row) (float64, bool) { return ratio(fleet.Number(r[used]), fleet.Number(r[total])), true }
}

func is(key, value string) func(Row) (float64, bool) {
	return func(r Row) (float64, bool) { return flag(r[key] == value), true }
}

func load(at int) func(Row) (float64, bool) {
	return func(r Row) (float64, bool) {
		if all, _ := r["loadavg"].([]float64); at < len(all) {
			return all[at], true
		}
		return 0, true
	}
}

func flag(yes bool) float64 {
	if yes {
		return 1
	}
	return 0
}

var nodeMetrics = []metric{
	{"node_online", "Node online state (1 online, 0 otherwise)", is("status", "online")},
	{"node_cpu_usage_ratio", "Node CPU usage ratio (0 to 1)", round("cpu")},
	{"node_mem_usage_ratio", "Node memory usage ratio (0 to 1)", share("mem", "maxmem")},
	{"node_mem_bytes", "Node memory in use, in bytes", number("mem")},
	{"node_mem_total_bytes", "Node memory capacity, in bytes", number("maxmem")},
	{"node_rootfs_usage_ratio", "Node root filesystem usage ratio (0 to 1). This is the host root filesystem, NOT cluster storage capacity", share("disk", "maxdisk")},
	{"node_uptime_seconds", "Node uptime in seconds", number("uptime")},
	{"node_maintenance", "Node in maintenance mode (1 in maintenance, 0 otherwise)", is("maintenance", "maintenance")},
	{"node_load1", "Node load average over one minute", load(0)},
	{"node_load5", "Node load average over five minutes", load(1)},
	{"node_load15", "Node load average over fifteen minutes", load(2)},
	{"node_iowait_ratio", "Share of node CPU time spent waiting on I/O (0 to 1)", round("iowait")},
	{"node_swap_bytes", "Node swap in use, in bytes", number("swapUsed")},
	{"node_swap_total_bytes", "Node swap capacity, in bytes; 0 when the node has no swap", number("swapTotal")},
	{"node_rootfs_bytes", "Node root filesystem in use, in bytes", number("rootfsUsed")},
	{"node_rootfs_total_bytes", "Node root filesystem capacity, in bytes", number("rootfsTotal")},
	{"node_cpu_cores", "CPU cores the node reports", number("cores")},
}

// Whether the guest agent is enabled is not known here, so that metric of Node
// never appears.
var guestMetrics = []metric{
	{"vm_status", "Guest running state (1 running, 0 otherwise)", is("status", "running")},
	{"vm_cpu_usage_ratio", "Guest CPU usage ratio (0 to 1)", round("cpu")},
	{"vm_mem_usage_ratio", "Guest memory usage ratio (0 to 1)", share("mem", "maxmem")},
	{"vm_mem_bytes", "Guest memory in use, in bytes", number("mem")},
	{"vm_mem_total_bytes", "Guest memory allocation, in bytes", number("maxmem")},
	{"vm_uptime_seconds", "Guest uptime in seconds", number("uptime")},
}

var guestCounters = []metric{
	{"vm_cpu_cores", "Virtual CPU cores allocated to the guest", number("cores")},
	{"vm_mem_host_bytes", "Guest memory as the PVE 9 host accounts it, distinct from the guest-side figure; 0 for a container, which reports none", number("memhost")},
	{"vm_network_receive_bytes_total", "Bytes received by the guest since it started", number("netin")},
	{"vm_network_transmit_bytes_total", "Bytes sent by the guest since it started", number("netout")},
	{"vm_disk_read_bytes_total", "Bytes read from the guest's disks since it started", number("diskread")},
	{"vm_disk_written_bytes_total", "Bytes written to the guest's disks since it started", number("diskwrite")},
}

// states gives one sample for each state, 1 for the present one, which is the
// last when it is none of them.
func states(labels []label, name, now string, all ...string) []sample {
	if !slices.Contains(all, now) {
		now = all[len(all)-1]
	}
	out := make([]sample, len(all))
	for i, s := range all {
		out[i] = sample{append(slices.Clip(labels), label{name, s}), flag(s == now)}
	}
	return out
}

func cephState(health string) string {
	for _, s := range []string{"ok", "warn", "err"} {
		if strings.Contains(strings.ToUpper(health), "HEALTH_"+strings.ToUpper(s)) {
			return s
		}
	}
	return "unknown"
}

// metrics is for Prometheus.
func (i *Inventory) metrics(c *api.Call) error {
	p, err := i.public(c)
	if err != nil {
		return err
	}
	var (
		body strings.Builder
		e    = exposition{&body, func(scope string) bool {
			return scope != "" && c.Caller.Kind == principal.Token && !slices.Contains(c.Caller.Scopes, scope)
		}}
		clusters, nodes, guests []thing
		ceph, info, ha          []sample
	)
	for _, row := range p.clusters {
		at := label{"connection", row["name"].(string)}
		clusters = append(clusters, thing{[]label{at}, row})
		if health := fleet.Text(row["cephHealth"]); health != "" {
			ceph = append(ceph, states([]label{at}, "health", cephState(health), "ok", "warn", "err", "unknown")...)
		}
		for _, n := range row["nodes"].([]Row) {
			on := []label{at, {"node", n["node"].(string)}}
			nodes = append(nodes, thing{on, n})
			version, kernel := fleet.Text(n["pveVersion"]), fleet.Text(n["kernel"])
			if parts := strings.Split(version, "/"); len(parts) > 1 {
				version = cmp.Or(parts[1], version)
			}
			if version != "" || kernel != "" {
				info = append(info, sample{append(slices.Clip(on), label{"pve_version", version}, label{"kernel", kernel}), 1})
			}
			for _, g := range n["guests"].([]Row) {
				if g["template"] == true {
					continue
				}
				labels := append(slices.Clip(on), label{"vmid", vmid(g)}, label{"name", fleet.Text(g["name"])}, label{"type", fleet.Text(g["type"])})
				guests = append(guests, thing{labels, g})
				if state := fleet.Text(g["hastate"]); state != "" {
					ha = append(ha, states(labels, "state", strings.ToLower(state), "started", "stopped", "disabled", "ignored", "error", "other")...)
				}
			}
		}
	}

	e.family("", "build_info", "ProxCenter build information", []sample{{[]label{{"version", c.Tokens.Version}}, 1}})
	up := make([]sample, len(clusters))
	for at, t := range clusters {
		up[at] = sample{append(slices.Clip(t.labels), label{"type", fleet.Text(t.row["type"])}), flag(t.row["status"] == "online")}
	}
	e.family("nodes:read", "cluster_up", "Cluster or standalone node reachability (1 online, 0 otherwise)", up)
	e.each("nodes:read", clusters, []metric{{"cluster_degraded", "Cluster in a degraded state (1 degraded, 0 otherwise)", is("status", "degraded")}})
	e.family("nodes:read", "cluster_ceph_health", "Ceph health as a state set; health is one of ok, warn, err, unknown. Clusters without Ceph emit nothing", ceph)
	e.each("nodes:read", nodes, nodeMetrics)
	e.family("nodes:read", "node_info", "Node build information: Proxmox VE version and running kernel", info)
	e.each("vms:read", guests, guestMetrics)
	e.family("vms:read", "vm_ha_state", "Guest HA state as a state set; guests not managed by HA emit nothing", ha)
	e.each("vms:read", guests, guestCounters)
	e.servers(p.servers)
	e.storages(p)
	if !e.hide("backups:read") {
		covered, err := p.coverage(i, p.all, p.clusters)
		if err != nil {
			return err
		}
		e.backups(p, covered)
	}

	c.W.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	c.W.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(c.W, body.String())
	return nil
}

func (e exposition) servers(all []ServerView) {
	const scope = "backups:read"
	var up, info, total, used, available, usage, snapshots, guests []sample
	for _, s := range all {
		at := label{"connection", s.Name}
		up = append(up, sample{[]label{at}, flag(s.Status == "online")})
		if s.Version != "" {
			info = append(info, sample{[]label{at, {"version", s.Version}}, 1})
		}
		for _, d := range s.Datastores {
			labels := []label{at, {"datastore", d.Name}}
			total, used, available = append(total, sample{labels, d.Total}), append(used, sample{labels, d.Used}), append(available, sample{labels, d.Available})
			usage, snapshots = append(usage, sample{labels, loose.Round(d.Percent/100, 4)}), append(snapshots, sample{labels, float64(d.Backups)})
			for _, kind := range []struct {
				name string
				n    int
			}{{"vm", d.VMs}, {"ct", d.CTs}, {"host", d.Hosts}} {
				guests = append(guests, sample{append(slices.Clip(labels), label{"kind", kind.name}), float64(kind.n)})
			}
		}
	}
	e.family(scope, "pbs_up", "PBS server reachability (1 online, 0 otherwise)", up)
	e.family(scope, "pbs_info", "PBS server build information", info)
	e.family(scope, "pbs_datastore_total_bytes", "Datastore capacity in bytes; 0 for a backend that does not report one, such as S3", total)
	e.family(scope, "pbs_datastore_used_bytes", "Datastore space in use, in bytes", used)
	e.family(scope, "pbs_datastore_available_bytes", "Datastore space available, in bytes", available)
	e.family(scope, "pbs_datastore_usage_ratio", "Datastore usage ratio (0 to 1), served pre-computed so a consumer never divides by a zero capacity", usage)
	e.family(scope, "pbs_datastore_snapshots", "Snapshots held in this datastore", snapshots)
	e.family(scope, "pbs_datastore_guests", "Distinct backup sources in this datastore, by kind (vm, ct, host)", guests)
}

// storageRows are the storages of a cluster the caller may see, with their
// settings as far as the list tells them.
func (p *public) storageRows(id string, c *Cluster) (rows, configs []Row) {
	scope, masked := p.infra.Mask()
	seen := map[string]Row{}
	for _, r := range c.stores {
		name := fleet.Text(r["storage"])
		if name == "" || masked && (!scope.On(id).Storages.Has(name) || !scope.On(id).Nodes.Has(fleet.Text(r["node"]))) {
			continue
		}
		rows = append(rows, r)
		config := seen[name]
		if config == nil {
			config = Row{"storage": name, "type": cmp.Or(fleet.Text(r["plugintype"]), "storage"), "disable": flag(r["status"] == "unknown" || r["status"] == "disabled")}
			seen[name], configs = config, append(configs, config)
		}
		if loose.Truthy(r["shared"]) {
			config["shared"] = true
		}
	}
	return fleet.OwnStorages(p.scope, id, rows, configs), configs
}

func (e exposition) storages(p *public) {
	const scope = "storage:read"
	var total, used, usage, enabled, nodeTotal, nodeUsed, nodeUsage []sample
	for at, row := range p.clusters {
		id, name := row["id"].(string), row["name"].(string)
		rows, configs := p.storageRows(id, p.copies[at])
		for _, s := range fleet.Storages(fleet.Connection{ID: id, Name: name}, rows, configs) {
			short := []label{{"connection", name}, {"storage", s.Name}}
			labels := append(slices.Clip(short), label{"type", s.Type}, label{"shared", strconv.FormatBool(s.Shared)})
			total, used = append(total, sample{labels, s.Total}), append(used, sample{labels, s.Used})
			usage, enabled = append(usage, sample{labels, ratio(s.Used, s.Total)}), append(enabled, sample{short, flag(s.Enabled)})
			if s.Shared {
				continue // its space is that of the cluster, not of a node
			}
			for _, n := range s.ByNode {
				on := append(slices.Clip(short), label{"node", n.Node})
				nodeTotal, nodeUsed, nodeUsage = append(nodeTotal, sample{on, n.Total}), append(nodeUsed, sample{on, n.Used}), append(nodeUsage, sample{on, ratio(n.Used, n.Total)})
			}
		}
	}
	e.family(scope, "storage_total_bytes", "Storage capacity in bytes. A shared storage is reported ONCE for the cluster, never once per node", total)
	e.family(scope, "storage_used_bytes", "Storage space in use, in bytes. A shared storage is reported ONCE for the cluster, never once per node", used)
	e.family(scope, "storage_usage_ratio", "Storage usage ratio (0 to 1), served pre-computed so a consumer never divides by a zero capacity", usage)
	e.family(scope, "storage_enabled", "Storage enabled state (1 enabled, 0 disabled); a disabled storage still reports its capacity", enabled)
	e.family(scope, "storage_node_total_bytes", "Capacity of a non-shared storage on one node. Shared storages emit nothing here, since their capacity is not per node", nodeTotal)
	e.family(scope, "storage_node_used_bytes", "Space in use of a non-shared storage on one node", nodeUsed)
	e.family(scope, "storage_node_usage_ratio", "Usage ratio (0 to 1) of a non-shared storage on one node, served pre-computed", nodeUsage)
}

func (e exposition) backups(p *public, covered coverage) {
	var age, protected []sample
	now := float64(time.Now().UnixMilli()) / 1000
	for _, row := range p.clusters {
		for _, n := range row["nodes"].([]Row) {
			for _, g := range n["guests"].([]Row) {
				if g["template"] == true {
					continue
				}
				labels := []label{{"connection", row["name"].(string)}, {"node", n["node"].(string)}, {"vmid", vmid(g)}, {"name", fleet.Text(g["name"])}, {"type", fleet.Text(g["type"])}}
				b, ok := covered.newest(row["id"].(string), g)
				protected = append(protected, sample{labels, flag(ok)})
				if ok {
					age = append(age, sample{append(slices.Clip(labels), label{"datastore", b.Datastore}), max(0, math.Floor(now-b.at))})
				}
			}
		}
	}
	e.family("backups:read", "backup_age_seconds", "Seconds since the most recent backup of this guest", age)
	e.family("backups:read", "backup_protected", "Guest backup coverage (1 has at least one backup, 0 has none)", protected)
}
