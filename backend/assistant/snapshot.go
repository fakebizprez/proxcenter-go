package assistant

import (
	"fmt"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/inventory"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

type row = tenant.Row

// guest is a virtual machine or container the caller sees.
type guest struct {
	conn, cluster, vmid, name string
	label                     string // VM or CT, as answers say it
	kind                      string // qemu or lxc
	status, node              string
	cpu                       float64  // use in percent
	vcpus                     *float64 // given to it
	mem, memUsed, memTotal    float64  // percent and GB
	diskTotal, diskUsed       *float64 // GB
	pool, tags                *string
	template                  bool
	uptime                    float64 // seconds, 0 when unknown
	haState, haGroup          string
}

// host is a node the caller sees.
type host struct {
	conn, cluster, name, status string
	cpu                         float64
	cores                       *float64
	mem, memUsed, memTotal      float64
	maintenance                 string
	uptime                      float64
	version, kernel             string
	load, wait                  *float64
	swapUsed, swapTotal, rootfs *float64
}

type cluster struct {
	id, name      string
	hosts, guests int
	ceph          string // its health, when there is Ceph
}

// snapshot is what the caller sees of the infrastructure. A tool finds what the
// model names only here, so nothing else can be reached.
type snapshot struct {
	clusters []cluster
	hosts    []host
	guests   []guest
	// restricted is set when something of the tenant is hidden. What cannot be
	// placed on a cluster, a host or a guest is then not shown.
	restricted bool
}

func (s snapshot) running() (n int) {
	for _, g := range s.guests {
		if g.status == "running" {
			n++
		}
	}
	return n
}

func (s snapshot) online() (n int) {
	for _, h := range s.hosts {
		if h.status == "online" {
			n++
		}
	}
	return n
}

// host finds a node by its exact name.
func (s snapshot) host(conn, name string) *host {
	for i, h := range s.hosts {
		if h.conn == conn && h.name == name {
			return &s.hosts[i]
		}
	}
	return nil
}

func (s snapshot) cluster(id string) *cluster {
	for i, c := range s.clusters {
		if c.id == id {
			return &s.clusters[i]
		}
	}
	return nil
}

// look reads the inventory as the caller sees it. With now it asks Proxmox, and
// does not take what is kept.
func look(c *api.Call, now bool) (snapshot, error) {
	rows, restricted, err := inventory.Of(c.Kit).Overview(c, now)
	if err != nil {
		return snapshot{}, err
	}
	return arrange(rows, restricted), nil
}

func arrange(rows []row, restricted bool) snapshot {
	s := snapshot{restricted: restricted}
	for _, r := range rows {
		in := cluster{id: fleet.Text(r["id"]), name: fleet.Text(r["name"]), ceph: fleet.Text(r["cephHealth"])}
		nodes, _ := r["nodes"].([]row)
		in.hosts = len(nodes)
		for _, n := range nodes {
			s.hosts = append(s.hosts, readHost(in, n))
			guests, _ := n["guests"].([]row)
			in.guests += len(guests)
			for _, g := range guests {
				s.guests = append(s.guests, readGuest(in, fleet.Text(n["node"]), g))
			}
		}
		s.clusters = append(s.clusters, in)
	}
	return s
}

func known(v any) *float64 {
	if n, ok := finite(v); ok {
		return &n
	}
	return nil
}

func ratio(v any) float64 {
	if n := fleet.Number(v); n != 0 {
		return fixed(n*100, 1)
	}
	return 0
}

func readHost(in cluster, n row) host {
	h := host{
		conn: in.id, cluster: in.name, name: fleet.Text(n["node"]), status: fleet.Text(n["status"]), cpu: ratio(n["cpu"]), cores: known(n["maxcpu"]),
		mem: percent(fleet.Number(n["mem"]), fleet.Number(n["maxmem"])), memUsed: gb(fleet.Number(n["mem"]), 1), memTotal: gb(fleet.Number(n["maxmem"]), 1),
		maintenance: fleet.Text(n["maintenance"]), uptime: fleet.Number(n["uptime"]), version: fleet.Text(n["pveVersion"]), kernel: fleet.Text(n["kernel"]),
	}
	if load, _ := n["loadavg"].([]float64); len(load) > 0 {
		h.load = &load[0]
	}
	if wait, ok := finite(n["iowait"]); ok {
		wait = fixed(wait*100, 1)
		h.wait = &wait
	}
	if total := fleet.Number(n["swapTotal"]); total > 0 {
		used, all := gb(fleet.Number(n["swapUsed"]), 1), gb(total, 1)
		h.swapUsed, h.swapTotal = &used, &all
	}
	if total := fleet.Number(n["rootfsTotal"]); total > 0 {
		used := percent(fleet.Number(n["rootfsUsed"]), total)
		h.rootfs = &used
	}
	return h
}

func readGuest(in cluster, node string, r row) guest {
	g := guest{
		conn: in.id, cluster: in.name, vmid: loose.Text(r["vmid"]), name: fleet.Text(r["name"]), label: "VM", kind: "qemu", status: fleet.Text(r["status"]), node: node,
		cpu: ratio(r["cpu"]), vcpus: known(r["maxcpu"]), mem: percent(fleet.Number(r["mem"]), fleet.Number(r["maxmem"])),
		memUsed: gb(fleet.Number(r["mem"]), 2), memTotal: gb(fleet.Number(r["maxmem"]), 2), template: r["template"] == true,
		uptime: fleet.Number(r["uptime"]), haState: fleet.Text(r["hastate"]), haGroup: fleet.Text(r["hagroup"]),
	}
	if r["type"] == "lxc" {
		g.label, g.kind = "CT", "lxc"
	}
	if g.name == "" {
		g.name = fmt.Sprintf("%v/%s", r["type"], g.vmid)
	}
	size := func(key string) *float64 {
		if n := fleet.Number(r[key]); n != 0 {
			n = gb(n, 1)
			return &n
		}
		return nil
	}
	g.diskTotal, g.diskUsed = size("maxdisk"), size("disk")
	for key, to := range map[string]**string{"pool": &g.pool, "tags": &g.tags} {
		if s, ok := r[key].(string); ok {
			*to = &s
		}
	}
	return g
}

// reached returns the part of a snapshot that the caller also reaches with
// another permission.
func (s snapshot) reached(c *api.Call, permission string) (snapshot, error) {
	rows, err := inventory.Of(c.Kit).Seen(c, permission)
	if err != nil {
		return snapshot{}, err
	}
	with := arrange(rows, true)
	return snapshot{
		restricted: true,
		clusters:   keep(s.clusters, func(c cluster) bool { return with.cluster(c.id) != nil }),
		hosts:      keep(s.hosts, func(h host) bool { return with.host(h.conn, h.name) != nil }),
		guests: keep(s.guests, func(g guest) bool {
			return slices.ContainsFunc(with.guests, func(o guest) bool { return o.conn == g.conn && o.kind == g.kind && o.vmid == g.vmid })
		}),
	}, nil
}

// resource is the guest as a check of permissions takes it.
func (g guest) resource() authz.Resource {
	vm := authz.VM(g.conn, g.node, g.kind, g.vmid)
	if g.tags != nil {
		vm.Tags = tenant.Tags(*g.tags)
	}
	if g.pool != nil {
		vm.Pool = *g.pool
	}
	return vm
}
