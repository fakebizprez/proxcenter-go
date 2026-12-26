package moves

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/provision"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// request is what every request to move a machine names.
type request struct {
	conn, node, vmid string
	provider         bool
}

var errNoGuest = coded(http.StatusNotFound, "GUEST_NOT_FOUND", "Guest not found")

func requestOf(c *api.Call) (r request, err error) {
	if c.Param("type") != "qemu" {
		return r, coded(http.StatusBadRequest, "LXC_NOT_SUPPORTED", "Only virtual machines can be moved to another vDC")
	}
	r = request{conn: c.Param("id"), provider: c.Caller.Tenant == authz.DefaultTenant}
	var err1, err2 error
	r.vmid, err1 = nodessh.VMID(c.Param("vmid"))
	r.node, err2 = nodessh.NodeName(c.Param("node"))
	if err1 != nil || err2 != nil {
		return r, api.Refuse(http.StatusBadRequest, "Invalid node name or vmid")
	}
	return r, c.Can("vm.move_vdc", authz.VM(r.conn, r.node, "qemu", r.vmid))
}

// plain hides an error that was not meant for the caller.
func plain(c *api.Call, err error) error {
	var meant *api.Refusal
	if err == nil || errors.As(err, &meant) {
		return err
	}
	c.Log.Error("cannot prepare a move between virtual datacenters", "error", err)
	return api.Refuse(http.StatusInternalServerError, "The move could not be prepared")
}

// machine is the one that shall move.
type machine struct {
	request
	at      proxmox.Connection
	name    string
	running bool
	home    *datacenter
	config  object
	shape   shape
}

func (m *machine) path(rest string) string { return at(m.node, "qemu", m.vmid) + rest }

func list(c *api.Call, conn proxmox.Connection, path string) ([]object, error) {
	return proxmox.Get[[]object](c.Context(), c.Proxmox, conn, path)
}

func find(rows []object, vmid string) object {
	for _, r := range rows {
		if n, ok := loose.Whole(r["vmid"]); ok && strconv.Itoa(n) == vmid && r["vmid"] != "" {
			return r
		}
	}
	return nil
}

func machineOf(c *api.Call, r request) (*machine, error) {
	m := &machine{request: r}
	var err error
	if m.at, err = open(c, r.conn, c.Caller.Tenant); err != nil {
		return nil, err
	}
	all, err := list(c, m.at, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	entry := find(all, r.vmid)
	if entry == nil || entry["node"] != r.node {
		return nil, errNoGuest
	}
	if entry["type"] != "qemu" {
		return nil, coded(http.StatusBadRequest, "LXC_NOT_SUPPORTED", "Only virtual machines can be moved to another vDC")
	}
	if pool := loose.Text(entry["pool"]); pool != "" {
		if m.home, err = byPool(c.Context(), c.DB, r.conn, pool); err != nil {
			return nil, err
		}
	}
	switch {
	case m.home == nil && r.provider:
		return nil, coded(http.StatusBadRequest, "NOT_IN_VDC", "This VM does not belong to a vDC")
	case m.home == nil, !r.provider && m.home.tenant != c.Caller.Tenant:
		return nil, errNoGuest
	}
	var state object
	var wg sync.WaitGroup
	wg.Go(func() { m.config, err = proxmox.Get[object](c.Context(), c.Proxmox, m.at, m.path("/config")) })
	wg.Go(func() { state, _ = proxmox.Get[object](c.Context(), c.Proxmox, m.at, m.path("/status/current")) })
	wg.Wait()
	if err != nil {
		return nil, err
	}
	status := entry["status"]
	if state["status"] != nil {
		status = state["status"]
	}
	m.running = status == "running"
	for _, name := range []any{entry["name"], m.config["name"]} {
		if name != nil {
			m.name = loose.Text(name)
			break
		}
	}
	m.shape = inspect(m.config)
	return m, nil
}

// rules are the settings the provider made for moves.
type rules struct {
	SelfService bool `json:"tenantSelfService"`
	Most        int  `json:"maxConcurrentPerTenant"`
	Bandwidth   int  `json:"bwlimitMiBps"`
}

func rulesOf(c *api.Call) (rules, error) {
	usual := rules{SelfService: true, Most: 1}
	v, _, err := settings.Get(c.Context(), c.DB, "vdc.moves", authz.DefaultTenant)
	if err != nil || v == nil {
		return usual, err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return usual, err
	}
	r := usual
	if json.Unmarshal(data, &r) != nil || r.Most < 1 || r.Most > 10 || r.Bandwidth < 0 || r.Bandwidth > 100_000 {
		return usual, nil // as Node does
	}
	return r, nil
}

const activeMove = `status IN ('queued', 'copying', 'finalizing')`

// busy says whether moves that are under way stand against another one.
func busy(ctx context.Context, db authz.Querier, m *machine, r rules) (*blocker, error) {
	var guest, tenant int
	err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE source_connection_id = $1 AND vmid = $2::int), count(*) FILTER (WHERE tenant_id = $3) FROM vdc_moves WHERE `+activeMove,
		m.conn, m.vmid, m.home.tenant).Scan(&guest, &tenant)
	switch {
	case err != nil:
		return nil, err
	case guest > 0:
		return &blocker{Code: "MOVE_IN_PROGRESS"}, nil
	case !m.provider && tenant >= r.Most:
		return &blocker{Code: "TOO_MANY_MOVES", Context: object{"max": r.Most}}, nil
	}
	return nil, nil
}

// held says what keeps the machine where it is.
func (m *machine) held(c *api.Call, r rules) ([]blocker, error) {
	out := slices.Clone(m.shape.blockers)
	if !m.provider && !r.SelfService {
		out = append(out, blocker{Code: "SELF_SERVICE_DISABLED"})
	}
	if lock := m.config["lock"]; loose.Truthy(lock) {
		out = append(out, blocker{Code: "GUEST_LOCKED", Context: object{"lock": loose.Text(lock)}})
	}
	var snapshots []string
	var managed []object
	var jobs []guests.Replication
	var err1, err2, err3 error
	var wg sync.WaitGroup
	wg.Go(func() { snapshots, err1 = guests.Snapshots(c.Context(), c.Proxmox, m.at, "qemu", m.node, m.vmid) })
	wg.Go(func() { managed, err2 = list(c, m.at, "/cluster/ha/resources") })
	wg.Go(func() { jobs, err3 = guests.Replications(c.Context(), c.Proxmox, m.at, m.vmid) })
	wg.Wait()
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	if len(snapshots) > 0 {
		out = append(out, blocker{Code: "SNAPSHOTS_PRESENT", Context: object{"count": len(snapshots)}})
	}
	if slices.ContainsFunc(managed, func(r object) bool { return r["sid"] == "vm:"+m.vmid }) {
		out = append(out, blocker{Code: "HA_MANAGED"})
	}
	if len(jobs) > 0 {
		out = append(out, blocker{Code: "REPLICATION_CONFIGURED", Context: object{"count": len(jobs)}})
	}
	b, err := busy(c.Context(), c.DB, m, r)
	if b != nil {
		out = append(out, *b)
	}
	if err != nil {
		return out, err
	}
	card, err := publicCard(c, m.at, "qemu", m.node, m.vmid)
	if card != nil {
		out = append(out, blocker{Code: "PUBLIC_ADDRESS", Context: object{}})
		if card.IsFor(c.Caller.Tenant) {
			out[len(out)-1].Context["address"] = card.Address
		}
	}
	return out, err
}

// options answers GET move-vdc: where a machine can go, and what stands against
// it.
func (mv *mover) options(c *api.Call) error {
	r, err := requestOf(c)
	if err != nil {
		return err
	}
	query, wanted := c.R.URL.Query(), ""
	if query.Has("targetVdcId") {
		if wanted = query.Get("targetVdcId"); !idForm.MatchString(wanted) {
			return api.Refuse(http.StatusBadRequest, "Invalid targetVdcId")
		}
	}
	data, err := choices(c, r, wanted)
	if err != nil {
		return plain(c, err)
	}
	return c.JSON(http.StatusOK, object{"data": data})
}

type place struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func choices(c *api.Call, r request, wanted string) (object, error) {
	m, err := machineOf(c, r)
	if err != nil {
		return nil, err
	}
	rules, err := rulesOf(c)
	if err != nil {
		return nil, err
	}
	all, err := ofTenant(c.Context(), c.DB, m.home.tenant)
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(d *datacenter) bool { return d.conn == r.conn })
	blockers, err := m.held(c, rules)
	if err != nil {
		return nil, err
	}
	targets := []object{}
	var chosen *datacenter
	for _, d := range all {
		targets = append(targets, object{"vdcId": d.id, "name": d.name})
		if chosen == nil && (wanted == "" || d.id == wanted) {
			chosen = d
		}
	}
	if len(all) == 0 {
		blockers = append(blockers, blocker{Code: "NO_OTHER_VDC"})
	}
	if wanted != "" && chosen == nil {
		return nil, errNoTarget
	}
	var target any
	if chosen != nil {
		target = m.describe(c, chosen)
	}
	vmid, _ := strconv.Atoi(m.vmid)
	return object{
		"guest": object{"vmid": vmid, "name": m.name, "running": m.running, "vcpus": m.shape.vcpus, "memoryMb": m.shape.memory, "totalDiskMb": m.shape.disk,
			"storages": m.shape.storages, "bridges": m.shape.bridges},
		"sourceVdc": place{m.home.id, m.home.name}, "targets": targets, "target": target, "blockers": append([]blocker{}, blockers...),
	}, nil
}

var errNoTarget = coded(http.StatusNotFound, "TARGET_VDC_UNKNOWN", "Target vDC not found")

// describe says what a datacenter offers to the machine.
func (m *machine) describe(c *api.Call, d *datacenter) object {
	type limits struct {
		Name string `json:"name"`
		Rd   *int   `json:"iopsRd"`
		Wr   *int   `json:"iopsWr"`
		MRd  *int   `json:"mbpsRd"`
		MWr  *int   `json:"mbpsWr"`
	}
	type storage struct {
		Name    string   `json:"storage"`
		Primary bool     `json:"primary"`
		Policy  *limits  `json:"policy"`
		Most    *int     `json:"quotaMb"`
		Used    *float64 `json:"usedMb"`
	}
	storages, metered := []storage{}, []string{}
	names := d.storages()
	slices.SortFunc(names, loose.Compare)
	for _, name := range names {
		s := storage{Name: name, Primary: name == d.primary}
		if p := d.policyOn(name); p != nil {
			s.Policy, s.Most = &limits{p.Name, p.IOPSRd, p.IOPSWr, p.MBpsRd, p.MBpsWr}, p.Most
			if p.Most != nil {
				metered = append(metered, name)
			}
		}
		storages = append(storages, s)
	}
	if len(metered) > 0 {
		used := d.used(c, metered)
		for i, s := range storages {
			if mb, known := used[s.Name]; known {
				storages[i].Used = &mb
			}
		}
	}
	type card struct {
		Bridge string `json:"bridge"`
		Label  string `json:"label"`
		Kind   string `json:"kind"`
		Wide   bool   `json:"stretched"`
	}
	networks := []card{}
	for _, n := range d.networks {
		networks = append(networks, card{n.Bridge, n.Label, n.Kind, n.Wide != ""})
	}
	return object{"vdcId": d.id, "name": d.name, "storages": storages, "networks": networks, "defaults": m.proposal(d)}
}

// used returns the MiB the guests of a datacenter take on some storages. What
// cannot be read is left out.
func (d *datacenter) used(c *api.Call, storages []string) map[string]float64 {
	out := map[string]float64{}
	conn, err := open(c, d.conn, c.Caller.Tenant)
	if err != nil {
		return out
	}
	pool, err := proxmox.Get[struct{ Members []object }](c.Context(), c.Proxmox, conn, "/pools/"+proxmox.Escape(d.pool))
	if err != nil {
		return out
	}
	node, mine := "", map[string]bool{}
	if len(d.nodes) > 0 {
		node = d.nodes[0]
	}
	for _, g := range pool.Members {
		if g["type"] == "qemu" || g["type"] == "lxc" {
			mine[loose.Text(g["vmid"])] = true
			if node == "" {
				node = loose.Text(g["node"])
			}
		}
	}
	for _, storage := range storages {
		if len(mine) == 0 {
			out[storage] = 0
			continue
		}
		volumes, err := list(c, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/content")
		if err != nil {
			continue
		}
		bytes := 0.0
		for _, v := range volumes {
			if (v["content"] == "images" || v["content"] == "rootdir") && mine[loose.Text(v["vmid"])] {
				n, _ := loose.Numeric(v["size"])
				bytes += n
			}
		}
		out[storage] = loose.Round(bytes/(1<<20), 0)
	}
	return out
}

// proposal maps the machine to a datacenter: a disk goes to the policy of the
// same name, and a card to the same network of the tenant.
func (m *machine) proposal(d *datacenter) mapping {
	out := mapping{Storages: map[string]string{}, Bridges: map[string]string{}}
	usual := d.primary
	if all := d.storages(); usual == "" && len(all) > 0 {
		usual = all[0]
	}
	for _, g := range m.shape.storages {
		target := usual
		if now := m.home.policyOn(g.Storage); now != nil {
			i := slices.IndexFunc(d.policies, func(p policy) bool { return strings.EqualFold(p.Name, now.Name) })
			if i >= 0 {
				target = d.policies[i].Storage
			}
		}
		if target != "" {
			out.Storages[g.Storage] = target
		}
	}
	for _, g := range m.shape.bridges {
		i := slices.IndexFunc(m.home.networks, func(n network) bool { return n.Bridge == g.Bridge && n.Wide != "" })
		j := -1
		if i >= 0 {
			j = slices.IndexFunc(d.networks, func(n network) bool { return n.Wide == m.home.networks[i].Wide })
		}
		if j < 0 {
			j = slices.IndexFunc(d.networks, func(n network) bool { return n.Bridge == g.Bridge })
		}
		if j >= 0 {
			out.Bridges[g.Bridge] = d.networks[j].Bridge
		}
	}
	return out
}

// plan is a move that nothing stands against.
type plan struct {
	*machine
	mapping
	rules   rules
	target  *datacenter
	landing string // the node of the target
	online  bool
	hold    *quota.Hold // what the machine will use of the target's limits
}

// fits looks for a node of the target that can take the machine, and says what
// stands against it there.
func (p *plan) fits(c *api.Call) (out []blocker, err error) {
	if out = p.mapping.check(p.shape, p.target); len(out) > 0 {
		return out, nil
	}
	conn, err := open(c, p.target.conn, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	all, err := list(c, conn, "/cluster/resources")
	if err != nil {
		c.Log.Warn("cannot read the target of a move", "connection", conn.ID, "error", err) // no node is found then
	}
	vmid, _ := strconv.Atoi(p.vmid)
	var nodes []hostNode
	for _, r := range all {
		switch r["type"] {
		case "qemu", "lxc":
			if find([]object{r}, p.vmid) != nil {
				out = append(out, blocker{Code: "VMID_TAKEN_ON_TARGET", Context: object{"vmid": vmid}})
			}
		case "node":
			name := loose.Text(r["node"])
			lacks := func(storage string) bool {
				return !slices.ContainsFunc(all, func(s object) bool {
					return s["type"] == "storage" && s["node"] == name && s["storage"] == storage && s["status"] == "available"
				})
			}
			missing := false
			for _, storage := range p.Storages {
				missing = missing || lacks(storage)
			}
			if !missing && r["status"] == "online" && (len(p.target.nodes) == 0 || slices.Contains(p.target.nodes, name)) {
				most, _ := loose.Numeric(r["maxmem"])
				used, _ := loose.Numeric(r["mem"])
				nodes = append(nodes, hostNode{name, "online", most, used})
			}
		}
	}
	if p.landing = roomiest(nodes, p.shape.memory); p.landing == "" {
		out = append(out, blocker{Code: "NO_TARGET_NODE"})
	} else {
		here := "/nodes/" + proxmox.Escape(p.landing)
		if p.online && p.running {
			state, _ := proxmox.Get[object](c.Context(), c.Proxmox, p.at, p.path("/status/current"))
			types, _ := list(c, conn, here+"/capabilities/qemu/machines")
			if !runs(loose.Text(state["running-machine"]), types) {
				out = append(out, blocker{Code: "TARGET_QEMU_TOO_OLD"})
			}
		}
	}
	return out, nil
}

// allowed holds the machine to the processors and the limits of the target, and
// reserves its part of them.
func (p *plan) allowed(c *api.Call) (out []blocker, err error) {
	conn, err := open(c, p.target.conn, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	node := p.landing
	if node == "" && len(p.target.nodes) > 0 {
		node = p.target.nodes[0]
	}
	limits, err := quota.Of(c.Context(), c.DB, p.target.tenant, p.target.conn, node)
	if err != nil {
		return nil, err
	}
	if limits == nil {
		return nil, errNoTarget // it was removed meanwhile
	}
	cpu, _ := p.config["cpu"].(string)
	if cpu == "" {
		cpu = "kvm64"
	}
	if limits.CPU.Mode == "custom" && p.landing == "" || provision.CPUsOf(c, conn, node, limits.CPU).Check(loose.Object{"cpu": cpu}, "") != nil {
		model := "kvm64"
		if p.shape.model != nil {
			model = *p.shape.model
		}
		out = append(out, blocker{Code: "CPU_MODEL_NOT_ALLOWED", Context: object{"model": model}})
	}
	if p.landing == "" {
		return out, nil
	}
	uses, err := p.shape.uses(c, p.at, p.node, func(storage string) string { return p.Storages[storage] })
	if err != nil {
		return nil, err
	}
	err = limits.Reserve(c, conn, p.landing, p.vmid, uses, p.hold)
	var full *api.Refusal
	if errors.As(err, &full) && full.Status == http.StatusConflict {
		body, _ := full.Body.(map[string]any)
		over, _ := body["violations"].([]string)
		return append(out, blocker{Code: "QUOTA_EXCEEDED", Details: over}), nil
	}
	return out, err
}

// uses returns what a machine takes of the limits of a virtual datacenter. It
// runs on a node of conn, and to tells where a storage goes.
func (s shape) uses(c *api.Call, conn proxmox.Connection, node string, to func(storage string) string) (quota.Amount, error) {
	out := quota.Amount{VCPUs: s.vcpus, Memory: s.memory, Storage: s.disk, VMs: 1, ByStorage: map[string]float64{}}
	for _, g := range s.storages {
		out.ByStorage[to(g.Storage)] += g.Size
	}
	for volume, storage := range s.unsized {
		info, err := proxmox.Get[struct{ Size any }](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/content/"+proxmox.Escape(volume))
		bytes, ok := loose.Numeric(info.Size)
		if err != nil || !ok || bytes <= 0 {
			c.Log.Warn("cannot measure a disk to move", "connection", conn.ID, "volume", volume, "error", err)
			return out, quota.Unverifiable
		}
		mb := loose.Round(bytes/(1<<20), 0)
		out.Storage += mb
		out.ByStorage[to(storage)] += mb
	}
	return out, nil
}

// tunnel tells whether the node of the target is too old for the source.
func (mv *mover) tunnel(c *api.Call, p *plan) (*blocker, error) {
	conn, err := open(c, p.target.conn, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	if old := mv.tunnels.TooOld(c.Context(), c.Proxmox, "qemu", p.at, p.node, conn, p.landing); old != nil {
		return &blocker{Code: "TARGET_TUNNEL_TOO_OLD", Context: object{"target": old.Target, "required": old.Required}}, nil
	}
	return nil, nil
}

// planOf checks a move. It is ready to start when there is no blocker.
func (mv *mover) planOf(c *api.Call, r request, target string, wanted mapping, online bool) (*plan, []blocker, error) {
	m, err := machineOf(c, r)
	if err != nil {
		return nil, nil, err
	}
	rules, err := rulesOf(c)
	if err != nil {
		return nil, nil, err
	}
	all, err := ofTenant(c.Context(), c.DB, m.home.tenant)
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(all, func(d *datacenter) bool { return d.id == target && d.conn != r.conn })
	if i < 0 {
		return nil, nil, errNoTarget
	}
	p := &plan{machine: m, mapping: mapping{map[string]string{}, map[string]string{}}, rules: rules, target: all[i], online: online, hold: &quota.Hold{}}
	for _, g := range m.shape.storages {
		if to := wanted.Storages[g.Storage]; to != "" {
			p.Storages[g.Storage] = to
		}
	}
	for _, g := range m.shape.bridges {
		if to := wanted.Bridges[g.Bridge]; to != "" {
			p.Bridges[g.Bridge] = to
		}
	}
	blockers, err := m.held(c, rules)
	if err != nil {
		return p, nil, err
	}
	fits, err := p.fits(c)
	if err != nil || len(fits) > 0 && len(p.mapping.check(m.shape, p.target)) > 0 {
		return p, append(blockers, fits...), err
	}
	blockers = append(blockers, fits...)
	if p.landing != "" {
		old, err := mv.tunnel(c, p)
		if err != nil {
			return p, nil, err
		}
		if old != nil {
			blockers = append(blockers, *old)
		}
	}
	allowed, err := p.allowed(c)
	return p, append(blockers, allowed...), err
}
