package quota

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/clusters"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Datacenter is a virtual datacenter with its limits.
type Datacenter struct {
	ID, Pool string
	// AllowBlank lets its tenant make machines without a template.
	AllowBlank bool
	CPU        CPU

	metered                       bool // a row with limits exists
	vcpus, memory, storage, count *int
	policies                      []policy
	nodes                         []string
}

// CPU says which processors the guests of a virtual datacenter may have.
type CPU struct {
	Mode     string // "custom", "selected", or anything else for no limit
	Models   []string
	Default  string
	Advanced bool
}

type policy struct {
	name, storage string
	most          *int // in MiB
}

// ErrNode refuses a node that is not part of the datacenter.
var ErrNode = api.Refuse(http.StatusForbidden, "This node is not authorized for your vDC")

// Unverifiable refuses a request while what is used cannot be read.
var Unverifiable = &api.Refusal{Status: http.StatusServiceUnavailable, Body: map[string]any{
	"error": "The quota of this virtual datacenter cannot be verified right now. Please retry in a moment.", "code": "VDC_QUOTA_UNVERIFIABLE",
}}

// Of returns the virtual datacenter of a tenant on a connection, or nil when it
// has none there. A node outside of it is refused with ErrNode.
func Of(ctx context.Context, db authz.Querier, tenant, connection, node string) (*Datacenter, error) {
	if tenant == authz.DefaultTenant {
		return nil, nil
	}
	var d Datacenter
	var names, storages []string
	var most []*int
	var standard *string
	err := db.QueryRow(ctx, `SELECT v.id, v.pve_pool_name, v.allow_blank_vms, v.cpu_model_mode, v.cpu_allowed_models, v.cpu_default_model, v.cpu_advanced_settings,
		q.id IS NOT NULL, q.max_vcpus, q.max_ram_mb, q.max_storage_mb, q.max_vms,
		ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id),
		ARRAY(SELECT p.name FROM vdc_storage_policies s JOIN storage_policies p ON p.id = s.policy_id WHERE s.vdc_id = v.id ORDER BY s.id),
		ARRAY(SELECT p.storage_id FROM vdc_storage_policies s JOIN storage_policies p ON p.id = s.policy_id WHERE s.vdc_id = v.id ORDER BY s.id),
		ARRAY(SELECT s.quota_mb FROM vdc_storage_policies s JOIN storage_policies p ON p.id = s.policy_id WHERE s.vdc_id = v.id ORDER BY s.id)
		FROM vdcs v LEFT JOIN vdc_quotas q ON q.vdc_id = v.id
		WHERE v.tenant_id = $1 AND v.connection_id = $2 AND v.enabled`, tenant, connection).Scan(
		&d.ID, &d.Pool, &d.AllowBlank, &d.CPU.Mode, &d.CPU.Models, &standard, &d.CPU.Advanced,
		&d.metered, &d.vcpus, &d.memory, &d.storage, &d.count, &d.nodes, &names, &storages, &most)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read a virtual datacenter: %w", err)
	}
	for i := range names {
		d.policies = append(d.policies, policy{names[i], storages[i], most[i]})
	}
	if standard != nil {
		d.CPU.Default = *standard
	}
	if !d.Has(node) {
		return nil, ErrNode
	}
	return &d, nil
}

// CountsVCPUs reports whether there is a limit on processors.
func (d *Datacenter) CountsVCPUs() bool { return d.vcpus != nil }

// Has reports whether a node is part of the datacenter.
func (d *Datacenter) Has(node string) bool {
	return len(d.nodes) == 0 || slices.Contains(d.nodes, node)
}

type member struct {
	VMID   any     `json:"vmid"`
	Type   string  `json:"type"`
	Node   string  `json:"node"`
	CPUs   float64 `json:"maxcpu"`
	Memory float64 `json:"maxmem"`
	Disk   float64 `json:"maxdisk"`
}

func mib(bytes float64) float64 { return loose.Round(bytes/(1<<20), 0) }

// usage is what the answer shows of a full datacenter.
type usage struct {
	VCPUs     float64 `json:"vcpus"`
	Memory    float64 `json:"ramMb"`
	Storage   float64 `json:"storageMb"`
	VMs       int     `json:"vms"`
	Snapshots int     `json:"snapshots"`
	Backups   int     `json:"backups"`
}

// Reserve checks that a guest may use more, and counts it as long as hold does. A new guest has VMs set, and what a guest with its number
// uses in the pool is not counted on top: that is the new one itself, or the one
// it replaces. Without VMs, add is what an existing guest will use on top of
// what it does now.
func (d *Datacenter) Reserve(c *api.Call, conn proxmox.Connection, node, vmid string, add Amount, hold *Hold) error {
	if !d.metered && len(d.policies) == 0 {
		return nil
	}
	for _, n := range slices.Concat([]float64{add.VCPUs, add.Memory, add.Storage}, slices.Collect(maps.Values(add.ByStorage))) {
		if math.IsNaN(n) || n < 0 { // would switch every later check off
			return api.Refuse(http.StatusBadRequest, "The number of processors, the memory and the size of a disk must be numbers")
		}
	}
	key := poolKey(c, conn.ID, d.Pool)
	unlock, err := Lock(c.Context(), key)
	if err != nil {
		return err
	}
	defer unlock()
	unread := func(what string, err error) error {
		c.Log.Warn("cannot read what a virtual datacenter uses", "vdc", d.ID, "what", what, "error", err)
		return Unverifiable
	}
	pool, err := proxmox.Get[struct{ Members []member }](c.Context(), c.Proxmox, conn, "/pools/"+proxmox.Escape(d.Pool))
	if err != nil {
		return unread("pool", err)
	}
	guests := slices.DeleteFunc(pool.Members, func(m member) bool { return m.Type != "qemu" && m.Type != "lxc" })
	disks, err := d.disks(c, conn, guests, add.Storage > 0)
	if err != nil {
		return unread("disks", err)
	}

	used := usage{VMs: len(guests)}
	at := map[string]int{}
	for i, g := range guests {
		used.VCPUs += g.CPUs
		used.Memory += mib(g.Memory)
		used.Storage += mib(disks[i])
		at[loose.Text(g.VMID)] = i
	}
	coming := reserved.List(key)
	for _, e := range coming {
		var shown Amount
		i, there := at[e.VMID]
		if there && e.Uses.VMs > 0 {
			shown = Amount{VCPUs: guests[i].CPUs, Memory: mib(guests[i].Memory), Storage: mib(disks[i])}
		}
		used.VCPUs += max(0, e.Uses.VCPUs-shown.VCPUs)
		used.Memory += max(0, e.Uses.Memory-shown.Memory)
		used.Storage += max(0, e.Uses.Storage-shown.Storage)
		if !there {
			used.VMs += e.Uses.VMs
		}
	}

	need := add
	if i, there := at[vmid]; there && add.VMs > 0 {
		g := guests[i]
		need.VMs, need.VCPUs, need.Memory, need.Storage = 0, max(0, add.VCPUs-g.CPUs), max(0, add.Memory-mib(g.Memory)), max(0, add.Storage-mib(disks[i]))
	}

	number := func(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }
	var over []string
	passes := func(used, add float64, most *int) bool { return most != nil && add > 0 && used+add > float64(*most) }
	if passes(used.VCPUs, need.VCPUs, d.vcpus) {
		over = append(over, fmt.Sprintf("vCPUs: %s/%d used, +%s requested exceeds quota", number(used.VCPUs), *d.vcpus, number(need.VCPUs)))
	}
	if passes(used.Memory, need.Memory, d.memory) {
		over = append(over, fmt.Sprintf("RAM: %s/%s used, +%s requested exceeds quota", size(used.Memory), size(float64(*d.memory)), size(need.Memory)))
	}
	if passes(used.Storage, need.Storage, d.storage) {
		over = append(over, fmt.Sprintf("Storage: %s/%s used, +%s requested exceeds quota", size(used.Storage), size(float64(*d.storage)), size(need.Storage)))
	}
	if passes(float64(used.VMs), float64(need.VMs), d.count) {
		over = append(over, fmt.Sprintf("VMs: %d/%d used, cannot create additional VM", used.VMs, *d.count))
	}
	for _, storage := range slices.Sorted(maps.Keys(add.ByStorage)) {
		more := add.ByStorage[storage]
		p := slices.IndexFunc(d.policies, func(p policy) bool { return p.storage == storage })
		if more <= 0 || p < 0 || d.policies[p].most == nil {
			continue
		}
		by, err := usedOn(c, conn, node, storage, at)
		if err != nil {
			return unread("storage", err)
		}
		on := 0.0
		for _, mb := range by {
			on += mb
		}
		on = loose.Round(on, 0)
		for _, e := range coming {
			shown := 0.0
			if e.Uses.VMs > 0 {
				shown = by[e.VMID]
			}
			on += max(0, e.Uses.ByStorage[storage]-shown)
		}
		if add.VMs > 0 {
			more = max(0, more-by[vmid])
		}
		if most := float64(*d.policies[p].most); on+more > most {
			over = append(over, fmt.Sprintf(`Storage policy "%s" (%s): %s/%s used, +%s requested exceeds quota`, d.policies[p].name, storage, size(on), size(most), size(more)))
		}
	}
	if len(over) > 0 {
		body := map[string]any{"error": "Quota exceeded", "violations": over}
		if add.VMs > 0 {
			body["currentUsage"] = used
		}
		return &api.Refusal{Status: http.StatusConflict, Body: body}
	}
	hold.Add(reserved.Add(key, vmid, add))
	return nil
}

// size writes MiB as Node does.
func size(mb float64) string {
	if mb >= 1024 {
		return strconv.FormatFloat(loose.Round(mb/1024, 1), 'f', 1, 64) + " GB"
	}
	return strconv.FormatFloat(mb, 'f', -1, 64) + " MB"
}

var unusedDisk = regexp.MustCompile(`^unused[0-9]+$`)

// disks returns the bytes the disks of each guest take. Proxmox lists only the
// first disk of a guest, so without a limit on storage that is enough. exact
// makes a guest that cannot be read an error.
func (d *Datacenter) disks(c *api.Call, conn proxmox.Connection, guests []member, exact bool) ([]float64, error) {
	out, errs := make([]float64, len(guests)), make([]error, len(guests))
	each(len(guests), func(i int) {
		g := guests[i]
		if out[i] = g.Disk; d.storage == nil {
			return
		}
		out[i], errs[i] = diskBytes(c, conn, g)
	})
	if err := errors.Join(errs...); err != nil {
		if exact {
			return nil, err
		}
		c.Log.Warn("cannot read the disks of some guests, counting their first", "vdc", d.ID, "error", err)
	}
	return out, nil
}

func diskBytes(c *api.Call, conn proxmox.Connection, g member) (float64, error) {
	node := "/nodes/" + proxmox.Escape(g.Node)
	config, err := proxmox.Get[map[string]any](c.Context(), c.Proxmox, conn, node+"/"+g.Type+"/"+proxmox.Escape(loose.Text(g.VMID))+"/config")
	if err == nil && config == nil {
		err = errors.New("no configuration")
	}
	if err != nil {
		return g.Disk, err
	}
	sum := max(g.Disk, clusters.DiskSum(config, g.Type))
	for key, v := range config {
		volume, _, _ := strings.Cut(loose.Text(v), ",")
		if volume = strings.TrimSpace(volume); volume == "" || !unusedDisk.MatchString(key) {
			continue
		}
		// A disk that was taken off still takes room, and has no size there.
		storage, _, _ := strings.Cut(volume, ":")
		info, err := proxmox.Get[struct{ Size any }](c.Context(), c.Proxmox, conn, node+"/storage/"+proxmox.Escape(storage)+"/content/"+proxmox.Escape(volume))
		if err != nil {
			return sum, err
		}
		n, _ := loose.Numeric(info.Size)
		sum += n
	}
	return sum, nil
}

// usedOn returns the MiB that each guest takes on a storage.
func usedOn(c *api.Call, conn proxmox.Connection, node, storage string, guests map[string]int) (map[string]float64, error) {
	volumes, err := proxmox.Get[[]struct {
		Content    string
		VMID, Size any
	}](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/content")
	if err != nil {
		return nil, err
	}
	out := map[string]float64{}
	for _, v := range volumes {
		vmid := loose.Text(v.VMID)
		if _, ours := guests[vmid]; ours && (v.Content == "images" || v.Content == "rootdir") {
			n, _ := loose.Numeric(v.Size)
			out[vmid] += n / (1 << 20)
		}
	}
	return out, nil
}

// each runs f for every number below n, a few at a time.
func each(n int, f func(int)) {
	free := make(chan struct{}, 8)
	for i := range n {
		free <- struct{}{}
		go func() {
			defer func() { <-free }()
			f(i)
		}()
	}
	for range cap(free) {
		free <- struct{}{}
	}
}
