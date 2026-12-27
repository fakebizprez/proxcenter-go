package guests

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// migration is a move of a guest to another node of its cluster.
type migration struct {
	guest
	cluster proxmox.Connection
	target  string
	storage string // where the disks go, "" to keep each where it is
}

// openMigration checks who may migrate the guest: the provider, and an MSP
// tenant on a cluster of its own.
func (g guest) openMigration(c *api.Call) error {
	if err := c.Can("vm.migrate", g.resource()); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	return infra.CheckMigration(g.conn)
}

// migrationOf reads the request of a check before a migration.
func migrationOf(c *api.Call, needsTarget bool) (migration, error) {
	query := c.R.URL.Query()
	m := migration{guest: fromPath(c), target: query.Get("target"), storage: query.Get("targetstorage")}
	_, err1 := nodessh.VMID(m.vmid)
	_, err2 := nodessh.NodeName(m.node)
	var err3 error
	if needsTarget {
		_, err3 = nodessh.NodeName(m.target)
	}
	if err1 != nil || err2 != nil || err3 != nil {
		return m, api.Refuse(http.StatusBadRequest, "Invalid node name or vmid")
	}
	err := m.openMigration(c)
	if err == nil {
		m.cluster, err = m.open(c, false)
	}
	return m, err
}

type pendingChange struct {
	Key     string  `json:"key"`
	Value   *string `json:"value,omitempty"`
	Pending *string `json:"pending,omitempty"`
	Delete  bool    `json:"delete,omitempty"`
}

// pendingChanges answers GET migrate/pending-check: the changes that wait for a
// restart. They can make a live migration fail.
func pendingChanges(c *api.Call) error {
	m, err := migrationOf(c, false)
	if err != nil {
		return err
	}
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, m.cluster, m.path("/pending"))
	if err != nil {
		return err
	}
	changes := []pendingChange{}
	for _, row := range rows {
		key, ok := row["key"].(string)
		removed, _ := loose.Numeric(row["delete"])
		change := pendingChange{Key: key, Value: optional(row["value"]), Pending: optional(row["pending"]), Delete: removed > 0}
		if ok && (change.Pending != nil || change.Delete) {
			changes = append(changes, change)
		}
	}
	return c.JSON(http.StatusOK, body(struct {
		Changes []pendingChange `json:"changes"`
	}{changes}))
}

func optional(v any) *string {
	if v == nil {
		return nil
	}
	text := loose.Text(v)
	return &text
}

// blocker is a disk that snapshots keep from leaving its node.
type blocker struct {
	Volume    string   `json:"volid"`
	Storage   string   `json:"storage"`
	Snapshots []string `json:"snapshots"`
	Reason    string   `json:"reason"`
}

type blockers struct {
	Live    []blocker `json:"live"`
	Offline []blocker `json:"offline"`
}

// snapshotCheck answers GET migrate/snapshot-check.
func snapshotCheck(c *api.Call) error {
	m, err := migrationOf(c, true)
	if err != nil {
		return err
	}
	found, err := m.blockers(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(found))
}

// storages maps the name of each storage of the cluster to its settings.
func (m migration) storages(c *api.Call) (map[string]object, error) {
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, m.cluster, "/storage")
	if err != nil {
		return nil, err
	}
	out := map[string]object{}
	for _, r := range rows {
		if name := loose.Text(r["storage"]); name != "" {
			out[name] = r
		}
	}
	return out, nil
}

// replicatedTo lists the nodes that replication jobs copy the guest to.
func (m migration) replicatedTo(c *api.Call) ([]string, error) {
	jobs, err := proxmox.Get[[]object](c.Context(), c.Proxmox, m.cluster, "/cluster/replication")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, job := range jobs {
		if target := loose.Text(job["target"]); target != "" && loose.Text(job["guest"]) == m.vmid {
			out = append(out, target)
		}
	}
	return out, nil
}

// blockers follows the rules of Proxmox VE 9 for local disks that a snapshot
// holds, so that a refusal can name the reason. Proxmox only says "check log".
func (m migration) blockers(c *api.Call) (blockers, error) {
	none := blockers{Live: []blocker{}, Offline: []blocker{}}
	snapshots, err := m.snapshotConfigs(c, m.cluster)
	if err != nil || len(snapshots) == 0 {
		return none, err
	}
	storages, err := m.storages(c)
	if err != nil {
		return none, err
	}
	replicated := map[string]bool{}
	if m.kind == "qemu" {
		targets, err := m.replicatedTo(c)
		if err != nil {
			return none, err
		}
		if slices.Contains(targets, m.target) {
			replicated = replicable(snapshots, storages)
		}
	}
	return blockers{
		Live:    m.held(snapshots, storages, replicated, true),
		Offline: m.held(snapshots, storages, replicated, false),
	}, nil
}

var (
	notReplicated = regexp.MustCompile(`(?:^|,)replicate=0(?:,|$)`)
	cdrom         = regexp.MustCompile(`(?:^|,)media=cdrom(?:,|$)`)
)

func storageOf(volume string) string { name, _, _ := strings.Cut(volume, ":"); return name }

// copiesDatasets reports whether a type of storage can replicate, and send its
// snapshots to another node.
func copiesDatasets(storageType any) bool { return storageType == "zfspool" || storageType == "btrfs" }

var sharedTypes = []string{"rbd", "cephfs", "nfs", "cifs", "glusterfs", "iscsi", "iscsidirect", "zfs", "pbs"}

// isShared goes by the type too, because Proxmox can leave out the flag while
// the cluster changes.
func isShared(storage object) bool {
	return loose.Truthy(storage["shared"]) || slices.Contains(sharedTypes, loose.Text(storage["type"]))
}

func replicable(snapshots []snapshotConfig, storages map[string]object) map[string]bool {
	out := map[string]bool{}
	for _, s := range snapshots {
		for _, line := range s.config {
			text, _ := line.(string)
			volume := volumeOf(text)
			if volume != "" && !notReplicated.MatchString(text) && copiesDatasets(storages[storageOf(volume)]["type"]) {
				out[volume] = true
			}
		}
	}
	return out
}

func (m migration) held(snapshots []snapshotConfig, storages map[string]object, replicated map[string]bool, live bool) []blocker {
	by := map[string][]string{} // volume to snapshots
	for _, s := range snapshots {
		for key, line := range s.config {
			text, _ := line.(string)
			volume := volumeOf(text)
			// Bind mounts of a container and empty drives have no volume.
			if !diskKey.MatchString(key) || unusedKey.MatchString(key) || cdrom.MatchString(text) || !strings.Contains(volume, ":") || strings.HasPrefix(volume, "/") {
				continue
			}
			if !slices.Contains(by[volume], s.name) {
				by[volume] = append(by[volume], s.name)
			}
		}
	}
	out := []blocker{}
	for volume, names := range by {
		storage, known := storages[storageOf(volume)]
		if !known || isShared(storage) {
			continue // Proxmox decides about a storage we do not know
		}
		kind, qcow2 := storage["type"], strings.HasSuffix(volume, ".qcow2")
		var follows bool
		if m.kind == "lxc" {
			follows = copiesDatasets(kind)
		} else {
			follows = kind == "zfspool" || kind == "btrfs" && !qcow2 && !strings.HasSuffix(volume, ".vmdk") ||
				qcow2 && !loose.Truthy(storage["snapshot-as-volume-chain"])
		}
		target, chosen := storages[m.storage]
		reason := ""
		switch {
		case !follows:
			reason = "storage"
		case chosen && copiesDatasets(kind) && target["type"] != kind:
			reason = "target"
		case m.kind == "qemu" && live && !replicated[volume]:
			reason = "live"
		default:
			continue
		}
		out = append(out, blocker{volume, storageOf(volume), names, reason})
	}
	slices.SortFunc(out, func(a, b blocker) int { return loose.Compare(a.Volume, b.Volume) })
	return out
}

var blockerText = map[string]string{
	"live":    "blocks a live migration, PVE only moves local snapshots offline: shut the guest down to migrate it with its snapshots, or delete them",
	"storage": "cannot follow the guest to another node from this storage type: delete the snapshots or move the disk to shared storage first",
	"target":  "can only be sent to a storage of the same type: keep the current storage or delete the snapshots",
}

type disk struct {
	ID         string `json:"id"`
	Volume     string `json:"volid"`
	replicable bool
}

// plan is what becomes of the storage chosen for the disks. Proxmox drops it
// without a word for a guest under high availability and for replicated disks,
// and still reports success.
type plan struct {
	Kind    string   `json:"kind"` // "direct", "move-first" or "blocked"
	Disks   []disk   `json:"disks,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Volumes []string `json:"volids,omitempty"`

	address string // the public one that keeps the guest where it is
}

// noPublicNetwork is a target without the network of the public address of the guest.
const noPublicNetwork = "public-network"

var direct = plan{Kind: "direct"}

// storageCheck answers GET migrate/storage-check.
func storageCheck(c *api.Call) error {
	m, err := migrationOf(c, true)
	if err != nil {
		return err
	}
	p, err := m.plan(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(p))
}

func (m migration) plan(c *api.Call) (plan, error) {
	if address, err := m.lacksPublic(c); err != nil {
		return plan{}, err
	} else if address != "" {
		return plan{Kind: "blocked", Reason: noPublicNetwork, address: address}, nil
	}
	if m.storage == "" {
		return direct, nil
	}
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, m.cluster, m.path("/config"))
	if err != nil {
		return plan{}, err
	}
	storages, err := m.storages(c)
	if err != nil {
		return plan{}, err
	}
	services, err := proxmox.Get[[]object](c.Context(), c.Proxmox, m.cluster, "/cluster/ha/resources")
	if err != nil {
		return plan{}, err
	}
	targets, err := m.replicatedTo(c)
	if err != nil {
		return plan{}, err
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, m.cluster, m.path("/status/current"))
	if err != nil {
		return plan{}, err
	}
	service := map[string]string{"qemu": "vm:", "lxc": "ct:"}[m.kind] + m.vmid
	available := slices.ContainsFunc(services, func(s object) bool { return s["sid"] == service })
	return m.decide(config, storages, available, targets, now["status"] == "running"), nil
}

// decide works out the plan. underHA is whether high availability manages the
// guest, and replicatedTo has the targets of its replication jobs.
func (m migration) decide(config object, storages map[string]object, underHA bool, replicatedTo []string, running bool) plan {
	var disks []disk // those the storage is for
	for key, line := range config {
		text, _ := line.(string)
		volume := volumeOf(text)
		name := storageOf(volume)
		if !diskKey.MatchString(key) || cdrom.MatchString(text) || !strings.Contains(volume, ":") || name == "" || name == m.storage || isShared(storages[name]) {
			continue
		}
		disks = append(disks, disk{key, volume, copiesDatasets(storages[name]["type"]) && !notReplicated.MatchString(text)})
	}
	if len(disks) == 0 {
		return direct
	}
	slices.SortFunc(disks, func(a, b disk) int { return loose.Compare(a.ID, b.ID) })
	blocked := func(reason string, which func(disk) bool) plan {
		p := plan{Kind: "blocked", Reason: reason}
		for _, d := range disks {
			if which(d) {
				p.Volumes = append(p.Volumes, d.Volume)
			}
		}
		return p
	}
	every := func(disk) bool { return true }
	tpm := func(d disk) bool { return strings.HasPrefix(d.ID, "tpmstate") }

	// A replicated disk stays where its copy is. Moving one of a guest under
	// high availability would break the job, wherever that copies to.
	copied := func(d disk) bool { return d.replicable }
	if (slices.Contains(replicatedTo, m.target) || underHA && len(replicatedTo) > 0) && slices.ContainsFunc(disks, copied) {
		return blocked("replicated", copied)
	}
	target := storages[m.storage]
	switch {
	case !underHA:
		return direct
	case target == nil || !isShared(target) || !onNode(target, m.node):
		return blocked("ha-target-not-shared", every)
	case running && m.kind == "lxc":
		return blocked("ha-running-container", every)
	case running && slices.ContainsFunc(disks, tpm):
		return blocked("ha-tpm-running", tpm)
	}
	return plan{Kind: "move-first", Disks: disks}
}

func onNode(storage object, node string) bool {
	nodes := loose.Text(storage["nodes"])
	return nodes == "" || slices.ContainsFunc(strings.Split(nodes, ","), func(n string) bool { return strings.TrimSpace(n) == node })
}

const haDropsStorage = "HA-managed and PVE ignores a target storage for an HA migration. "

var planText = map[string]string{
	"ha-target-not-shared": "this guest is " + haDropsStorage + "The disks can only be moved beforehand to a shared storage available on the source node: pick one, or remove the guest from HA",
	"ha-running-container": "this container is " + haDropsStorage + "Its volumes can only be moved while it is stopped: stop it, or remove it from HA",
	"ha-tpm-running":       "this VM is " + haDropsStorage + "Its TPM state can only be moved while the VM is stopped: shut it down, or remove it from HA",
	"replicated":           "a replication job holds these volumes on their storage, and PVE keeps them there when migrating: keep the current storage, or remove the replication job first",
}

// refusal says why the migration must not start as asked, or nil.
func (p plan) refusal(storage, target string) error {
	var code, text string
	if p.address != "" {
		return held.Refuse("This guest has %s, and the node %s does not have that network. Choose another node, or take the address off first.", p.address, target)
	}
	switch p.Kind {
	case "direct":
		return nil
	case "move-first":
		var ids []string
		for _, d := range p.Disks {
			ids = append(ids, d.ID)
		}
		code = "TARGET_STORAGE_NEEDS_DISK_MOVE"
		text = "This guest is " + haDropsStorage + "Move " + strings.Join(ids, ", ") + " to " + storage + " first (disk move), then migrate without a target storage."
	default:
		code = "TARGET_STORAGE_NOT_APPLICABLE"
		text = fmt.Sprintf("Target storage %s cannot be applied to %s: %s.", storage, strings.Join(p.Volumes, ", "), planText[p.Reason])
	}
	return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": text, "code": code, "plan": p}}
}

// migrate answers POST migrate.
func migrate(c *api.Call) error {
	m := migration{guest: fromPath(c)}
	if err := m.openMigration(c); err != nil {
		return err
	}
	var in any
	if err := c.Decode(&in); err != nil {
		return err
	}
	online, err := m.read(in)
	if err != nil {
		return err
	}
	if m.cluster, err = m.open(c, false); err != nil {
		return err
	}

	// When a check cannot be made, Proxmox decides.
	if held, err := m.heldNow(c); err != nil {
		c.Log.Warn("migration starts without the check of its snapshots", "connection", m.conn, "vmid", m.vmid, "error", err)
	} else if len(held) > 0 {
		var text []string
		for _, b := range held {
			text = append(text, fmt.Sprintf("Snapshot(s) %s on local volume %s %s.", strings.Join(b.Snapshots, ", "), b.Volume, blockerText[b.Reason]))
		}
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": strings.Join(text, " "), "code": "SNAPSHOTS_BLOCK_MIGRATION", "blockers": held}}
	}
	// Proxmox knows nothing of public addresses, so without this check nothing starts.
	if address, err := m.lacksPublic(c); err != nil {
		return err
	} else if address != "" {
		return plan{address: address}.refusal(m.storage, m.target)
	}
	if p, err := m.plan(c); err != nil {
		c.Log.Warn("migration starts without the check of its storage", "connection", m.conn, "vmid", m.vmid, "error", err)
	} else if err := p.refusal(m.storage, m.target); err != nil {
		return err
	}

	form := proxmox.Form{{"target", m.target}}
	if m.kind == "qemu" {
		// Proxmox ignores with-local-disks when there are none, and fails
		// without it when there are some.
		form.Add("online", map[bool]string{true: "1", false: "0"}[online])
		form.Add("with-local-disks", "1")
		if m.storage != "" {
			form.Add("targetstorage", m.storage)
		}
	} else {
		if online {
			form.Add("restart", "1")
		}
		if m.storage != "" {
			form.Add("target-storage", m.storage)
		}
	}
	upid, err := change(c, m.cluster, http.MethodPost, m.path("/migrate"), form)
	if err != nil {
		return err
	}
	if err := m.record(c, "migrate", map[string]any{"sourceNode": m.node, "targetNode": m.target, "online": online}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": upid, "message": "Migration of VM " + m.vmid + " to " + m.target + " started"})
}

// heldNow returns the blockers for the state the guest is in: a running virtual
// machine always migrates live.
func (m migration) heldNow(c *api.Call) ([]blocker, error) {
	found, err := m.blockers(c)
	if err != nil || len(found.Live) == 0 && len(found.Offline) == 0 || m.kind == "lxc" {
		return found.Offline, err
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, m.cluster, m.path("/status/current"))
	if err != nil {
		return nil, err
	}
	if now["status"] == "running" {
		return found.Live, nil
	}
	return found.Offline, nil
}

// read takes the target, the storage and whether to migrate live from a body,
// and describes what is wrong in the words of Node's schema.
func (m *migration) read(in any) (online bool, err error) {
	fields, forms := map[string][]string{}, []string{}
	kind := func(v any, there bool) string {
		switch v.(type) {
		case nil:
			if there {
				return "null"
			}
			return "undefined"
		case string:
			return "string"
		case bool:
			return "boolean"
		case []any:
			return "array"
		case map[string]any:
			return "object"
		}
		return "number"
	}
	o, isObject := in.(map[string]any)
	if !isObject {
		forms = append(forms, "Invalid input: expected object, received "+kind(in, true))
	} else {
		expect := func(name, want string, optional bool) any {
			v, there := o[name]
			if got := kind(v, there); got != want && (there || !optional) {
				fields[name] = []string{"Invalid input: expected " + want + ", received " + got}
			}
			return v
		}
		m.target, _ = expect("target", "string", false).(string)
		if fields["target"] == nil && m.target == "" {
			fields["target"] = []string{"Target node is required"}
		}
		online = true
		if v, ok := expect("online", "boolean", true).(bool); ok {
			online = v
		}
		m.storage, _ = expect("targetstorage", "string", true).(string)
		expect("withLocalDisks", "boolean", true)
	}
	if len(fields)+len(forms) > 0 {
		return false, &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{
			"error": "Invalid input", "details": map[string]any{"formErrors": forms, "fieldErrors": fields},
		}}
	}
	return online, nil
}
