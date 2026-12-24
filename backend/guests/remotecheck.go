package guests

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
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// issue is something in the way of a move to another cluster.
type issue struct {
	Type    string `json:"type"` // "error" stops the move, "warning" does not
	Code    string `json:"code"`
	Message string `json:"message"`
	Details string `json:"details,omitempty"`
	Context any    `json:"context,omitempty"` // the values in the message, for a translation
	// Remedy is how ProxCenter can clear it.
	Remedy any `json:"remediation,omitempty"`
}

// move is a move to another cluster that is being checked.
type move struct {
	guest
	c        *api.Call
	ctx      context.Context
	from, to proxmox.Connection
	toNode   string
	storage  string
	bridge   string
	landing  int    // the number the guest gets
	stays    bool   // the disks stay on a storage both clusters have
	remove   bool   // the source is deleted afterwards
	config   object // of the guest
	what     string // "VM" or "Container"
	issues   []issue
}

func (m *move) add(kind, code, message, details string, context, remedy any) {
	m.issues = append(m.issues, issue{kind, code, message, details, context, remedy})
}

func (m *move) get(conn proxmox.Connection, path string) (object, error) {
	return proxmox.Get[object](m.ctx, m.c.Proxmox, conn, path)
}

func (m *move) list(conn proxmox.Connection, path string) ([]object, error) {
	return proxmox.Get[[]object](m.ctx, m.c.Proxmox, conn, path)
}

func (m *move) target(rest string) string { return "/nodes/" + proxmox.Escape(m.toNode) + rest }

func find(rows []object, name string, value any) object {
	for _, r := range rows {
		if r[name] == value {
			return r
		}
	}
	return nil
}

// check answers POST remote-migrate/check: everything that would stop a move to
// another cluster, or that someone should know before.
func (r *remotes) check(c *api.Call) error {
	m, err := moveOf(c)
	if err != nil {
		return err
	}
	if !m.stays {
		if old := r.tooOld(m.ctx, c.Proxmox, m.kind, m.from, m.node, m.to, m.toNode); old != nil {
			m.add("error", "TARGET_TUNNEL_TOO_OLD", "The target cluster must be upgraded to Proxmox VE 9.3 first", old.String(),
				object{"pkg": old.Package, "source": old.Source, "target": old.Target, "required": old.Required}, nil)
		}
	}
	whole, err := m.run()
	if err != nil {
		return err
	}
	count := map[string]int{}
	for _, i := range m.issues {
		count[i.Type]++
	}
	answer := object{"valid": count["error"] == 0, "issues": m.issues}
	if whole {
		answer["summary"] = object{"errors": count["error"], "warnings": count["warning"]}
	}
	return c.JSON(http.StatusOK, answer)
}

// moveOf reads the request and checks the rights on both clusters.
func moveOf(c *api.Call) (*move, error) {
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	m := &move{guest: fromPath(c), c: c, ctx: c.Context(), issues: []issue{}, what: "VM"}
	switch m.kind {
	case "qemu":
	case "lxc":
		m.what = "Container"
	default:
		return nil, bad("Unsupported guest type")
	}
	if !validNames(m.guest) {
		return nil, bad("Invalid node name or vmid")
	}
	if err := c.Can("vm.migrate", m.resource()); err != nil {
		return nil, err
	}
	in, _, err := objectOf(c)
	if err != nil {
		return nil, err
	}
	if in == nil {
		return nil, bad("Invalid JSON body")
	}
	m.stays, m.remove = in["handover"] == true, in["deleteSource"] == true
	connection, ok1 := in["targetConnectionId"].(string)
	storage, ok2 := in["targetStorage"].(string)
	bridge, ok3 := in["targetBridge"].(string)
	switch {
	case !loose.Truthy(in["targetConnectionId"]), !loose.Truthy(in["targetNode"]), !m.stays && !loose.Truthy(in["targetStorage"]), !loose.Truthy(in["targetBridge"]):
		return nil, bad("Missing required parameters")
	case !ok1, !m.stays && !ok2, !ok3:
		return nil, bad("Invalid target parameters")
	}
	if m.toNode, err = nodessh.NodeName(in.String("targetNode")); err != nil {
		return nil, bad("Invalid target node name")
	}
	m.storage, m.bridge = storage, bridge
	m.landing, _ = strconv.Atoi(m.vmid)
	if n, ok := loose.Whole(in["targetVmid"]); ok && !m.stays && n >= 100 && n <= 999999999 {
		m.landing = n
	}
	if err := c.Can("vm.migrate", authz.Connection(connection)); err != nil {
		return nil, err
	}
	if err := mayLeave(c, m.conn, connection); err != nil {
		return nil, err
	}
	if m.from, err = c.PVE(m.conn); err != nil {
		return nil, err
	}
	if m.to, err = c.PVE(connection); err != nil {
		return nil, err
	}
	_, err = m.open(c, false)
	return m, err
}

// run does all checks. whole is false when one failed that the rest needs.
func (m *move) run() (whole bool, err error) {
	if m.config, err = m.get(m.from, m.path("/config")); err != nil {
		m.add("error", "SOURCE_VM_NOT_FOUND", "Cannot retrieve source VM configuration", err.Error(), object{}, nil)
		return false, nil
	}
	disks := inspect(m.config, m.kind)
	if m.stays {
		if err := m.withoutCopy(disks); err != nil {
			return false, err
		}
	}
	m.held()
	if !m.stays {
		m.snapshots()
		if err := m.container(disks); err != nil {
			return false, err
		}
	}
	if err := m.deletion(); err != nil {
		return false, err
	}
	m.processor()
	if !m.targetNode() {
		return false, nil
	}
	if !m.stays {
		m.targetStorage(disks)
	}
	m.targetBridge()
	m.targetGuests()
	m.targetSize()
	return true, nil
}

// held looks for high availability and replication.
func (m *move) held() {
	id := "vm:" + m.vmid
	if m.kind == "lxc" {
		id = "ct:" + m.vmid
	}
	rows, _ := m.list(m.from, "/cluster/ha/resources")
	if r := find(rows, "sid", id); r != nil {
		remedy := object{"kind": "ha", "sid": id, "reversible": true}
		for _, name := range []string{"state", "group"} {
			if loose.Truthy(r[name]) {
				remedy[name] = loose.Text(r[name])
			}
		}
		m.add("error", "HA_ENABLED", "VM is managed by High Availability (HA)",
			"State: "+loose.Text(either(r["state"], "unknown"))+". Remove from HA before migration.", nil, remedy)
		if rules := m.haRules(id); len(rules) > 0 {
			m.add("warning", "HA_RULES_NOT_PORTABLE", fmt.Sprintf("%d HA rule(s) reference this VM and will not be recreated on the target", len(rules)),
				"Rules: "+strings.Join(rules, ", ")+". HA rules point at nodes and resources of the source cluster, so they stay behind.", object{"count": len(rules)}, nil)
		}
	}
	jobs, err := replicationsOf(m.ctx, m.c.Proxmox, m.from, m.vmid)
	if err != nil {
		m.add("warning", "REPLICATION_CHECK_FAILED", "Could not verify PVE replication jobs on the source VM", err.Error(), object{}, nil)
	} else if len(jobs) > 0 {
		var names []string
		var remedy []object
		for _, j := range jobs {
			names = append(names, j.ID+" to "+j.Target)
			job := object{"id": j.ID, "target": j.Target}
			if j.Schedule != "" {
				job["schedule"] = j.Schedule
			}
			remedy = append(remedy, job)
		}
		m.add("error", "REPLICATION_CONFIGURED", fmt.Sprintf("VM has %d replication job(s) that must be removed before cross-cluster migration", len(jobs)),
			"Jobs: "+strings.Join(names, ", ")+". Proxmox refuses to remote-migrate a replicated guest.", nil,
			object{"kind": "replication", "jobs": remedy, "reversible": true})
	}
}

// haRules returns the names of the rules that name a resource. Proxmox VE 8 has
// none.
func (m *move) haRules(id string) (names []string) {
	rows, _ := m.list(m.from, "/cluster/ha/rules")
	for _, r := range rows {
		var members []string
		if list, ok := r["resources"].([]any); ok {
			for _, v := range list {
				members = append(members, loose.Text(v))
			}
		} else {
			for _, part := range strings.Split(loose.Text(r["resources"]), ",") {
				members = append(members, strings.TrimSpace(part))
			}
		}
		if name := loose.Text(r["rule"]); name != "" && slices.Contains(members, id) {
			names = append(names, name)
		}
	}
	return names
}

func (m *move) snapshots() {
	names, err := m.snapshotNames(m.ctx, m.c.Proxmox, m.from)
	if err != nil {
		m.add("warning", "SNAPSHOTS_CHECK_FAILED", "Could not verify snapshots on the source VM", err.Error(), object{}, nil)
	}
	if len(names) == 0 {
		return
	}
	details := "Cross-cluster migration does not support VMs with snapshots. Delete them from the VM's Snapshots tab then retry the migration."
	if m.kind == "lxc" {
		details = "Proxmox refuses to copy a container with snapshots, and only after it stopped it. Delete them from the container's Snapshots tab then retry the migration."
	}
	m.add("error", "SNAPSHOTS_PRESENT", fmt.Sprintf("%s has %d snapshot(s) that must be removed before cross-cluster migration", m.what, len(names)), details, nil,
		object{"kind": "snapshots", "names": names, "reversible": false})
}

// container checks what only a container has: ties to its node, a place in a
// virtual datacenter, and the restart, because it does not move while it runs.
func (m *move) container(disks inspected) error {
	rows, _ := m.list(m.from, "/cluster/resources?type=vm")
	if m.kind != "lxc" {
		return nil
	}
	if len(disks.tied) > 0 {
		keys := strings.Join(disks.tied, ", ")
		m.add("error", "NOT_PORTABLE", "The container is bound to its node or locked ("+keys+")",
			"Bind mounts and host devices do not exist on another cluster, even marked shared, and a lock means a task still holds the container. Remove them, or move the data to a volume on a Proxmox storage, then retry.",
			object{"keys": keys}, nil)
	}
	now, _ := m.get(m.from, m.path("/status/current"))
	for _, r := range rows {
		pool := loose.Text(r["pool"])
		if !sameID(r["vmid"], m.vmid) || pool == "" {
			continue
		}
		var name string
		err := m.c.DB.QueryRow(m.ctx, `SELECT name FROM vdcs WHERE connection_id = $1 AND pve_pool_name = $2 AND enabled ORDER BY created_at LIMIT 1`, m.conn, pool).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		m.add("error", "CONTAINER_IN_VDC", `The container belongs to vDC "`+name+`": only virtual machines join the vDC on the target cluster`,
			"Moving it would land it outside any vDC on the target. Move it within its cluster, or recreate it in the vDC on the target.", object{"vdc": name}, nil)
		break
	}
	if now["status"] == "running" {
		copied := maps.Clone(m.config)
		maps.DeleteFunc(copied, func(_ string, v any) bool { return strings.HasPrefix(loose.Text(v), "/") }) // folders of the host
		var size any = "?"
		shown := ""
		if n := loose.Round(vdc.AttachedDisks(copied, "lxc")/(1<<30), 1); n != 0 {
			size, shown = n, " ("+loose.Text(n)+" GiB)"
		}
		m.add("warning", "CONTAINER_RESTART", "The container will be stopped, copied"+shown+", then started on the target",
			"Containers do not move live. The downtime lasts the shutdown, the copy of every volume (the whole provisioned size, except ZFS to ZFS) and the start.", object{"size": size}, nil)
	}
	return nil
}

// hasSSH reports whether a connection has SSH switched on, with a key or a
// password.
func (m *move) hasSSH(connection string) (has bool, err error) {
	err = m.c.DB.QueryRow(m.ctx, `SELECT "sshEnabled" AND (coalesce("sshKeyEnc", '') <> '' OR coalesce("sshPassEnc", '') <> '') FROM "Connection" WHERE id = $1`, connection).Scan(&has)
	return has, err
}

// deletion checks whether the source can be deleted, and what stays of it
// without SSH.
func (m *move) deletion() error {
	if m.remove {
		may, err := allowedOr(m.c.Can("vm.delete", m.resource()))
		if err != nil {
			return err
		}
		if !may {
			m.add("error", "DELETE_NOT_ALLOWED", "You are not allowed to delete this guest, so the source cannot be deleted after the migration",
				"Deleting the source needs the vm.delete permission on the guest, on top of vm.migrate. Untick the source deletion, or ask for that permission.", object{"permission": "vm.delete"}, nil)
		}
	}
	if m.stays {
		return nil
	}
	if ssh, err := m.hasSSH(m.conn); err != nil || ssh {
		return err
	}
	if m.remove {
		rights, err := m.get(m.from, "/access/permissions?path=%2F")
		root, _ := rights["/"].(map[string]any)
		if _, may := root["Sys.Modify"]; err == nil && rights != nil && !may {
			m.add("warning", "BACKUP_JOBS_NOT_CLEANED", "The source connection token cannot edit backup jobs: the VMID will stay in them",
				"Without SSH, Proxmox deletes the source itself and ProxCenter then removes the VMID from its pool, ACLs, firewall and backup jobs. Editing backup jobs needs Sys.Modify on /. Remove the VMID from the backup jobs by hand after the migration, or grant that privilege.",
				object{"privilege": "Sys.Modify"}, nil)
		}
		return nil
	}
	command := "qm unlock " + m.vmid
	if m.kind == "lxc" {
		command = "pct unlock " + m.vmid
	}
	m.add("warning", "SOURCE_STAYS_LOCKED", "Without SSH on the source connection, the source stays locked after the migration",
		`Proxmox keeps the source stopped with the "migrate" lock. Release it on the node with "`+command+`", enable SSH on the connection, or delete the source with the migration.`, object{"command": command}, nil)
	return nil
}

func (m *move) model(conn proxmox.Connection, node string) string {
	status, _ := m.get(conn, "/nodes/"+proxmox.Escape(node)+"/status")
	cpu, _ := status["cpuinfo"].(map[string]any)
	return strings.TrimSpace(loose.Text(cpu["model"]))
}

// processor checks cloud-init drives and the processor type. A guest that uses
// the type of its host crashes when it arrives on another model.
func (m *move) processor() {
	if !m.stays {
		for _, key := range sortedKeys(m.config) {
			if line, _ := m.config[key].(string); strings.Contains(line, "cloudinit") {
				m.add("warning", "CLOUD_INIT_DRIVE", "Cloud-init drive detected on "+key, `Cloud-init drives may cause "no export formats" errors. Consider removing before migration.`, object{"drive": key}, nil)
			}
		}
	}
	name, _, _ := strings.Cut(loose.Text(m.config["cpu"]), ",")
	name = strings.TrimSpace(name)
	kind := strings.ToLower(name)
	switch {
	case kind == "":
	case kind == "host" || kind == "max":
		if m.stays {
			return // it starts anew
		}
		source, target := m.model(m.from, m.node), m.model(m.to, m.toNode)
		if source != "" && target != "" && source != target {
			m.add("error", "CPU_HOST_MISMATCH", `VM uses CPU type "`+kind+`" and source/target CPU models differ`,
				"Source: "+source+" — Target: "+target+`. Live migration will crash the VM on the target right after state transfer (same mechanism as vMotion without EVC). Set the VM CPU type to a portable named type (e.g. "x86-64-v3") on the source and cold-reboot the VM, then retry the migration.`,
				object{"cpu": kind}, nil)
			return
		}
		details := "Could not verify source or target CPU model to compare them. Live migration will crash the VM if the physical CPUs differ."
		if source != "" && target != "" {
			details = "Source and target CPUs match (" + source + "), so live migration should work — but any difference in microcode, flags or errata between the two hosts can still crash the guest at handover."
		}
		m.add("warning", "CPU_HOST", `VM uses CPU type "`+kind+`"`, details+` Consider switching the VM CPU type to a portable named type like "x86-64-v3" before migrating.`, object{"cpu": kind}, nil)
	default:
		rows, err := m.list(m.to, m.target("/capabilities/qemu/cpu"))
		if err != nil {
			m.add("warning", "CPU_TYPE_CHECK_FAILED", `Could not verify that CPU type "`+name+`" is available on the target`, err.Error(), object{"cpu": name}, nil)
			return
		}
		if len(rows) == 0 || slices.ContainsFunc(rows, func(r object) bool { return strings.ToLower(loose.Text(r["name"])) == kind }) {
			return
		}
		details := `The target node does not report this CPU type in its QEMU capabilities. Switch the VM to a CPU type available on the target (e.g. "x86-64-v2-AES") before migrating.`
		if strings.HasPrefix(kind, "custom-") {
			details = `"` + name + `" is a custom CPU model defined on the source cluster (/etc/pve/virtual-guest/cpu-models.conf). Define the same model on the target cluster before migrating, or switch the VM to a built-in CPU type.`
		}
		m.add("error", "CPU_TYPE_NOT_ON_TARGET", `CPU type "`+name+`" is not available on target node "`+m.toNode+`"`, details, object{"cpu": name, "node": m.toNode}, nil)
	}
}

// targetNode returns false when the target cluster does not answer.
func (m *move) targetNode() bool {
	rows, err := m.list(m.to, "/nodes")
	if err != nil {
		m.add("error", "TARGET_CLUSTER_UNREACHABLE", "Cannot connect to target cluster", err.Error(), object{}, nil)
		return false
	}
	if n := find(rows, "node", m.toNode); n == nil {
		m.add("error", "TARGET_NODE_NOT_FOUND", `Target node "`+m.toNode+`" not found`, "The specified target node does not exist on the target cluster", object{"node": m.toNode}, nil)
	} else if n["status"] != "online" {
		m.add("error", "TARGET_NODE_OFFLINE", `Target node "`+m.toNode+`" is offline`, "Current status: "+loose.Text(n["status"]), object{"node": m.toNode}, nil)
	}
	return true
}

func (m *move) targetStorage(disks inspected) {
	rows, err := m.list(m.to, m.target("/storage"))
	if err != nil {
		m.add("warning", "TARGET_STORAGE_CHECK_FAILED", "Could not verify target storage", err.Error(), object{}, nil)
		return
	}
	at := object{"storage": m.storage}
	st := find(rows, "storage", m.storage)
	if st == nil {
		m.add("error", "TARGET_STORAGE_NOT_FOUND", `Target storage "`+m.storage+`" not found`, "Storage not available on node "+m.toNode, at, nil)
		return
	}
	content := loose.Text(st["content"])
	switch {
	case content == "":
	case m.kind == "lxc" && !slices.Contains(strings.Split(content, ","), "rootdir"):
		m.add("error", "TARGET_STORAGE_NO_ROOTDIR", `Target storage "`+m.storage+`" cannot store containers`, "Content types: "+content, at, nil)
	case m.kind != "lxc" && !strings.Contains(content, "images"):
		m.add("error", "TARGET_STORAGE_NO_IMAGES", `Target storage "`+m.storage+`" cannot store VM images`, "Content types: "+content, at, nil)
	}
	m.formats(disks, loose.Text(st["type"]))
	if free, ok := st["avail"].(float64); ok && free < 1<<30 {
		text := twoDecimals(free / (1 << 30))
		m.add("warning", "TARGET_STORAGE_LOW_SPACE", `Target storage "`+m.storage+`" has low available space`, "Available: "+text+" GB", object{"storage": m.storage, "free": text}, nil)
	}
}

// formats checks a copy of a guest that does not run. Proxmox writes each disk
// in a format the target storage must read: ZFS has its own, and an iSCSI
// storage reads none. A running virtual machine is copied over the network
// instead.
func (m *move) formats(disks inspected, target string) {
	details := "A container is copied volume by volume in a format both storages support: pick a target storage of a compatible type."
	if m.kind != "lxc" {
		if now, _ := m.get(m.from, m.path("/status/current")); now["status"] == "running" {
			return
		}
		details = "A stopped VM is copied disk by disk in a format both storages support: pick a target storage of a compatible type, or migrate the VM live."
	}
	rows, _ := m.list(m.from, "/storage")
	for _, name := range disks.storages {
		source := loose.Text(find(rows, "storage", name)["type"])
		if !copies(source, target) {
			m.add("error", "STORAGE_FORMAT_MISMATCH", "Proxmox cannot copy a "+source+" disk to the "+target+` storage "`+m.storage+`" offline`, details,
				object{"storage": m.storage, "sourceType": source, "targetType": target}, nil)
			return
		}
	}
}

// copies reports whether Proxmox can copy a disk that is not in use between two
// types of storage. A type it does not know counts as possible.
func copies(source, target string) bool {
	zfs := []string{"zfspool", "zfs"}
	raw := []string{"rbd", "lvm", "lvmthin", "iscsidirect", "dir", "nfs", "cifs", "glusterfs", "cephfs", "btrfs"}
	known := func(kind string) bool { return slices.Contains(zfs, kind) || slices.Contains(raw, kind) }
	if !known(source) || !known(target) {
		return true
	}
	return target != "iscsidirect" && slices.Contains(zfs, source) == slices.Contains(zfs, target)
}

var (
	mtuOption     = regexp.MustCompile(`mtu=([0-9]+)`)
	usualMTU  any = 1500.0
)

func (m *move) targetBridge() {
	rows, err := m.list(m.to, m.target("/network"))
	if err != nil {
		m.add("warning", "TARGET_NETWORK_CHECK_FAILED", "Could not verify target network configuration", err.Error(), object{}, nil)
		return
	}
	b := find(rows, "iface", m.bridge)
	if b == nil {
		m.add("error", "TARGET_BRIDGE_NOT_FOUND", `Target bridge "`+m.bridge+`" not found`, "Bridge not available on node "+m.toNode, object{"bridge": m.bridge}, nil)
		return
	}
	if kind := loose.Text(b["type"]); kind != "bridge" && kind != "OVSBridge" {
		m.add("warning", "TARGET_NOT_A_BRIDGE", `"`+m.bridge+`" is not a bridge interface`, "Type: "+kind, object{"bridge": m.bridge, "kind": kind}, nil)
	}
	most := either(b["mtu"], usualMTU)
	for _, card := range networkCards(m.config) {
		line, _ := m.config[card].(string)
		set := mtuOption.FindStringSubmatch(line)
		if set == nil || !bridgeOf.MatchString(line) {
			set = []string{"", "1500"}
		}
		if size := either(number(set[1]), usualMTU); number(size) > number(most) && bridgeOf.MatchString(line) {
			m.add("error", "MTU_MISMATCH", "MTU mismatch: VM "+card+" has MTU "+loose.Text(size)+", target bridge has MTU "+loose.Text(most),
				"Reduce VM's "+card+" MTU to "+loose.Text(most)+" or less, or increase target bridge MTU", object{"iface": card, "vmMtu": size, "targetMtu": most}, nil)
		}
	}
}

func (m *move) targetGuests() {
	rows, _ := m.list(m.to, "/cluster/resources?type=vm")
	taken := find(rows, "vmid", float64(m.landing))
	if taken == nil {
		return
	}
	id, node := strconv.Itoa(m.landing), loose.Text(taken["node"])
	kind, details := "warning", "Existing VM: "+loose.Text(either(taken["name"], "unnamed"))+" on "+node+". "
	if m.stays {
		kind, details = "error", details+"Without copy the guest keeps its VMID, the one its disks are named after."
	} else {
		details += "Use a different target VMID."
	}
	m.add(kind, "VMID_EXISTS_ON_TARGET", "VMID "+id+" already exists on target cluster", details, object{"vmid": id, "node": node}, nil)
}

func (m *move) targetSize() {
	status, err := m.get(m.to, m.target("/status"))
	if err != nil || status == nil {
		return
	}
	cpu, _ := status["cpuinfo"].(map[string]any)
	memory, _ := status["memory"].(map[string]any)
	cores := number(either(m.config["cores"], 1.0)) * number(either(m.config["sockets"], 1.0))
	if has := number(cpu["cpus"]); cores > has {
		m.add("warning", "INSUFFICIENT_CPU", "VM requires "+loose.Text(cores)+" vCPUs, target has "+loose.Text(has), "VM may have performance issues", object{"needed": cores, "available": has}, nil)
	}
	needed, free := either(m.config["memory"], 512.0), number(memory["free"])/(1<<20)
	if number(needed) > free {
		has := math.Floor(free + 0.5)
		m.add("warning", "INSUFFICIENT_MEMORY", "VM requires "+loose.Text(needed)+" MB RAM, target has "+loose.Text(has)+" MB free", "Consider freeing up memory on target node", object{"needed": needed, "available": has}, nil)
	}
}

// withoutCopy checks a move in which the disks stay where they are, on a
// storage both clusters have, and only the configuration moves.
func (m *move) withoutCopy(disks inspected) error {
	now, _ := m.get(m.from, m.path("/status/current"))
	if now["status"] != "stopped" {
		m.add("error", "GUEST_RUNNING", "The guest must be stopped before it moves without copy",
			"Only its configuration changes cluster: a running guest would keep writing to disks the target is about to own.",
			object{"status": loose.Text(either(now["status"], "unknown"))}, object{"kind": "shutdown", "reversible": true})
	}
	for _, side := range []struct{ name, connection string }{{"source", m.conn}, {"target", m.to.ID}} {
		ssh, err := m.hasSSH(side.connection)
		if err != nil {
			return err
		}
		if !ssh {
			m.add("error", "SSH_REQUIRED", "SSH must be enabled on the "+side.name+" connection", "The move without copy reads and writes the guest configuration file over SSH.", object{"side": side.name}, nil)
		}
	}
	if len(disks.tied) > 0 {
		keys := strings.Join(disks.tied, ", ")
		m.add("error", "NOT_PORTABLE", "The guest is bound to its node or locked ("+keys+")",
			"Host devices, host disks and bind mounts do not exist on another cluster, and a lock means a task still holds the guest.", object{"keys": keys}, nil)
	}
	if len(disks.images) > 0 {
		images := strings.Join(disks.images, ", ")
		m.add("warning", "ISO_DETACHED", "The CD-ROM image will be ejected ("+images+")", "An image on a storage the target does not share cannot follow the guest.", object{"isos": images}, nil)
	}
	var rows []object
	var options object
	var optionsErr error
	var wg sync.WaitGroup
	wg.Go(func() { rows, _ = m.list(m.from, "/cluster/resources?type=vm") })
	wg.Go(func() { options, optionsErr = m.get(m.from, "/cluster/options") })
	wg.Wait()
	for _, r := range rows {
		if pool := loose.Text(r["pool"]); sameID(r["vmid"], m.vmid) && pool != "" {
			m.add("warning", "POOL_NOT_CARRIED", `The guest leaves pool "`+pool+`" and joins no pool on the target`, "", object{"pool": pool}, nil)
			break
		}
	}
	// The source may give the number to a new guest, which would then find the
	// disks of this one under its own name.
	if optionsErr != nil || options == nil {
		return nil
	}
	lower, upper := freeNumbers(options["next-id"])
	if id, _ := strconv.Atoi(m.vmid); id >= lower && id < upper {
		m.add("warning", "VMID_REUSABLE_ON_SOURCE", "VMID "+m.vmid+" becomes free on the source cluster, which can give it to a new guest",
			fmt.Sprintf("The source cluster hands out new IDs from %d to %d (Datacenter options, next free VMID range). A guest created there with this VMID finds the moved disks on the shared storage under its own name: give clusters that share a storage separate ranges.", lower, upper-1),
			object{"vmid": m.vmid, "lower": lower, "last": upper - 1}, nil)
	}
	return nil
}

// freeNumbers returns the range new guests get their number from, the upper end
// not included. Proxmox sends an object or a text such as "lower=100".
func freeNumbers(v any) (lower, upper int) {
	fields, _ := v.(map[string]any)
	if text, ok := v.(string); ok {
		fields = object{}
		for _, part := range strings.Split(text, ",") {
			name, value, _ := strings.Cut(part, "=")
			fields[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	read := func(name string, usual int) int {
		if n, err := strconv.Atoi(strings.TrimSpace(wholeStart.FindString(loose.Text(fields[name])))); err == nil {
			return n
		}
		return usual
	}
	return read("lower", 100), read("upper", 1000000)
}

// inspected is what the configuration of a guest says about a move to another
// cluster.
type inspected struct {
	storages []string // with disks of the guest
	images   []string // CD-ROM images
	tied     []string // options that need this node, or a lock
}

var (
	machineDisk   = regexp.MustCompile(`^(?:(?:ide|sata|scsi|virtio|unused)[0-9]+|efidisk0|tpmstate0|vmstate)$`)
	containerDisk = regexp.MustCompile(`^(?:rootfs|(?:mp|unused)[0-9]+)$`)
	hostDevice    = regexp.MustCompile(`^hostpci[0-9]+$`)
	usbDevice     = regexp.MustCompile(`^usb[0-9]+$`)
	portDevice    = regexp.MustCompile(`^(?:serial|parallel)[0-9]+$`)
	passedDevice  = regexp.MustCompile(`^dev[0-9]+$`)
	storedVolume  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.-]*):(.+)$`)
	isCDROM       = regexp.MustCompile(`(?:^|,)media=cdrom(?:,|$)`)
)

func inspect(config object, kind string) (out inspected) {
	disk := machineDisk
	if kind == "lxc" {
		disk = containerDisk
	}
	for _, key := range sortedKeys(config) {
		value := loose.Text(config[key])
		if !disk.MatchString(key) {
			tied := key == "lock"
			if kind == "lxc" {
				tied = tied || passedDevice.MatchString(key)
			} else {
				tied = tied || hostDevice.MatchString(key) || usbDevice.MatchString(key) && !strings.HasPrefix(value, "spice") ||
					portDevice.MatchString(key) && strings.HasPrefix(value, "/dev/")
			}
			if tied {
				out.tied = append(out.tied, key)
			}
			continue
		}
		// The volume comes first, or as "file=" or "volume=".
		volume, _, _ := strings.Cut(value, ",")
		if strings.Contains(volume, "=") {
			volume = ""
			for _, option := range strings.Split(value, ",") {
				if name, v, _ := strings.Cut(option, "="); volume == "" && (name == "file" || name == "volume") {
					volume = v
				}
			}
		}
		if volume == "cdrom" || strings.HasPrefix(volume, "/") { // the drive, a disk or a folder of the host
			out.tied = append(out.tied, key)
			continue
		}
		m := storedVolume.FindStringSubmatch(volume)
		switch {
		case volume == "none" || m == nil:
		case isCDROM.MatchString(value) && strings.HasPrefix(m[2], "iso/"):
			out.images = append(out.images, volume)
		default:
			addNew(&out.storages, m[1])
		}
	}
	return out
}
