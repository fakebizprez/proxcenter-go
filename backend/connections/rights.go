package connections

import (
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// right is a group of Proxmox privileges ProxCenter needs at a path, and the
// features that stop without them.
type right struct {
	id, path   string
	core       bool // nothing works without it
	privileges []string
	features   []string
}

// agentRight is needed to run programs through a guest agent. Before Proxmox VE 9 it was a
// part of VM.Monitor.
const agentRight, olderAgentRight = "VM.GuestAgent.Unrestricted", "VM.Monitor"

var rights = []right{
	{"cluster-audit", "/", true, []string{"Sys.Audit"}, []string{"inventory", "nodes", "ha", "firewall", "backupJobs", "ceph", "compliance"}},
	{"guest-audit", "/vms", true, []string{"VM.Audit"}, []string{"inventory", "guestConfig", "snapshots", "replication", "firewall"}},
	{"storage-audit", "/storage", true, []string{"Datastore.Audit"}, []string{"inventory", "storage", "ceph"}},
	{"guest-console", "/vms", false, []string{"VM.Console"}, []string{"console"}},
	{"cluster-console", "/", false, []string{"Sys.Console"}, []string{"nodeShell", "ha"}},
	{"guest-power", "/vms", false, []string{"VM.PowerMgmt"}, []string{"guestPower"}},
	{"guest-config", "/vms", false, []string{"VM.Config.Disk", "VM.Config.CPU", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options", "VM.Config.HWType", "VM.Config.CDROM", "VM.Config.Cloudinit"}, []string{"guestConfig", "firewall"}},
	{"guest-create", "/vms", false, []string{"VM.Allocate", "VM.Clone"}, []string{"guestCreate", "templates", "migrationsTarget"}},
	{"guest-snapshot", "/vms", false, []string{"VM.Snapshot", "VM.Snapshot.Rollback"}, []string{"snapshots"}},
	{"guest-migrate", "/vms", false, []string{"VM.Migrate"}, []string{"migrations"}},
	{"guest-backup", "/vms", false, []string{"VM.Backup"}, []string{"backups"}},
	{"storage-allocate-space", "/storage", false, []string{"Datastore.AllocateSpace"}, []string{"guestCreate", "backups", "migrations", "migrationsTarget", "templates"}},
	{"storage-allocate", "/storage", false, []string{"Datastore.Allocate"}, []string{"storage", "replication"}},
	{"storage-template", "/storage", false, []string{"Datastore.AllocateTemplate"}, []string{"templates"}},
	{"cluster-modify", "/", false, []string{"Sys.Modify"}, []string{"backupJobs", "firewall", "ceph", "nodeUpdates", "nodes"}},
	{"cluster-incoming", "/", false, []string{"Sys.Incoming"}, []string{"migrationsTarget"}},
	{"node-power", "/nodes", false, []string{"Sys.PowerMgmt"}, []string{"nodePower"}},
	{"sdn-audit", "/sdn", false, []string{"SDN.Audit"}, []string{"sdn"}},
	{"sdn-allocate", "/sdn", false, []string{"SDN.Allocate"}, []string{"sdn"}},
	// Without it Proxmox hides the bridges of a node, and with them the address
	// to fail over to.
	{"local-bridges", "/sdn/zones/localnetwork", false, []string{"SDN.Audit"}, []string{"failover"}},
	// Proxmox asks for it at every card that is made, changed or taken out.
	{"sdn-use", "/sdn/zones", false, []string{"SDN.Use"}, []string{"guestCreate", "guestConfig", "firewall"}},
	// Load balancers are run through the agent of their machines.
	{"guest-agent", "/vms", false, []string{agentRight}, []string{"balancers"}},
	{"pool-audit", "/pool", false, []string{"Pool.Audit"}, []string{"pools"}},
	{"pool-allocate", "/pool", false, []string{"Pool.Allocate"}, []string{"pools"}},
	{"mapping-audit", "/mapping", false, []string{"Mapping.Audit"}, []string{"hardwareMappings", "notifications"}},
	{"mapping-modify", "/mapping", false, []string{"Mapping.Modify"}, []string{"notifications"}},
}

// outsidePVEAdmin are the privileges the role PVEAdmin does not have.
var outsidePVEAdmin = []string{"Sys.PowerMgmt", "Sys.AccessNetwork", "Sys.Incoming", "Permissions.Modify", "Realm.Allocate"}

// holds reports whether a token has a privilege at a path. The nearest path
// Proxmox lists decides, and above the path itself only what is passed on.
func holds(permissions object, path, privilege string) bool {
	for at := path; ; {
		if entry, ok := permissions[at].(object); ok {
			v, listed := entry[privilege]
			return listed && (v == 1.0 || at == path && v == 0.0)
		}
		if at == "/" {
			return false
		}
		if at = at[:strings.LastIndex(at, "/")]; at == "" {
			at = "/"
		}
	}
}

// grantCommand is what to type on a node to give a token the missing
// privileges. The user needs them too, and a token with separate privileges
// needs its own. separate is nil when that is not known.
func grantCommand(path, token string, missing []string, separate *bool) string {
	role, custom := "PVEAdmin", []string{}
	for _, p := range missing {
		if slices.Contains(outsidePVEAdmin, p) {
			custom = append(custom, p)
		}
	}
	var steps []string
	if len(custom) > 0 {
		role = "ProxCenter"
		steps = append(steps, `pveum role add ProxCenter -privs "`+strings.Join(custom, ",")+`"`)
	}
	user, _, isToken := strings.Cut(token, "!")
	steps = append(steps, "pveum aclmod "+path+" -user "+user+" -role "+role)
	if isToken && (separate == nil || *separate) {
		steps = append(steps, "pveum aclmod "+path+" -token '"+token+"' -role "+role)
	}
	return strings.Join(steps, " ; ")
}

// judgeRights compares what a token may do with what ProxCenter needs.
func judgeRights(permissions object, token string, separate *bool) []item {
	user, _, _ := strings.Cut(token, "!")
	none, some := "privileges.none", "privileges.missing"
	if separate != nil {
		suffix := map[bool]string{true: "Separated", false: "User"}[*separate]
		none, some = none+suffix, some+suffix
	}
	any := false
	for _, v := range permissions {
		entry, _ := v.(object)
		any = any || len(entry) > 0
	}
	if !any {
		return []item{newItem("privileges", "fail", none, object{"tokenId": token, "user": user, "command": grantCommand("/", token, []string{"Sys.Audit"}, separate)})}
	}
	items, count := []item{}, 0
	for _, r := range rights {
		count += len(r.privileges)
		var missing []string
		for _, p := range r.privileges {
			if !holds(permissions, r.path, p) && (p != agentRight || !holds(permissions, r.path, olderAgentRight)) {
				missing = append(missing, p)
			}
		}
		if len(missing) == 0 {
			continue
		}
		status := "warn"
		if r.core {
			status = "fail"
		}
		items = append(items, newItem("privileges."+r.id, status, some, object{"privileges": strings.Join(missing, ", "), "path": r.path, "features": r.features, "tokenId": token, "user": user, "command": grantCommand(r.path, token, missing, separate)}))
	}
	if len(items) == 0 {
		return []item{newItem("privileges", "ok", "privileges.ok", object{"tokenId": token, "count": count})}
	}
	return items
}

// separated reads whether a token has privileges of its own, from what Proxmox
// says about it. It is nil when Proxmox does not say.
func separated(v any) *bool {
	info, _ := v.(object)
	if _, ok := info["privsep"]; !ok {
		return nil
	}
	n, _ := loose.Numeric(info["privsep"])
	is := n == 1
	return &is
}
