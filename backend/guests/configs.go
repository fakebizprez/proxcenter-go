package guests

import (
	"context"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func inventoryOf(k *api.Kit) *inventory {
	return api.Shared(k, func() *inventory { return &inventory{agents: &agents{}} })
}

// AddDiskTotals sets "diskTotal" on every guest of a cluster: the size of all
// its disks, which only its configuration tells. It uses the copies the list of
// guests has, and reads those that are missing or old. Without wait, it sets
// what is known and reads the rest for the next caller. all are the guests of
// the cluster as Proxmox lists them, and online the nodes that are up, or nil
// when that is not known.
func AddDiskTotals(ctx context.Context, k *api.Kit, conn proxmox.Connection, all []map[string]any, online map[string]bool, wait bool) {
	known := inventoryOf(k).of(conn)
	rows := make([]*row, len(all))
	for i, r := range all {
		rows[i] = rowOf(conn.ID, "", "", r)
	}
	if len(all) > 0 {
		known.mu.Lock()
		known.dropGone(all)
		known.mu.Unlock()
	}
	if wait {
		known.readConfigs(ctx, k.Proxmox, conn, rows, online, false)
	} else {
		defer func() { go known.readConfigs(context.WithoutCancel(ctx), k.Proxmox, conn, rows, online, false) }()
	}
	known.mu.Lock()
	defer known.mu.Unlock()
	for i, r := range rows {
		if kept, ok := known.configs[factKey(r.Type, r.VMID)]; ok && kept.facts.Disks != nil {
			all[i]["diskTotal"] = *kept.facts.Disks
		}
	}
}
