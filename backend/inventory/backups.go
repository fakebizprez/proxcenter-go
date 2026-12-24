package inventory

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	backupsFreshFor = 5 * time.Minute
	backupsUsedFor  = 30 * time.Minute
)

// backup is the newest one of a group.
type backup struct {
	tenant.Namespace
	group string // "vm/100"
	at    float64
}

// readBackups finds the newest backup of every group on a server.
func (i *Inventory) readBackups(ctx context.Context, conn proxmox.Connection) ([]backup, error) {
	data, err := i.askServer(ctx, conn, proxmox.Request{Path: "/admin/datastore"})
	if err != nil {
		return nil, err
	}
	var (
		mu  sync.Mutex
		out []backup
	)
	fleet.Each(fleet.Objects(data), func(_ int, s Row) {
		store := storeName(s)
		if store == "" {
			return
		}
		at := "/admin/datastore/" + proxmox.Escape(store)
		namespaces := []tenant.Namespace{{Datastore: store}}
		listed, _ := i.askServer(ctx, conn, proxmox.Request{Path: at + "/namespace"})
		for _, r := range fleet.Objects(listed) {
			if name := fleet.Text(r["ns"]); name != "" {
				namespaces = append(namespaces, tenant.Namespace{Datastore: store, Namespace: name})
			}
		}
		fleet.Each(namespaces, func(_ int, n tenant.Namespace) {
			newest := map[string]float64{}
			for _, r := range i.ownSnapshots(ctx, conn, n) {
				group := fleet.Text(r["backup-type"]) + "/" + loose.Text(r["backup-id"])
				newest[group] = max(newest[group], fleet.Number(r["backup-time"]))
			}
			mu.Lock()
			defer mu.Unlock()
			for group, when := range newest {
				out = append(out, backup{n, group, when})
			}
		})
	})
	return out, nil
}

// coverage knows the newest backup of the guests of a caller.
type coverage struct {
	byGroup map[string][]owned
	used    map[string]map[string]bool // group: the clusters with such a guest
	// tenant is whether the caller has virtual datacenters only. A backup in a
	// namespace nobody owns is then the provider's, and Node counts it as theirs.
	tenant bool
}

type owned struct {
	backup
	by []string // the clusters that write to the namespace, or nil when unknown
}

func groupOf(g Row) string {
	if g["type"] == "lxc" {
		return "ct/" + vmid(g)
	}
	return "vm/" + vmid(g)
}

// coverage reads what is known of the servers a tenant backs up to. It does
// not wait: a server that was never read is missing the first time.
func (v *viewer) coverage(i *Inventory, all []Source) (coverage, error) {
	scope, masked := v.infra.Mask()
	c := coverage{map[string][]owned{}, map[string]map[string]bool{}, masked}
	reached, every := v.infra.Connections()
	// All guests of the tenant count, also those the caller may not see: a
	// backup that may be of another guest must not pass for one of theirs.
	for _, s := range all {
		if s.Type != "pve" || !every && !reached.Has(s.ID) || !v.Caller.Connections.Has(s.ID) {
			continue
		}
		cluster, _, ok := i.Cluster(v.Context(), s, atOnce, Want{})
		if !ok {
			continue
		}
		nodes := cluster.Rows()
		if masked {
			nodes = v.infra.MaskCluster(cluster.row(s))["nodes"].([]Row)
		}
		for _, n := range nodes {
			for _, g := range n["guests"].([]Row) {
				if group := groupOf(g); g["template"] != true {
					if c.used[group] == nil {
						c.used[group] = map[string]bool{}
					}
					c.used[group][s.ID] = true
				}
			}
		}
	}
	var ids []string
	for _, s := range all {
		own := v.infra.Kind == tenant.Provider || s.Tenant == v.Caller.Tenant || masked && len(scope.Backups[s.ID]) > 0
		if s.Type == "pbs" && own && v.Caller.Connections.Has(s.ID) {
			ids = append(ids, s.ID)
		}
	}
	// A namespace of a virtual datacenter has the backups of its cluster.
	rows, err := i.DB.Query(v.Context(), `SELECT n.pbs_connection_id, n.datastore, n.namespace, coalesce(array_agg(s.pve_connection_id) FILTER (WHERE s.id IS NOT NULL), ARRAY[v.connection_id])
		FROM vdc_pbs_namespaces n JOIN vdcs v ON v.id = n.vdc_id LEFT JOIN vdc_pbs_pve_storages s ON s.vdc_pbs_namespace_id = n.id
		WHERE n.pbs_connection_id = ANY($1) GROUP BY n.id, v.connection_id`, ids)
	if err != nil {
		return c, fmt.Errorf("list the namespaces of virtual datacenters: %w", err)
	}
	type place struct {
		server string
		tenant.Namespace
	}
	var (
		at      place
		by      []string
		writers = map[place][]string{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&at.server, &at.Datastore, &at.Namespace.Namespace, &by}, func() error {
		writers[at] = slices.Clone(by)
		return nil
	}); err != nil {
		return c, fmt.Errorf("list the namespaces of virtual datacenters: %w", err)
	}
	for _, id := range ids {
		conn, err := i.Loader.PBSUnchecked(v.Context(), id)
		if err != nil {
			i.Log.Error("cannot open a connection", "connection", id, "error", err)
			continue
		}
		found, _, _ := copyOf(i, i.backups, conn, backupsFreshFor, backupsUsedFor).get(v.Context(), atOnce, func(ctx context.Context) ([]backup, error) { return i.readBackups(ctx, conn) })
		for _, b := range found {
			c.byGroup[b.group] = append(c.byGroup[b.group], owned{b, writers[place{id, b.Namespace}]})
		}
	}
	for _, backups := range c.byGroup { // in one order, whichever server came first
		slices.SortFunc(backups, func(a, b owned) int {
			return cmp.Or(cmp.Compare(b.at, a.at), strings.Compare(a.Datastore, b.Datastore), strings.Compare(a.Namespace.Namespace, b.Namespace.Namespace))
		})
	}
	return c, nil
}

// newest is the last backup of a guest. Two clusters can have a guest with the
// same number. Only a namespace with a known owner then tells whose backup it
// is, and one that could be of either counts for neither.
func (c coverage) newest(connection string, g Row) (backup, bool) {
	group := groupOf(g)
	for _, b := range c.byGroup[group] {
		if slices.Contains(b.by, connection) || b.by == nil && !c.tenant && len(c.used[group]) < 2 {
			return b.backup, true
		}
	}
	return backup{}, false
}

// ownSnapshots lists the snapshots in one namespace, without those below it.
func (i *Inventory) ownSnapshots(ctx context.Context, conn proxmox.Connection, n tenant.Namespace) []Row {
	path := "/admin/datastore/" + proxmox.Escape(n.Datastore) + "/snapshots"
	if n.Namespace != "" {
		path += "?ns=" + url.QueryEscape(n.Namespace)
	}
	var data json.RawMessage
	data, _ = i.askServer(ctx, conn, proxmox.Request{Path: path, Slow: true})
	return fleet.Objects(data)
}
