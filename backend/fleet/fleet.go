// Package fleet lists the clusters, nodes and storages of every connection a
// caller may see. It asks the clusters each time.
package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Path("/api/v1/clusters", map[string]api.Route{"GET": {Do: clusters}})
	k.Path("/api/v1/hosts", map[string]api.Route{"GET": {Do: hosts}})
	k.Path("/api/v1/storage", map[string]api.Route{"GET": {Do: storages, Token: "storage-list"}})
}

// Connection is a connection to Proxmox VE.
type Connection struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tenant string `json:"tenantId"`
}

// Row is an object as Proxmox gives it.
type Row = tenant.Row

func query(c *api.Call, where string, args ...any) ([]Connection, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, tenant_id FROM "Connection" WHERE type = 'pve' AND `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list the connections: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Connection])
	if err != nil {
		return nil, fmt.Errorf("list the connections: %w", err)
	}
	return found, nil
}

// Owned lists the connections of the caller's tenant, the newest first.
func Owned(c *api.Call) ([]Connection, error) {
	return query(c, `tenant_id = $1 ORDER BY "createdAt" DESC, id`, c.Caller.Tenant)
}

// Visible lists the connections the tenant may see, also through a virtual
// datacenter, the oldest first.
func Visible(c *api.Call, infra tenant.Infra) ([]Connection, error) {
	ids, all := infra.Connections()
	return query(c, `($1 OR id = ANY($2)) ORDER BY "createdAt", id`, all, ids.Sorted())
}

// atOnce is how many clusters are asked at the same time.
const atOnce = 16

// Each runs f for every item, a few at a time.
func Each[T any](items []T, f func(int, T)) {
	var (
		work sync.WaitGroup
		slot = make(chan struct{}, atOnce)
	)
	for i, item := range items {
		slot <- struct{}{}
		work.Go(func() {
			defer func() { <-slot }()
			f(i, item)
		})
	}
	work.Wait()
}

// Open loads a connection after the caller's right to it was checked.
func Open(ctx context.Context, k *api.Kit, id string) (proxmox.Connection, error) {
	return k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
}

// Rows reads a list from Proxmox. An answer that is no list is an empty one,
// and so is an item that is no object.
func Rows(ctx context.Context, k *api.Kit, conn proxmox.Connection, path string) ([]Row, error) {
	data, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Path: path})
	if err != nil {
		return nil, err
	}
	return Objects(data), nil
}

// Objects reads a list of objects and leaves out anything else.
func Objects(data json.RawMessage) []Row {
	var items []any
	_ = json.Unmarshal(data, &items)
	out := make([]Row, 0, len(items))
	for _, item := range items {
		if row, ok := item.(map[string]any); ok {
			out = append(out, row)
		}
	}
	return out
}

// Number reads a figure as Number(value || 0) does.
func Number(v any) float64 {
	n, _ := loose.Numeric(v)
	return n
}

// Text returns a text, or "" for anything else.
func Text(v any) string { s, _ := v.(string); return s }

// Hosting returns the nodes of a cluster that run a guest on which the caller
// holds the permission. Tag and pool grants reach a node only that way.
func Hosting(g authz.Grants, permission, connection string, guests []Row) tenant.Set {
	names := []string{}
	for _, guest := range guests {
		if kind := guest["type"]; (kind == "qemu" || kind == "lxc") && tenant.CanGuest(g, permission, connection, Text(guest["node"]), guest) {
			names = append(names, Text(guest["node"]))
		}
	}
	return tenant.NewSet(names...)
}

func online(nodes []Row) (n int) {
	return len(slices.DeleteFunc(slices.Clone(nodes), func(r Row) bool { return r["status"] != "online" }))
}
