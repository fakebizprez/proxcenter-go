// Package clusters shows what is on a Proxmox VE connection: its firewall,
// pools, networks, guests, storages, graphs and the files in its backups, and changes
// its pools and storages. Ported from legacy/frontend/src/app/api/v1/connections/[id].
//
// Intended differences from Node:
//
//   - A user whose only grants are on tags, pools or guests gets in when the
//     cluster itself shows a guest of theirs. Node looks in its inventory cache,
//     and refuses everyone while that is empty.
//   - Of the pools granted to such a user, only those whose grant carries the
//     permission of the route count. In Node any grant on a pool does.
//   - The choice of a host for a new guest names the connection: a user whose
//     grants are all elsewhere is refused.
//   - A storage is not removed when the list of nodes cannot be read, unless the
//     caller insists. Node then takes it for unused.
//   - A download from a backup is passed on as it comes. Node keeps the whole
//     file in memory first.
//   - The preview of a large file ends at the limit and names the whole size.
//     Node ends it with the network packet that passes the limit.
//   - A change to a storage or pool that has begun goes on when the caller
//     leaves, with its undo steps and its audit row.
package clusters

import (
	"context"
	"net/http"
	"slices"
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	view     = "connection.view"
	manage   = "connection.manage"
	viewVM   = "vm.view"
	viewNode = "node.view"
)

type (
	row  = map[string]any
	list = []any
	data struct {
		Data any `json:"data"`
	}
)

// Register adds the routes.
func Register(k *api.Kit) {
	read := func(path string, do func(*api.Call) error) {
		k.Path("/api/v1/connections/{id}/"+path, map[string]api.Route{http.MethodGet: {Do: do}})
	}
	for _, part := range []string{"aliases", "groups", "ipset", "options", "rules"} {
		read("firewall/"+part, firewall(part))
	}
	read("version", version)
	read("fingerprint", fingerprint)
	read("networks", networks)
	read("network-choices", networkChoices)
	read("vdc-placement", placement)
	read("resources", (&diskTotals{known: map[string]total{}, busy: map[string]bool{}}).resources)
	read("snapshots", snapshots)
	read("tag-access", tagAccess)
	read("rrd", graph)
	k.Path("/api/v1/connections/{id}/rrd/batch", map[string]api.Route{http.MethodPost: {Do: graphs, NoAudit: "Metrics query (POST for a large body)"}})
	read("file-restore", listBackup)
	read("file-restore/download", downloadBackup)
	read("file-restore/preview", previewBackup)
	read("replicable-vms", replicable)
	read("replication-storages", replicationStorages)

	k.Path("/api/v1/connections/{id}/storage", map[string]api.Route{
		http.MethodGet:  {Do: listStorages, Token: "storage-connection-list"},
		http.MethodPost: {Do: addStorage, Token: "storage-attach-pbs", Audit: &audit.Route{Category: "storage", ResourceType: "storage", ResourceParam: "id"}},
	})
	one := &audit.Route{Category: "storage", ResourceType: "storage", ResourceParam: "storage"}
	k.Path("/api/v1/connections/{id}/storage/{storage}", map[string]api.Route{
		http.MethodGet:    {Do: readStorage, Token: "storage-config-read"},
		http.MethodPut:    {Do: changeStorage, Token: "storage-update", Audit: one},
		http.MethodDelete: {Do: removeStorage, Token: "storage-detach", Audit: one},
	})

	rows := &audit.Route{Category: "connections", ResourceType: "pool", ResourceParam: "id"}
	k.Path("/api/v1/connections/{id}/pools", map[string]api.Route{
		http.MethodGet:    {Do: listPools, Token: "pools-list"},
		http.MethodPost:   {Do: createPool, Token: "pool-create", Audit: rows},
		http.MethodPut:    {Do: changePool, Token: "pool-update", Audit: rows},
		http.MethodDelete: {Do: deletePool, Token: "pool-delete", Audit: rows},
	})
}

// cluster is a connection being read for a request.
type cluster struct {
	*api.Call
	ctx  context.Context
	id   string
	conn proxmox.Connection
}

// open checks a permission on the whole connection and loads it.
func open(c *api.Call, permission string) (cluster, error) {
	id := c.Param("id")
	if err := c.Can(permission, authz.Connection(id)); err != nil {
		return cluster{}, err
	}
	return load(c)
}

func load(c *api.Call) (cluster, error) {
	k := cluster{Call: c, ctx: c.Context(), id: c.Param("id")}
	var err error
	k.conn, err = c.PVE(k.id)
	return k, err
}

func (k cluster) get(path string) (any, error) {
	return proxmox.Get[any](k.ctx, k.Proxmox, k.conn, path)
}

// rows reads a list of objects. isList is false when Proxmox gave something
// else.
func (k cluster) rows(path string) (rows []row, isList bool, err error) {
	v, err := k.get(path)
	if err != nil {
		return nil, false, err
	}
	rows, isList = objects(v)
	return rows, isList, nil
}

func objects(v any) (rows []row, isList bool) {
	all, isList := v.(list)
	for _, v := range all {
		if r, ok := v.(row); ok {
			rows = append(rows, r)
		}
	}
	return rows, isList
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

// or returns the first value JavaScript takes for true, or the last one.
func or(values ...any) any {
	for _, v := range values {
		if loose.Truthy(v) {
			return v
		}
	}
	return values[len(values)-1]
}

func isGuest(r row) bool { return r["type"] == "qemu" || r["type"] == "lxc" }

// visible keeps the guests of a list that the tenant may see.
func visible(infra tenant.Infra, connection string, rows []row) []row {
	var guests []tenant.Guest
	for _, r := range rows {
		if vmid, err := strconv.Atoi(loose.Text(r["vmid"])); err == nil && isGuest(r) {
			guests = append(guests, tenant.Guest{VMID: vmid, Type: text(r["type"]), Node: text(r["node"]), Pool: text(r["pool"])})
		}
	}
	shown, out := infra.PickGuests(connection, guests), []row{}
	for _, r := range rows {
		if isGuest(r) && shown.Has(text(r["type"]), loose.Text(r["vmid"])) {
			out = append(out, r)
		}
	}
	return out
}

// allowed keeps the guests a user holds vm.view on.
func allowed(c *api.Call, connection string, guests []row) ([]row, error) {
	g, err := c.Grants()
	if err != nil {
		return nil, err
	}
	out := []row{}
	for _, r := range guests {
		if tenant.CanGuest(g, viewVM, connection, text(r["node"]), r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// reach lets in a caller who holds a permission on a resource, and also one who
// holds it on tags, pools or guests and has a guest on the connection. The
// second gets the pools they may know, while nil means every pool.
func reach(c *api.Call, permission string, on authz.Resource) (tenant.Set, error) {
	refusal := c.Can(permission, on)
	if refusal == nil {
		return nil, nil
	}
	g, err := c.Grants()
	if err != nil {
		return nil, err
	}
	pools, scopes := tenant.Set{}, g.ScopesFor(permission)
	for _, s := range scopes {
		switch s.Type {
		case authz.ScopeGlobal, authz.ScopeConnection, authz.ScopeNode:
			return nil, refusal // they are held to what they were granted
		case authz.ScopePool:
			pools[s.Target] = struct{}{}
		}
	}
	if len(scopes) == 0 {
		return nil, refusal
	}
	k, err := load(c)
	if err != nil {
		return nil, refusal // it may be a connection they must not know about
	}
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	rows, _, err := k.rows("/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	guests, err := allowed(c, k.id, visible(infra, k.id, rows))
	if err != nil {
		return nil, err
	}
	if len(guests) == 0 {
		return nil, refusal
	}
	for _, r := range guests {
		if pool := text(r["pool"]); pool != "" {
			pools[pool] = struct{}{}
		}
	}
	return pools, nil
}

func firewall(part string) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.NotIaaS(); err != nil {
			return err
		}
		k, err := open(c, viewNode)
		if err != nil {
			return err
		}
		v, err := k.get("/cluster/firewall/" + part)
		if err != nil {
			return err
		}
		if part == "options" {
			if v == nil {
				v = row{}
			}
		} else if _, ok := v.(list); !ok {
			v = list{}
		}
		return c.JSON(http.StatusOK, data{v})
	}
}

func version(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	k, err := open(c, view)
	if err != nil {
		return err
	}
	v, err := k.get("/version")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{v})
}

// sorted returns the names of a set in the order people expect.
func sorted(s tenant.Set) []string {
	out := []string{}
	for name := range s {
		out = append(out, name)
	}
	slices.SortFunc(out, func(a, b string) int {
		if n := loose.Compare(a, b); n != 0 {
			return n
		}
		return slices.Compare([]byte(a), []byte(b))
	})
	return out
}
