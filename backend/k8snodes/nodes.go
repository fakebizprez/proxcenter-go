// Package k8snodes finds the virtual machines behind the nodes of a Kubernetes
// cluster, and whether they are backed up.
//
// The names of nodes come from the cluster, and anyone may import one. So a guest
// is named only to who may view it: a name must not tell what else runs on
// Proxmox.
package k8snodes

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const cluster = "/api/v1/k8s/clusters/{id}"
	k.Path(cluster+"/node-vms", map[string]api.Route{"GET": {Do: showGuests, Token: "k8s-node-vms"}})
	k.Path(cluster+"/node-backups", map[string]api.Route{"GET": {Do: showBackups}})
}

// Guest is a guest of Proxmox.
type Guest struct {
	Connection, ConnectionName string
	VMID                       int
	Name, Node, Type, Status   string
	Pool                       *string
	Tags                       []string
}

func (g Guest) id() string { return strconv.Itoa(g.VMID) }

// Connection is a Proxmox connection.
type Connection struct{ ID, Name string }

// View is what one caller may see of Proxmox.
type View struct {
	grants authz.Grants
	infra  tenant.Infra
	// Connections are those that may hold a guest the caller sees.
	Connections []Connection
}

// ViewOf returns what a caller may see of Proxmox. It has no connection for
// someone who may view no guest.
func ViewOf(c *api.Call) (v View, err error) {
	if v.infra, err = c.Infra(); err != nil {
		return v, err
	}
	if v.grants, err = c.Grants(); err != nil {
		return v, err
	}
	scope := tenant.ScopeOf(v.grants, "vm.view")
	if c.Caller.Kind == principal.Token {
		scope = tenant.AllScope()
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' ORDER BY "createdAt" DESC, id`)
	if err != nil {
		return v, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Connection])
	ids, every := v.infra.Connections()
	v.Connections = slices.DeleteFunc(all, func(conn Connection) bool {
		return !every && !ids.Has(conn.ID) || !c.Caller.Connections.Has(conn.ID) || !scope.MayShowGuests(conn.ID)
	})
	return v, err
}

func (g Guest) pool() string {
	if g.Pool == nil {
		return ""
	}
	return *g.Pool
}

// has reports whether the caller's tenant has a guest.
func (v View) has(g Guest) bool {
	scope, masked := v.infra.Mask()
	return !masked || scope.On(g.Connection).ShowsGuest(g.Node, g.pool())
}

// May reports whether the caller holds a permission on a guest that their tenant
// has. An API token is never told about one, as in Node.
func (v View) May(permission string, g Guest) bool {
	return v.has(g) && tenant.CanGuest(v.grants, permission, g.Connection, g.Node, tenant.Row{"type": g.Type, "vmid": g.id(), "tags": g.Tags, "pool": g.pool()})
}

// memory keeps what the pages of a cluster ask for again and again.
type memory struct {
	guests k8sfind.Cache[[]Guest] // nil when they cannot be read
	jobs   k8sfind.Cache[[]tenant.Row]
}

func remember(k *api.Kit) *memory { return api.Shared(k, func() *memory { return &memory{} }) }

const (
	again    = 30 * time.Second // when to ask a cluster again that did not answer
	patience = 10 * time.Second
)

func read(ctx context.Context, k *api.Kit, connection, path string) ([]tenant.Row, error) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	// The server reads the cluster. What the caller sees is decided afterwards.
	conn, err := k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), connection)
	if err != nil {
		return nil, err
	}
	return proxmox.Get[[]tenant.Row](ctx, k.Proxmox, conn, path)
}

// guestOf reads a row of the list of guests. ok is false when it is not one.
func guestOf(conn Connection, r tenant.Row) (g Guest, ok bool) {
	g = Guest{Connection: conn.ID, ConnectionName: conn.Name, Name: loose.Text(r["name"]), Node: loose.Text(r["node"]), Type: loose.Text(r["type"]), Status: loose.Text(r["status"]), Tags: tenant.Tags(r["tags"])}
	n, _ := loose.Numeric(r["vmid"])
	g.VMID = int(n)
	if pool := loose.Text(r["pool"]); pool != "" {
		g.Pool = &pool
	}
	return g, g.VMID != 0 && g.Node != "" && (g.Type == "qemu" || g.Type == "lxc")
}

// guestsOf returns the guests of a connection without the templates, which never
// run a node. ok is false when it does not answer.
func guestsOf(ctx context.Context, k *api.Kit, conn Connection) (all []Guest, ok bool) {
	m := remember(k)
	if known, there := m.guests.Get(conn.ID + ":"); there {
		return known, known != nil
	}
	rows, err := read(ctx, k, conn.ID, "/cluster/resources?type=vm")
	if err != nil {
		if ctx.Err() == nil {
			m.guests.Put(conn.ID+":", nil, again)
		}
		return nil, false
	}
	all = []Guest{}
	for _, r := range rows {
		if g, ok := guestOf(conn, r); ok && r["template"] != 1.0 {
			all = append(all, g)
		}
	}
	m.guests.Put(conn.ID+":", all, time.Minute)
	return all, true
}

// Link is a node with the guest that runs it.
type Link struct {
	Node           string `json:"node"`
	How            string `json:"link"` // recorded, name or none
	Connection     string `json:"connectionId,omitempty"`
	ConnectionName string `json:"connectionName,omitempty"`
	Host           string `json:"pveNode,omitempty"`
	VMID           int    `json:"vmid,omitempty"`
	Type           string `json:"type,omitempty"`
	Reason         string `json:"reason,omitempty"` // why there is none

	guest *Guest
}

// Recorded is the guest a node was deployed on.
type Recorded struct {
	Node, Connection string
	VMID             int
}

// RecordedOf returns where ProxCenter deployed the nodes of a cluster.
func RecordedOf(ctx context.Context, db k8s.Querier, cluster string) ([]Recorded, error) {
	rows, err := db.Query(ctx, `SELECT node_name, connection_id, vmid FROM kubernetes_cluster_nodes WHERE cluster_id = $1`, cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Recorded])
}

// Short is the name of a machine without its domain, because "Worker-1.lab.local"
// and "worker-1" are the same one.
func Short(name string) string {
	name, _, _ = strings.Cut(strings.ToLower(name), ".")
	return name
}

// Links finds the guest behind each node: the recorded one, or else the only one
// of the same name among those the caller may see.
func Links(c *api.Call, cluster string, nodes []string) ([]Link, error) {
	v, err := ViewOf(c)
	if err != nil {
		return nil, err
	}
	out := []Link{}
	if len(v.Connections) == 0 {
		for _, node := range nodes {
			out = append(out, Link{Node: node, How: "none", Reason: "no_visibility"})
		}
		return out, nil
	}
	recorded, err := RecordedOf(c.Context(), c.DB, cluster)
	if err != nil {
		return nil, err
	}
	lists, answered := make([][]Guest, len(v.Connections)), make([]bool, len(v.Connections))
	k8sfind.Each(len(v.Connections), 8, func(i int) { lists[i], answered[i] = guestsOf(c.Context(), c.Kit, v.Connections[i]) })
	guests := slices.Concat(lists...)
	for _, node := range nodes {
		out = append(out, v.link(node, recorded, guests, answered))
	}
	return out, nil
}

func (v View) link(node string, recorded []Recorded, guests []Guest, answered []bool) Link {
	none := func(reason string) Link { return Link{Node: node, How: "none", Reason: reason} }
	found := func(how string, g *Guest) Link {
		return Link{Node: node, How: how, Connection: g.Connection, ConnectionName: g.ConnectionName, Host: g.Node, VMID: g.VMID, Type: g.Type, guest: g}
	}
	if i := slices.IndexFunc(recorded, func(r Recorded) bool { return r.Node == node }); i >= 0 {
		r := recorded[i]
		if j := slices.IndexFunc(guests, func(g Guest) bool { return g.Connection == r.Connection && g.VMID == r.VMID }); j >= 0 {
			if !v.May("vm.view", guests[j]) {
				return none("forbidden")
			}
			return found("recorded", &guests[j])
		}
		switch i := slices.IndexFunc(v.Connections, func(conn Connection) bool { return conn.ID == r.Connection }); {
		case i < 0:
			return none("forbidden")
		case !answered[i]:
			return none("connection_unavailable")
		}
		return none("gone")
	}
	var same []*Guest
	for i := range guests {
		if Short(guests[i].Name) == Short(node) && v.May("vm.view", guests[i]) {
			same = append(same, &guests[i])
		}
	}
	switch len(same) {
	case 0:
		return none("no_match")
	case 1:
		return found("name", same[0])
	}
	return none("ambiguous")
}

// names lists the nodes of a cluster.
func names(ctx context.Context, client *k8s.Client) ([]string, error) {
	list, err := client.List(ctx, "/api/v1/nodes", nil)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, n := range list.Items {
		out = append(out, k8s.Name(n))
	}
	return out, nil
}

func showGuests(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	nodes, err := names(c.Context(), client)
	if err != nil {
		return k8s.Refuse(err)
	}
	links, err := Links(c, cl.ID, nodes)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"nodes": links})
}
