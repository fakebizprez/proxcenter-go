// Package inventory shows every cluster, node, guest, storage and backup server
// a caller may see, as one tree, as a live stream of it, and as metrics.
//
// It keeps one copy of each cluster and backup server in memory, for all
// tenants. The copy holds everything, and what a caller may see of it is
// decided for each request. A poller looks at the clusters while someone
// watches the live events, and corrects the copies.
//
// Intended differences from Node:
//
//   - Node has a copy for each tenant and view, so it reads a cluster again for
//     each of them.
//   - A limited user gets the totals and metrics of what they may see, not of
//     the whole tenant.
//   - An event about a guest needs vm.view on that guest. In Node, a grant on
//     one guest shows the events of all guests on its node.
//   - Live events end when the session does, and follow a change of the rights.
//   - When a node joins a cluster, Node also changes the network zones and
//     backup storages of the virtual datacenters there. A read changes nothing
//     in Proxmox here. The node still joins the datacenters in the database.
package inventory

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Row is an object as Proxmox gives it.
type Row = tenant.Row

const (
	freshFor = 2 * time.Minute  // a copy is used as it is
	usedFor  = 15 * time.Minute // a copy is used while a new one is read
)

// Inventory has the copies.
type Inventory struct {
	*api.Kit
	mu       sync.Mutex
	clusters map[string]*kept[*Cluster]
	servers  map[string]*kept[*Server]
	backups  map[string]*kept[[]backup]
	dirty    map[string]bool // clusters whose guests were changed since they were listed
	gone     map[string]time.Time
	poller   *poller
}

// Of returns the inventory of a server.
func Of(k *api.Kit) *Inventory {
	return api.Shared(k, func() *Inventory {
		return &Inventory{
			Kit: k, clusters: map[string]*kept[*Cluster]{}, servers: map[string]*kept[*Server]{}, backups: map[string]*kept[[]backup]{},
			dirty: map[string]bool{}, gone: map[string]time.Time{}, poller: newPoller(),
		}
	})
}

// Register adds the routes.
func Register(k *api.Kit) {
	inv := Of(k)
	k.Path("/api/v1/inventory", map[string]api.Route{"GET": {Do: inv.tree, Token: "inventory-tree"}})
	k.Path("/api/v1/inventory/stream", map[string]api.Route{"GET": {Do: inv.stream}})
	k.Path("/api/v1/inventory/events", map[string]api.Route{"GET": {Do: inv.events}})
	k.Path("/api/v1/inventory/poll", map[string]api.Route{"POST": {Do: inv.poll, NoAudit: "Asks for an immediate inventory refresh after a UI action"}})
	k.Path("/api/v1/public/health", map[string]api.Route{"GET": {Do: inv.health, Token: "public-health"}})
	k.Path("/api/v1/public/metrics", map[string]api.Route{"GET": {Do: inv.metrics, Token: "public-metrics"}})
	k.Background(inv.watch)
	k.OnChange(inv.changed)
}

// Source is a connection.
type Source struct {
	ID, Name, Type      string
	Latitude, Longitude *float64
	Location            *string
	SSH                 bool
	Tenant              string
}

func (i *Inventory) sources(ctx context.Context) ([]Source, error) {
	rows, err := i.DB.Query(ctx, `SELECT id, name, type, latitude, longitude, "locationLabel", "sshEnabled", tenant_id FROM "Connection" ORDER BY "createdAt" DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list the connections: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Source])
	if err != nil {
		return nil, fmt.Errorf("list the connections: %w", err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	there := map[string]bool{}
	for _, s := range found {
		there[s.ID] = true
	}
	forget(i.clusters, there)
	forget(i.servers, there)
	forget(i.backups, there)
	return found, nil
}

func forget[T any](copies map[string]*kept[T], there map[string]bool) {
	for id := range copies {
		if !there[id] {
			delete(copies, id)
		}
	}
}

// copyOf returns the copy of a connection. One that now leads elsewhere starts
// anew.
func copyOf[T any](i *Inventory, copies map[string]*kept[T], conn proxmox.Connection, fresh, used time.Duration) *kept[T] {
	i.mu.Lock()
	defer i.mu.Unlock()
	leads := conn.BaseURL + "\n" + string(conn.Token)
	k := copies[conn.ID]
	if k == nil || k.leads != leads {
		k = &kept[T]{leads: leads, fresh: fresh, used: used}
		copies[conn.ID] = k
	}
	return k
}

// kept is a copy of what one connection holds. Requests that arrive together
// share one read, which goes on when they leave.
type kept[T any] struct {
	leads       string
	fresh, used time.Duration

	mu      sync.Mutex
	value   T
	at      time.Time // when it was read, zero without a value
	began   int       // the number of the read that gave it
	reads   int
	version int // a read that began in an older one is not kept
	running *reading[T]
}

type reading[T any] struct {
	done            chan struct{}
	value           T
	number, version int
}

type mode int

const (
	normal mode = iota
	anew        // read now, whatever is there
	atOnce      // do not wait for a read
)

// get returns the value, and whether it was already there. ok is false when
// there is none and the caller does not wait.
func (k *kept[T]) get(ctx context.Context, how mode, read func(context.Context) (T, error)) (value T, cached, ok bool) {
	k.mu.Lock()
	r := k.running
	if r != nil && (r.version != k.version || how == anew) {
		r = nil // it may have looked before the change the caller wants to see
	}
	if age := time.Since(k.at); how != anew && !k.at.IsZero() && age <= k.used {
		defer k.mu.Unlock()
		if age > k.fresh && r == nil {
			k.start(ctx, read)
		}
		return k.value, true, true
	}
	if r == nil {
		r = k.start(ctx, read)
	}
	k.mu.Unlock()
	if how == atOnce {
		return value, false, false
	}
	select {
	case <-r.done:
		return r.value, false, true
	case <-ctx.Done():
		return value, false, false
	}
}

// start begins a read. What it finds is not kept after an error.
func (k *kept[T]) start(ctx context.Context, read func(context.Context) (T, error)) *reading[T] {
	k.reads++
	r := &reading[T]{done: make(chan struct{}), number: k.reads, version: k.version}
	k.running = r
	go func() {
		defer close(r.done)
		var err error
		r.value, err = read(context.WithoutCancel(ctx))
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.running == r {
			k.running = nil
		}
		if err == nil && k.version == r.version && r.number > k.began { // or a later one was faster
			k.value, k.at, k.began = r.value, time.Now(), r.number
		}
	}()
	return r
}

// ready reports whether get would answer at once.
func (k *kept[T]) ready() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.at.IsZero() && time.Since(k.at) <= k.used
}

// drop forgets the value, so that the next request reads it again.
func (k *kept[T]) drop() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.version++
	k.at = time.Time{}
}

// patch corrects the value and keeps its age.
func (k *kept[T]) patch(f func(T) T) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.at.IsZero() {
		k.value = f(k.value)
	}
}

// changed follows what routes do. A change of guests needs one look at the list
// of guests, and another change of a connection a new copy.
func (i *Inventory) changed(method, path string) {
	if path == "/api/v1/templates/deploy" {
		i.mu.Lock()
		defer i.mu.Unlock()
		for id := range i.clusters {
			i.dirty[id] = true
		}
		return
	}
	rest, ok := strings.CutPrefix(path, "/api/v1/connections/")
	if !ok {
		return
	}
	parts := strings.Split(rest, "/")
	id, area := parts[0], ""
	if len(parts) > 1 {
		area = parts[1]
	}
	switch {
	case area == "guests" && method == http.MethodDelete && len(parts) == 5:
		i.forgetGuest(id, parts[2], parts[4])
	case area == "guests", area == "nodes" && parts[len(parts)-1] == "restore":
		i.mu.Lock()
		defer i.mu.Unlock()
		i.dirty[id] = true
		if len(parts) == 4 || parts[len(parts)-1] == "clone" || area == "nodes" {
			// It may have the number of a guest that was just deleted.
			for key := range i.gone {
				if strings.HasPrefix(key, id+":") {
					delete(i.gone, key)
				}
			}
		}
	case area == "", area == "pools", area == "owner", area == "tls", area == "nodes" && parts[len(parts)-1] == "maintenance":
		i.mu.Lock()
		cluster, server, backups := i.clusters[id], i.servers[id], i.backups[id]
		i.mu.Unlock()
		if cluster != nil {
			cluster.drop()
		}
		if server != nil {
			server.drop()
		}
		if backups != nil {
			backups.drop()
		}
	}
}

// viewer decides what a caller may see.
type viewer struct {
	*api.Call
	infra  tenant.Infra
	scope  tenant.RoleScope
	grants authz.Grants
	guests string // the permission that shows a guest
}

// newViewer refuses a caller who holds a permission nowhere. Only a user can
// choose to look at one virtual datacenter, and only where chosen allows it.
// Without a permission, a token may call because of the scopes of the route.
func newViewer(c *api.Call, permission string, chosen bool) (*viewer, error) {
	v := &viewer{Call: c, guests: "vm.view"}
	var err error
	switch {
	case permission != "":
		if v.scope, err = c.Scope(permission); err != nil {
			return nil, err
		}
	case c.Caller.Connections.All:
		v.scope = tenant.AllScope()
	default:
		v.scope = tenant.ConnectionScope(c.Caller.Connections.IDs...)
	}
	if v.grants, err = c.Grants(); err != nil {
		return nil, err
	}
	view := ""
	if chosen && c.Caller.Kind == principal.Session {
		view = tenant.Chosen(c.R)
	}
	v.infra, err = c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), view)
	return v, err
}

func (v *viewer) masked() bool { _, masked := v.infra.Mask(); return masked }

// sees is what a viewer may see of the connections.
type sees struct {
	all, clusters, servers, others []Source
	storages                       map[string]bool // clusters with a storage the caller sees
	storageOnly                    []Source        // those of them with nothing else to see
}

// connections narrows the connections to those that may hold something the
// caller sees. bound adds the backup servers of virtual datacenters.
func (v *viewer) connections(i *Inventory, bound bool) (s sees, err error) {
	all, err := i.sources(v.Context())
	if err != nil {
		return s, err
	}
	s.all, s.storages = all, map[string]bool{}
	reached, every := v.infra.Connections()
	scope, masked := v.infra.Mask()
	for _, c := range all {
		if !v.Caller.Connections.Has(c.ID) {
			continue
		}
		own := v.infra.Kind == tenant.Provider || c.Tenant == v.Caller.Tenant
		switch c.Type {
		case "pve":
			if !every && !reached.Has(c.ID) {
				continue
			}
			s.storages[c.ID] = v.scope.ShowsConnection(c.ID) || v.scope.HasStorageGrant(c.ID)
			if v.scope.MayShowGuests(c.ID) {
				s.clusters = append(s.clusters, c)
			} else if s.storages[c.ID] {
				s.storageOnly = append(s.storageOnly, c)
			}
		case "pbs":
			if masked && bound {
				own = len(scope.Backups[c.ID]) > 0
			}
			if own && v.scope.ShowsConnection(c.ID) {
				s.servers = append(s.servers, c)
			}
		case "vmware", "hyperv", "xcpng", "nutanix":
			if own && v.scope.ShowsConnection(c.ID) {
				s.others = append(s.others, c)
			}
		}
	}
	return s, nil
}

// row is a cluster as the caller sees it, or false when they do not. It is
// theirs to change.
func (v *viewer) row(s Source, c *Cluster, ceph string) (Row, bool) {
	row := c.row(s)
	if ceph != "" && !v.masked() {
		row["cephHealth"] = ceph
	}
	if !v.grants.IsSuperAdmin() {
		if v.Caller.Kind == principal.Session {
			row = tenant.FilterGuests(v.grants, v.guests, row)
		}
		for _, n := range row["nodes"].([]Row) {
			for _, g := range n["guests"].([]Row) {
				g["connId"], g["vmid"] = s.ID, vmid(g)
			}
		}
	}
	row = v.scope.FilterCluster(v.infra.MaskCluster(row))
	return row, v.scope.KeepsCluster(row)
}

// other lists the hosts of other kinds.
func other(all []Source) []map[string]string {
	out := make([]map[string]string, len(all))
	for i, s := range all {
		out[i] = map[string]string{"id": s.ID, "name": s.Name, "type": s.Type}
	}
	return out
}

// Stats counts what a caller sees.
type Stats struct {
	Clusters   int `json:"totalClusters"`
	Nodes      int `json:"totalNodes"`
	Guests     int `json:"totalGuests"`
	Online     int `json:"onlineNodes"`
	Running    int `json:"runningGuests"`
	Servers    int `json:"totalPbsServers"`
	Datastores int `json:"totalDatastores"`
	Backups    int `json:"totalBackups"`
}

func (s *Stats) cluster(row Row) {
	s.Clusters++
	for _, n := range row["nodes"].([]Row) {
		s.Nodes++
		if n["status"] == "online" {
			s.Online++
		}
		for _, g := range n["guests"].([]Row) {
			s.Guests++
			if g["status"] == "running" {
				s.Running++
			}
		}
	}
}

func (s *Stats) server(v ServerView) {
	s.Servers++
	s.Datastores += v.Stats.Datastores
	s.Backups += v.Stats.Backups
}

func how(c *api.Call) mode {
	if c.R.URL.Query().Get("refresh") == "true" {
		return anew
	}
	return normal
}

// tree answers with everything at once.
func (i *Inventory) tree(c *api.Call) error {
	v, err := newViewer(c, "vm.view", true)
	if err != nil {
		return err
	}
	from, err := v.connections(i, false)
	if err != nil {
		return err
	}
	var (
		both     sync.WaitGroup
		read     = make([]Row, len(from.clusters))
		servers  = make([]ServerView, len(from.servers))
		mu       sync.Mutex
		cached   = how(c) != anew
		combine  = func(was bool) { mu.Lock(); cached = cached && was; mu.Unlock() }
		stats    Stats
		clusters = []Row{}
	)
	both.Go(func() {
		fleet.Each(from.clusters, func(at int, s Source) {
			cluster, was, ok := i.Cluster(c.Context(), s, how(c), Want{Ceph: !v.masked()})
			if !ok {
				return
			}
			combine(was)
			if row, visible := v.row(s, cluster, cluster.ceph.now()); visible {
				read[at] = without(row, nil, []string{"lock"})
			}
		})
	})
	both.Go(func() {
		fleet.Each(from.servers, func(at int, s Source) {
			server, was, ok := i.Server(c.Context(), s, how(c), true)
			if !ok {
				return
			}
			combine(was)
			servers[at] = server.view(s, server.version.now())
		})
	})
	both.Wait()
	if err := c.Context().Err(); err != nil {
		return err
	}
	for _, row := range read {
		if row != nil {
			clusters = append(clusters, row)
			stats.cluster(row)
		}
	}
	for _, s := range servers {
		stats.server(s)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{
		"clusters": clusters, "pbsServers": servers, "externalHypervisors": other(from.others), "cached": cached, "stats": stats,
	}})
}

// Seen returns the clusters where the caller holds a permission, narrowed to the
// nodes and guests it reaches. They belong to the caller. A cluster that cannot
// be read has no nodes. It refuses who holds the permission nowhere.
func (i *Inventory) Seen(c *api.Call, permission string) ([]Row, error) {
	v, err := newViewer(c, permission, true)
	if err != nil {
		return nil, err
	}
	v.guests = permission
	from, err := v.connections(i, false)
	if err != nil {
		return nil, err
	}
	read := make([]Row, len(from.clusters))
	fleet.Each(from.clusters, func(at int, s Source) {
		if cluster, _, ok := i.Cluster(c.Context(), s, normal, Want{}); ok {
			if row, visible := v.row(s, cluster, ""); visible {
				read[at] = row
			}
		}
	})
	return slices.DeleteFunc(read, func(r Row) bool { return r == nil }), c.Context().Err()
}

// Peek returns the nodes of a cluster with their guests as they were last read, or
// nil. It asks Proxmox nothing. They belong to the inventory.
func (i *Inventory) Peek(connection string) []Row {
	i.mu.Lock()
	k := i.clusters[connection]
	i.mu.Unlock()
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.at.IsZero() || time.Since(k.at) > k.used || k.value == nil {
		return nil
	}
	return k.value.nodes
}

// without takes fields from the nodes and guests of a cluster, which must
// belong to the caller.
func without(cluster Row, node, guest []string) Row {
	for _, n := range cluster["nodes"].([]Row) {
		for _, key := range node {
			delete(n, key)
		}
		for _, g := range n["guests"].([]Row) {
			for _, key := range guest {
				delete(g, key)
			}
		}
	}
	return cluster
}

func byVMID(a, b Row) int { return cmp.Compare(fleet.Number(a["vmid"]), fleet.Number(b["vmid"])) }

func sortGuests(all []Row) { slices.SortStableFunc(all, byVMID) }
