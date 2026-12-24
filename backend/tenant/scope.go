package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Set is a set of names. A nil set is empty.
type Set map[string]struct{}

// NewSet returns a set of names.
func NewSet(names ...string) Set {
	s := make(Set, len(names))
	s.add(names...)
	return s
}

// Has reports whether the name is in the set.
func (s Set) Has(name string) bool {
	_, ok := s[name]
	return ok
}

// Sorted returns the names in order.
func (s Set) Sorted() []string {
	out := make([]string, 0, len(s))
	for name := range s {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func (s Set) add(names ...string) {
	for _, name := range names {
		s[name] = struct{}{}
	}
}

// Kind is the kind of a tenant.
type Kind string

// Kinds of tenant.
const (
	Provider Kind = "provider"
	MSP      Kind = "msp"
	IaaS     Kind = "iaas"
)

// Infra is the infrastructure a tenant may see. The zero value shows nothing.
type Infra struct {
	Kind  Kind
	Owned Set    // MSP: its connections
	VDC   *Scope // IaaS: its virtual datacenters
}

// Connections returns the Proxmox VE connections the tenant may see. all means
// every connection, for the provider.
func (i Infra) Connections() (ids Set, all bool) {
	switch i.Kind {
	case Provider:
		return nil, true
	case MSP:
		return i.Owned, false
	case IaaS:
		return i.VDC.connections(), false
	}
	return nil, false
}

// Mask returns the vDC scope that limits what is shown inside a cluster. masked
// is false for the provider and MSP tenants, who see whole clusters.
func (i Infra) Mask() (scope *Scope, masked bool) {
	if i.Kind == Provider || i.Kind == MSP {
		return nil, false
	}
	return i.VDC, true
}

// CheckMigration refuses a migration that touches a connection the tenant does
// not own. An IaaS tenant owns none.
func (i Infra) CheckMigration(connections ...string) error {
	if i.Kind == Provider {
		return nil
	}
	if i.Kind == MSP && !slices.ContainsFunc(connections, func(id string) bool { return !i.Owned.Has(id) }) {
		return nil
	}
	return refuse(http.StatusForbidden, "Migration is restricted to the provider or the MSP tenant that owns this connection")
}

// Scope is what the vDCs of an IaaS tenant give access to. A nil or empty scope
// gives nothing.
type Scope struct {
	Clusters map[string]*Cluster    // by Proxmox VE connection
	Backups  map[string][]Namespace // by Backup Server connection
}

// Cluster is the part of one cluster a tenant may use.
type Cluster struct {
	Nodes           Set
	Pools           Set // a guest must be in one of these
	Storages        Set // may be seen
	Writable        Set // may be written: all but the ISO libraries
	Libraries       Set // ISO libraries
	UploadLibraries Set // ISO libraries where the tenant keeps its own files
	Policies        map[string]StoragePolicy
	VNets           Set
	SharedBridges   Set
	Namespaces      Set // Backup Server namespaces of the vDCs on this cluster
}

// Namespace is a place on a Backup Server.
type Namespace struct {
	Datastore string `json:"datastore"`
	Namespace string `json:"namespace"`
}

// StoragePolicy has the speed limits of a storage.
type StoragePolicy struct {
	ID     string `json:"policyId"`
	Name   string `json:"name"`
	IOPSRd *int   `json:"iopsRd"`
	IOPSWr *int   `json:"iopsWr"`
	MBpsRd *int   `json:"mbpsRd"`
	MBpsWr *int   `json:"mbpsWr"`
}

// On returns the tenant's part of a cluster, which is empty when it has none.
func (s *Scope) On(connection string) *Cluster {
	if s != nil {
		if c := s.Clusters[connection]; c != nil {
			return c
		}
	}
	return &Cluster{}
}

// Has reports whether the tenant has a vDC on a cluster.
func (s *Scope) Has(connection string) bool { return s != nil && s.Clusters[connection] != nil }

func (s *Scope) connections() Set {
	out := Set{}
	if s != nil {
		for id := range s.Clusters {
			out.add(id)
		}
	}
	return out
}

// ShowsGuest reports whether a guest on a node and in a pool belongs to the
// tenant. A guest without a pool belongs to nobody.
func (c *Cluster) ShowsGuest(node, pool string) bool {
	return pool != "" && c.Pools.Has(pool) && c.Nodes.Has(node)
}

// LibraryOnly reports whether the tenant reaches a storage only as an ISO
// library.
func (c *Cluster) LibraryOnly(storage string) bool {
	return c.Libraries.Has(storage) && !c.Writable.Has(storage)
}

// Staging returns the storages where a deployment may put the image it
// downloads. The server writes the file, so ISO libraries count for the
// provider's images. An image the tenant brought needs a library that accepts
// uploads.
func (c *Cluster) Staging(providerContent bool) Set {
	libraries := c.UploadLibraries
	if providerContent {
		libraries = c.Libraries
	}
	out := Set{}
	for _, from := range []Set{c.Writable, libraries} {
		for name := range from {
			out.add(name)
		}
	}
	return out
}

// ContextCookie names the vDC the user chose to look at.
const ContextCookie = "pc_vdc_context"

// Chosen returns the vDC named by the request's cookie, or "" for all of them.
func Chosen(r *http.Request) string {
	chosen := ""
	for _, c := range r.CookiesNamed(ContextCookie) {
		if v, err := url.PathUnescape(c.Value); err == nil {
			chosen = v // the last one counts, as in Node
		}
	}
	return chosen
}

// Infra returns what a tenant may see. vdc narrows an IaaS tenant to one of its
// vDCs. It is a view, not a limit: a vDC that is not the tenant's or is disabled
// is ignored. Leave it empty for any check that allows or refuses, and give it
// (see Chosen) only to shape a list.
func (s *Store) Infra(ctx context.Context, tenantID, vdc string) (Infra, error) {
	switch tenantID {
	case "":
		return Infra{}, errors.New("read the scope of a tenant: no tenant given")
	case authz.DefaultTenant:
		return Infra{Kind: Provider}, nil
	}
	var msp bool
	// An unknown tenant counts as IaaS without a vDC, which shows nothing.
	err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND operating_model = 'msp')`, tenantID).Scan(&msp)
	if err != nil {
		return Infra{}, fmt.Errorf("read the kind of a tenant: %w", err)
	}
	if msp {
		owned, err := s.owned(ctx, tenantID)
		if err != nil {
			return Infra{}, err
		}
		return Infra{Kind: MSP, Owned: owned}, nil
	}
	scope, err := s.scope(ctx, tenantID, vdc)
	if err != nil {
		return Infra{}, err
	}
	return Infra{Kind: IaaS, VDC: scope}, nil
}

func (s *Store) owned(ctx context.Context, tenantID string) (Set, error) {
	return s.ids(ctx, `SELECT id FROM "Connection" WHERE tenant_id = $1`, tenantID)
}

func (s *Store) ids(ctx context.Context, sql string, args ...any) (Set, error) {
	rows, err := s.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("list the connections of a tenant: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the connections of a tenant: %w", err)
	}
	return NewSet(ids...), nil
}

const scopeSQL = `
SELECT v.id, v.connection_id, v.pve_pool_name, coalesce(v.primary_storage, ''),
	ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id),
	ARRAY(SELECT storage_id FROM vdc_storages WHERE vdc_id = v.id),
	ARRAY(SELECT storage_id FROM vdc_iso_libraries WHERE vdc_id = v.id),
	ARRAY(SELECT storage_id FROM vdc_iso_libraries WHERE vdc_id = v.id AND allow_uploads),
	ARRAY(SELECT pve_name FROM vdc_vnets WHERE vdc_id = v.id),
	ARRAY(SELECT bridge FROM vdc_shared_bridges WHERE vdc_id = v.id),
	(SELECT coalesce(jsonb_agg(jsonb_build_object('connection', pbs_connection_id, 'datastore', datastore, 'namespace', namespace)
		ORDER BY datastore, namespace), '[]') FROM vdc_pbs_namespaces WHERE vdc_id = v.id),
	(SELECT coalesce(jsonb_agg(jsonb_build_object('storage', p.storage_id, 'policyId', p.id, 'name', p.name,
		'iopsRd', p.iops_rd, 'iopsWr', p.iops_wr, 'mbpsRd', p.mbps_rd, 'mbpsWr', p.mbps_wr)), '[]')
		FROM vdc_storage_policies a JOIN storage_policies p ON p.id = a.policy_id WHERE a.vdc_id = v.id)
FROM vdcs v WHERE v.tenant_id = $1 AND v.enabled ORDER BY v.id`

// vdcRow is one vDC with everything it gives access to.
type vdcRow struct {
	id, connection, pool, primary                         string
	nodes, storages, libraries, uploads, vnets, sharedBrs []string
	backups                                               []struct {
		Connection string `json:"connection"`
		Namespace
	}
	policies []struct {
		Storage string `json:"storage"`
		StoragePolicy
	}
}

func (s *Store) scope(ctx context.Context, tenantID, chosen string) (*Scope, error) {
	rows, err := s.db.Query(ctx, scopeSQL, tenantID)
	if err != nil {
		return nil, fmt.Errorf("read the vDCs of a tenant: %w", err)
	}
	vdcs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (vdcRow, error) {
		var v vdcRow
		err := row.Scan(&v.id, &v.connection, &v.pool, &v.primary, &v.nodes, &v.storages, &v.libraries, &v.uploads, &v.vnets, &v.sharedBrs, &v.backups, &v.policies)
		return v, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the vDCs of a tenant: %w", err)
	}
	if i := slices.IndexFunc(vdcs, func(v vdcRow) bool { return v.id == chosen }); i >= 0 {
		vdcs = vdcs[i : i+1]
	}
	return newScope(vdcs), nil
}

func newScope(vdcs []vdcRow) *Scope {
	out := &Scope{Clusters: map[string]*Cluster{}, Backups: map[string][]Namespace{}}
	for _, v := range vdcs {
		c := out.Clusters[v.connection]
		if c == nil {
			c = &Cluster{Set{}, Set{}, Set{}, Set{}, Set{}, Set{}, map[string]StoragePolicy{}, Set{}, Set{}, Set{}}
			out.Clusters[v.connection] = c
		}
		c.Nodes.add(v.nodes...)
		c.Pools.add(v.pool)
		c.VNets.add(v.vnets...)
		c.SharedBridges.add(v.sharedBrs...)
		writable := v.storages
		if v.primary != "" {
			writable = append(writable, v.primary)
		}
		for _, p := range v.policies {
			writable = append(writable, p.Storage)
			c.Policies[p.Storage] = p.StoragePolicy
		}
		c.Writable.add(writable...)
		c.Libraries.add(v.libraries...)
		c.UploadLibraries.add(v.uploads...)
		c.Storages.add(writable...)
		c.Storages.add(v.libraries...)
		for _, b := range v.backups {
			out.Backups[b.Connection] = append(out.Backups[b.Connection], b.Namespace)
			c.Namespaces.add(b.Namespace.Namespace)
		}
	}
	return out
}

// ConnectionIDs returns every connection a tenant can reach: all of them for
// the provider, otherwise the ones it owns and the clusters and Backup Servers
// of its vDCs.
func (s *Store) ConnectionIDs(ctx context.Context, tenantID string) (Set, error) {
	switch tenantID {
	case "":
		return nil, errors.New("list the connections of a tenant: no tenant given")
	case authz.DefaultTenant:
		return s.ids(ctx, `SELECT id FROM "Connection"`)
	}
	ids, err := s.owned(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scope, err := s.scope(ctx, tenantID, "")
	if err != nil {
		return nil, err
	}
	for id := range scope.Clusters {
		ids.add(id)
	}
	for id := range scope.Backups {
		ids.add(id)
	}
	return ids, nil
}

// CheckConnection refuses a connection the tenant cannot reach, with the answer
// for one that does not exist.
func (s *Store) CheckConnection(ctx context.Context, tenantID, connection string) error {
	ids, err := s.ConnectionIDs(ctx, tenantID)
	if err != nil {
		return err
	}
	if !ids.Has(connection) {
		return refuse(http.StatusNotFound, "Connection not found")
	}
	return nil
}
