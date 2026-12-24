package inventory

import (
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Overview returns the clusters the assistant may tell the caller about, with
// the health of their Ceph under "cephHealth": the nodes a right to view
// something reaches, with the guests the caller may view. restricted reports
// that something of the tenant may be missing. The rows belong to the caller.
// With now nothing older than the call counts.
func (i *Inventory) Overview(c *api.Call, now bool) (rows []Row, restricted bool, err error) {
	v, err := newViewer(c, "connection.view", true)
	if err != nil {
		return nil, true, err
	}
	// Node counts every grant, also one that has nothing to do with viewing.
	v.scope = tenant.ScopeOf(v.grants, "connection.view", "node.view", "vm.view")
	from, err := v.connections(i, false)
	if err != nil {
		return nil, true, err
	}
	how := normal
	if now {
		how = anew
	}
	read := make([]Row, len(from.clusters))
	fleet.Each(from.clusters, func(at int, s Source) {
		cluster, _, ok := i.Cluster(c.Context(), s, how, Want{Ceph: !v.masked()})
		if !ok {
			return
		}
		if row, visible := v.row(s, cluster, cluster.ceph.now()); visible {
			read[at] = row
		}
	})
	rows = slices.DeleteFunc(read, func(r Row) bool { return r == nil })
	return rows, v.masked() || !v.grants.IsSuperAdmin(), c.Context().Err()
}
