package moves

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// datacenter is a virtual datacenter as a move sees it.
type datacenter struct {
	id, tenant, name, conn, pool, primary string

	nodes    []string
	policies []policy
	networks []network
	ranges   []tagRange
}

type policy struct {
	tenant.StoragePolicy
	Storage string `json:"storage"`
	Most    *int   `json:"quotaMb"`
}

type network struct {
	Bridge string `json:"bridge"`
	Label  string `json:"label"`
	Kind   string `json:"kind"` // "vnet" or "shared"
	VNet   string `json:"vnet"`
	Wide   string `json:"wide"` // the network of the tenant it is part of
}

type tagRange struct {
	Bridge     string
	Start, End int
}

// datacenters reads the virtual datacenters a condition selects, by name.
func datacenters(ctx context.Context, db authz.Querier, where string, args ...any) ([]*datacenter, error) {
	rows, err := db.Query(ctx, `SELECT v.id, v.tenant_id, v.name, v.connection_id, v.pve_pool_name, coalesce(v.primary_storage, ''),
		ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id ORDER BY id),
		(SELECT coalesce(jsonb_agg(jsonb_build_object('policyId', p.id, 'name', p.name, 'storage', p.storage_id, 'quotaMb', s.quota_mb,
			'iopsRd', p.iops_rd, 'iopsWr', p.iops_wr, 'mbpsRd', p.mbps_rd, 'mbpsWr', p.mbps_wr) ORDER BY s.id), '[]')
			FROM vdc_storage_policies s JOIN storage_policies p ON p.id = s.policy_id WHERE s.vdc_id = v.id),
		(SELECT coalesce(jsonb_agg(jsonb_build_object('bridge', n.pve_name, 'label', coalesce(nullif(n.display_name, ''), n.pve_name), 'kind', 'vnet',
			'vnet', n.id, 'wide', coalesce(w.tenant_network_id, '')) ORDER BY n.id), '[]')
			FROM vdc_vnets n LEFT JOIN tenant_network_members w ON w.vnet_id = n.id WHERE n.vdc_id = v.id) ||
		(SELECT coalesce(jsonb_agg(jsonb_build_object('bridge', b.bridge, 'label', coalesce(nullif(b.label, ''), b.bridge), 'kind', 'shared') ORDER BY b.id), '[]')
			FROM vdc_shared_bridges b WHERE b.vdc_id = v.id),
		(SELECT coalesce(jsonb_agg(jsonb_build_object('bridge', r.bridge, 'start', r.range_start, 'end', r.range_end) ORDER BY r.id), '[]')
			FROM vdc_vlan_pools r WHERE r.vdc_id = v.id)
		FROM vdcs v WHERE `+where+` ORDER BY v.name`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*datacenter, error) {
		var d datacenter
		err := row.Scan(&d.id, &d.tenant, &d.name, &d.conn, &d.pool, &d.primary, &d.nodes, &d.policies, &d.networks, &d.ranges)
		return &d, err
	})
}

// one returns the only datacenter a condition selects, or nil.
func one(ctx context.Context, db authz.Querier, where string, args ...any) (*datacenter, error) {
	found, err := datacenters(ctx, db, where, args...)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return found[0], nil
}

func byPool(ctx context.Context, db authz.Querier, conn, pool string) (*datacenter, error) {
	return one(ctx, db, `v.connection_id = $1 AND v.pve_pool_name = $2 AND v.enabled`, conn, pool)
}

func ofTenant(ctx context.Context, db authz.Querier, tenant string) ([]*datacenter, error) {
	return datacenters(ctx, db, `v.tenant_id = $1 AND v.enabled`, tenant)
}

// storages returns the storages that may hold disks, those of policies first.
func (d *datacenter) storages() (out []string) {
	add := func(name string) {
		for _, s := range out {
			if s == name {
				return
			}
		}
		out = append(out, name)
	}
	for _, p := range d.policies {
		add(p.Storage)
	}
	if d.primary != "" {
		add(d.primary)
	}
	return out
}

func (d *datacenter) policyOn(storage string) *policy {
	for i := range d.policies {
		if d.policies[i].Storage == storage {
			return &d.policies[i]
		}
	}
	return nil
}

func (d *datacenter) limits() map[string]tenant.StoragePolicy {
	out := map[string]tenant.StoragePolicy{}
	for _, p := range d.policies {
		if _, there := out[p.Storage]; !there {
			out[p.Storage] = p.StoragePolicy
		}
	}
	return out
}
