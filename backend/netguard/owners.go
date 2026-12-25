package netguard

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Owner is what a zone or a network belongs to: a vDC, a pool of VLANs, a shared
// EVPN zone, or a vDC that uses a network as its uplink.
type Owner struct {
	Kind string `json:"kind"`
	Name string `json:"name"` // of the vDC or the zone, or the bridge of a pool
}

func owners(ctx context.Context, db *pgxpool.Pool, connection, sql string) (map[string]Owner, error) {
	rows, err := db.Query(ctx, sql, connection)
	if err != nil {
		return nil, err
	}
	out := map[string]Owner{}
	var (
		id string
		by Owner
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &by.Kind, &by.Name}, func() error { out[id] = by; return nil })
	return out, err
}

// Zones returns the zones of a cluster that ProxCenter manages, by their name.
func Zones(ctx context.Context, db *pgxpool.Pool, connection string) (map[string]Owner, error) {
	return owners(ctx, db, connection, `SELECT id, kind, name FROM (
		SELECT 1 AS part, sdn_zone_name AS id, 'vdc' AS kind, name FROM vdcs WHERE connection_id = $1 AND sdn_zone_name <> ''
		UNION ALL SELECT 2, zone_name, 'vlanPool', bridge FROM sdn_vlan_zones WHERE connection_id = $1
		UNION ALL SELECT 3, z.zone_name, 'evpn', z.name FROM sdn_evpn_zone_members m JOIN sdn_evpn_zones z ON z.id = m.zone_id WHERE m.connection_id = $1) o ORDER BY part`)
}

// VNets returns the networks of a cluster that ProxCenter manages, by their name.
func VNets(ctx context.Context, db *pgxpool.Pool, connection string) (map[string]Owner, error) {
	return owners(ctx, db, connection, `SELECT id, kind, name FROM (
		SELECT 1 AS part, b.bridge AS id, 'sharedUplink' AS kind, v.name FROM vdc_shared_bridges b JOIN vdcs v ON v.id = b.vdc_id WHERE v.connection_id = $1
		UNION ALL SELECT 2, n.pve_name, 'vdc', v.name FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.connection_id = $1) o ORDER BY part`)
}

// name says who the zones, networks and subnets belong to.
func (g *Guard) name(ctx context.Context, conn proxmox.Connection, lists ...[]Change) error {
	some := false
	for _, l := range lists {
		some = some || len(l) > 0
	}
	if !some {
		return nil
	}
	zones, err := Zones(ctx, g.kit.DB, conn.ID)
	if err != nil {
		return err
	}
	vnets, err := VNets(ctx, g.kit.DB, conn.ID)
	if err != nil {
		return err
	}
	for _, l := range lists {
		for i, c := range l {
			vnet := ""
			switch c.Kind {
			case VNet:
				vnet = c.ID
			case Subnet:
				vnet = *c.In
			}
			by, ok := vnets[vnet]
			if !ok && c.Kind == Zone {
				by, ok = zones[c.ID]
			} else if !ok {
				by, ok = zones[c.next[Zone]]
			}
			if ok {
				l[i].Owner = &by
			}
		}
	}
	return nil
}
