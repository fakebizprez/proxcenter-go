package publicips

import (
	"context"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// apart refuses the network of a pool when a tenant could reach it with a network of
// its own. The packages vdcadmin and vdcnet refuse the other way round. All of them ask
// in vdcnet.Alone, so that neither slips past the other.
//
// A shared bridge is refused whatever the VLAN: a card without one gets every VLAN of
// a bridge that knows VLANs.
func apart(ctx context.Context, db authz.Querier, connection string, n held.Network) error {
	const no = "PUBLIC_IP_NETWORK"
	type use struct {
		VDC, Name, Bridge string
		First, Last       int
		Kind              string
	}
	rows, err := db.Query(ctx, `SELECT v.name, u.name, u.bridge, u.first, u.last, u.kind FROM vdcs v JOIN (
			SELECT vdc_id, bridge AS name, bridge, 0 AS first, 0 AS last, 'shared' AS kind FROM vdc_shared_bridges
			UNION ALL SELECT vdc_id, bridge, bridge, range_start, range_end, 'pool' FROM vdc_vlan_pools
			UNION ALL SELECT vdc_id, pve_name, '', 0, 0, 'network' FROM vdc_vnets
			UNION ALL SELECT vdc_id, coalesce(display_name, pve_name), coalesce(bridge, ''), vxlan_tag, vxlan_tag, 'vlan' FROM vdc_vnets WHERE type = 'vlan') u ON u.vdc_id = v.id
		WHERE v.connection_id = $1 ORDER BY v.name, u.kind, u.name, u.first`, connection)
	if err != nil {
		return fmt.Errorf("look up the networks of virtual datacenters: %w", err)
	}
	uses, err := pgx.CollectRows(rows, pgx.RowToStructByPos[use])
	if err != nil {
		return fmt.Errorf("look up the networks of virtual datacenters: %w", err)
	}
	for _, u := range uses {
		switch {
		case u.Kind == "network" && u.Name == n.Name:
			return refuse(http.StatusConflict, no, fmt.Sprintf(`"%s" is a network of the virtual datacenter "%s".`, n.Name, u.VDC))
		case u.Kind == "shared" && n.Under(u.Name):
			return refuse(http.StatusConflict, no, fmt.Sprintf(`The virtual datacenter "%s" shares "%s". Its guests could reach this network from there, whatever the VLAN. Take a bridge that nobody shares.`, u.VDC, u.Name))
		case u.Kind == "pool" && n.Meets(u.Bridge, u.First, u.Last):
			return refuse(http.StatusConflict, no, fmt.Sprintf(`The virtual datacenter "%s" may make networks with the VLANs %d-%d on "%s", so it could reach this one.`, u.VDC, u.First, u.Last, u.Bridge))
		case u.Kind == "vlan" && n.Meets(u.Bridge, u.First, u.Last):
			return refuse(http.StatusConflict, no, fmt.Sprintf(`The network "%s" of the virtual datacenter "%s" has the VLAN %d on "%s", so it could reach this one.`, u.Name, u.VDC, u.First, u.Bridge))
		}
	}
	return nil
}
