package sdn

import (
	"fmt"
	"net/http"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// ProxCenter manages some zones and networks from other pages. Here they are
// only shown, because a change would part them from what the database says.

// owner is what a zone or a network belongs to: a vDC, a pool of VLANs, a shared
// EVPN zone, or a vDC that uses a network as its uplink.
type owner struct {
	Kind string `json:"kind"`
	Name string `json:"name"` // of the vDC or the zone, or the bridge of a pool
}

func (r *request) owners(sql string) (map[string]owner, error) {
	rows, err := r.DB.Query(r.Context(), sql, r.id)
	if err != nil {
		return nil, err
	}
	out := map[string]owner{}
	var (
		id string
		by owner
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &by.Kind, &by.Name}, func() error { out[id] = by; return nil })
	return out, err
}

func (r *request) managedZones() (map[string]owner, error) {
	return r.owners(`SELECT id, kind, name FROM (
		SELECT 1 AS part, sdn_zone_name AS id, 'vdc' AS kind, name FROM vdcs WHERE connection_id = $1 AND sdn_zone_name <> ''
		UNION ALL SELECT 2, zone_name, 'vlanPool', bridge FROM sdn_vlan_zones WHERE connection_id = $1
		UNION ALL SELECT 3, z.zone_name, 'evpn', z.name FROM sdn_evpn_zone_members m JOIN sdn_evpn_zones z ON z.id = m.zone_id WHERE m.connection_id = $1) o ORDER BY part`)
}

func (r *request) managedVNets() (map[string]owner, error) {
	return r.owners(`SELECT id, kind, name FROM (
		SELECT 1 AS part, b.bridge AS id, 'sharedUplink' AS kind, v.name FROM vdc_shared_bridges b JOIN vdcs v ON v.id = b.vdc_id WHERE v.connection_id = $1
		UNION ALL SELECT 2, n.pve_name, 'vdc', v.name FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.connection_id = $1) o ORDER BY part`)
}

// text says where to change what is refused here.
func (o owner) text(what, id string) string {
	switch o.Kind {
	case "vdc":
		return fmt.Sprintf(`The %s "%s" belongs to the vDC "%s": change it from the vDC.`, what, id, o.Name)
	case "vlanPool":
		return fmt.Sprintf(`The %s "%s" carries the VLAN networks of the vDCs on bridge %s: ProxCenter manages it.`, what, id, o.Name)
	case "evpn":
		return fmt.Sprintf(`The %s "%s" is the shared EVPN zone "%s": change it from Settings > Virtual Datacenters > EVPN zones.`, what, id, o.Name)
	}
	return fmt.Sprintf(`The %s "%s" is a shared uplink of the vDC "%s": remove it from the vDC first.`, what, id, o.Name)
}

func managed(text string) error { return api.Refuse(http.StatusConflict, text) }

// freeZone refuses to change a zone that ProxCenter manages.
func (r *request) freeZone(zone string) error {
	owners, err := r.managedZones()
	if err != nil {
		return err
	}
	if by, ok := owners[zone]; ok {
		return managed(by.text("zone", zone))
	}
	return nil
}

// openZone refuses to change a network in a zone that ProxCenter manages.
func (r *request) openZone(zone string) error {
	owners, err := r.managedZones()
	if err != nil {
		return err
	}
	if by, ok := owners[zone]; ok {
		return managed(fmt.Sprintf(`The VNets of zone "%s" are managed by ProxCenter. %s`, zone, by.text("zone", zone)))
	}
	return nil
}

// staged is an object as it will be once its changes are applied.
func staged(row Row) Row {
	changes, ok := row["pending"].(Row)
	if !ok {
		return row
	}
	out := Row{}
	for _, from := range []Row{row, changes} {
		for k, v := range from {
			out[k] = v
		}
	}
	return out
}

func (r *request) zoneType(zone string) (string, error) {
	zones, err := get[[]Row](r, "/cluster/sdn/zones?pending=1")
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if z = staged(z); z["zone"] != zone {
			continue
		}
		if z["state"] == "deleted" {
			return "", bad(fmt.Sprintf(`Zone "%s" is staged for removal.`, zone))
		}
		return loose.Text(z["type"]), nil
	}
	return "", bad(fmt.Sprintf(`Zone "%s" does not exist on this cluster.`, zone))
}

// writable returns the type of the zone of a network that may be changed here.
// The uplink of a vDC may, but not be deleted.
func (r *request) writable(vnet string, remove bool) (zoneType string, err error) {
	owners, err := r.managedVNets()
	if err != nil {
		return "", err
	}
	if by, ok := owners[vnet]; ok && (by.Kind != "sharedUplink" || remove) {
		return "", managed(by.text("VNet", vnet))
	}
	row, err := get[Row](r, vnetPath(vnet)+"?pending=1")
	if err != nil {
		return "", err
	}
	zone := loose.Text(staged(row)["zone"])
	if zone == "" {
		return "", bad(fmt.Sprintf(`VNet "%s" has no zone.`, vnet))
	}
	if err := r.openZone(zone); err != nil {
		return "", err
	}
	return r.zoneType(zone)
}

func atOnce(jobs ...func()) {
	var work sync.WaitGroup
	for _, job := range jobs {
		work.Go(job)
	}
	work.Wait()
}
