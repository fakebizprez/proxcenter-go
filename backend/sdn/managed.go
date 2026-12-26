package sdn

import (
	"fmt"
	"net/http"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
)

// ProxCenter manages some zones and networks from other pages. Here they are
// only shown, because a change would part them from what the database says.

func (r *request) managedZones() (map[string]netguard.Owner, error) {
	return netguard.Zones(r.Context(), r.DB, r.id)
}

func (r *request) managedVNets() (map[string]netguard.Owner, error) {
	return netguard.VNets(r.Context(), r.DB, r.id)
}

// elsewhere says where to change what is refused here.
func elsewhere(o netguard.Owner, what, id string) string {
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
		return managed(elsewhere(by, "zone", zone))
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
		return managed(fmt.Sprintf(`The VNets of zone "%s" are managed by ProxCenter. %s`, zone, elsewhere(by, "zone", zone)))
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
		return "", managed(elsewhere(by, "VNet", vnet))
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
