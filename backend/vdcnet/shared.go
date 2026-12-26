package vdcnet

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// sharedZone is what a tenant has in the EVPN zone that connects its vDCs on
// several clusters.
type sharedZone struct {
	Available bool            `json:"available"`
	VDCs      []sharedVDC     `json:"vdcs"`
	Networks  []sharedNetwork `json:"networks"`

	id string
}

type sharedVDC struct {
	ID   string `json:"id"`
	Name string `json:"name"`

	connection string
	platform   bool
}

type sharedNetwork struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	VDCs []string `json:"vdcIds"`
}

// shared returns the zone a vDC is in, with the vDCs and networks of its tenant.
func (w networks) shared(p place) (sharedZone, error) {
	out := sharedZone{VDCs: []sharedVDC{}, Networks: []sharedNetwork{}}
	var zone *string
	err := w.DB.QueryRow(w.ctx, `SELECT evpn_zone_id FROM vdcs WHERE id = $1 AND tenant_id = $2 AND enabled IS NOT FALSE`, p.vdc, p.tenant).Scan(&zone)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, errNoVDC
	}
	if err != nil || zone == nil {
		return out, err
	}
	out.Available, out.id = true, *zone
	rows, err := w.DB.Query(w.ctx, `SELECT id, name, connection_id, edge_model IS NOT DISTINCT FROM 'platform' FROM vdcs WHERE tenant_id = $1 AND evpn_zone_id = $2 AND enabled IS NOT FALSE ORDER BY name`, p.tenant, *zone)
	if err != nil {
		return out, err
	}
	out.VDCs, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (v sharedVDC, err error) {
		return v, row.Scan(&v.ID, &v.Name, &v.connection, &v.platform)
	})
	if err != nil {
		return out, err
	}
	rows, err = w.DB.Query(w.ctx, `SELECT id, name, ARRAY(SELECT vdc_id FROM tenant_network_members WHERE tenant_network_id = t.id ORDER BY created_at, id) FROM tenant_networks t WHERE tenant_id = $1 AND evpn_zone_id = $2 ORDER BY name`, p.tenant, *zone)
	if err != nil {
		return out, err
	}
	out.Networks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (n sharedNetwork, err error) { return n, row.Scan(&n.ID, &n.Name, &n.VDCs) })
	return out, err
}

func listShared(c *api.Call) error {
	p, err := may(c, "sdn.vnet.view", c.Param("id"), "")
	if err != nil {
		return err
	}
	zone, err := reads(c).shared(p)
	if err != nil && !errors.Is(err, errNoVDC) {
		return err
	}
	return c.JSON(http.StatusOK, data{zone})
}

// mayAddTo checks the right to add a network in every vDC that will carry it.
func mayAddTo(c *api.Call, w networks, p place, in wishes) error {
	targets := in.vdcs
	if in.allVDCs {
		zone, err := w.shared(p)
		if errors.Is(err, errNoVDC) {
			return api.Refuse(http.StatusNotFound, string(errNoVDC))
		}
		if err != nil {
			return err
		}
		for _, v := range zone.VDCs {
			targets = append(targets, v.ID)
		}
	}
	for _, id := range targets {
		if id != p.vdc {
			if _, err := may(c, "sdn.vnet.create", id, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// pick returns the vDCs of a zone with the given ids.
func (z sharedZone) pick(wanted []string) ([]sharedVDC, error) {
	var out []sharedVDC
	for _, v := range z.VDCs {
		if slices.Contains(wanted, v.ID) {
			out = append(out, v)
		}
	}
	if len(out) < len(unique(wanted)) {
		return nil, problem("Tenant network: a selected vDC is not attached to the shared zone.")
	}
	return out, nil
}

func (w networks) sharedQuota(v sharedVDC) error {
	current, limit, err := w.quota(v.ID)
	if err == nil && limit != nil && current >= *limit {
		err = problemf(`Quota exceeded on vDC "%s": max_vnets=%d, current=%d`, v.Name, *limit, current)
	}
	return err
}

func networkName(name string) (string, error) {
	if name = strings.TrimSpace(name); !vnetName.MatchString(name) {
		return "", problemf(`Tenant network: invalid name "%s" (1-20 chars, lowercase letters / digits / dashes, must start with a letter).`, name)
	}
	return name, nil
}

func (s subnetWish) check() error {
	if s.cidr == "" || s.gateway == "" {
		return problem("Tenant network: a subnet (CIDR and gateway) is required, it is the one IPAM pool of the whole network.")
	}
	if _, ok := parseSubnet(s.cidr); !ok {
		return problemf(`Tenant network: invalid CIDR "%s", expected IPv4 form like 10.42.0.0/24.`, s.cidr)
	}
	if !gatewayFits(s.gateway, s.cidr) {
		return problemf(`Tenant network: gateway "%s" is not a usable host inside %s.`, s.gateway, s.cidr)
	}
	return nil
}

// spanName finds a free name for a network that spans the given clusters.
func (w networks) spanName(id string, clusters []string) (string, error) {
	name, err := freeName(id, func(name string) (used bool, err error) {
		return used, w.DB.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM tenant_networks WHERE pve_name = $1) OR EXISTS (SELECT FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.pve_name = $1 AND v.connection_id = ANY($2))`,
			name, clusters).Scan(&used)
	})
	return name, err
}

const insertPool = `INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway, dns_servers, ipam_enabled, created_at) VALUES ($1, $2, $3, $4, $5, true, now())`

// addShared makes a network in the EVPN zone of a vDC, on every vDC of the zone
// or on the chosen ones. When one of them fails, the network goes everywhere.
func (w networks) addShared(v target, in wishes) error {
	zone, err := w.shared(place{vdc: v.id, tenant: v.tenant})
	if err != nil {
		return err
	}
	if !zone.Available {
		return problem("Tenant network: this vDC is not attached to a shared zone.")
	}
	name, err := networkName(in.name)
	if err != nil {
		return err
	}
	targets := zone.VDCs
	if !in.allVDCs {
		if targets, err = zone.pick(append([]string{v.id}, in.vdcs...)); err != nil {
			return err
		}
	}
	if in.subnet != nil {
		if err := in.subnet.check(); err != nil {
			return err
		}
	} else if slices.ContainsFunc(targets, func(t sharedVDC) bool { return t.platform }) {
		return problem("A selected vDC gets its gateway, DHCP and NAT from the platform: define the subnet (CIDR and gateway) of the network.")
	}

	var id string
	if err := w.alone(func() (err error) { id, err = w.createShared(v, in, zone, name, targets); return err }); err != nil {
		return err
	}
	for i, t := range targets {
		_, err := w.addMember(id, t.ID)
		if err == nil {
			continue
		}
		for _, done := range slices.Backward(targets[:i]) {
			if _, e := w.removeMember(id, done.ID, true); e != nil {
				w.Log.Error("cannot take back a shared network", "network", id, "vdc", done.ID, "error", e)
			}
		}
		if _, e := w.DB.Exec(w.ctx, `DELETE FROM tenant_networks WHERE id = $1`, id); e != nil {
			w.Log.Error("cannot delete a shared network", "network", id, "error", e)
		}
		return err
	}
	return nil
}

// createShared writes down a shared network that no vDC carries yet, with a free
// VNI of the zone.
func (w networks) createShared(v target, in wishes, zone sharedZone, name string, targets []sharedVDC) (id string, err error) {
	if in.subnet != nil {
		if err := w.apart(v.tenant, in.subnet.cidr); err != nil {
			return "", err
		}
	}
	var (
		first, last int
		mtu         *int
	)
	if err := w.DB.QueryRow(w.ctx, `SELECT vni_start, vni_end, mtu FROM sdn_evpn_zones WHERE id = $1`, zone.id).Scan(&first, &last, &mtu); err != nil {
		return "", err
	}
	var ofTenant bool
	if err := w.DB.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM tenant_networks WHERE tenant_id = $1 AND name = $2)`, v.tenant, name).Scan(&ofTenant); err != nil {
		return "", err
	}
	if ofTenant {
		return "", problemf(`VNet "%s" already exists for this tenant`, name)
	}
	var vdcs, clusters []string
	for _, t := range targets {
		vdcs, clusters = append(vdcs, t.ID), append(clusters, t.connection)
	}
	var clash string
	err = w.DB.QueryRow(w.ctx, `SELECT v.name FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.id = ANY($1) AND n.display_name = $2 ORDER BY v.name LIMIT 1`, vdcs, name).Scan(&clash)
	if err == nil {
		return "", problemf(`VNet "%s" already exists in vDC "%s"`, name, clash)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	for _, t := range targets {
		if err := w.sharedQuota(t); err != nil {
			return "", err
		}
	}
	taken, err := w.taken(nil, "")
	if err != nil {
		return "", err
	}
	vni := first
	for ; vni <= last; vni++ {
		if _, used := taken[vni]; !used {
			break
		}
	}
	if vni > last {
		return "", api.Refuse(http.StatusConflict, "No free VNI left in the shared zone. Ask your provider to extend it.")
	}

	id = ids.UUID()
	pveName, err := w.spanName(id, clusters)
	if err != nil {
		return "", err
	}
	var description *string
	if in.description != nil && *in.description != "" {
		description = in.description
	}
	if err := w.clearAt(clusters); err != nil {
		return "", err
	}
	err = w.tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(w.ctx, `INSERT INTO tenant_networks (id, tenant_id, name, description, pve_name, vni, mtu, evpn_zone_id, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), now())`,
			id, v.tenant, name, description, pveName, vni, mtu, zone.id, in.createdBy); err != nil {
			return err
		}
		if in.subnet == nil {
			return nil
		}
		_, err := tx.Exec(w.ctx, insertPool, ids.UUID(), id, clean(in.subnet.cidr), in.subnet.gateway, in.subnet.nameServers)
		return err
	})
	if duplicate(err) {
		return "", api.Refuse(http.StatusConflict, "Another network was created at the same time. Try again.")
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// removeShared takes a shared network away from one vDC, and deletes it when
// that was the last one.
func (w networks) removeShared(network, vdcID string) error {
	if _, err := w.removeMember(network, vdcID, false); err != nil {
		return err
	}
	_, err := w.DB.Exec(w.ctx, `DELETE FROM tenant_networks t WHERE id = $1 AND evpn_zone_id IS NOT NULL AND NOT EXISTS (SELECT FROM tenant_network_members WHERE tenant_network_id = t.id)`, network)
	return err
}

// spreadShared sets which vDCs of a tenant carry a shared network.
func spreadShared(c *api.Call) error {
	p, err := may(c, "sdn.vnet.edit", c.Param("id"), "")
	if err != nil {
		return err
	}
	list, ok := anyBody(c)["vdcIds"].([]any)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "vdcIds must be an array")
	}
	wanted := unique(texts(list, len(list)))
	wanted = wanted[:min(len(wanted), 200)]

	w := changes(c)
	zone, err := w.shared(p)
	if err != nil {
		return mapped(err, spreadStatus)
	}
	at := slices.IndexFunc(zone.Networks, func(n sharedNetwork) bool { return n.ID == c.Param("networkId") })
	if at < 0 {
		return api.Refuse(http.StatusNotFound, "Network not found")
	}
	n := zone.Networks[at]
	audit.Called(c.Context(), n.Name)
	// The right on the vDC in the path says nothing about the others.
	for _, id := range wanted {
		if !slices.Contains(n.VDCs, id) {
			if _, err := may(c, "sdn.vnet.create", id, ""); err != nil {
				return err
			}
		}
	}
	for _, id := range n.VDCs {
		if !slices.Contains(wanted, id) {
			if _, err := may(c, "sdn.vnet.delete", id, ""); err != nil {
				return err
			}
		}
	}
	carriers, err := w.spread(zone, n, wanted)
	if err != nil {
		return mapped(err, spreadStatus)
	}
	return c.JSON(http.StatusOK, w.changed(map[string][]string{"vdcIds": carriers}))
}

func spreadStatus(text string) int {
	if has(text, "Quota exceeded") {
		return http.StatusConflict
	}
	return networkStatus(text)
}

func (w networks) spread(zone sharedZone, n sharedNetwork, wanted []string) ([]string, error) {
	// A vDC that is switched off is not in the zone. It cannot be added, but whoever names
	// one that carries the network leaves it there.
	var carriers, added, touched []string
	wanted = slices.DeleteFunc(slices.Clone(wanted), func(id string) bool {
		stays := slices.Contains(n.VDCs, id) && !slices.ContainsFunc(zone.VDCs, func(v sharedVDC) bool { return v.ID == id })
		if stays {
			carriers = append(carriers, id)
		}
		return stays
	})
	targets, err := zone.pick(wanted)
	if err != nil {
		return nil, err
	}
	if len(targets)+len(carriers) == 0 {
		return nil, problem("Tenant network: a network must stay on at least one vDC. Delete it instead.")
	}
	for _, t := range targets {
		carriers = append(carriers, t.ID)
		if !slices.Contains(n.VDCs, t.ID) {
			if err := w.sharedQuota(t); err != nil {
				return nil, err
			}
			added = append(added, t.ID)
			touched = append(touched, t.connection)
		}
	}
	// Before the first change, so that a refusal leaves everything as it was.
	rows, err := w.DB.Query(w.ctx, `SELECT vnet_id FROM tenant_network_members WHERE tenant_network_id = $1 AND vdc_id <> ALL ($2) ORDER BY vdc_id`, n.ID, carriers)
	if err != nil {
		return nil, err
	}
	leaving, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, id := range leaving {
		if err := vdc.Free(w.ctx, w.DB, "network", id); err != nil {
			return nil, err
		}
	}
	for _, v := range zone.VDCs {
		if slices.Contains(n.VDCs, v.ID) && !slices.Contains(carriers, v.ID) {
			touched = append(touched, v.connection)
		}
	}
	if err := w.clearAt(touched); err != nil {
		return nil, err
	}
	changed := false
	stopped := func(err error) ([]string, error) {
		if !changed || !netguard.Refused(err) {
			return nil, err
		}
		rows, _ := w.DB.Query(w.ctx, `SELECT vdc_id FROM tenant_network_members WHERE tenant_network_id = $1 ORDER BY created_at, id`, n.ID)
		now, e := pgx.CollectRows(rows, pgx.RowTo[string])
		if e != nil {
			return nil, e
		}
		return nil, &partly{err, now, w.late.Load()}
	}
	for _, id := range added {
		if _, err := w.addMember(n.ID, id); err != nil {
			return stopped(err)
		}
		changed = true
	}
	for _, id := range n.VDCs {
		if !slices.Contains(carriers, id) {
			if _, err := w.removeMember(n.ID, id, false); err != nil {
				return stopped(err)
			}
			changed = true
		}
	}
	return carriers, nil
}

// partly is a change over several vDCs that the guard refused after the first of
// them had it. What the guard says would be wrong then.
type partly struct {
	cause   error
	vdcs    []string // that carry the network now
	waiting bool     // whether some of it was not applied
}

func (p *partly) Error() string {
	return "The network was changed on some of the virtual datacenters and not on the others, because somebody else began to change the network of a cluster, or the cluster stopped to answer. " +
		"Look which of them carry it now, and ask your provider before you try the rest again."
}

// Answer is that of the guard, with another text and where the network is now.
func (p *partly) Answer(c *api.Call) (status int, body any) {
	var refusal api.Worded
	errors.As(p.cause, &refusal)
	_, body = refusal.Answer(c)
	out := map[string]any{}
	if more, ok := body.(map[string]any); ok {
		maps.Copy(out, more)
	}
	out["error"], out["code"], out["vdcIds"] = p.Error(), "NETWORK_PARTLY_CHANGED", p.vdcs
	if p.waiting {
		out["notApplied"] = true
	}
	return http.StatusConflict, out // also when nobody can tell: 503 with a code says that nothing was done
}
