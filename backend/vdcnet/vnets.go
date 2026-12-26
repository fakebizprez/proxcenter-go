package vdcnet

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type vnetSubnet struct {
	ID          string   `json:"id"`
	VNet        string   `json:"vnetId"`
	CIDR        string   `json:"cidr"`
	Gateway     string   `json:"gateway"`
	NameServers []string `json:"dnsServers"`
	IPAM        bool     `json:"ipamEnabled"`
	CreatedAt   web.Time `json:"createdAt"`
}

type vnet struct {
	ID          string      `json:"id"`
	VDC         string      `json:"vdcId"`
	PVEName     string      `json:"pveName"`
	Name        string      `json:"displayName"`
	Description *string     `json:"description"`
	Tag         int         `json:"tag"`
	Type        string      `json:"type"`
	Bridge      *string     `json:"bridge"`
	Zone        *string     `json:"zoneName"`
	Firewall    bool        `json:"firewall"`
	Subnet      *vnetSubnet `json:"subnet"`
	CreatedBy   *string     `json:"createdBy"`
	CreatedAt   web.Time    `json:"createdAt"`

	network *spanning // the network over several vDCs it belongs to
	pool    *string   // the subnet whose addresses it hands out
	used    int
}

// spanning is a network over several vDCs. A shared one is managed by the
// tenant, any other by the provider.
type spanning struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Shared bool   `json:"shared"`
}

// full is a network with what a list and a change also say about it.
type full struct {
	vnet
	Network *spanning `json:"tenantNetwork"`
	Usage   *usage    `json:"ipamUsage,omitempty"`
}

type usage struct {
	Used   int `json:"used"`
	Usable int `json:"usable"`
}

// full shows the subnet that hands out the addresses, so that every vDC with
// the network names the same one.
func (n vnet) full() full {
	if n.Subnet != nil && n.pool != nil {
		s := *n.Subnet
		s.ID, n.Subnet = *n.pool, &s
	}
	return full{vnet: n, Network: n.network}
}

const fromVNets = `SELECT n.id, n.vdc_id, n.pve_name, coalesce(n.display_name, n.pve_name), n.description, n.vxlan_tag, n.type, n.bridge, n.zone_name, n.firewall IS NOT FALSE, n.created_by, n.created_at,
	s.id, s.cidr, s.gateway, s.dns_servers, s.ipam_enabled IS NOT FALSE, coalesce(s.created_at, n.created_at), t.id, t.name, t.evpn_zone_id IS NOT NULL, p.id,
	(SELECT count(*) FROM vdc_ipam_allocations WHERE subnet_id = coalesce(p.id, s.id))
	FROM vdc_vnets n LEFT JOIN vdc_subnets s ON s.vnet_id = n.id LEFT JOIN tenant_network_members m ON m.vnet_id = n.id
	LEFT JOIN tenant_networks t ON t.id = m.tenant_network_id LEFT JOIN vdc_subnets p ON p.tenant_network_id = t.id `

func (w networks) vnets(where string, args ...any) ([]vnet, error) {
	rows, err := w.DB.Query(w.ctx, fromVNets+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (vnet, error) {
		var (
			n                                  vnet
			s                                  vnetSubnet
			t                                  spanning
			id, cidr, gateway, csv, tid, tname *string
		)
		err := row.Scan(&n.ID, &n.VDC, &n.PVEName, &n.Name, &n.Description, &n.Tag, &n.Type, &n.Bridge, &n.Zone, &n.Firewall, &n.CreatedBy, &n.CreatedAt,
			&id, &cidr, &gateway, &csv, &s.IPAM, &s.CreatedAt, &tid, &tname, &t.Shared, &n.pool, &n.used)
		if id != nil {
			s.ID, s.VNet, s.CIDR, s.Gateway, s.NameServers = *id, n.ID, *cidr, *gateway, names(csv)
			n.Subnet = &s
		}
		if tid != nil {
			t.ID, t.Name = *tid, *tname
			n.network = &t
		}
		return n, err
	})
}

// find returns a network by the name a user gave it, else its name in Proxmox,
// else its id, and nil when there is none.
func (w networks) find(vdcID, ref string) (*vnet, error) {
	found, err := w.vnets(`WHERE n.vdc_id = $1 AND $2 IN (n.display_name, n.pve_name, n.id)
		ORDER BY CASE $2 WHEN n.display_name THEN 0 WHEN n.pve_name THEN 1 ELSE 2 END LIMIT 1`, vdcID, ref)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// target is a vDC a network is made in.
type target struct {
	id, tenant, connection string
	zone                   *string
	platform               bool // the platform gives it a gateway, so it needs a subnet
	transport              vdc.Transport
}

func (w networks) target(p place) (target, error) {
	v := target{id: p.vdc, tenant: p.tenant}
	var edge *string
	err := w.DB.QueryRow(w.ctx, `SELECT v.connection_id, v.sdn_zone_name, v.edge_model, `+vdc.TransportColumns+` FROM vdcs v WHERE v.id = $1 AND v.tenant_id = $2 AND v.enabled IS NOT FALSE`, p.vdc, p.tenant).
		Scan(append([]any{&v.connection, &v.zone, &edge}, v.transport.Fields()...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, errNoVDC
	}
	v.platform = edge != nil && *edge == "platform"
	v.transport = v.transport.Clean()
	return v, err
}

func listVNets(c *api.Call) error {
	p, err := may(c, "sdn.vnet.view", c.Param("id"), "")
	if err != nil {
		return err
	}
	found, err := reads(c).vnets(`WHERE n.vdc_id = $1 ORDER BY n.display_name`, p.vdc)
	if err != nil {
		return err
	}
	out := make([]full, len(found))
	for i, n := range found {
		out[i] = n.full()
		out[i].Usage = &usage{}
		if n.Subnet != nil {
			*out[i].Usage = usage{n.used, usable(n.Subnet.CIDR, n.Subnet.Gateway)}
		}
	}
	return c.JSON(http.StatusOK, data{out})
}

func readVNet(c *api.Call) error {
	p, err := may(c, "sdn.vnet.view", c.Param("id"), "")
	if err != nil {
		return err
	}
	n, err := reads(c).find(p.vdc, c.Param("vnet"))
	if err != nil {
		return err
	}
	if n == nil {
		return api.Refuse(http.StatusNotFound, "VNet not found")
	}
	return c.JSON(http.StatusOK, data{n})
}

// wishes is what a request asks for in a new network.
type wishes struct {
	name        string
	description *string
	firewall    bool
	subnet      *subnetWish
	vni         any
	kind        string // vxlan, vlan or evpn
	vdcs        []string
	allVDCs     bool // the request named none
	bridge      string
	vlan        *int
	external    bool // someone else hands out the addresses
	createdBy   *string
}

type subnetWish struct {
	cidr, gateway string
	nameServers   *string
}

func trimmed(o loose.Object, key string) string { return strings.TrimSpace(o.String(key)) }

// nameServers reads a list or a text of name servers. ok is false for anything
// else.
func nameServers(v any) (csv *string, ok bool) {
	switch v := v.(type) {
	case string:
		return joined([]string{v}), true
	case []any:
		list := make([]string, len(v))
		for i := range v {
			list[i] = loose.Text(v[i])
		}
		return joined(list), true
	}
	return nil, false
}

func texts(v []any, most int) []string {
	out := []string{}
	for _, x := range v {
		if s, ok := x.(string); ok && len(out) < most {
			out = append(out, s)
		}
	}
	return out
}

func readWishes(c *api.Call) (wishes, error) {
	bad := func(message string) (wishes, error) { return wishes{}, api.Refuse(http.StatusBadRequest, message) }
	o := anyBody(c)
	in := wishes{kind: "vxlan", vni: o["vni"], bridge: trimmed(o, "bridge"), external: o["externalAddressing"] == true}
	in.name = trimmed(o, "displayName")
	if _, ok := o["displayName"].(string); !ok {
		in.name = trimmed(o, "pveName")
	}
	if s, ok := o["description"].(string); ok {
		s = strings.TrimSpace(s)
		in.description = &s
	}
	// Only the provider may leave the firewall off: it keeps tenants apart.
	in.firewall = c.Caller.Tenant != authz.DefaultTenant || o["firewall"] != false
	if in.name == "" {
		return bad("displayName required")
	}
	if v := o["subnet"]; v != nil {
		fields, ok := v.(map[string]any)
		if _, list := v.([]any); !ok && !list {
			return bad("subnet must be an object (cidr + gateway) or null for a pure L2 network")
		}
		s := loose.Object(fields)
		wish := subnetWish{cidr: trimmed(s, "cidr"), gateway: trimmed(s, "gateway")}
		if wish.cidr != "" || wish.gateway != "" || loose.Truthy(s["dnsServers"]) {
			if wish.cidr == "" || wish.gateway == "" {
				return bad("subnet.cidr and subnet.gateway are required when a subnet is given")
			}
			wish.nameServers, _ = nameServers(s["dnsServers"])
			in.subnet = &wish
		}
	}
	if s := o.String("type"); s == "vlan" || s == "evpn" {
		in.kind = s
	}
	list, ok := o["vdcIds"].([]any)
	in.vdcs, in.allVDCs = texts(list, 200), !ok
	if in.kind == "vlan" && in.bridge == "" {
		return bad("bridge is required for a VLAN network")
	}
	if v := o["vlanTag"]; !blank(v) {
		tag, ok := loose.Whole(v)
		if !ok || tag < 1 || tag > 4094 {
			return bad("vlanTag must be an integer between 1 and 4094")
		}
		in.vlan = &tag
	}
	if c.Caller.Kind == principal.Session {
		in.createdBy = &c.Caller.UserID
	}
	return in, nil
}

func addVNet(c *api.Call) error {
	p, err := may(c, "sdn.vnet.create", c.Param("id"), "")
	if err != nil {
		return err
	}
	in, err := readWishes(c)
	if err != nil {
		return err
	}
	w := changes(c)
	if in.kind == "evpn" {
		if err := mayAddTo(c, w, p, in); err != nil {
			return err
		}
	}
	n, err := w.add(p, in)
	if err != nil {
		return mapped(err, addStatus)
	}
	audit.Made(c.Context(), "vnet", n.ID, n.Name)
	return c.JSON(http.StatusCreated, w.changed(n.full()))
}

func addStatus(text string) int {
	switch {
	case has(text, "define the subnet", "vni applies to VXLAN"):
		return http.StatusBadRequest
	case has(text, "Quota exceeded"):
		return http.StatusConflict
	case strings.HasPrefix(text, "Tenant network:"):
		return networkStatus(text)
	case has(text, "Invalid VNet name", "has no VLAN pool", "outside the vDC pools"):
		return http.StatusBadRequest
	case has(text, "already in use on bridge", "No free VLAN tag"):
		return http.StatusConflict
	case has(text, "has no SDN zone"):
		return http.StatusBadRequest
	case has(text, "already exist"):
		return http.StatusConflict
	case strings.HasPrefix(text, "Invalid CIDR"), strings.HasPrefix(text, "Gateway "):
		return http.StatusBadRequest
	case has(text, string(errNoVDC)):
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

var vnetName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,19}$`)

// quota refuses one more network in a vDC that has all it may have.
func (w networks) quota(vdcID string) (current int, limit *int, err error) {
	err = w.DB.QueryRow(w.ctx, `SELECT (SELECT count(*) FROM vdc_vnets WHERE vdc_id = $1), (SELECT max_vnets FROM vdc_quotas WHERE vdc_id = $1)`, vdcID).Scan(&current, &limit)
	return current, limit, err
}

func (w networks) add(at place, in wishes) (*vnet, error) {
	v, err := w.target(at)
	if err != nil {
		return nil, err
	}
	if in.kind == "evpn" {
		if !blank(in.vni) {
			return nil, problem("vni applies to VXLAN networks only; the shared zone allocates the VNI.")
		}
		if err := w.addShared(v, in); err != nil {
			return nil, err
		}
		return w.find(v.id, in.name)
	}
	if !vnetName.MatchString(in.name) {
		return nil, problem("Invalid VNet name (1-20 chars, lowercase letters / digits / dashes, must start with a letter)")
	}
	if s := in.subnet; s != nil {
		if _, ok := parseSubnet(s.cidr); !ok {
			return nil, problemf(`Invalid CIDR "%s" — expected IPv4 form like 10.42.0.0/24`, s.cidr)
		}
		if !gatewayFits(s.gateway, s.cidr) {
			return nil, problemf(`Gateway "%s" is not a usable host inside %s`, s.gateway, s.cidr)
		}
	} else if v.platform {
		return nil, problem("This vDC gets its gateway, DHCP and NAT from the platform: define the subnet (CIDR and gateway) of the network.")
	}
	vni, err := parseVNI(in.vni)
	if err != nil {
		return nil, err
	}
	if vni != nil && in.kind == "vlan" {
		return nil, problem("vni applies to VXLAN networks only; use vlanTag for a VLAN network.")
	}
	var (
		id, name string
		pve      cluster
	)
	if err := w.alone(func() (err error) { id, name, pve, err = w.create(v, in, vni); return err }); err != nil {
		return nil, err
	}
	// While it waits it does not run, and the guard turns the firewall on later.
	if waits := pve.applyOrLog(name); in.firewall && !waits {
		if err := pve.protect(name, id); err != nil {
			if _, e := w.DB.Exec(w.ctx, `DELETE FROM vdc_vnets WHERE id = $1`, id); e != nil {
				w.Log.Error("a network stays in the database that is not in Proxmox", "vnet", name, "error", e)
			}
			pve.undo(name, true)
			return nil, err
		}
	}
	return w.find(v.id, id)
}

// create makes a network in Proxmox and in the database, when the vDC may have
// one more.
func (w networks) create(v target, in wishes, vni *int) (id, name string, pve cluster, err error) {
	if in.subnet != nil {
		if err := w.apart(v.tenant, in.subnet.cidr); err != nil {
			return "", "", pve, err
		}
	}
	var exists bool
	if err := w.DB.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM vdc_vnets WHERE vdc_id = $1 AND $2 IN (display_name, pve_name))`, v.id, in.name).Scan(&exists); err != nil {
		return "", "", pve, err
	}
	if exists {
		return "", "", pve, problemf(`VNet "%s" already exists in this vDC`, in.name)
	}
	if current, limit, err := w.quota(v.id); err != nil {
		return "", "", pve, err
	} else if limit != nil && current >= *limit {
		return "", "", pve, problemf("Quota exceeded: max_vnets=%d, current=%d", *limit, current)
	}
	name, err = freeName(v.id+":"+in.name, func(name string) (used bool, err error) {
		return used, w.DB.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.pve_name = $1 AND v.connection_id = $2)`, name, v.connection).Scan(&used)
	})
	if err != nil {
		return "", "", pve, err
	}
	pve, err = w.cluster(v.connection)
	if err != nil {
		return "", "", pve, err
	}

	var (
		tag    int
		zone   string
		bridge *string
	)
	if in.kind == "vlan" {
		bridge = &in.bridge
		if tag, err = pve.pickVLAN(v, in.bridge, in.vlan); err != nil {
			return "", "", pve, err
		}
	} else {
		if v.zone == nil || *v.zone == "" {
			return "", "", pve, problem("vDC has no SDN zone - VXLAN networks are unavailable on this vDC")
		}
		zone = *v.zone
		if tag, err = pve.pickVNI(v, vni); err != nil {
			return "", "", pve, err
		}
	}
	if err := pve.clear(); err != nil {
		return "", "", pve, err
	}
	if in.kind == "vlan" {
		if zone, err = pve.vlanZone(v.connection, in.bridge); err != nil {
			return "", "", pve, err
		}
	}
	if err := pve.createVNet(name, zone, tag, in.name); err != nil {
		return "", "", pve, err
	}
	id = ids.UUID()
	err = w.tx(func(tx pgx.Tx) error {
		_, err := tx.Exec(w.ctx, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, description, vxlan_tag, type, bridge, zone_name, firewall, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())`, id, v.id, name, in.name, in.description, tag, in.kind, bridge, zone, in.firewall, in.createdBy)
		if err == nil && in.firewall {
			err = netguard.NeedsFirewall(w.ctx, tx, id)
		}
		if err != nil || in.subnet == nil {
			return err
		}
		_, err = tx.Exec(w.ctx, `INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers, ipam_enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, now())`,
			ids.UUID(), id, clean(in.subnet.cidr), in.subnet.gateway, in.subnet.nameServers, !in.external)
		return err
	})
	if err != nil {
		pve.undo(name, false)
		return "", "", pve, fmt.Errorf("persist a network: %w", err)
	}
	return id, name, pve, nil
}

// changeable finds a network its tenant manages itself.
func (w networks) changeable(at place, ref string) (target, *vnet, error) {
	v, err := w.target(at)
	if err != nil {
		return v, nil, err
	}
	n, err := w.find(v.id, ref)
	if err == nil && n == nil {
		err = problemf(`VNet "%s" not found`, ref)
	}
	if n != nil {
		audit.Called(w.ctx, n.Name)
	}
	if err == nil && n.network != nil && !n.network.Shared {
		err = problemf(`VNet "%s" belongs to tenant network "%s" and is managed by the provider.`, ref, n.network.Name)
	}
	return v, n, err
}

func changeStatus(text string) int {
	switch {
	case has(text, string(errNoVDC)), has(text, "VNet") && has(text, "not found"):
		return http.StatusNotFound
	case has(text, "is managed by the provider"):
		return http.StatusForbidden
	case has(text, "pure L2 network"):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func changeVNet(c *api.Call) error {
	p, err := may(c, "sdn.vnet.edit", c.Param("id"), "")
	if err != nil {
		return err
	}
	o := anyBody(c)
	var description *string
	if s, ok := o["description"].(string); ok {
		s = strings.TrimSpace(s)
		description = &s
	}
	var firewall *bool
	if on, ok := o["firewall"].(bool); ok && c.Caller.Tenant == authz.DefaultTenant {
		firewall = &on
	}
	fields, _ := o["subnet"].(map[string]any)
	servers, setServers := nameServers(fields["dnsServers"])

	w := changes(c)
	if setServers {
		if err := mayChangeEverywhere(c, w, p, c.Param("vnet")); err != nil {
			return err
		}
	}
	n, err := w.change(p, c.Param("vnet"), description, firewall, servers, setServers)
	if err != nil {
		return mapped(err, changeStatus)
	}
	return c.JSON(http.StatusOK, w.changed(n.full()))
}

// mayChangeEverywhere checks the right to change a network in each vDC that
// shares it: they all have the same name servers. Node checks only the vDC in
// the path.
func mayChangeEverywhere(c *api.Call, w networks, p place, ref string) error {
	n, err := w.find(p.vdc, ref)
	if err != nil || n == nil || n.network == nil || !n.network.Shared {
		return err
	}
	rows, err := w.DB.Query(w.ctx, `SELECT vdc_id FROM tenant_network_members WHERE tenant_network_id = $1 AND vdc_id <> $2`, n.network.ID, p.vdc)
	if err != nil {
		return err
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, id := range others {
		if _, err := may(c, "sdn.vnet.edit", id, ""); err != nil {
			return err
		}
	}
	return err
}

func (w networks) change(at place, ref string, description *string, firewall *bool, servers *string, setServers bool) (*vnet, error) {
	v, n, err := w.changeable(at, ref)
	if err != nil {
		return nil, err
	}
	pve, err := w.cluster(v.connection)
	if err != nil {
		return nil, err
	}
	waits := false // for its apply, before which Proxmox does not take the switch
	if firewall != nil {
		if err := pve.firewall(n.PVEName, *firewall); err != nil {
			if waits = pve.waits(n.PVEName); !waits {
				return nil, err
			}
			w.late.Store(true)
		}
	}
	if setServers && n.Subnet == nil {
		return nil, problemf(`VNet "%s" is a pure L2 network: it has no subnet and no DNS to edit.`, ref)
	}
	err = w.tx(func(tx pgx.Tx) error {
		if setServers {
			query, id := `UPDATE vdc_subnets SET dns_servers = $1 WHERE id = $2`, n.Subnet.ID
			if n.network != nil {
				query, id = networkServers, n.network.ID
			}
			if _, err := tx.Exec(w.ctx, query, servers, id); err != nil {
				return err
			}
		}
		if description == nil && firewall == nil {
			return nil
		}
		if firewall != nil {
			later := netguard.HasFirewall
			if waits && *firewall {
				later = netguard.NeedsFirewall
			}
			if err := later(w.ctx, tx, n.ID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(w.ctx, `UPDATE vdc_vnets SET description = coalesce($1, description), firewall = coalesce($2, firewall) WHERE id = $3`, description, firewall, n.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	if firewall != nil {
		// Proxmox uses the switch at once, so nothing of this waits when it is refused.
		if err := pve.apply(); err != nil {
			w.Log.Warn("cannot apply the network change of a cluster", "vnet", n.PVEName, "error", err)
		}
	}
	return w.find(v.id, n.ID)
}

// networkServers sets the name servers of a network in every vDC it spans.
const networkServers = `UPDATE vdc_subnets SET dns_servers = $1 WHERE tenant_network_id = $2 OR vnet_id IN (SELECT vnet_id FROM tenant_network_members WHERE tenant_network_id = $2)`

func deleteVNet(c *api.Call) error {
	p, err := may(c, "sdn.vnet.delete", c.Param("id"), "")
	if err != nil {
		return err
	}
	var used *inUse
	w := changes(c)
	err = w.remove(p, c.Param("vnet"))
	if errors.As(err, &used) {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": fmt.Sprintf("VNet in use by %d NIC(s)", used.count), "attachmentCount": used.count}}
	}
	if err != nil {
		return mapped(err, changeStatus)
	}
	out := map[string]bool{"success": true}
	if w.late.Load() {
		out["notApplied"] = true
	}
	return c.JSON(http.StatusOK, out)
}

// inUse refuses to delete a network that guests still have a card on.
type inUse struct {
	problem
	count int
}

func (e *inUse) Unwrap() error { return e.problem }

func (w networks) remove(at place, ref string) error {
	v, n, err := w.changeable(at, ref)
	if err != nil {
		return err
	}
	if n.network != nil {
		return w.removeShared(n.network.ID, v.id)
	}
	if err := vdc.Free(w.ctx, w.DB, "network", n.ID); err != nil {
		return err
	}
	pve, err := w.cluster(v.connection)
	if err != nil {
		return err
	}
	count, err := pve.attached(n.PVEName)
	if count > 0 {
		return &inUse{count: count}
	}
	if err != nil {
		return err
	}
	if err := pve.clear(); err != nil {
		return err
	}
	if err := w.drop(pve, n.ID, n.PVEName); err != nil {
		return err
	}
	pve.applyOrLog(n.PVEName)
	return nil
}

// drop deletes a network in Proxmox and here, unless something needs it by now: reading
// all guests takes long. Its row is locked until both are done. So this waits for what
// is being stored for the network and finds it, and what comes later finds no network.
// Alone keeps many deletions from each holding a connection to the database.
func (w networks) drop(pve cluster, id, name string) error {
	return w.alone(func() error {
		return w.tx(func(tx pgx.Tx) error {
			if _, err := tx.Exec(w.ctx, `SELECT FROM vdc_vnets WHERE id = $1 FOR UPDATE`, id); err != nil {
				return err
			}
			if err := vdc.Free(w.ctx, tx, "network", id); err != nil {
				return err
			}
			if err := pve.deleteVNet(name); err != nil {
				return err
			}
			_, err := tx.Exec(w.ctx, `DELETE FROM vdc_vnets WHERE id = $1`, id)
			return err
		})
	})
}
