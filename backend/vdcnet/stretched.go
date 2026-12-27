package vdcnet

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// stretched is a network the provider makes for one tenant over several
// clusters.
type stretched struct {
	ID          string    `json:"id"`
	Tenant      string    `json:"tenantId"`
	TenantName  string    `json:"tenantName"`
	Name        string    `json:"name"`
	Description *string   `json:"description"`
	PVEName     string    `json:"pveName"`
	VNI         int       `json:"vni"`
	MTU         *int      `json:"mtu"`
	Subnet      *pool     `json:"subnet"`
	Members     []carrier `json:"members"`
	CreatedBy   *string   `json:"createdBy"`
	CreatedAt   web.Time  `json:"createdAt"`
	UpdatedAt   web.Time  `json:"updatedAt"`
}

type pool struct {
	ID          string   `json:"id"`
	CIDR        string   `json:"cidr"`
	Gateway     string   `json:"gateway"`
	NameServers []string `json:"dnsServers"`
	IPAM        bool     `json:"ipamEnabled"`
}

type carrier struct {
	VDC            string  `json:"vdcId"`
	Name           string  `json:"vdcName"`
	Connection     string  `json:"connectionId"`
	ConnectionName string  `json:"connectionName"`
	PVEName        string  `json:"pveName"`
	Zone           *string `json:"zoneName"`
}

func stretchedNetworks(w networks, q authz.Querier, where string, args ...any) ([]stretched, error) {
	rows, err := q.Query(w.ctx, `SELECT t.id, t.tenant_id, o.name, t.name, t.description, t.pve_name, t.vni, t.mtu, t.created_by, t.created_at, t.updated_at, s.id, s.cidr, s.gateway, s.dns_servers, s.ipam_enabled IS NOT FALSE,
		coalesce((SELECT json_agg(json_build_object('vdcId', v.id, 'vdcName', v.name, 'connectionId', v.connection_id, 'connectionName', coalesce(c.name, v.connection_id), 'pveName', n.pve_name, 'zoneName', n.zone_name) ORDER BY m.created_at, m.id)
			FROM tenant_network_members m JOIN vdcs v ON v.id = m.vdc_id JOIN vdc_vnets n ON n.id = m.vnet_id LEFT JOIN "Connection" c ON c.id = v.connection_id WHERE m.tenant_network_id = t.id), '[]')
		FROM tenant_networks t JOIN tenants o ON o.id = t.tenant_id LEFT JOIN vdc_subnets s ON s.tenant_network_id = t.id `+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (n stretched, err error) {
		var (
			s                      pool
			id, cidr, gateway, csv *string
		)
		err = row.Scan(&n.ID, &n.Tenant, &n.TenantName, &n.Name, &n.Description, &n.PVEName, &n.VNI, &n.MTU, &n.CreatedBy, &n.CreatedAt, &n.UpdatedAt, &id, &cidr, &gateway, &csv, &s.IPAM, &n.Members)
		if id != nil {
			s.ID, s.CIDR, s.Gateway, s.NameServers = *id, *cidr, *gateway, names(csv)
			n.Subnet = &s
		}
		return n, err
	})
}

func stretchedNetwork(w networks, q authz.Querier, id string) (stretched, error) {
	found, err := stretchedNetworks(w, q, `WHERE t.id = $1`, id)
	if err != nil {
		return stretched{}, err
	}
	if len(found) == 0 {
		return stretched{}, problem("Tenant network: not found: " + id)
	}
	return found[0], nil
}

func listNetworks(c *api.Call) error {
	w := reads(c)
	found, err := stretchedNetworks(w, c.DB, `WHERE t.evpn_zone_id IS NULL AND $1 IN ('', t.tenant_id) ORDER BY t.tenant_id, t.name`, c.R.URL.Query().Get("tenantId"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{found})
}

func readNetwork(c *api.Call) error {
	n, err := stretchedNetwork(reads(c), c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{n})
}

// record is the audit row of a change. Its category differs from that of a
// refused change, as in Node.
func (n stretched) record(action string, details map[string]any) audit.Entry {
	return audit.Entry{Action: action, Category: "settings", ResourceType: "tenant-network", ResourceID: n.ID, ResourceName: n.Name, Details: details, Status: audit.Success}
}

func parseMTU(v any) (*int, error) {
	if blank(v) {
		return nil, nil
	}
	n, ok := loose.Whole(v)
	if !ok || n < 1280 || n > 9000 {
		return nil, problem("Tenant network: MTU must be an integer between 1280 and 9000.")
	}
	return &n, nil
}

// description reads an optional text. Node cannot read any other type either.
func description(v any) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, api.Refuse(http.StatusInternalServerError, "The description must be a text")
	}
	if s = strings.TrimSpace(s); s == "" {
		return nil, nil
	}
	return &s, nil
}

func createNetwork(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	if !loose.Truthy(o["tenantId"]) || !loose.Truthy(o["name"]) {
		return api.Refuse(http.StatusBadRequest, "tenantId and name are required")
	}
	w := changes(c)
	tenant := loose.Text(o["tenantId"])
	if tenant == authz.DefaultTenant {
		return problem("Tenant network: a network belongs to a tenant, it cannot be created on the provider tenant.")
	}
	var known, exists bool
	if err := c.DB.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM tenants WHERE id = $1)`, tenant).Scan(&known); err != nil {
		return err
	}
	if !known {
		return problem("Tenant not found: " + tenant)
	}
	name, err := networkName(loose.Text(o["name"]))
	if err != nil {
		return err
	}
	mtu, err := parseMTU(o["mtu"])
	if err != nil {
		return err
	}
	var wanted *int
	if v := o["vni"]; !blank(v) {
		n, ok := loose.Whole(v)
		if !ok || n < 1 || n > vdc.MaxVNI {
			return problemf("Tenant network: VNI must be an integer between 1 and %d.", vdc.MaxVNI)
		}
		wanted = &n
	}
	fields, _ := o["subnet"].(map[string]any)
	s := subnetWish{cidr: strings.TrimSpace(loose.Text(fields["cidr"])), gateway: strings.TrimSpace(loose.Text(fields["gateway"]))}
	if err := s.check(); err != nil {
		return err
	}
	if s.nameServers, err = serverList(fields["dnsServers"]); err != nil {
		return err
	}
	text, err := description(o["description"])
	if err != nil {
		return err
	}
	var n stretched
	err = w.alone(func() error {
		if err := w.apart(tenant, s.cidr); err != nil {
			return err
		}
		if err := c.DB.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM tenant_networks WHERE tenant_id = $1 AND name = $2)`, tenant, name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return problemf(`Tenant network: "%s" already exists for this tenant.`, name)
		}
		rows, err := c.DB.Query(w.ctx, `SELECT DISTINCT connection_id FROM vdcs WHERE tenant_id = $1 AND enabled`, tenant)
		if err != nil {
			return err
		}
		clusters, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		vni, err := w.stretchedVNI(wanted)
		if err != nil {
			return err
		}
		id := ids.UUID()
		pveName, err := w.spanName(id, clusters)
		if err != nil {
			return err
		}
		return w.tx(func(tx pgx.Tx) error {
			if _, err := tx.Exec(w.ctx, `INSERT INTO tenant_networks (id, tenant_id, name, description, pve_name, vni, mtu, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), now())`,
				id, tenant, name, text, pveName, vni, mtu, c.Caller.UserID); err != nil {
				return err
			}
			if _, err := tx.Exec(w.ctx, insertPool, ids.UUID(), id, clean(s.cidr), s.gateway, s.nameServers); err != nil {
				return err
			}
			if n, err = stretchedNetwork(w, tx, id); err != nil {
				return err
			}
			_, err := c.Audit.RecordTx(w.ctx, tx, n.record("create", map[string]any{"tenantId": n.Tenant, "vni": n.VNI, "mtu": n.MTU, "pveName": n.PVEName}))
			return err
		})
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{n})
}

// serverList reads the name servers of a stretched network, which must be a list.
func serverList(v any) (*string, error) {
	list, ok := v.([]any)
	if v != nil && !ok {
		return nil, api.Refuse(http.StatusInternalServerError, "The name servers must be a list")
	}
	csv, _ := nameServers(list)
	return csv, nil
}

// stretchedVNI returns the VNI of a network that must be free on every cluster.
func (w networks) stretchedVNI(wanted *int) (int, error) {
	taken := map[int]string{}
	add := func(vni int, by string) {
		if _, ok := taken[vni]; !ok {
			taken[vni] = by
		}
	}
	rows, err := w.DB.Query(w.ctx, `SELECT vni, format('tenant network "%s"', name) FROM tenant_networks UNION ALL
		SELECT n.vxlan_tag, format('network "%s" of vDC "%s"', coalesce(n.display_name, n.pve_name), v.name) FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.type = 'vxlan'`)
	if err != nil {
		return 0, err
	}
	var (
		vni int
		by  string
	)
	if _, err := pgx.ForEachRow(rows, []any{&vni, &by}, func() error { add(vni, by); return nil }); err != nil {
		return 0, err
	}
	live, err := w.overlays("", func(p cluster) (overlay, error) { v, err := p.vnets(); return overlay{vnets: v}, err })
	if err != nil {
		return 0, err
	}
	for _, o := range live {
		for _, n := range o.vnets {
			if n.tag >= 0 {
				add(n.tag, fmt.Sprintf(`a VNet of cluster "%s"`, o.name))
			}
		}
	}
	zones, err := w.evpnZones()
	if err != nil {
		return 0, err
	}
	var ranges []reserved
	for _, z := range zones {
		add(z.VRF, fmt.Sprintf(`the VRF of EVPN zone "%s"`, z.Name))
		ranges = append(ranges, reserved{z.Start, z.End, z.Name})
	}
	if wanted != nil {
		if by, ok := taken[*wanted]; ok {
			return 0, problemf("Tenant network: VNI %d is already used by %s.", *wanted, by)
		}
		for _, r := range ranges {
			if r.holds(*wanted) {
				return 0, problemf(`Tenant network: VNI %d is already reserved for EVPN zone "%s" (%d-%d).`, *wanted, r.zone, r.start, r.end)
			}
		}
		return *wanted, nil
	}
	vni = firstVNI
	for n := range taken {
		if !inside(n, ranges) {
			vni = max(vni, n+1)
		}
	}
	for ; vni <= vdc.MaxVNI; vni++ {
		if _, used := taken[vni]; !used && !inside(vni, ranges) {
			return vni, nil
		}
	}
	return 0, problemf("Tenant network: no free VNI left below %d.", vdc.MaxVNI)
}

func updateNetwork(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	w, id := changes(c), c.Param("id")
	var n stretched
	err = w.tx(func(tx pgx.Tx) error {
		if n, err = stretchedNetwork(w, tx, id); err != nil {
			return err
		}
		if o.Has("name") {
			name, err := networkName(loose.Text(o["name"]))
			if err != nil {
				return err
			}
			var exists bool
			if err := tx.QueryRow(w.ctx, `SELECT EXISTS (SELECT FROM tenant_networks WHERE tenant_id = $1 AND name = $2 AND id <> $3)`, n.Tenant, name, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return problemf(`Tenant network: "%s" already exists for this tenant.`, name)
			}
			n.Name = name
		}
		if o.Has("description") {
			if n.Description, err = description(o["description"]); err != nil {
				return err
			}
		}
		if o.Has("mtu") {
			mtu, err := parseMTU(o["mtu"])
			if err != nil {
				return err
			}
			if mtuText(mtu) != mtuText(n.MTU) && len(n.Members) > 0 {
				return problemf("Tenant network: the MTU cannot change while %d vDC(s) carry the network. Remove the members first.", len(n.Members))
			}
			n.MTU = mtu
		}
		if s, ok := o["subnet"].(map[string]any); ok && loose.Object(s).Has("dnsServers") {
			servers, err := serverList(s["dnsServers"])
			if err != nil {
				return err
			}
			if _, err := tx.Exec(w.ctx, networkServers, servers, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(w.ctx, `UPDATE tenant_networks SET name = $1, description = $2, mtu = $3, updated_at = now() WHERE id = $4`, n.Name, n.Description, n.MTU, id); err != nil {
			return err
		}
		if n, err = stretchedNetwork(w, tx, id); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(w.ctx, tx, n.record("update", map[string]any{"tenantId": n.Tenant, "vni": n.VNI, "mtu": n.MTU}))
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{n})
}

func deleteNetwork(c *api.Call) error {
	w := changes(c)
	err := w.tx(func(tx pgx.Tx) error {
		// The lock keeps a vDC from joining meanwhile.
		if _, err := tx.Exec(w.ctx, `SELECT FROM tenant_networks WHERE id = $1 FOR UPDATE`, c.Param("id")); err != nil {
			return err
		}
		n, err := stretchedNetwork(w, tx, c.Param("id"))
		if err != nil {
			return err
		}
		if len(n.Members) > 0 {
			return problemf(`Tenant network: "%s" is still carried by %d vDC(s). Remove the members first.`, n.Name, len(n.Members))
		}
		if _, err := tx.Exec(w.ctx, `DELETE FROM tenant_networks WHERE id = $1`, n.ID); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(w.ctx, tx, n.record("delete", map[string]any{"tenantId": n.Tenant, "vni": n.VNI}))
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]bool{"success": true}})
}

var errVDCRequired = api.Refuse(http.StatusBadRequest, "vdcId is required")

func join(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	if !loose.Truthy(o["vdcId"]) {
		return errVDCRequired
	}
	w := changes(c)
	m, err := w.addMember(c.Param("id"), loose.Text(o["vdcId"]))
	if err != nil {
		return err
	}
	n, err := w.noted(func(n stretched) map[string]any {
		return map[string]any{"operation": "add-member", "vdcId": m.VDC, "pveName": m.PVEName, "vni": n.VNI, "zoneSync": m.Zones}
	}, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, w.changed(struct {
		membership
		Network stretched `json:"network"`
	}{m, n}))
}

// noted writes the audit row of a change to the members of a network.
func (w networks) noted(details func(stretched) map[string]any, id string) (stretched, error) {
	n, err := stretchedNetwork(w, w.DB, id)
	if err != nil {
		return n, err
	}
	_, err = w.Audit.Record(w.ctx, n.record("update", details(n)))
	return n, err
}

type synced struct {
	Zones   []zoneSync `json:"zoneSync"`
	Network stretched  `json:"network"`
}

func leave(c *api.Call) error {
	id := c.R.URL.Query().Get("vdcId")
	if id == "" {
		return errVDCRequired
	}
	w := changes(c)
	zones, err := w.removeMember(c.Param("id"), id, false)
	if err != nil {
		return err
	}
	n, err := w.noted(func(stretched) map[string]any {
		return map[string]any{"operation": "remove-member", "vdcId": id, "zoneSync": zones}
	}, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, w.changed(synced{zones, n}))
}

func syncZones(c *api.Call) error {
	w := changes(c)
	if _, err := stretchedNetwork(w, c.DB, c.Param("id")); err != nil {
		return err
	}
	zones, err := w.syncZones(c.Param("id"), true)
	if err != nil {
		return err
	}
	n, err := w.noted(func(stretched) map[string]any { return map[string]any{"operation": "zone-sync", "zoneSync": zones} }, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, w.changed(synced{zones, n}))
}
