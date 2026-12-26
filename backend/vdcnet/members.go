package vdcnet

import (
	"errors"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// zoneSync says what happened to the zone of one member.
type zoneSync struct {
	VDC        string `json:"vdcId"`
	Name       string `json:"vdcName"`
	Connection string `json:"connectionId"`
	Zone       string `json:"zoneName"`
	Changed    bool   `json:"changed"`
	Error      string `json:"error,omitempty"`
}

type membership struct {
	VDC     string     `json:"vdcId"`
	VNet    string     `json:"vnetId"`
	PVEName string     `json:"pveName"`
	Zones   []zoneSync `json:"zoneSync"`
}

// zoned is a vDC with what its VXLAN zone must be.
type zoned struct {
	id, name, connection string
	zone                 *string
	transport            vdc.Transport
}

// zoned reads vDCs v. The rest of the query follows "FROM".
func (w networks) zoned(from string, args ...any) ([]zoned, error) {
	rows, err := w.DB.Query(w.ctx, `SELECT v.id, v.name, v.connection_id, v.sdn_zone_name, `+vdc.TransportColumns+` FROM `+from, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (v zoned, err error) {
		err = row.Scan(append([]any{&v.id, &v.name, &v.connection, &v.zone}, v.transport.Fields()...)...)
		v.transport = v.transport.Clean()
		return v, err
	})
}

// ownZone returns the zone a vDC needs for itself.
func (w networks) ownZone(v zoned) (zoneConfig, error) {
	z := zoneConfig{mtu: v.transport.MTU}
	switch v.transport.Mode {
	case "peers":
		z.peers = unique(v.transport.Peers)
	case "transport":
		z.peers = unique(nodeAddresses(v.transport), v.transport.Peers)
	default:
		pve, err := w.cluster(v.connection)
		if err == nil {
			z.peers, err = pve.nodeIPs()
		}
		if err != nil {
			return z, failed(`Tenant network: cannot read the node addresses of the cluster of vDC "`+v.name+`"`, err)
		}
		z.peers = unique(z.peers)
	}
	return z, nil
}

// nodeAddresses lists the addresses of the nodes in the order PostgreSQL keeps
// the names in: short ones first.
func nodeAddresses(t vdc.Transport) []string {
	nodes := make([]string, 0, len(t.NodeAddresses))
	for name := range t.NodeAddresses {
		nodes = append(nodes, name)
	}
	slices.SortFunc(nodes, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		if a < b {
			return -1
		}
		return 1
	})
	for i, name := range nodes {
		nodes[i] = t.NodeAddresses[name]
	}
	return nodes
}

// otherPeers returns the transport addresses of the vDCs that share a stretched
// network with this one.
func (w networks) otherPeers(vdcID string) ([]string, error) {
	others, err := w.zoned(`vdcs v WHERE v.id <> $1 AND v.id IN (SELECT o.vdc_id FROM tenant_network_members m JOIN tenant_networks t ON t.id = m.tenant_network_id
		JOIN tenant_network_members o ON o.tenant_network_id = t.id WHERE m.vdc_id = $1 AND t.evpn_zone_id IS NULL) ORDER BY v.created_at, v.id`, vdcID)
	if err != nil {
		return nil, err
	}
	var peers []string
	for _, o := range others {
		z, err := w.ownZone(o)
		if err != nil {
			return nil, err
		}
		peers = unique(peers, z.peers)
	}
	return peers, nil
}

// amiss is a zone that differs from what its vDC and the other members need.
type amiss struct {
	pve  cluster
	name string
	want zoneConfig
	at   int // in the answer
}

// syncZones gives the zone of every member its own peers and those of the other
// members. A zone that is right is left alone, and one that fails does not stop
// the rest. When whole is set, one paused cluster refuses it all. The provider
// manages the zone of a shared network elsewhere.
func (w networks) syncZones(network string, whole bool) ([]zoneSync, error) {
	members, err := w.zoned(`tenant_network_members m JOIN tenant_networks t ON t.id = m.tenant_network_id JOIN vdcs v ON v.id = m.vdc_id
		WHERE t.id = $1 AND t.evpn_zone_id IS NULL ORDER BY m.created_at, m.id`, network)
	out := []zoneSync{}
	failed := func(at int, err error) {
		w.held(err)
		w.Log.Warn("cannot sync the zone of a vDC", "vdc", out[at].VDC, "zone", out[at].Zone, "error", err)
		out[at].Error = reason(err)
	}
	var (
		wrong    []amiss
		clusters []cluster
	)
	for _, v := range members {
		if v.zone == nil || *v.zone == "" {
			continue
		}
		out = append(out, zoneSync{VDC: v.id, Name: v.name, Connection: v.connection, Zone: *v.zone})
		z, err := w.compareZone(v)
		if err != nil {
			failed(len(out)-1, err)
		} else if z != nil {
			z.at = len(out) - 1
			wrong, clusters = append(wrong, *z), append(clusters, z.pve)
		}
	}
	if whole {
		if err := w.clear(clusters...); isPaused(err) {
			return nil, err
		}
	}
	for _, z := range wrong {
		err := z.pve.clear()
		if err == nil {
			err = z.pve.updateZone(z.name, z.want)
		}
		if err == nil {
			err = z.pve.apply()
		}
		if err != nil {
			failed(z.at, err)
		} else {
			out[z.at].Changed = true
		}
	}
	return out, err
}

// compareZone returns nil for a zone that is as it should be.
func (w networks) compareZone(v zoned) (*amiss, error) {
	pve, err := w.cluster(v.connection)
	if err != nil {
		return nil, err
	}
	want, err := w.ownZone(v)
	if err != nil {
		return nil, err
	}
	others, err := w.otherPeers(v.id)
	if err != nil {
		return nil, err
	}
	want.peers = unique(want.peers, others)
	have, err := pve.readZone(*v.zone)
	if err != nil {
		return nil, err
	}
	if have == nil {
		return nil, problemf(`zone "%s" not found on Proxmox`, *v.zone)
	}
	if want.equal(*have) {
		return nil, nil
	}
	return &amiss{pve: pve, name: *v.zone, want: want}, nil
}

// clearAround is clear for the cluster of a member that comes or goes, and for
// those of the others: a stretched network changes their zones too. One that does
// not answer is named for its zone later.
func (w networks) clearAround(network string, own cluster) error {
	if err := own.clear(); err != nil {
		return err
	}
	rows, err := w.DB.Query(w.ctx, `SELECT DISTINCT v.connection_id FROM tenant_network_members m JOIN tenant_networks t ON t.id = m.tenant_network_id JOIN vdcs v ON v.id = m.vdc_id
		WHERE t.id = $1 AND t.evpn_zone_id IS NULL AND v.sdn_zone_name <> '' AND v.connection_id <> $2 ORDER BY 1`, network, own.conn.ID)
	if err != nil {
		return err
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range others {
		p, err := w.cluster(id)
		if err == nil {
			err = p.clear()
		}
		if isPaused(err) {
			return err
		}
	}
	return nil
}

func mtuText(mtu *int) string {
	if mtu == nil {
		return "the Proxmox default"
	}
	return strconv.Itoa(*mtu)
}

// addMember makes a vDC carry a network that spans several.
func (w networks) addMember(network, vdcID string) (membership, error) {
	var (
		m   membership
		pve cluster
	)
	if err := w.alone(func() (err error) { m, pve, err = w.createMember(network, vdcID); return err }); err != nil {
		return membership{}, err
	}
	// Without its firewall, or before it runs, the guard remembers that it needs one.
	if waits := pve.applyOrLog(m.PVEName); !waits {
		if err := pve.protect(m.PVEName, m.VNet); err != nil {
			w.Log.Warn("cannot turn on the firewall of a network", "vnet", m.PVEName, "error", err)
		}
	}
	zones, err := w.syncZones(network, false)
	m.Zones = zones
	return m, err
}

// createMember makes the network on the cluster of a vDC and in the database,
// when the vDC may carry it.
func (w networks) createMember(network, vdcID string) (m membership, pve cluster, err error) {
	refuse := func(format string, args ...any) (membership, cluster, error) {
		return m, pve, problemf("Tenant network: "+format, args...)
	}
	var (
		tenant, name, pveName string
		description, evpnID   *string
		evpnZone, createdBy   *string
		vni                   int
		mtu                   *int
		hasSubnet, isMember   bool
		onCluster             bool
	)
	err = w.DB.QueryRow(w.ctx, `SELECT t.tenant_id, t.name, t.pve_name, t.description, t.vni, t.mtu, t.created_by, z.id, z.zone_name, EXISTS (SELECT FROM vdc_subnets WHERE tenant_network_id = t.id),
		EXISTS (SELECT FROM tenant_network_members WHERE tenant_network_id = t.id AND vdc_id = $2),
		EXISTS (SELECT FROM tenant_network_members m JOIN vdcs o ON o.id = m.vdc_id JOIN vdcs v ON v.connection_id = o.connection_id WHERE m.tenant_network_id = t.id AND v.id = $2)
		FROM tenant_networks t LEFT JOIN sdn_evpn_zones z ON z.id = t.evpn_zone_id WHERE t.id = $1`, network, vdcID).
		Scan(&tenant, &name, &pveName, &description, &vni, &mtu, &createdBy, &evpnID, &evpnZone, &hasSubnet, &isMember, &onCluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse("not found: %s", network)
	}
	if err != nil {
		return m, pve, err
	}
	if !hasSubnet && evpnID == nil {
		return refuse(`"%s" has no subnet yet, define it before adding a vDC.`, name)
	}

	found, err := w.zoned(`vdcs v WHERE v.id = $1`, vdcID)
	if err != nil {
		return m, pve, err
	}
	if len(found) == 0 {
		return m, pve, problem("vDC not found: " + vdcID)
	}
	v := found[0]
	var (
		owner    string
		enabled  bool
		attached *string
		clash    bool
	)
	if err := w.DB.QueryRow(w.ctx, `SELECT tenant_id, enabled IS NOT FALSE, evpn_zone_id, EXISTS (SELECT FROM vdc_vnets WHERE vdc_id = v.id AND display_name = $2) FROM vdcs v WHERE id = $1`, vdcID, name).
		Scan(&owner, &enabled, &attached, &clash); err != nil {
		return m, pve, err
	}
	zone := v.zone
	switch {
	case owner != tenant:
		return refuse(`vDC "%s" belongs to another tenant.`, v.name)
	case !enabled:
		return refuse(`vDC "%s" is disabled.`, v.name)
	case evpnID != nil && (attached == nil || *attached != *evpnID):
		return refuse(`vDC "%s" is not attached to the shared zone of "%s".`, v.name, name)
	case evpnID != nil:
		zone = evpnZone
	case zone == nil || *zone == "":
		return refuse(`vDC "%s" has no VXLAN zone, a VLAN-only vDC cannot carry a stretched network.`, v.name)
	}
	if isMember {
		return refuse(`vDC "%s" already carries "%s".`, v.name, name)
	}
	if onCluster {
		return refuse(`another vDC on the same cluster already carries "%s"; a VNI exists once per cluster.`, name)
	}
	if have := v.transport.MTU; evpnID == nil && mtuText(have) != mtuText(mtu) {
		return refuse(`the zone MTU of vDC "%s" (%s) differs from the network MTU (%s). Align them first.`, v.name, mtuText(have), mtuText(mtu))
	}
	current, limit, err := w.quota(vdcID)
	if err != nil {
		return m, pve, err
	}
	if limit != nil && current >= *limit {
		return refuse(`quota exceeded on vDC "%s": max_vnets=%d, current=%d.`, v.name, *limit, current)
	}
	if clash {
		return refuse(`vDC "%s" already has a network named "%s".`, v.name, name)
	}

	pve, err = w.cluster(v.connection)
	if err != nil {
		return m, pve, err
	}
	if pveName, err = pve.memberName(network, pveName, v.connection); err != nil {
		return m, pve, err
	}
	if err := w.clearAround(network, pve); err != nil {
		return m, pve, err
	}
	if err := pve.createVNet(pveName, *zone, vni, name); err != nil {
		return m, pve, err
	}
	if description == nil && evpnID == nil {
		text := `Tenant network "` + name + `"`
		description = &text
	}
	vnetID := ids.UUID()
	err = w.tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(w.ctx, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, description, vxlan_tag, type, zone_name, firewall, created_by, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'vxlan', $7, true, $8, now())`, vnetID, vdcID, pveName, name, description, vni, *zone, createdBy); err != nil {
			return err
		}
		if err := netguard.NeedsFirewall(w.ctx, tx, vnetID); err != nil {
			return err
		}
		if _, err := tx.Exec(w.ctx, `INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers, ipam_enabled, created_at)
			SELECT $1, $2, cidr, gateway, dns_servers, ipam_enabled, now() FROM vdc_subnets WHERE tenant_network_id = $3`, ids.UUID(), vnetID, network); err != nil {
			return err
		}
		_, err := tx.Exec(w.ctx, `INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id, created_at) VALUES ($1, $2, $3, $4, now())`, ids.UUID(), network, vdcID, vnetID)
		return err
	})
	if err != nil {
		pve.undo(pveName, false)
		w.Log.Error("cannot write down the member of a tenant network", "network", network, "vdc", vdcID, "error", err)
		return refuse(`failed to persist the membership of vDC "%s"`, v.name)
	}
	return membership{VDC: vdcID, VNet: vnetID, PVEName: pveName}, pve, nil
}

// memberName returns the name a network gets on one cluster. It is the same
// everywhere, unless a cluster already uses it for something else.
func (p cluster) memberName(network, name, connection string) (string, error) {
	live, err := p.vnets()
	if err != nil {
		return "", err
	}
	for i := range 17 {
		candidate := name
		if i > 0 {
			candidate = named(network + ":" + connection + "#" + strconv.Itoa(i))
		}
		var used bool
		if err := p.DB.QueryRow(p.ctx, `SELECT EXISTS (SELECT FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.pve_name = $1 AND v.connection_id = $2)`, candidate, connection).Scan(&used); err != nil {
			return "", err
		}
		if !used && !slices.ContainsFunc(live, func(n liveVNet) bool { return n.name == candidate }) {
			return candidate, nil
		}
	}
	return "", problemf(`Tenant network: cannot find a free PVE VNet id on this cluster for "%s".`, name)
}

// removeMember takes a network that spans several vDCs away from one. It
// refuses while something needs it there, and while a guest has a card on it or
// may have one. An undo takes back a network made a moment ago, so there a doubt
// about guests does not count.
func (w networks) removeMember(network, vdcID string, undo bool) ([]zoneSync, error) {
	var vnetID, pveName, vdcName, connection, name string
	err := w.DB.QueryRow(w.ctx, `SELECT n.id, n.pve_name, v.name, v.connection_id, t.name FROM tenant_network_members m JOIN vdc_vnets n ON n.id = m.vnet_id
		JOIN vdcs v ON v.id = m.vdc_id JOIN tenant_networks t ON t.id = m.tenant_network_id WHERE t.id = $1 AND v.id = $2`, network, vdcID).
		Scan(&vnetID, &pveName, &vdcName, &connection, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, problem("Tenant network: this vDC does not carry the network.")
	}
	if err == nil {
		err = vdc.Free(w.ctx, w.DB, "network", vnetID)
	}
	if err != nil {
		return nil, err
	}
	pve, err := w.cluster(connection)
	if err != nil {
		return nil, err
	}
	count, err := pve.attached(pveName)
	if count > 0 {
		return nil, &inUse{problemf(`Tenant network: %d guest NIC(s) still use "%s" on vDC "%s". Detach them first.`, count, name, vdcName).(problem), count}
	}
	if err != nil && !(undo && errors.Is(err, errMaybeInUse)) {
		return nil, err
	}
	if !undo {
		if err := w.clearAround(network, pve); err != nil {
			return nil, err
		}
	}
	if err := w.drop(pve, vnetID, pveName); err != nil {
		return nil, err
	}
	pve.applyOrLog(pveName)
	return w.syncZones(network, false)
}
