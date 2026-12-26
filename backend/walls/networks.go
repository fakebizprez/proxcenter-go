package walls

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	pools "github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// network is one that a card is on, and that has rules of its own.
type network struct {
	Subnet    string // whose addresses are managed here
	Tenant    string // of its vDC
	Automatic bool   // new guests of the vDC are held by themselves
	Range     netip.Prefix
	Gateway   netip.Addr
	Given     []given
	Servers   []netip.Addr // for names
	Public    bool         // it belongs to a pool of public addresses, and has no Subnet
}

// holds reports whether new guests in the network are held by themselves.
func (n *network) holds() bool { return n != nil && !n.Public && n.Automatic }

// given is an address that ProxCenter gave out. No guest number means that it is
// for a balancer, or for a guest that is just being made.
type given struct {
	Connection, MAC string
	VMID            int
	IP              netip.Addr
}

// placeOf says where a card is plugged in. A bridge can have a network of public addresses on
// one VLAN and something else on another, so the VLANs belong to it.
func placeOf(line string) string {
	bridge, _ := ipam.Line(line)
	for _, key := range []string{"tag", "trunks"} {
		if vlans := marked.Option(line, key); vlans != "" {
			bridge += "," + key + "=" + vlans
		}
	}
	return bridge
}

// places has the networks behind some cards, by where these are plugged in. One without
// rules of its own is nil.
type places map[string]*network

func (p places) of(config object, card string) *network { return p[placeOf(loose.Text(config[card]))] }

// networksOf finds the networks behind the cards of some configurations.
func networksOf(ctx context.Context, db authz.Querier, connection string, configs ...object) (places, error) {
	out := places{}
	var public []pools.Network // of the cluster, once somebody needs them
	for _, config := range configs {
		for _, name := range marked.Cards(config) {
			line := loose.Text(config[name])
			place := placeOf(line)
			if _, known := out[place]; known {
				continue
			}
			bridge, _ := ipam.Line(line)
			n, err := networkOf(ctx, db, connection, bridge)
			if err == nil && public == nil {
				if public, err = pools.Networks(ctx, db, connection); public == nil {
					public = []pools.Network{}
				}
			}
			if err != nil {
				return nil, err
			}
			if n == nil && slices.ContainsFunc(public, func(p pools.Network) bool { return p.Has(line) }) {
				n = &network{Public: true}
			}
			out[place] = n
		}
	}
	return out, nil
}

// networkOf finds the network behind the bridge of a card, or nil when its
// addresses are not managed here. ipam.ByBridge gives out addresses and so leaves
// out disabled vDCs, but their guests still run and are held.
func networkOf(ctx context.Context, db authz.Querier, connection, bridge string) (*network, error) {
	if bridge == "" {
		return nil, nil
	}
	var n network
	var cidr, gateway, servers string
	// A network stretched over clusters keeps its addresses in one place.
	err := db.QueryRow(ctx, `SELECT coalesce(shared.id, s.id), s.cidr, s.gateway, coalesce(s.dns_servers, ''), v.tenant_id, coalesce(a.automatic, true)
		FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id JOIN vdc_subnets s ON s.vnet_id = n.id LEFT JOIN vdc_walls a ON a.vdc_id = v.id
		LEFT JOIN tenant_network_members m ON m.vnet_id = n.id LEFT JOIN vdc_subnets shared ON shared.tenant_network_id = m.tenant_network_id
		WHERE n.pve_name = $2 AND v.connection_id = $1 AND s.ipam_enabled AND coalesce(nullif(n.zone_name, ''), nullif(v.sdn_zone_name, '')) IS NOT NULL
		ORDER BY v.enabled DESC, n.id LIMIT 1`, connection, bridge).Scan(&n.Subnet, &cidr, &gateway, &servers, &n.Tenant, &n.Automatic)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the network of a card: %w", err)
	}
	if n.Range, err = netip.ParsePrefix(cidr); err != nil || !n.Range.Addr().Is4() {
		return nil, fmt.Errorf("subnet %s has an invalid range: %s", n.Subnet, cidr)
	}
	n.Range, n.Servers = n.Range.Masked(), serversIn(servers)
	if n.Gateway, err = netip.ParseAddr(gateway); err != nil {
		return nil, fmt.Errorf("subnet %s has an invalid gateway: %s", n.Subnet, gateway)
	}
	rows, err := db.Query(ctx, `SELECT connection_id, mac, coalesce(vmid, 0), ip FROM vdc_ipam_allocations WHERE subnet_id = $1 ORDER BY ip_int, ip`, n.Subnet)
	if err != nil {
		return nil, fmt.Errorf("list the addresses of a network: %w", err)
	}
	n.Given, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (g given, err error) {
		var ip string
		if err = row.Scan(&g.Connection, &g.MAC, &g.VMID, &ip); err == nil {
			g.IP, err = netip.ParseAddr(ip)
		}
		return g, err
	})
	if err != nil {
		return nil, fmt.Errorf("list the addresses of a network: %w", err)
	}
	return &n, nil
}

// fits reports whether an address of the network is one for guests.
func (n *network) fits(ip netip.Addr) bool {
	ends := n.Range.Bits() < 31 && (ip == n.Range.Addr() || !n.Range.Contains(ip.Next()))
	return n.Range.Contains(ip) && !ends
}

// others lists what other guests and balancers have of a network. An address
// that somebody else needs for the same reason is shared, and is left out.
func (g Guest) others(n *network, claims []claim, shared For) (out []netip.Prefix) {
	for _, o := range n.Given {
		if o.VMID != g.VMID || o.Connection != g.Conn.ID {
			out = append(out, only(o.IP))
		}
	}
	for _, c := range claims {
		if c.Subnet == n.Subnet && !c.of(g) && c.Net.IsValid() && !c.Who.is(shared) {
			out = append(out, c.Net)
		}
	}
	return out
}

// minus is without for both kinds of addresses. A list has only single ones of
// IPv6.
func minus(net netip.Prefix, holes []netip.Prefix) []netip.Prefix {
	switch {
	case net.Addr().Is4():
		return without(net, holes)
	case covers(holes, net.Addr()):
		return nil
	}
	return []netip.Prefix{net}
}

// without returns the smaller networks that are left of one when some addresses
// are taken out.
func without(net netip.Prefix, holes []netip.Prefix) []netip.Prefix {
	var inside []netip.Prefix
	for _, h := range holes {
		if h.Overlaps(net) {
			inside = append(inside, h)
		}
	}
	if len(inside) == 0 {
		return []netip.Prefix{net}
	}
	if slices.ContainsFunc(inside, func(h netip.Prefix) bool { return h.Bits() <= net.Bits() }) {
		return nil
	}
	bits := net.Bits() + 1
	b := net.Addr().As4()
	b[(bits-1)/8] |= 0x80 >> ((bits - 1) % 8)
	return append(without(netip.PrefixFrom(net.Addr(), bits), inside), without(netip.PrefixFrom(netip.AddrFrom4(b), bits), inside)...)
}
