// Package held tells other packages what belongs to public addresses: the networks
// of the pools, and the cards of guests there. They ask before they change a guest
// or a network. It reads our tables and the configuration it is given, and imports
// none of those who ask. See docs/public-addresses.md.
package held

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Mark starts the comment of each rule that belongs to a public address, in the firewall
// of the guest that has it.
const Mark = "[pc-public]"

// Network is the one that the addresses of a pool are on. A VNet counts as the
// bridge and the VLAN behind it, so one network can have several names.
type Network struct {
	Pool   string         // the name of the pool
	Name   string         // what its cards name: a bridge or a VNet
	Bridge string         // of the nodes. A VNet that stands on none is its own
	VLAN   int            // on that bridge, 0 for none
	VNets  map[string]int // the VNets on that bridge, with the VLAN of each
}

// Networks returns the networks of the pools of a cluster. Most clusters have none.
func Networks(ctx context.Context, db authz.Querier, connection string) ([]Network, error) {
	rows, err := db.Query(ctx, `SELECT name, network, bridge, tag, vnets FROM public_ip_pools WHERE connection_id = $1 ORDER BY name`, connection)
	if err != nil {
		return nil, fmt.Errorf("look up the pools of a cluster: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Network])
}

// MissingOn returns the nodes that lack the network of an address that somebody has, as
// far as the last look knows.
func MissingOn(ctx context.Context, db authz.Querier, address string) (nodes []string, err error) {
	err = db.QueryRow(ctx, `SELECT p.missing_on FROM public_ips i JOIN public_ip_pools p ON p.id = i.pool_id WHERE i.address = $1 AND i.busy`, address).Scan(&nodes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the nodes without a public network: %w", err)
	}
	return nodes, nil
}

// Lacks returns the public card of a guest when a node does not have its network, and nil
// when nothing keeps the guest from going there. It would not start there.
func Lacks(ctx context.Context, k *api.Kit, conn proxmox.Connection, kind, from string, vmid int, to string) (*Card, error) {
	card, err := At(ctx, k, conn, kind, from, vmid)
	if card == nil || err != nil {
		return nil, err
	}
	missing, err := MissingOn(ctx, k.DB, card.Address)
	if err != nil || !slices.Contains(missing, to) {
		return nil, err
	}
	return card, nil
}

// Under reports whether the network can be reached by whoever may use a bridge or a
// VNet by its name.
func (n Network) Under(name string) bool {
	vlan, isVNet := n.VNets[name]
	return name == n.Name || name == n.Bridge || isVNet && (vlan == n.VLAN || vlan == 0 || n.VLAN == 0)
}

// Meets reports whether some VLANs of a bridge and the network meet. A card on a
// network without a VLAN gets all VLANs of its bridge. VLANs on a VNet of the network
// are inside it.
func (n Network) Meets(bridge string, first, last int) bool {
	if bridge != n.Bridge {
		return n.Has("bridge=" + bridge)
	}
	return n.VLAN == 0 || first <= n.VLAN && n.VLAN <= last
}

// Has reports whether a line such as "virtio,bridge=vmbr1,tag=200" puts a card on the
// network. Without a VLAN it does so on every VLAN of the bridge.
func (n Network) Has(card string) bool {
	var bridge, tag, trunks string
	for part := range strings.SplitSeq(card, ",") {
		key, value, _ := strings.Cut(part, "=")
		switch strings.TrimSpace(key) {
		case "bridge":
			bridge = strings.TrimSpace(value)
		case "tag":
			tag = strings.TrimSpace(value)
		case "trunks":
			trunks = strings.TrimSpace(value)
		}
	}
	vlan, isVNet := n.VNets[bridge]
	switch {
	case bridge == "":
		return false
	case bridge == n.Name && bridge != n.Bridge:
		return true
	case isVNet:
		return vlan == n.VLAN || vlan == 0
	case bridge != n.Bridge:
		return false
	case tag == "" || tag == "0":
		return n.VLAN == 0 || trunks == "" || inTrunks(trunks, n.VLAN)
	}
	return tag == strconv.Itoa(n.VLAN) || n.VLAN != 0 && trunks != "" && inTrunks(trunks, n.VLAN)
}

// inTrunks reads a list such as "10;20-25". One that cannot be read may have every
// VLAN.
func inTrunks(list string, vlan int) bool {
	for item := range strings.SplitSeq(list, ";") {
		from, to, isRange := strings.Cut(strings.TrimSpace(item), "-")
		if !isRange {
			to = from
		}
		first, err1 := strconv.Atoi(from)
		last, err2 := strconv.Atoi(to)
		if err1 != nil || err2 != nil || first <= vlan && vlan <= last {
			return true
		}
	}
	return false
}
