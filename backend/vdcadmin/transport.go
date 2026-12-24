package vdcadmin

import (
	"context"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

func badTransport(format string, args ...any) error {
	return bad("VXLAN transport: "+format, args...)
}

var (
	betweenPeers = regexp.MustCompile(`[\s,;]+`)
	deviceName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	nodeName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
)

func blank(v any) bool {
	text, isText := v.(string)
	return v == nil || isText && strings.TrimSpace(text) == ""
}

// readTransport reads the transport in a request. A field that is not there
// keeps the value of base, and one that does not belong to the mode is cleared.
func readTransport(in loose.Object, base vdc.Transport) (vdc.Transport, error) {
	out := base
	if mode := in.String("mode"); slices.Contains([]string{"cluster", "peers", "transport"}, mode) {
		out.Mode = mode
	}
	if sharing := in.String("sharing"); sharing == "shared" || sharing == "dedicated" {
		out.Sharing = sharing
	}
	number := func(key, label string, low, high int, to **int) error {
		v, sent := in[key]
		if !sent {
			return nil
		}
		if *to = nil; blank(v) {
			return nil
		}
		n, ok := loose.Numeric(v)
		if !ok || n != math.Trunc(n) || n < float64(low) || n > float64(high) {
			return badTransport("%s must be an integer between %d and %d.", label, low, high)
		}
		whole := int(n)
		*to = &whole
		return nil
	}
	if err := number("vniRangeStart", "VNI range start", 1, vdc.MaxVNI, &out.VNIStart); err != nil {
		return out, err
	}
	if err := number("vniRangeEnd", "VNI range end", 1, vdc.MaxVNI, &out.VNIEnd); err != nil {
		return out, err
	}
	switch {
	case (out.VNIStart == nil) != (out.VNIEnd == nil):
		return out, badTransport("a VNI range needs both its start and its end.")
	case out.VNIStart != nil && *out.VNIStart > *out.VNIEnd:
		return out, badTransport("VNI range start %d is above its end %d.", *out.VNIStart, *out.VNIEnd)
	case out.Sharing == "dedicated" && out.Mode == "cluster":
		return out, badTransport("the cluster network is shared by every vDC of the cluster, it cannot be dedicated to one tenant. Use a peer list or a transport network.")
	case out.Sharing == "dedicated":
		out.VNIStart, out.VNIEnd = nil, nil // the tenant chooses
	}

	if v, sent := in["peers"]; sent {
		peers, err := readPeers(v)
		if err != nil {
			return out, err
		}
		out.Peers = peers
	}
	if err := number("mtu", "MTU", 1280, 9000, &out.MTU); err != nil {
		return out, err
	}
	if err := number("vlanId", "VLAN id", 1, 4094, &out.VLAN); err != nil {
		return out, err
	}
	if v, sent := in["device"]; sent {
		out.Device = nil
		if name := strings.TrimSpace(loose.Text(v)); name != "" {
			if !deviceName.MatchString(name) {
				return out, badTransport(`"%s" is not a valid interface name.`, name)
			}
			out.Device = &name
		}
	}
	if v, sent := in["cidr"]; sent {
		out.CIDR = nil
		if text := strings.TrimSpace(loose.Text(v)); text != "" {
			network, ok := vdc.CIDR(text)
			if !ok {
				return out, badTransport(`"%s" is not a valid CIDR (address/prefix).`, text)
			}
			text = network.String()
			out.CIDR = &text
		}
	}
	if v, sent := in["nodeAddresses"]; sent {
		nodes, err := readNodeAddresses(v)
		if err != nil {
			return out, err
		}
		out.NodeAddresses = nodes
	}

	if out.Mode != "transport" {
		out.VLAN, out.Device, out.CIDR, out.NodeAddresses = nil, nil, nil, map[string]string{}
	}
	switch out.Mode {
	case "cluster":
		out.Peers = []string{}
		return out, nil
	case "peers":
		if len(out.Peers) == 0 {
			return out, badTransport("peer list mode needs at least one peer address.")
		}
		return out, nil
	}
	return out, checkSegment(out)
}

// checkSegment checks what a transport network needs.
func checkSegment(t vdc.Transport) error {
	const longestName = 15 // of a network interface
	switch {
	case t.VLAN == nil:
		return badTransport("transport network mode needs a VLAN id.")
	case t.Device == nil:
		return badTransport("transport network mode needs an underlay device.")
	case t.CIDR == nil:
		return badTransport("transport network mode needs the segment CIDR.")
	case len(interfaceName(t)) > longestName:
		return badTransport(`interface name "%s" exceeds %d characters.`, interfaceName(t), longestName)
	case len(t.NodeAddresses) == 0:
		return badTransport("transport network mode needs an address for at least one node.")
	}
	network, _ := vdc.CIDR(*t.CIDR)
	seen := []string{}
	for _, node := range nodesOf(t) {
		ip := t.NodeAddresses[node]
		if !vdc.Inside(ip, network) {
			return badTransport("address %s of node %s is outside %s.", ip, node, network)
		}
		seen = append(seen, ip)
	}
	seen = append(seen, t.Peers...)
	for i, ip := range seen {
		if slices.Contains(seen[:i], ip) {
			return badTransport("address %s is listed twice.", ip)
		}
	}
	return nil
}

// readPeers reads a list, or one text with spaces or commas between addresses.
func readPeers(v any) ([]string, error) {
	var parts []string
	if all, isList := v.([]any); isList {
		for _, p := range all {
			parts = append(parts, loose.Text(p))
		}
	} else {
		parts = betweenPeers.Split(loose.Text(v), -1)
	}
	out := []string{}
	for _, p := range parts {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		ip, ok := vdc.Address(p)
		if !ok {
			return nil, badTransport(`"%s" is not a valid IPv4 or IPv6 address.`, p)
		}
		if !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out, nil
}

// readNodeAddresses leaves out the nodes without an address: they are not on
// the segment.
func readNodeAddresses(v any) (map[string]string, error) {
	out := map[string]string{}
	if v == nil {
		return out, nil
	}
	nodes, ok := v.(map[string]any)
	if !ok {
		return nil, badTransport("node addresses must be an object of node name to address.")
	}
	for _, key := range slices.Sorted(maps.Keys(nodes)) {
		node, text := strings.TrimSpace(key), strings.TrimSpace(loose.Text(nodes[key]))
		if text == "" {
			continue
		}
		if !nodeName.MatchString(node) {
			return nil, badTransport(`"%s" is not a valid node name.`, node)
		}
		ip, ok := vdc.Address(text)
		if !ok {
			return nil, badTransport(`"%s" (node %s) is not a valid IPv4 or IPv6 address.`, text, node)
		}
		out[node] = ip
	}
	return out, nil
}

// interfaceName is the VLAN interface of a transport network on each node.
func interfaceName(t vdc.Transport) string {
	if t.Device == nil || t.VLAN == nil {
		return ""
	}
	return *t.Device + "." + strconv.Itoa(*t.VLAN)
}

func sameAddress(a, b string) bool {
	x, ok1 := vdc.Address(a)
	y, ok2 := vdc.Address(b)
	return ok1 && ok2 && x == y || a == b
}

// clash says why the transport networks of two vDCs on one cluster cannot both
// be there. They may share a segment when they describe it alike. Otherwise
// both would write the same interface on the same nodes.
func clash(a, b vdc.Transport, owner string) string {
	mine, other := interfaceName(a), interfaceName(b)
	if a.Mode != "transport" || b.Mode != "transport" || mine == "" || other == "" || a.CIDR == nil || b.CIDR == nil {
		return ""
	}
	used := fmt.Sprintf(`interface "%s" is in use by vDC "%s"`, mine, owner)
	if mine != other {
		if *a.CIDR == *b.CIDR {
			return fmt.Sprintf(`segment %s is in use by vDC "%s" on interface "%s". A node cannot carry one segment on two interfaces.`, *a.CIDR, owner, other)
		}
		return ""
	}
	if *a.CIDR != *b.CIDR {
		return used + " with segment " + *b.CIDR + ". Two vDCs may share a transport segment, but only with the same definition."
	}
	if a.Sharing == "dedicated" || b.Sharing == "dedicated" {
		return used + " and one of the two declares it dedicated to its tenant. A dedicated transport carries one vDC."
	}
	if (a.MTU == nil) != (b.MTU == nil) || a.MTU != nil && *a.MTU != *b.MTU {
		mtu := "the Proxmox default"
		if b.MTU != nil {
			mtu = "a zone MTU of " + strconv.Itoa(*b.MTU)
		}
		return used + " with " + mtu + ". The interface carries one MTU for both."
	}
	for _, node := range nodesOf(a) {
		if ip := b.NodeAddresses[node]; ip != "" && !sameAddress(ip, a.NodeAddresses[node]) {
			return fmt.Sprintf(`%s, which gives node "%s" the address %s.`, used, node, ip)
		}
	}
	for _, node := range nodesOf(b) {
		for own, ip := range a.NodeAddresses {
			if own != node && sameAddress(ip, b.NodeAddresses[node]) {
				return fmt.Sprintf(`%s, which gives the address %s to node "%s".`, used, b.NodeAddresses[node], node)
			}
		}
	}
	return ""
}

// checkTransport refuses a transport that another vDC of the cluster, or an
// EVPN zone, is in the way of. except is the vDC that is changed.
func checkTransport(ctx context.Context, k *api.Kit, connection, except string, t vdc.Transport) error {
	type neighbour struct {
		name string
		vdc.Transport
	}
	rows, _ := k.DB.Query(ctx, `SELECT v.name, `+vdc.TransportColumns+` FROM vdcs v WHERE v.connection_id = $1 AND v.id <> $2 ORDER BY v.created_at, v.id`, connection, except)
	others, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n neighbour, err error) {
		return n, row.Scan(append([]any{&n.name}, n.Fields()...)...)
	})
	if err != nil {
		return err
	}
	for _, o := range others {
		if why := clash(t, o.Clean(), o.name); why != "" {
			return conflict("VXLAN transport: %s", why)
		}
	}
	if t.VNIStart == nil || t.VNIEnd == nil {
		return nil
	}
	start, end := *t.VNIStart, *t.VNIEnd
	for _, o := range others {
		if o.VNIStart != nil && o.VNIEnd != nil && start <= *o.VNIEnd && *o.VNIStart <= end {
			return conflict(`VXLAN transport: VNI range %d-%d is in use by vDC "%s" (%d-%d) on this cluster. Ranges of one transport must not overlap.`, start, end, o.name, *o.VNIStart, *o.VNIEnd)
		}
	}
	var (
		zone             string
		vrf, first, last int
	)
	rows, _ = k.DB.Query(ctx, `SELECT zone_name, vrf_vxlan, vni_start, vni_end FROM sdn_evpn_zones ORDER BY created_at, id`)
	var overlap, contained error
	if _, err := pgx.ForEachRow(rows, []any{&zone, &vrf, &first, &last}, func() error {
		if overlap == nil && start <= last && first <= end {
			overlap = badTransport(`VNI range %d-%d overlaps the range %d-%d reserved for EVPN zone "%s".`, start, end, first, last, zone)
		}
		if contained == nil && vrf >= start && vrf <= end {
			contained = badTransport(`VNI range %d-%d contains VNI %d, the VRF of EVPN zone "%s".`, start, end, vrf, zone)
		}
		return nil
	}); err != nil {
		return err
	}
	if overlap != nil {
		return overlap
	}
	return contained
}

// nodesOf names the nodes on a transport network.
func nodesOf(t vdc.Transport) []string { return slices.Sorted(maps.Keys(t.NodeAddresses)) }
