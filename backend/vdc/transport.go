package vdc

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Transport is how the VXLAN networks of a vDC travel between the nodes.
type Transport struct {
	Mode          string            `json:"mode"`    // cluster, peers or transport
	Sharing       string            `json:"sharing"` // shared or dedicated
	VNIStart      *int              `json:"vniRangeStart"`
	VNIEnd        *int              `json:"vniRangeEnd"`
	Peers         []string          `json:"peers"`
	MTU           *int              `json:"mtu"`
	VLAN          *int              `json:"vlanId"`
	Device        *string           `json:"device"`
	CIDR          *string           `json:"cidr"`
	NodeAddresses map[string]string `json:"nodeAddresses"`
}

// TransportColumns are the columns of a transport in vdcs v.
const TransportColumns = `v.vxlan_transport_mode, v.transport_sharing, v.vni_range_start, v.vni_range_end, v.vxlan_peers, v.vxlan_mtu, v.transport_vlan_id, v.transport_device, v.transport_cidr,
	CASE WHEN jsonb_typeof(v.transport_node_addresses) = 'object' THEN (SELECT jsonb_object_agg(key, coalesce(value, '')) FROM jsonb_each_text(v.transport_node_addresses)) END`

// Fields is where the values of TransportColumns go.
func (t *Transport) Fields() []any {
	return []any{&t.Mode, &t.Sharing, &t.VNIStart, &t.VNIEnd, &t.Peers, &t.MTU, &t.VLAN, &t.Device, &t.CIDR, &t.NodeAddresses}
}

// MaxVNI is the highest number a VXLAN network can have.
const MaxVNI = 1<<24 - 1

// Clean returns a transport that Node would accept. Rows are checked when they
// are written, so one that fails here was edited by hand. It counts as the
// plain cluster transport, and its vDC still shows up.
func (t Transport) Clean() Transport {
	if !slices.Contains([]string{"cluster", "peers", "transport"}, t.Mode) {
		t.Mode = "cluster"
	}
	if t.Sharing != "dedicated" {
		t.Sharing = "shared"
	}
	if out, ok := t.normal(); ok {
		return out
	}
	return Transport{Mode: "cluster", Sharing: "shared", Peers: []string{}, MTU: t.MTU, NodeAddresses: map[string]string{}}
}

var (
	deviceName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	nodeName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
)

func within(n *int, low, high int) bool { return n == nil || *n >= low && *n <= high }

func (t Transport) normal() (Transport, bool) {
	out := Transport{Mode: t.Mode, Sharing: t.Sharing, MTU: t.MTU, Peers: []string{}, NodeAddresses: map[string]string{}}
	if !within(t.VNIStart, 1, MaxVNI) || !within(t.VNIEnd, 1, MaxVNI) || (t.VNIStart == nil) != (t.VNIEnd == nil) || t.VNIStart != nil && *t.VNIStart > *t.VNIEnd {
		return out, false
	}
	if t.Sharing == "shared" {
		out.VNIStart, out.VNIEnd = t.VNIStart, t.VNIEnd
	} else if t.Mode == "cluster" {
		return out, false // every vDC of the cluster uses that network
	}
	peers := []string{}
	for _, p := range t.Peers {
		if strings.TrimSpace(p) == "" {
			continue
		}
		_, text, ok := address(p)
		if !ok {
			return out, false
		}
		if !slices.Contains(peers, text) {
			peers = append(peers, text)
		}
	}
	device := ""
	if t.Device != nil {
		device = strings.TrimSpace(*t.Device)
	}
	network, isNetwork := netip.Prefix{}, false
	if t.CIDR != nil && strings.TrimSpace(*t.CIDR) != "" {
		if network, isNetwork = cidr(*t.CIDR); !isNetwork {
			return out, false
		}
	}
	nodes := map[string]string{}
	var ips []netip.Addr
	for name, ip := range t.NodeAddresses {
		if strings.TrimSpace(ip) == "" {
			continue
		}
		name = strings.TrimSpace(name)
		addr, text, ok := address(ip)
		if !ok || !nodeName.MatchString(name) {
			return out, false
		}
		nodes[name] = text
		ips = append(ips, addr)
	}
	if !within(t.MTU, 1280, 9000) || !within(t.VLAN, 1, 4094) || device != "" && !deviceName.MatchString(device) {
		return out, false
	}

	switch t.Mode {
	case "peers":
		out.Peers = peers
		return out, len(peers) > 0
	case "transport":
		const longestName = 15 // of a network interface
		if t.VLAN == nil || device == "" || !isNetwork || len(device)+1+len(strconv.Itoa(*t.VLAN)) > longestName || len(nodes) == 0 {
			return out, false
		}
		if slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !network.Contains(ip) }) {
			return out, false
		}
		seen := slices.Clone(peers)
		for _, text := range nodes {
			if slices.Contains(seen, text) {
				return out, false
			}
			seen = append(seen, text)
		}
		text := network.String()
		out.Peers, out.VLAN, out.Device, out.CIDR, out.NodeAddresses = peers, t.VLAN, &device, &text, nodes
	}
	return out, true
}

var (
	dotted = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	zeros  = regexp.MustCompile(`(^|\.)0+(\d)`)
)

// address reads an IP address, and returns the text to keep. JavaScript allows
// zeros in front of a number.
func address(s string) (netip.Addr, string, bool) {
	s = strings.TrimSpace(s)
	plain := s
	if dotted.MatchString(s) {
		plain = zeros.ReplaceAllString(s, "$1$2")
	}
	ip, err := netip.ParseAddr(plain)
	return ip, strings.ToLower(s), err == nil && ip.Zone() == ""
}

// cidr reads a network, and clears the host part of its address.
func cidr(s string) (netip.Prefix, bool) {
	at, bits, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok {
		return netip.Prefix{}, false
	}
	ip, _, ok := address(at)
	n, err := strconv.ParseUint(bits, 10, 8)
	if !ok || err != nil || int(n) > ip.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, int(n)).Masked(), true
}

// Address reads an IP address and returns the text to keep.
func Address(s string) (string, bool) {
	_, text, ok := address(s)
	return text, ok
}

// CIDR reads a network, and clears the host part of its address.
func CIDR(s string) (netip.Prefix, bool) { return cidr(s) }

// Inside reports whether a text is an address in a network.
func Inside(s string, network netip.Prefix) bool {
	ip, _, ok := address(s)
	return ok && network.Contains(ip)
}
