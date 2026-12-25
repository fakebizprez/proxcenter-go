package lab

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// This file plays the nodes: what their firewall does with a packet. Proxmox has
// two firewalls, and a node uses one of them:
//
//   - the older one, pve-firewall, writes rules for iptables, ipset and ebtables.
//     It was read at 6.0.9 (2afc3160), in src/PVE/Firewall.pm.
//   - the newer one, proxmox-firewall, writes rules for nftables. It was read at
//     1.2.7 (a69a9b89), in proxmox-firewall/src/firewall.rs and rule.rs, and in
//     proxmox-firewall/resources/proxmox-firewall.nft.
//
// Until version 6.0.8 of November 2026 the older one filtered ARP in another way.
// That was read at 6.0.6 (9480dd13), and most nodes of Proxmox VE 9 still have it.

// Packet is the first packet of a connection to a guest, or one that it sends.
type Packet struct {
	VMID        int
	From, Proto string // tcp, udp, icmp, ipv6-icmp or arp
	Port        int
	Card        string // net0 when empty

	// The rest is only for what a guest sends. From is the address of the sender
	// that the packet tells, also in ARP.
	To         string
	SourcePort int
	MAC        string // of the sender, that of the card when empty
	ICMP       string // its type, such as echo-request
	Known      bool   // it is of a connection that exists
}

// Verdict works out what the nodes do with a packet, from the source of
// pve-firewall: a card without a filter lets it in, rules are asked from top to
// bottom, an ACCEPT of a group counts, and the policy has the rest. logged says
// that a rule wrote it into the log.
func (c *Cluster) Verdict(p Packet) (action string, logged bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Card == "" {
		p.Card = "net0"
	}
	g, w := c.guests[p.VMID], c.fire.wall(p.VMID)
	if !on(c.fire.options["enable"]) || !on(w.options["enable"]) || !g.card(p.Card).filtered {
		return "ACCEPT", false
	}
	if r := c.asked(w, "in", p, smallest); r != nil {
		return r["action"].(string), r["log"] != nil
	}
	if policy, _ := w.options["policy_in"].(string); policy != "" {
		return policy, false
	}
	return "DROP", false
}

// asked returns the first rule that decides about a packet, or nil. The rules of
// a group cannot name the sets of a guest.
func (c *Cluster) asked(w *wall, direction string, p Packet, has holds) obj {
	for _, r := range w.rules {
		if card, _ := r["iface"].(string); !on(r["enable"]) || card != "" && card != p.Card {
			continue
		}
		if r["type"] == "group" {
			s := c.fire.groups[r["action"].(string)]
			if s == nil {
				continue
			}
			for _, inside := range s.rows {
				if on(inside["enable"]) && inside["type"] == direction && c.fits(nil, inside, p, has) {
					return inside
				}
			}
			continue
		}
		if r["type"] == direction && c.fits(w, r, p, has) {
			return r
		}
	}
	return nil
}

func (c *Cluster) fits(w *wall, r obj, p Packet, has holds) bool {
	text := func(key string) string { v, _ := r[key].(string); return v }
	if text("macro") != "" {
		c.tb.Errorf("this stand-in does not know macros, so it cannot say what the rule %v does", r)
	}
	proto := text("proto")
	if proto == "icmpv6" {
		proto = "ipv6-icmp"
	}
	if proto != "" && proto != p.Proto {
		return false
	}
	if kind := text("icmp-type"); kind != "" && kind != "any" && kind != p.ICMP {
		return false
	}
	return c.inPorts(r, text("dport"), p.Port) && c.inPorts(r, text("sport"), p.SourcePort) &&
		c.within(w, r, text("source"), p.From, has) && c.within(w, r, text("dest"), p.To, has)
}

func (c *Cluster) inPorts(r obj, ports string, port int) bool {
	return ports == "" || slices.ContainsFunc(strings.Split(ports, ","), func(part string) bool {
		from, to, ranged := strings.Cut(part, ":")
		if !ranged {
			to = from
		}
		low, err := strconv.Atoi(from)
		high, wrong := strconv.Atoi(to)
		if err != nil || wrong != nil {
			c.tb.Errorf("this stand-in knows ports only by their number, so it cannot say what the rule %v does", r)
		}
		return port >= low && port <= high
	})
}

// within reports whether an address is one of those a rule names: addresses,
// networks and ranges, or a set of the guest or the cluster.
func (c *Cluster) within(w *wall, r obj, names, address string, has holds) bool {
	if names == "" {
		return true
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		c.tb.Errorf("the rule %v asks for an address that the packet does not tell: %q", r, address)
		return false
	}
	if name, isSet := strings.CutPrefix(names, "+"); isSet {
		scope, name, scoped := strings.Cut(name, "/")
		if !scoped {
			scope, name = "", scope
		}
		if w != nil && scope != "dc" && w.sets[name] != nil {
			return has(w.sets[name].rows, ip)
		}
		return scope != "guest" && c.fire.sets[name] != nil && has(c.fire.sets[name].rows, ip)
	}
	return slices.ContainsFunc(strings.Split(names, ","), func(name string) bool {
		if from, to, ranged := strings.Cut(name, "-"); ranged {
			low, err := netip.ParseAddr(from)
			high, wrong := netip.ParseAddr(to)
			if err == nil && wrong == nil {
				return ip.Is4() == low.Is4() && !ip.Less(low) && !high.Less(ip)
			}
		}
		net, err := network(name)
		if err != nil {
			c.tb.Errorf("this stand-in does not know the address %q in the rule %v", name, r)
		}
		return err == nil && net.Contains(ip)
	})
}

// network reads an address or a network.
func network(text string) (netip.Prefix, error) {
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		return p.Masked(), err
	}
	ip, err := netip.ParseAddr(text)
	return netip.PrefixFrom(ip, ip.BitLen()), err
}

// holds says how a firewall looks an address up in a set.
type holds func(entries []obj, ip netip.Addr) bool

// smallest is the older firewall. In a hash:net of ipset the smallest network
// that fits decides, and of two that are the same the last one counts, see
// generate_ipset_chains.
func smallest(entries []obj, ip netip.Addr) (in bool) {
	bits := -1
	for _, e := range entries {
		if net, err := network(e["cidr"].(string)); err == nil && net.Contains(ip) && net.Bits() >= bits {
			bits, in = net.Bits(), !on(e["nomatch"])
		}
	}
	return in
}

// excepted is the newer firewall. It has a second set for the exceptions, and
// each of them counts, see handle_ipfilter in rule.rs.
func excepted(entries []obj, ip netip.Addr) bool {
	return listedIn(entries, ip, false) && !listedIn(entries, ip, true)
}

func listedIn(entries []obj, ip netip.Addr, exceptions bool) bool {
	return slices.ContainsFunc(entries, func(e obj) bool {
		net, err := network(e["cidr"].(string))
		return err == nil && on(e["nomatch"]) == exceptions && net.Contains(ip)
	})
}

// card is what the firewalls read from a network card.
type card struct {
	there, filtered bool
	mac             string
	fixed           []obj // the addresses in the configuration of a container
}

func (g *Guest) card(name string) (out card) {
	if g == nil {
		return out
	}
	line, _ := g.Config[name].(string)
	out.there = line != ""
	for part := range strings.SplitSeq(line, ",") {
		key, value, _ := strings.Cut(part, "=")
		switch {
		case key == "firewall":
			out.filtered = value == "1"
		case key == "hwaddr", key == "macaddr", g.Kind == "qemu" && slices.Contains(models, key) && value != "":
			out.mac = strings.ToUpper(value)
		case g.Kind == "lxc" && (key == "ip" || key == "ip6"):
			address, _, _ := strings.Cut(value, "/")
			if _, err := netip.ParseAddr(address); err == nil { // and not dhcp, auto or manual
				out.fixed = append(out.fixed, obj{"cidr": address})
			}
		}
	}
	return out
}

var models = []string{"virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"}

// linkLocal is the address a card gives itself from its MAC, as
// mac_to_linklocal and eui64_link_local_address make it.
func linkLocal(mac string) string {
	var b [16]byte
	b[0], b[1], b[11], b[12] = 0xfe, 0x80, 0xff, 0xfe
	for i, part := range strings.Split(mac, ":") {
		n, _ := strconv.ParseUint(part, 16, 8)
		b[[]int{8, 9, 10, 13, 14, 15}[i]] = byte(n)
	}
	b[8] ^= 2
	return netip.AddrFrom16(b).String()
}

// Firewalls says through which firewalls of Proxmox a packet gets.
type Firewalls struct {
	Early bool // pve-firewall before 6.0.8
	Older bool // pve-firewall since then
	Newer bool // proxmox-firewall
}

// All and None are what a test mostly wants: a node may have any of them.
var All, None = Firewalls{true, true, true}, Firewalls{}

func (f Firewalls) String() string {
	var out []string
	for _, one := range []struct {
		lets bool
		name string
	}{{f.Early, "the early one"}, {f.Older, "the older one"}, {f.Newer, "the newer one"}} {
		if one.lets {
			out = append(out, one.name)
		}
	}
	switch len(out) {
	case 0:
		return "none of them"
	case 3:
		return "all of them"
	}
	return "only " + strings.Join(out, " and ")
}

// Leaves works out through which firewalls a packet gets that a guest sends.
// Nothing leaves by a card that is not there. What the guest at the other end
// lets in is another question.
func (c *Cluster) Leaves(p Packet) Firewalls {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Card == "" {
		p.Card = "net0"
	}
	g := c.guests[p.VMID]
	s := sending{Packet: p, card: g.card(p.Card), wall: c.fire.wall(p.VMID), c: c}
	if !s.there {
		return None
	}
	var err error
	if s.ip, err = netip.ParseAddr(p.From); err != nil {
		c.tb.Errorf("the packet %+v does not say from which address it comes", p)
		return None
	}
	if !on(c.fire.options["enable"]) || !on(s.wall.options["enable"]) || !s.filtered {
		return All
	}
	return Firewalls{Early: s.older(true), Older: s.older(false), Newer: s.newer()}
}

// sending is a packet on its way out, with what the firewalls know of it.
type sending struct {
	Packet
	card
	wall *wall
	c    *Cluster
	ip   netip.Addr
}

// is reads a switch of the guest that nobody may have set.
func (s sending) is(option string, unset bool) bool {
	if v, set := s.wall.options[option]; set {
		return on(v)
	}
	return unset
}

func (s sending) foreignMAC() bool {
	return s.is("macfilter", true) && s.MAC != "" && !strings.EqualFold(s.MAC, s.mac)
}

func (s sending) asksForLease() bool {
	return s.Proto == "udp" && (s.ip.Is4() && s.SourcePort == 68 && s.Port == 67 || s.ip.Is6() && s.SourcePort == 546 && s.Port == 547)
}

// icmp reports whether it is one of some messages of ICMP.
func (s sending) icmp(kinds ...string) bool {
	return (s.Proto == "icmp" || s.Proto == "ipv6-icmp") && slices.Contains(kinds, s.ICMP)
}

// older follows ruleset_create_vm_chain and ruleset_add_chain_policy for IP, and
// generate_tap_layer2filter for ARP.
func (s sending) older(early bool) bool {
	set, named := s.wall.sets["ipfilter-"+s.Card]
	filters := named || s.is("ipfilter", false)
	var entries []obj
	if named {
		entries = slices.Clone(set.rows)
	}
	if s.Proto == "arp" {
		switch {
		case s.foreignMAC():
			return false
		case early:
			if s.is("ipfilter", false) {
				entries = append(entries, s.fixed...)
			}
			// Exceptions counted as addresses, and without any address of IPv4
			// there was no filter.
			four := slices.ContainsFunc(entries, func(e obj) bool { return !strings.Contains(e["cidr"].(string), ":") })
			return !four || listedIn(entries, s.ip, false) || listedIn(entries, s.ip, true)
		}
		return !filters || smallest(append(entries, s.fixed...), s.ip)
	}
	// compile_ipsets adds these to every set of a card, after its own entries.
	entries = append(append(entries, obj{"cidr": linkLocal(s.mac)}, obj{"cidr": "fe80::/10", "nomatch": 1}), s.fixed...)
	switch {
	case s.Known, s.asksForLease() && s.is("dhcp", true): // both come before the filter
		return true
	case s.foreignMAC(), s.icmp("router-advertisement") && !s.is("radv", false), filters && !smallest(entries, s.ip):
		return false
	case s.icmp("router-solicitation", "router-advertisement", "neighbor-solicitation", "neighbor-advertisement") && s.is("ndp", true):
		return true
	}
	// The chains PVEFW-Drop and PVEFW-Reject of a policy let vital errors out.
	vital := s.Proto == "icmp" && s.icmp("fragmentation-needed", "time-exceeded") || s.Proto == "ipv6-icmp" && s.icmp("destination-unreachable", "time-exceeded", "packet-too-big")
	return s.passes(smallest) || vital && s.c.asked(s.wall, "out", s.Packet, smallest) == nil
}

// newer follows the order of full_host_fw: the filter of the card, then
// handle_guest_options, then the rules and the policy. ICMP errors and packets
// of a connection come before all of it, in the chains vm-out and pre-vm-out.
func (s sending) newer() bool {
	entries := append([]obj{{"cidr": linkLocal(s.mac)}}, s.fixed...)
	if set := s.wall.sets["ipfilter-"+s.Card]; set != nil {
		entries = set.rows // and nothing is added to it
	}
	filters := s.is("ipfilter", false) // a set alone does nothing
	if s.Proto == "arp" {
		// It does not ask for the exceptions here.
		return !(filters && !listedIn(entries, s.ip, false)) && !s.foreignMAC()
	}
	switch {
	case s.Proto == "icmp" && s.icmp("destination-unreachable", "fragmentation-needed", "source-quench", "time-exceeded"),
		s.Proto == "ipv6-icmp" && s.icmp("destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"),
		s.Known:
		return true
	case filters && !excepted(entries, s.ip), s.foreignMAC():
		return false
	case s.asksForLease():
		return s.is("dhcp", true) // off refuses it
	case s.icmp("router-solicitation", "neighbor-solicitation", "neighbor-advertisement"):
		return s.is("ndp", true)
	case s.icmp("router-advertisement"), s.Proto == "ipv6-icmp" && s.icmp("redirect"):
		return s.is("radv", false)
	}
	return s.passes(excepted)
}

// passes asks the rules and then the policy, which lets everything out unless
// somebody set it.
func (s sending) passes(has holds) bool {
	if r := s.c.asked(s.wall, "out", s.Packet, has); r != nil {
		return r["action"] == "ACCEPT"
	}
	policy, _ := s.wall.options["policy_out"].(string)
	return policy == "" || policy == "ACCEPT"
}
