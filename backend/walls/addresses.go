package walls

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
)

// How a card is held.
const (
	Held    = "held"    // to single addresses
	Wide    = "wide"    // to all that is free in its network
	Open    = "open"    // to nothing
	Stopped = "stopped" // nothing gets out
)

// Allowed is what a network card may send from.
type Allowed struct {
	How  string
	Only bool           // to what a feature gave it, so nothing else stays for a while
	Uses []Use          // for people, with where each comes from
	List []netip.Prefix // for the IP set, sorted
	// Refused is what the configuration or a person says and the card does not
	// get.
	Refused []Refusal
}

// Use is an address or a network a card may use.
type Use struct {
	Net netip.Prefix
	Why string // the kind of a For, or one of the words below
}

// Where an address comes from, when nobody asked for it.
const (
	GivenOut      = "given-out"     // by ipam
	Configuration = "configuration" // of the guest
	Network       = "network"       // the whole of it, without what others have
	Lease         = "lease"         // to ask for one
	LinkLocal     = "link-local"    // made from the hardware address
	Everything    = "everything"
)

// Refusal is an address a card does not get.
type Refusal struct {
	IP  netip.Addr
	Why string // gateway, taken, outside, or other: another one was given out
}

// claim is an address that somebody needs at a card, besides what ipam gave out.
type claim struct {
	Connection string
	VMID       int
	Card       string
	Subnet     string // the managed network it is of, or ""
	Who        For
	Net        netip.Prefix // not valid once a feature took it back: nothing is left then
	Note       string
}

func (c claim) of(g Guest) bool { return c.VMID == g.VMID && c.Connection == g.Conn.ID }

var (
	// Proxmox takes no entry with a prefix of 0. The older firewall adds an
	// exception for fe80::/10, which only smaller networks get past.
	everything = prefixes("0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "fe80::/11", "fea0::/11")
	// nobody can send from this address. An empty set would let ARP through before
	// version 6.0.8 of pve-firewall.
	nobody = netip.MustParsePrefix("255.255.255.255/32")
	// Who asks for a lease has no address yet. The newer firewall asks the filter
	// before it lets the question out.
	noAddress = netip.MustParsePrefix("0.0.0.0/32")
)

func prefixes(texts ...string) (out []netip.Prefix) {
	for _, t := range texts {
		out = append(out, netip.MustParsePrefix(t))
	}
	return out
}

func only(ip netip.Addr) netip.Prefix { return netip.PrefixFrom(ip, ip.BitLen()) }

// Entries writes the list as Proxmox keeps it.
func (a Allowed) Entries() []string {
	out := []string{}
	for _, p := range a.List {
		out = append(out, text(p))
	}
	return out
}

// text writes a single address without its prefix.
func text(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// within reports whether one of some networks has all of another one.
func within(all []netip.Prefix, net netip.Prefix) bool {
	return slices.ContainsFunc(all, func(p netip.Prefix) bool { return p.Bits() <= net.Bits() && p.Contains(net.Addr()) })
}

func covers(all []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(all, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// allowed works out what each card of a guest may use. claims are those of the
// guest and of everybody else in its networks. on is whether it may use only its
// own addresses. A card that a feature gave an address is held either way.
func (g Guest) allowed(ctx context.Context, db authz.Querier, config object, claims []claim, on bool) (map[string]Allowed, error) {
	nets, err := networksOf(ctx, db, g.Conn.ID, config)
	return g.cards(config, nets, claims, on), err
}

// cards is allowed with the networks by the name of their bridge. A feature may
// need an address before the card is there.
func (g Guest) cards(config object, nets map[string]*network, claims []claim, on bool) map[string]Allowed {
	out := map[string]Allowed{}
	for _, name := range marked.Cards(config) {
		c := readCard(g.Kind, config, name)
		out[name] = g.uses(c, nets[c.bridge], claims, on)
	}
	for _, o := range claims {
		if _, there := out[o.Card]; !there && o.of(g) && o.Who.feature() {
			out[o.Card] = g.uses(card{name: o.Card}, nil, claims, on)
		}
	}
	return out
}

// uses goes through the table “Which addresses a card may use” of the design,
// from top to bottom.
func (g Guest) uses(c card, n *network, claims []claim, on bool) Allowed {
	var mine []claim
	for _, o := range claims {
		if o.of(g) && o.Card == c.name {
			mine = append(mine, o)
		}
	}
	switch {
	case slices.ContainsFunc(mine, func(o claim) bool { return o.Who.feature() }):
		return exactly(mine)
	case n != nil && n.Public:
		return stopped()
	case n == nil || !on:
		return Allowed{How: Open, Uses: []Use{{Why: Everything}}, List: slices.Clone(everything)}
	}
	return g.own(c, n, mine, claims)
}

// exactly is a card that a feature gave an address. It has nothing else, not
// even a link-local address.
func exactly(mine []claim) Allowed {
	a := Allowed{How: Held, Only: true}
	for _, o := range mine {
		if o.Who.feature() && o.Net.IsValid() {
			a.add(o.Net.Masked(), o.Who.Kind)
		}
	}
	if len(a.List) == 0 {
		return stopped()
	}
	a.tidy()
	return a
}

func stopped() Allowed { return Allowed{How: Stopped, Only: true, List: []netip.Prefix{nobody}} }

// own is a card on a managed network.
func (g Guest) own(c card, n *network, mine, claims []claim) Allowed {
	a := Allowed{How: Held}
	i := slices.IndexFunc(n.Given, func(o given) bool {
		return o.VMID == g.VMID && o.Connection == g.Conn.ID && strings.EqualFold(o.MAC, c.mac)
	})
	why := g.refusal(n, claims, c.ip, For{})
	switch {
	case i >= 0 && c.ip != n.Given[i].IP:
		why = cmp.Or(why, "other")
		fallthrough
	case i >= 0:
		a.add(only(n.Given[i].IP), GivenOut)
	case c.ip.IsValid() && why == "":
		a.add(only(c.ip), Configuration)
	default:
		a.How = Wide
		a.Uses = append(a.Uses, Use{n.Range, Network})
		a.List = without(n.Range, append(g.others(n, claims, For{}), only(n.Gateway)))
		a.add(noAddress, Lease)
	}
	if c.ip.IsValid() && why != "" {
		a.Refused = append(a.Refused, Refusal{c.ip, why})
	}
	if c.ip6.IsValid() {
		a.ask(c.ip6, Configuration, g.refusal(n, claims, c.ip6, For{}))
	}
	for _, o := range mine {
		if ip := o.Net.Addr(); o.Who.Kind == Person {
			a.ask(ip, Person, g.refusal(n, claims, ip, o.Who))
		}
	}
	if ip, err := linkLocal(c.mac); err == nil {
		a.add(only(ip), LinkLocal)
	}
	a.tidy()
	return a
}

// refusal says why a card cannot have an address of its network, or "". No
// network has managed IPv6 addresses, so there a single usual address is enough.
func (g Guest) refusal(n *network, claims []claim, ip netip.Addr, who For) string {
	switch {
	case ip == n.Gateway:
		return "gateway"
	case ip.Is4() && !n.fits(ip), !ip.Is4() && (!ip.IsGlobalUnicast() || ip.Is4In6()):
		return "outside"
	case covers(g.others(n, claims, who), ip):
		return "taken"
	}
	return ""
}

func (a *Allowed) add(p netip.Prefix, why string) {
	a.Uses, a.List = append(a.Uses, Use{p, why}), append(a.List, p)
}

func (a *Allowed) ask(ip netip.Addr, why, refusal string) {
	if refusal != "" {
		a.Refused = append(a.Refused, Refusal{ip, refusal})
		return
	}
	a.add(only(ip), why)
}

// tidy sorts the list and leaves out what is in a larger network.
func (a *Allowed) tidy() { a.List = tidied(a.List) }

func tidied(all []netip.Prefix) (out []netip.Prefix) {
	for _, p := range slices.SortedFunc(slices.Values(all), netip.Prefix.Compare) {
		last := len(out) - 1
		// Of everything, each entry is needed, see there.
		if last < 0 || p != out[last] && (!out[last].Contains(p.Addr()) || slices.Contains(everything, p)) {
			out = append(out, p)
		}
	}
	return out
}

// card is what the configuration says about one network card.
type card struct {
	name, bridge, mac string
	ip, ip6           netip.Addr // not valid without a fixed one
}

func readCard(kind string, config object, name string) card {
	line := loose.Text(config[name])
	c, addresses := card{name: name}, line
	c.bridge, c.mac = ipam.Line(line)
	if kind == "lxc" {
		c.mac = option(line, "hwaddr")
	} else {
		addresses = loose.Text(config["ipconfig"+strings.TrimPrefix(name, "net")])
	}
	fixed := func(key string, four bool) netip.Addr {
		text, _, _ := strings.Cut(option(addresses, key), "/")
		if ip, err := netip.ParseAddr(text); err == nil && ip.Is4() == four { // and not dhcp, auto or manual
			return ip.WithZone("")
		}
		return netip.Addr{}
	}
	c.ip, c.ip6 = fixed("ip", true), fixed("ip6", false)
	return c
}

func option(line, name string) string {
	for part := range strings.SplitSeq(line, ",") {
		if key, value, _ := strings.Cut(part, "="); strings.TrimSpace(key) == name {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// linkLocal is the address a system gives itself from the hardware address of its
// card, as RFC 4291 says. The older firewall knows it, the newer one does not.
func linkLocal(mac string) (netip.Addr, error) {
	m, err := net.ParseMAC(mac)
	if err != nil || len(m) != 6 {
		return netip.Addr{}, fmt.Errorf("the card has no usual hardware address: %q", mac)
	}
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 8: m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]}), nil
}
