package portal

import (
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const addressesOf = "GET /api/v1/vdcs/{id}/vnets/{vnet}/ipam"

// init adds a part to the page of a machine: the addresses that the server keeps for
// it. Nothing hands them out in such a network, so whoever installs its system by hand
// has to type them in, now or in a year.
func init() {
	add(area{path: "machines/addresses", title: "Addresses", needs: "sdn.vnet.view", wide: true, machine: keptAddresses, asks: []string{addressesOf}})
}

// managed reports whether the server gives out the addresses of a network. There is
// no DHCP in it then.
func (n vdcNetwork) managed() bool { return n.Subnet != nil && n.Subnet.IPAMEnabled }

// managed returns a network by its key, if the server gives out its addresses.
func (d vdc) managed(key string) (vdcNetwork, bool) {
	i := slices.IndexFunc(d.Networks, func(n vdcNetwork) bool { return n.Key == key && n.managed() })
	if i < 0 {
		return vdcNetwork{}, false
	}
	return d.Networks[i], true
}

// withPrefix is an address as an installer wants it, such as 10.20.0.2/24.
func (n vdcNetwork) withPrefix(ip string) string {
	_, prefix, _ := strings.Cut(n.Subnet.CIDR, "/")
	return ip + "/" + prefix
}

// toType is all that a system has to know to use an address of a managed network.
func (n vdcNetwork) toType(ip string) string {
	text := n.withPrefix(ip) + ", with the gateway " + n.Subnet.Gateway
	switch servers := n.Subnet.DNSServers; len(servers) {
	case 0:
	case 1:
		text += " and the DNS server " + servers[0]
	default:
		last := len(servers) - 1
		text += " and the DNS servers " + strings.Join(servers[:last], ", ") + " and " + servers[last]
	}
	return text
}

// facts are the same below each other.
func (n vdcNetwork) facts(ip string) ui.Facts {
	out := ui.Facts{{Name: "Network", Is: ui.Text(n.Name)}, {Name: "Address", Is: ui.Mono(n.withPrefix(ip))}, {Name: "Gateway", Is: ui.Mono(n.Subnet.Gateway)}}
	switch servers := n.Subnet.DNSServers; len(servers) {
	case 0:
	case 1:
		out = append(out, ui.Fact{Name: "DNS server", Is: ui.Mono(servers...)})
	default:
		out = append(out, ui.Fact{Name: "DNS servers", Is: ui.Mono(servers...)})
	}
	return out
}

// keptFor returns the addresses in a network that the server keeps for a machine.
func (v *visit) keptFor(d vdc, n vdcNetwork, vmid string) (ips []string, no *problem) {
	given, no := ask[data[struct {
		Allocations []struct {
			IP   string
			VMID int
			VM   *struct{ Name string } // only of this cluster and pool
		}
	}]](v, get("/api/v1/vdcs/", d.ID, "/vnets/", n.ID, "/ipam"))
	for _, a := range given.Data.Allocations {
		if strconv.Itoa(a.VMID) == vmid && a.VM != nil {
			ips = append(ips, a.IP)
		}
	}
	return ips, no
}

// on is the virtual datacenter on a cluster. A tenant has one there at most.
func (v *visit) on(connection string) vdc {
	i := slices.IndexFunc(v.vdcs, func(d vdc) bool { return d.Connection == connection })
	if i < 0 {
		return vdc{}
	}
	return v.vdcs[i]
}

// addressOf is the address that a machine got in a network where the server gives
// them out. It is "" when that is not known.
func (v *visit) addressOf(m making) (string, vdcNetwork) {
	d := v.on(m.Connection)
	n, managed := d.managed(m.Config.Hardware.NetworkBridge)
	if !managed {
		return "", n
	}
	ips, _ := v.keptFor(d, n, strconv.Itoa(m.Number))
	if len(ips) == 0 {
		return "", n
	}
	return ips[0], n
}

// keptAddresses is the part on the page of a machine. It is not there for a machine
// without such an address.
func keptAddresses(v *visit, g guest) templ.Component {
	d := v.on(g.Connection)
	var (
		found = make([]templ.Component, len(d.Networks))
		work  []func()
	)
	for i, n := range d.Networks {
		if !n.managed() {
			continue
		}
		work = append(work, func() {
			ips, no := v.keptFor(d, n, g.ID)
			var here []templ.Component
			for _, ip := range ips {
				here = append(here, n.facts(ip))
			}
			if no != nil {
				here = append(here, no)
			}
			if here != nil {
				found[i] = templ.Join(here...)
			}
		})
	}
	atOnce(work...)
	if found = slices.DeleteFunc(found, func(c templ.Component) bool { return c == nil }); len(found) == 0 {
		return nil
	}
	return addressesPart(found)
}
