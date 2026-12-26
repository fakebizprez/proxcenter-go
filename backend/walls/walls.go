// Package walls keeps a guest from sending with addresses that are not its own,
// with the firewall of Proxmox. See docs/guest-walls.md.
//
// The idea: Proxmox filters what a network card sends by an IP set of the guest
// with a fixed name, ipfilter-net0 and so on. This package works out which
// addresses belong into it. The answer comes from what ProxCenter gave out, from
// what somebody needs in addition, and only then from what the guest says about
// itself, because a tenant can write that.
package walls

import "github.com/fakebizprez/proxcenter-go/backend/proxmox"

type object = map[string]any

// Guest is a machine or a container of a cluster.
type Guest struct {
	Conn       proxmox.Connection
	Kind, Node string
	VMID       int
}

// For says who needs an address at a card.
type For struct {
	Kind, ID string
	Agreed   bool // a person has seen what else takes effect
}

func (f For) is(o For) bool { return f.Kind == o.Kind && f.ID == o.ID }

// Kinds of For.
const (
	Person   = "person"         // an extra address, such as one that two guests share
	Itself   = "container"      // the address in the configuration of a container
	Public   = "public-address" // see docs/public-addresses.md
	Balancer = "balancer"       // see docs/load-balancers.md
)

// feature reports whether a part of ProxCenter gave the address. Its card then
// has nothing else.
func (f For) feature() bool { return f.Kind != Person && f.Kind != Itself }
