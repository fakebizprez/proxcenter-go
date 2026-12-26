package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// atOnce is how many questions one cluster gets at the same time.
const atOnce = 8

// each does something for every item, some at a time. The first that fails ends it.
func each[T any](ctx context.Context, items []T, do func(context.Context, T) error) error {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var work sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for _, item := range items {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			if err := do(ctx, item); err != nil {
				stop(err)
			}
		})
	}
	work.Wait()
	return context.Cause(ctx)
}

type (
	zone struct {
		kind, bridge string
		vlan         int
		nodes        []string // empty for all
	}
	vnet struct {
		zone string
		vlan int
	}
	// node is one of the cluster with its bridges and its own addresses, by interface.
	node struct {
		name    string
		bridges map[string]bool
		own     map[string][]netip.Addr
	}
	guest struct {
		kind, node, name string
		pool             string
		vmid             int
		runs             bool
	}
)

func (g guest) path(rest string) string {
	return fmt.Sprintf("/nodes/%s/%s/%d%s", proxmox.Escape(g.node), g.kind, g.vmid, rest)
}

func (g guest) String() string { return strings.TrimSpace(fmt.Sprintf("%d %s", g.vmid, g.name)) }

// wiring is how the nodes of a cluster are connected, and which guests they have.
type wiring struct {
	zones  map[string]zone
	vnets  map[string]vnet
	nodes  []node
	guests []guest
}

func word(v any) string { s, _ := v.(string); return s }

// wired reads the wiring of a cluster. A node that does not answer is an error: nobody
// could say what is there.
func wired(ctx context.Context, k *api.Kit, conn proxmox.Connection) (w wiring, err error) {
	list := func(path string) ([]object, error) {
		rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, path)
		var no *proxmox.StatusError
		if errors.As(err, &no) && no.Status == http.StatusNotImplemented {
			return nil, nil // this version has nothing of the kind
		}
		return rows, err
	}
	// What waits to be applied is not on the nodes, so the configuration that runs counts.
	zones, err := list("/cluster/sdn/zones?running=1")
	if err != nil {
		return w, err
	}
	w.zones, w.vnets = map[string]zone{}, map[string]vnet{}
	for _, z := range zones {
		vlan, _ := loose.Whole(z["tag"])
		w.zones[word(z["zone"])] = zone{word(z["type"]), word(z["bridge"]), vlan, strings.FieldsFunc(word(z["nodes"]), func(r rune) bool { return r == ',' || r == ' ' })}
	}
	vnets, err := list("/cluster/sdn/vnets?running=1")
	if err != nil {
		return w, err
	}
	for _, v := range vnets {
		vlan, _ := loose.Whole(v["tag"])
		w.vnets[word(v["vnet"])] = vnet{word(v["zone"]), vlan}
	}

	rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, "/cluster/resources")
	if err != nil {
		return w, err
	}
	for _, r := range rows {
		vmid, isGuest := loose.Whole(r["vmid"])
		switch kind := word(r["type"]); {
		case kind == "node" && r["status"] != nil && r["status"] != "online":
			return w, unknown("The node " + word(r["node"]) + " is off")
		case kind == "node":
			w.nodes = append(w.nodes, node{name: word(r["node"]), bridges: map[string]bool{}, own: map[string][]netip.Addr{}})
		case isGuest && (kind == "qemu" || kind == "lxc"):
			w.guests = append(w.guests, guest{kind, word(r["node"]), word(r["name"]), word(r["pool"]), vmid, r["status"] != "stopped"})
		}
	}
	if len(w.nodes) == 0 {
		return w, unknown("The cluster does not name its nodes")
	}
	slices.SortFunc(w.nodes, func(a, b node) int { return strings.Compare(a.name, b.name) })
	return w, each(ctx, w.nodes, func(ctx context.Context, n node) error {
		rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, "/nodes/"+proxmox.Escape(n.name)+"/network")
		if err != nil {
			return fmt.Errorf("The network of the node %s cannot be read: %w", n.name, err) //nolint:staticcheck // shown to users
		}
		for _, r := range rows {
			name := word(r["iface"])
			if kind := word(r["type"]); kind == "bridge" || kind == "OVSBridge" {
				n.bridges[name] = true
			}
			for _, key := range []string{"address", "address6"} {
				text, _, _ := strings.Cut(word(r[key]), "/")
				if a, err := netip.ParseAddr(text); err == nil {
					n.own[name] = append(n.own[name], a)
				}
			}
		}
		return nil
	})
}

// unknown is an answer about a cluster that does not say what it has to be asked.
func unknown(why string) error {
	return refuse(http.StatusServiceUnavailable, "PUBLIC_IP_UNREAD", why+", so nobody can tell who uses which address there. Try again later.")
}

// behind returns the bridge and the VLAN that a VNet stands on.
func (w wiring) behind(name string) (bridge string, vlan int) {
	v := w.vnets[name]
	switch z := w.zones[v.zone]; z.kind {
	case "vlan":
		return z.bridge, v.vlan
	case "qinq": // its VNets have VLANs inside that of the zone
		return z.bridge, z.vlan
	}
	return name, 0
}

// network finds what stands behind a bridge or a VNet, and the nodes that lack it. It
// refuses what public addresses cannot be on.
func (w wiring) network(name string, vlan int) (n held.Network, missing []string, err error) {
	const no = "PUBLIC_IP_NETWORK"
	n = held.Network{Name: name, Bridge: name, VLAN: vlan, VNets: map[string]int{}}
	v, isVNet := w.vnets[name]
	z := w.zones[v.zone]
	if isVNet {
		switch {
		case z.kind == "evpn" || z.kind == "vxlan":
			return n, nil, refuse(http.StatusConflict, no, fmt.Sprintf(`"%s" is in the zone "%s" of the type %s. An address that moves to another guest may not be found there.`, name, v.zone, strings.ToUpper(z.kind)))
		case !slices.Contains([]string{"simple", "vlan", "qinq"}, z.kind):
			return n, nil, refuse(http.StatusConflict, no, fmt.Sprintf(`Nobody knows what is behind "%s", because its zone "%s" is of the type "%s".`, name, v.zone, z.kind))
		case vlan != 0:
			return n, nil, wrong("vlan", "A VNet has the VLAN of its zone, so it takes none here")
		}
		n.Bridge, n.VLAN = w.behind(name)
	}
	for other := range w.vnets {
		if bridge, vlan := w.behind(other); bridge == n.Bridge {
			n.VNets[other] = vlan
		}
	}
	missing = []string{}
	for _, node := range w.nodes {
		switch stands := isVNet && n.Bridge == name; {
		case isVNet && len(z.nodes) > 0 && !slices.Contains(z.nodes, node.name), !stands && !node.bridges[n.Bridge]:
			missing = append(missing, node.name)
		case n.VLAN == 0 && len(node.own[n.Bridge]) > 0:
			return n, nil, refuse(http.StatusConflict, no, fmt.Sprintf(`The node %s has an address of its own on "%s". Guests there would stand beside the nodes, so take another bridge or a VLAN.`, node.name, n.Bridge))
		}
	}
	if len(missing) == len(w.nodes) {
		return n, nil, wrong("network", fmt.Sprintf(`No node has the network "%s"`, name))
	}
	return n, missing, nil
}
