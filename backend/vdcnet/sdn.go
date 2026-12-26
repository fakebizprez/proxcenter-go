package vdcnet

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// cluster changes the software defined network of one cluster.
type cluster struct {
	networks
	conn proxmox.Connection
	name string // only set by pveCluster
}

func (w networks) cluster(id string) (cluster, error) {
	conn, err := w.pve(id)
	return cluster{networks: w, conn: conn}, err
}

// send makes a change that the guard counts as ours.
func (p cluster) send(method, path string, form proxmox.Form) (json.RawMessage, error) {
	return netguard.Of(p.Kit).Send(p.ctx, p.conn, method, path, form)
}

func get[T any](p cluster, path string) (T, error) {
	return proxmox.Get[T](p.ctx, p.Proxmox, p.conn, path)
}

func vnetPath(name string) string { return "/cluster/sdn/vnets/" + proxmox.Escape(name) }
func zonePath(name string) string { return "/cluster/sdn/zones/" + proxmox.Escape(name) }

// gone reports whether Proxmox says that something does not exist.
func gone(err error) bool {
	text, ok := words(err)
	return ok && has(strings.ToLower(text), "not found", "404", "does not exist", "doesn't exist")
}

type liveVNet struct {
	name, zone string
	tag        int // -1 when it has none
}

func (p cluster) vnets() ([]liveVNet, error) {
	rows, err := get[[]struct{ VNet, Zone, Tag any }](p, "/cluster/sdn/vnets")
	out := make([]liveVNet, len(rows))
	for i, r := range rows {
		out[i] = liveVNet{loose.Text(r.VNet), loose.Text(r.Zone), -1}
		if n, ok := loose.Whole(r.Tag); ok {
			out[i].tag = n
		}
	}
	return out, err
}

type liveZone struct {
	Zone, Type, Bridge any
	VRF                any `json:"vrf-vxlan"`
}

func (p cluster) zones() ([]liveZone, error) { return get[[]liveZone](p, "/cluster/sdn/zones") }

func (p cluster) createVNet(name, zone string, tag int, alias string) error {
	form := proxmox.Form{{"vnet", name}, {"zone", zone}, {"tag", strconv.Itoa(tag)}, {"type", "vnet"}, {"alias", alias}}
	if _, err := p.send("POST", "/cluster/sdn/vnets", form); err != nil {
		return failed(`Failed to create SDN VNet "`+alias+`"`, err)
	}
	return nil
}

// deleteVNet deletes a network with the subnets Proxmox keeps in it. One that is
// already gone is fine.
func (p cluster) deleteVNet(name string) error {
	subnets, err := get[[]struct{ Subnet, CIDR any }](p, vnetPath(name)+"/subnets")
	if err != nil {
		p.Log.Warn("cannot list the subnets of a network before deleting it", "vnet", name, "error", err)
	}
	for _, s := range subnets {
		id := s.Subnet
		if id == nil {
			id = s.CIDR
		}
		text := strings.TrimSpace(loose.Text(id))
		if text == "" {
			continue
		}
		if _, err := p.send("DELETE", vnetPath(name)+"/subnets/"+proxmox.Escape(text), nil); err != nil {
			p.Log.Warn("cannot delete a subnet", "vnet", name, "subnet", text, "error", err)
		}
	}
	if _, err := p.send("DELETE", vnetPath(name), nil); err != nil && !gone(err) {
		return failed(`Failed to delete SDN VNet "`+name+`"`, err)
	}
	return nil
}

// undo takes back a network that could not be written down.
func (p cluster) undo(name string, apply bool) {
	if err := p.deleteVNet(name); err != nil {
		p.Log.Error("a network stays in Proxmox that is not in the database", "vnet", name, "error", err)
	}
	if apply {
		p.applyOrLog(name)
	}
}

func (p cluster) firewall(name string, on bool) error {
	enable := "0"
	if on {
		enable = "1"
	}
	_, err := p.send("PUT", vnetPath(name)+"/firewall/options", proxmox.Form{{"enable", enable}})
	return firewallError(name, on, err)
}

// protect makes sure that a network that was just applied has its firewall.
func (p cluster) protect(name, vnetID string) error {
	return firewallError(name, true, netguard.Of(p.Kit).Firewall(p.ctx, p.conn, vnetID))
}

func firewallError(name string, on bool, err error) error {
	if err == nil {
		return nil
	}
	text, _ := words(err)
	if has(text, "501") || has(strings.ToLower(text), "not implemented") {
		return problem("VNet firewall is not supported on this Proxmox cluster — upgrade to PVE 8.3+ or leave the toggle off (" + name + ").")
	}
	if !on && has(text, "404") {
		return nil
	}
	return failed(`Failed to set VNet "`+name+`" firewall to `+strconv.FormatBool(on), err)
}

// waits reports whether a network was made and does not run yet.
func (p cluster) waits(name string) bool {
	v, err := get[struct{ State any }](p, vnetPath(name)+"?pending=1")
	return err == nil && v.State == "new"
}

// createVLANZone makes the zone of the VLAN networks on a bridge. Proxmox may
// have it already.
func (p cluster) createVLANZone(zone, bridge string) error {
	_, err := p.send("POST", "/cluster/sdn/zones", proxmox.Form{{"type", "vlan"}, {"zone", zone}, {"bridge", bridge}})
	if err != nil && !has(err.Error(), "already exists") {
		return failed(`Failed to create SDN zone "`+zone+`"`, err)
	}
	return nil
}

// zoneConfig is what ProxCenter decides about a VXLAN zone.
type zoneConfig struct {
	peers []string
	mtu   *int
}

func (z zoneConfig) equal(other zoneConfig) bool {
	if (z.mtu == nil) != (other.mtu == nil) || z.mtu != nil && *z.mtu != *other.mtu {
		return false
	}
	a, b := unique(z.peers), unique(other.peers)
	return len(a) == len(b) && !slices.ContainsFunc(a, func(p string) bool { return !slices.Contains(b, p) })
}

func unique(lists ...[]string) []string {
	out := []string{}
	for _, s := range slices.Concat(lists...) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// readZone returns a zone as it will be once pending changes are applied, and
// nil when it does not exist.
func (p cluster) readZone(name string) (*zoneConfig, error) {
	z, err := get[*struct {
		Peers, MTU any
		Pending    any
	}](p, zonePath(name)+"?pending=1")
	if gone(err) || err == nil && z == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pending, _ := z.Pending.(map[string]any)
	if v, ok := pending["peers"]; ok {
		z.Peers = v
		if v == "deleted" {
			z.Peers = nil
		}
	}
	if v, ok := pending["mtu"]; ok {
		z.MTU = v
		if v == "deleted" {
			z.MTU = nil
		}
	}
	out := zoneConfig{peers: parsePeers(z.Peers)}
	if z.MTU != nil && z.MTU != "" {
		n, ok := loose.Whole(z.MTU)
		if !ok {
			n = math.MinInt // differs from every MTU we want
		}
		out.mtu = &n
	}
	return &out, nil
}

var betweenPeers = regexp.MustCompile(`[\s,;]+`)

func parsePeers(v any) []string {
	var parts []string
	switch v := v.(type) {
	case string:
		parts = betweenPeers.Split(v, -1)
	case []any:
		for _, p := range v {
			parts = append(parts, strings.TrimSpace(loose.Text(p)))
		}
	}
	return slices.DeleteFunc(unique(parts), func(s string) bool { return s == "" })
}

func (p cluster) updateZone(name string, z zoneConfig) error {
	if len(z.peers) == 0 {
		return problem(`updateZone: no peer address for VXLAN zone "` + name + `"`)
	}
	form := proxmox.Form{{"peers", strings.Join(z.peers, ",")}}
	if z.mtu != nil {
		form.Add("mtu", strconv.Itoa(*z.mtu))
	} else {
		form.Add("delete", "mtu")
	}
	if _, err := p.send("PUT", zonePath(name), form); err != nil {
		return failed(`Failed to update SDN zone "`+name+`"`, err)
	}
	return nil
}

func (p cluster) nodeIPs() ([]string, error) {
	rows, err := get[[]struct{ Type, IP string }](p, "/cluster/status")
	var out []string
	for _, r := range rows {
		if r.Type == "node" && r.IP != "" {
			out = append(out, r.IP)
		}
	}
	return out, err
}

var nicKey = regexp.MustCompile(`^net\d+$`)
var nicBridge = regexp.MustCompile(`bridge=([^,]+)`)

// attached counts the network cards of guests on a network. It returns
// errMaybeInUse, with what it found, when the configuration of a guest cannot be
// read. Node counts none for such a guest.
func (p cluster) attached(name string) (int, error) {
	guests, err := get[[]struct {
		VMID       any
		Node, Type string
	}](p, "/cluster/resources?type=vm")
	if err != nil {
		return 0, err
	}
	var (
		work  sync.WaitGroup
		mu    sync.Mutex
		slots = make(chan struct{}, 5)
		count int
		blind bool
	)
	for _, g := range guests {
		vmid := loose.Text(g.VMID)
		if vmid == "" || vmid == "0" {
			continue
		}
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			config, err := get[map[string]any](p, "/nodes/"+proxmox.Escape(g.Node)+"/"+proxmox.Escape(g.Type)+"/"+proxmox.Escape(vmid)+"/config")
			if err != nil {
				p.Log.Warn("cannot read the configuration of a guest", "node", g.Node, "vmid", vmid, "error", err)
				mu.Lock()
				blind = true
				mu.Unlock()
			}
			for key, v := range config {
				if m := nicBridge.FindStringSubmatch(loose.Text(v)); nicKey.MatchString(key) && m != nil && m[1] == name {
					mu.Lock()
					count++
					mu.Unlock()
				}
			}
		})
	}
	work.Wait()
	if blind {
		return count, errMaybeInUse
	}
	return count, nil
}

// clear looks before the first write of a change, on every cluster it touches. It
// refuses when somebody else is changing the network of one of them.
func (w networks) clear(clusters ...cluster) error {
	conns := make([]proxmox.Connection, len(clusters))
	for i, p := range clusters {
		conns[i] = p.conn
	}
	return netguard.Of(w.Kit).Clear(w.ctx, conns...)
}

func (p cluster) clear() error { return p.networks.clear(p) }

// clearAt is clear for the clusters of connections.
func (w networks) clearAt(connections []string) error {
	var clusters []cluster
	for _, id := range unique(connections) {
		p, err := w.cluster(id)
		if err != nil {
			return err
		}
		clusters = append(clusters, p)
	}
	return w.clear(clusters...)
}

// apply makes a cluster use the pending changes, unless somebody else has put
// some of them aside.
func (p cluster) apply() error { return netguard.Of(p.Kit).Apply(p.ctx, p.conn) }

// isPaused reports whether an error is about a cluster whose network somebody
// else is changing.
func isPaused(err error) bool {
	var paused *netguard.Paused
	return errors.As(err, &paused)
}

// applyOrLog reports whether the change waits, because the guard did not apply it.
func (p cluster) applyOrLog(name string) (waits bool) {
	err := p.apply()
	if err != nil {
		p.held(err)
		p.Log.Warn("cannot apply the network change of a cluster", "vnet", name, "error", err)
	}
	return netguard.Refused(err)
}

// reason words an error for an answer that goes on without what failed.
func reason(err error) string {
	if netguard.Refused(err) {
		return err.Error()
	}
	if text, ok := words(err); ok {
		return text
	}
	return "Server error"
}
