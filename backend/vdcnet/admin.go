package vdcnet

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// This file has what package vdcadmin needs to make, change and delete a vDC.

// Zone is what ProxCenter decides about a VXLAN zone.
type Zone struct {
	Peers []string `json:"peers"`
	MTU   *int     `json:"mtu"`
}

func (z Zone) config() zoneConfig { return zoneConfig{peers: z.Peers, mtu: z.MTU} }

// Equal compares zones. The order of the peers does not count.
func (z Zone) Equal(other Zone) bool { return z.config().equal(other.config()) }

// With adds peers.
func (z Zone) With(peers []string) Zone { return Zone{unique(z.Peers, peers), z.MTU} }

// LiveZone is a zone as Proxmox runs it, with the changes that wait to be
// applied.
type LiveZone struct {
	Type    string         `json:"type"`
	Peers   []string       `json:"peers"`
	MTU     *int           `json:"mtu"`
	State   *string        `json:"state"`
	Pending map[string]any `json:"pending"`
}

func readMTU(v any) *int {
	if v == nil || v == "" || v == "deleted" {
		return nil
	}
	n, ok := loose.Whole(v)
	if !ok {
		n = math.MinInt // differs from every MTU we want
	}
	return &n
}

// Next is the zone once its changes are applied.
func (z LiveZone) Next() Zone {
	out := Zone{z.Peers, z.MTU}
	if v, ok := z.Pending["peers"]; ok {
		out.Peers = nil
		if v != "deleted" {
			out.Peers = parsePeers(v)
		}
	}
	if v, ok := z.Pending["mtu"]; ok {
		out.MTU = readMTU(v)
	}
	return out
}

// Cluster changes the software defined network of one cluster. Its context must
// outlive the request, so that a caller who leaves does not stop a change
// halfway.
type Cluster struct {
	in   cluster
	Conn proxmox.Connection
}

// Open loads a cluster for the server itself. What the caller may do must be
// decided before.
func Open(ctx context.Context, k *api.Kit, connection string) (Cluster, error) {
	in, err := working(ctx, k).cluster(connection)
	return Cluster{in, in.conn}, err
}

// Alone runs f while no other vDC or network is made or changed. Calls must not
// nest. Never call it inside a transaction: whoever is in f may wait for the lock of
// that transaction, and PostgreSQL cannot end such a wait, because it does not know
// the mutex here. Begin the transaction in f.
func Alone(ctx context.Context, k *api.Kit, f func() error) error { return working(ctx, k).alone(f) }

// Words returns the text of an error that a caller may see: one of Proxmox, or
// one of this package.
func Words(err error) (string, bool) { return words(err) }

// Gone reports whether Proxmox says that something does not exist.
func Gone(err error) bool { return gone(err) }

// Wanted is the zone a transport asks for.
func (p Cluster) Wanted(t vdc.Transport) (Zone, error) {
	z := Zone{MTU: t.MTU}
	switch t.Mode {
	case "peers":
		z.Peers = unique(t.Peers)
	case "transport":
		z.Peers = unique(nodeAddresses(t), t.Peers)
	default:
		addresses, err := p.in.nodeIPs()
		if err != nil {
			return z, err
		}
		z.Peers = unique(addresses)
	}
	return z, nil
}

// CreateZone makes a VXLAN zone. made is false when it was there already.
func (p Cluster) CreateZone(name string, z Zone) (made bool, err error) {
	if len(z.Peers) == 0 {
		return false, problem(`createZone: no peer address for VXLAN zone "` + name + `"`)
	}
	form := proxmox.Form{{"type", "vxlan"}, {"zone", name}, {"peers", strings.Join(z.Peers, ",")}}
	if z.MTU != nil {
		form.Add("mtu", strconv.Itoa(*z.MTU))
	}
	_, err = p.in.send("POST", "/cluster/sdn/zones", form)
	if err != nil && has(err.Error(), "already exists") {
		return false, nil
	}
	if err != nil {
		return false, failed(`Failed to create SDN zone "`+name+`"`, err)
	}
	return true, nil
}

// ReadZone returns nil for a zone that does not exist.
func (p Cluster) ReadZone(name string) (*LiveZone, error) {
	z, err := get[map[string]any](p.in, zonePath(name)+"?pending=1")
	if gone(err) || err == nil && z == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := LiveZone{Type: loose.Text(z["type"]), Peers: parsePeers(z["peers"]), MTU: readMTU(z["mtu"])}
	if out.Peers == nil {
		out.Peers = []string{}
	}
	if state := loose.Text(z["state"]); state != "" {
		out.State = &state
	}
	out.Pending, _ = z["pending"].(map[string]any)
	return &out, nil
}

// UpdateZone writes the peers and the MTU of a zone.
func (p Cluster) UpdateZone(name string, z Zone) error { return p.in.updateZone(name, z.config()) }

// DeleteZone deletes a zone. One that is already gone is fine.
func (p Cluster) DeleteZone(name string) error {
	if _, err := p.in.send("DELETE", zonePath(name), nil); err != nil && !gone(err) {
		return failed(`Failed to delete SDN zone "`+name+`"`, err)
	}
	return nil
}

// DeleteNetwork deletes a network with its subnets. One that is already gone is
// fine.
func (p Cluster) DeleteNetwork(name string) error { return p.in.deleteVNet(name) }

// Clear looks before the first write of a change. It refuses when somebody else
// is changing the network of the cluster.
func (p Cluster) Clear() error { return p.in.clear() }

// Compared counts the peers and the MTU that wait in a zone as ours, when they are
// what the database wants, or are about to be written over. drop takes that back.
func (p Cluster) Compared(zone string, z *LiveZone) (drop func()) {
	seen := map[string]any{}
	for _, name := range []string{"peers", "mtu"} {
		if z != nil && z.Pending[name] != nil {
			seen[name] = z.Pending[name]
		}
	}
	return netguard.Of(p.in.Kit).Claim(p.Conn, netguard.Zone, zone, seen)
}

// Waits reports whether an error of Apply says that the change waits, because
// somebody else is changing the network of the cluster or nobody can tell.
func Waits(err error) bool { return netguard.Refused(err) }

// Apply makes the cluster use the pending changes.
func (p Cluster) Apply() error { return p.in.apply() }

// MemberPeers returns the transport addresses of the vDCs that share a
// stretched network with this one.
func (p Cluster) MemberPeers(vdcID string) ([]string, error) { return p.in.otherPeers(vdcID) }

// NetworksOf returns the networks a vDC carries together with others.
func NetworksOf(ctx context.Context, k *api.Kit, vdcID string) ([]string, error) {
	rows, _ := k.DB.Query(ctx, `SELECT tenant_network_id FROM tenant_network_members WHERE vdc_id = $1 ORDER BY 1`, vdcID)
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Resync gives the zones of all vDCs that carry these networks their peers. A
// failure is only logged: the provider can sync a network again. held says that
// one of the clusters is paused.
func Resync(ctx context.Context, k *api.Kit, ids []string) (held bool) {
	w := working(ctx, k)
	for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
		if _, err := w.syncZones(id, false); err != nil {
			w.Log.Warn("cannot sync the zones of a tenant network", "network", id, "error", err)
		}
	}
	return w.late.Load()
}
