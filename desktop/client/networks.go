package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Owner says that ProxCenter manages a zone or a network for something else,
// which is where it must be changed.
type Owner struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Staged is what Proxmox says about something that may not be applied yet.
type Staged struct {
	State string `json:"state"` // "new", "changed", "deleted" or ""
	Owner *Owner `json:"managedBy"`
}

// Waits says what happens to it when the changes are applied, or "".
func (v Staged) Waits() string {
	switch v.State {
	case "new":
		return "will be made"
	case "changed":
		return "will be changed"
	case "deleted":
		return "will be deleted"
	}
	return ""
}

// Zone is a zone of the software defined network of a cluster.
type Zone struct {
	Staged
	ID     string `json:"zone"`
	Type   string `json:"type"` // "simple", "vlan", "vxlan", "qinq" or "evpn"
	Bridge string `json:"bridge"`
	Peers  string `json:"peers"`
	Nodes  string `json:"nodes"`
	IPAM   string `json:"ipam"`
	DHCP   string `json:"dhcp"`
	MTU    Loose  `json:"mtu"`
}

// VNet is a network in a zone. Tag is its VLAN or VNI.
type VNet struct {
	Staged
	ID    string `json:"vnet"`
	Zone  string `json:"zone"`
	Alias string `json:"alias"`
	Tag   Loose  `json:"tag"`
	Aware Loose  `json:"vlanaware"`
}

// Subnet is an IP network of a VNet.
type Subnet struct {
	Staged
	ID      string `json:"subnet"`
	CIDR    string `json:"cidr"`
	Gateway string `json:"gateway"`
	SNAT    bool   `json:"snat"`
	DNS     string `json:"dnszoneprefix"`
	Ranges  []struct {
		Start string `json:"start"`
		End   string `json:"end"`
	} `json:"dhcpRanges"`
}

// DHCP lists the ranges of a subnet as the server takes them back.
func (v Subnet) DHCP() string {
	var out []string
	for _, r := range v.Ranges {
		out = append(out, r.Start+"-"+r.End)
	}
	return strings.Join(out, ", ")
}

// Networks is the software defined network of a cluster. Waiting tells that
// changes are not applied yet, and Late names the nodes that did not get them.
type Networks struct {
	Zones   []Zone
	VNets   []VNet
	Waiting bool
	Late    []string
}

func onSDN(cluster, below string) string {
	return "/api/v1/connections/" + url.PathEscape(cluster) + "/sdn" + below
}

// staged reads rows with the changes that wait laid over them.
func staged[T any](rows []map[string]any) ([]T, error) {
	for _, row := range rows {
		changes, _ := row["pending"].(map[string]any)
		for name, v := range changes {
			if row[name] = v; v == "deleted" { // Proxmox says so for a field that is cleared
				delete(row, name)
			}
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	var out []T
	err = json.Unmarshal(raw, &out)
	return out, err
}

// Networks reads the zones and networks of a cluster.
func (c *Client) Networks(ctx context.Context, cluster string) (out Networks, err error) {
	zones, err := read[struct {
		Rows []map[string]any `json:"zones"`
	}](ctx, c, onSDN(cluster, "/zones"))
	if err != nil {
		return out, err
	}
	vnets, err := read[struct {
		Rows []map[string]any `json:"vnets"`
	}](ctx, c, onSDN(cluster, "/vnets"))
	if err != nil {
		return out, err
	}
	state, err := read[struct {
		Waiting bool `json:"configPending"`
		Nodes   []struct {
			Node   string `json:"node"`
			Status string `json:"status"`
		} `json:"nodes"`
	}](ctx, c, onSDN(cluster, "/status"))
	if err != nil {
		return out, err
	}
	if out.Zones, err = staged[Zone](zones.Rows); err != nil {
		return out, err
	}
	out.VNets, err = staged[VNet](vnets.Rows)
	out.Waiting = state.Waiting
	for _, n := range state.Nodes {
		if n.Status != "ok" {
			out.Late = append(out.Late, n.Node)
		}
	}
	return out, err
}

// Subnets lists the subnets of a network.
func (c *Client) Subnets(ctx context.Context, cluster, vnet string) ([]Subnet, error) {
	a, err := read[struct {
		Rows []Subnet `json:"subnets"`
	}](ctx, c, onSDN(cluster, "/vnets/"+url.PathEscape(vnet)+"/subnets"))
	return a.Rows, err
}

// Peers returns the addresses of the nodes, which a VXLAN zone usually has as
// its peers, and the bridges a VLAN zone can use.
func (c *Client) Peers(ctx context.Context, cluster string) (addresses, bridges []string, err error) {
	a, err := read[struct {
		Nodes []struct {
			IP string `json:"ip"`
		} `json:"nodes"`
		Bridges []struct {
			Name string `json:"iface"`
		} `json:"bridges"`
	}](ctx, c, onSDN(cluster, "/zone-options"))
	for _, n := range a.Nodes {
		if n.IP != "" {
			addresses = append(addresses, n.IP)
		}
	}
	for _, b := range a.Bridges {
		bridges = append(bridges, b.Name)
	}
	return addresses, bridges, err
}

// SaveZone makes a zone, or changes it. The server sets every field, so v must
// hold those that stay the same too.
func (c *Client) SaveZone(ctx context.Context, cluster string, isNew bool, v Zone) error {
	body := map[string]any{"zone": v.ID, "type": v.Type, "nodes": v.Nodes, "mtu": string(v.MTU), "ipam": v.IPAM, "dhcp": v.DHCP == "dnsmasq"}
	switch v.Type {
	case "vlan":
		body["bridge"] = v.Bridge
	case "vxlan":
		body["peers"] = v.Peers
	}
	return c.stage(ctx, isNew, onSDN(cluster, "/zones"), v.ID, body)
}

// SaveVNet makes a network, or changes it, like SaveZone.
func (c *Client) SaveVNet(ctx context.Context, cluster string, isNew bool, v VNet) error {
	return c.stage(ctx, isNew, onSDN(cluster, "/vnets"), v.ID, map[string]any{"vnet": v.ID, "zone": v.Zone, "alias": v.Alias, "tag": string(v.Tag), "vlanaware": v.Aware == "1"})
}

// SaveSubnet makes a subnet, or changes it, like SaveZone. ranges are
// first-last, with commas between them.
func (c *Client) SaveSubnet(ctx context.Context, cluster, vnet string, isNew bool, v Subnet, ranges string) error {
	return c.stage(ctx, isNew, onSDN(cluster, "/vnets/"+url.PathEscape(vnet)+"/subnets"), v.ID, map[string]any{"cidr": v.CIDR, "gateway": v.Gateway, "snat": v.SNAT, "dhcpRanges": ranges, "dnszoneprefix": v.DNS})
}

func (c *Client) stage(ctx context.Context, isNew bool, path, id string, body map[string]any) error {
	method := http.MethodPost
	if !isNew {
		method, path = http.MethodPut, path+"/"+url.PathEscape(id)
	}
	_, err := Send[struct{}](ctx, c, method, path, body)
	return err
}

// DeleteZone, DeleteVNet and DeleteSubnet take something away once the changes
// are applied.
func (c *Client) DeleteZone(ctx context.Context, cluster, id string) error {
	return c.unstage(ctx, onSDN(cluster, "/zones/"+url.PathEscape(id)))
}

func (c *Client) DeleteVNet(ctx context.Context, cluster, id string) error {
	return c.unstage(ctx, onSDN(cluster, "/vnets/"+url.PathEscape(id)))
}

func (c *Client) DeleteSubnet(ctx context.Context, cluster, vnet, id string) error {
	return c.unstage(ctx, onSDN(cluster, "/vnets/"+url.PathEscape(vnet)+"/subnets/"+url.PathEscape(id)))
}

func (c *Client) unstage(ctx context.Context, path string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, path, nil)
	return err
}

// NetworkChange is something of the network of a cluster that waits to be applied.
type NetworkChange struct {
	Kind   string `json:"kind"` // see networkKinds
	ID     string `json:"id"`
	In     string `json:"in"` // the network of a subnet, or the fabric of a node
	State  string `json:"state"`
	Owner  *Owner `json:"owner"`
	Fields []struct {
		Name     string  `json:"name"`
		From, To *string // nil for none
	} `json:"fields"`
	Diff string `json:"diff"` // of the cards of a node
}

var networkKinds = map[string]string{
	"zone": "The zone", "vnet": "The VNet", "subnet": "The subnet", "controller": "The controller", "fabric": "The fabric", "fabricNode": "The node",
	"prefixList": "The prefix list", "routeMap": "The route map", "node": "The network of the node",
}

// Title says what happens to it, such as "The zone “lab” will be changed".
func (v NetworkChange) Title() string {
	text := cmp.Or(networkKinds[v.Kind], v.Kind) + " “" + v.ID + "”"
	if v.In != "" {
		text += " in “" + v.In + "”"
	}
	return text + " " + cmp.Or(Staged{State: v.State}.Waits(), v.State)
}

// Details lists the values that become different.
func (v NetworkChange) Details() (out []string) {
	for _, f := range v.Fields {
		text := "none"
		if f.To != nil {
			text = *f.To
		}
		if f.From != nil {
			text = *f.From + " → " + text
		}
		out = append(out, f.Name+": "+text)
	}
	return out
}

// NetworkChanges is what an apply would make real on a cluster, but for what
// ProxCenter changed for tenants. Silent are the nodes that are on and do not say
// what waits there. Digest stands for the whole list, and is "" for an empty one.
type NetworkChanges struct {
	Changes []NetworkChange `json:"waiting"`
	Silent  []string        `json:"unread"`
	Digest  string          `json:"digest"`
}

// Unseen refuses to apply a list that nobody has seen. It has the list.
type Unseen struct{ NetworkChanges }

func (*Unseen) Error() string {
	return "What waits has changed since you looked. Look at the list again."
}

// NetworkChanges reads what an apply would make real on a cluster.
func (c *Client) NetworkChanges(ctx context.Context, cluster string) (NetworkChanges, error) {
	return read[NetworkChanges](ctx, c, onSDN(cluster, "/waiting"))
}

// ApplyNetworks makes every node use the changes that wait, also those of others,
// when they are the list with this digest. If not, it does nothing, and the error
// is an *Unseen.
func (c *Client) ApplyNetworks(ctx context.Context, cluster, digest string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onSDN(cluster, "/apply"), map[string]string{"digest": digest})
	var refused *Error
	if errors.As(err, &refused) && refused.Code == "SDN_CONFIRM" {
		now := &Unseen{}
		if json.Unmarshal(refused.Body, now) == nil && now.Digest != "" {
			return now
		}
	}
	return err
}

// Blocked is why the network of a cluster was not changed, or why a change is not
// in use there: somebody else is changing it, or the cluster does not say so.
type Blocked struct {
	NetworkChanges        // what waits there, or nothing when the cluster does not say
	Code           string `json:"code"`
	Cluster        string `json:"connectionId"`
	Reason         string `json:"reason"` // what the cluster said instead of a list
}

// What became of a change that was blocked.
const (
	BlockedAll  = "NETWORK_PAUSED"
	BlockedSome = "NETWORK_PARTLY_CHANGED" // some datacenters have it, and others do not
	BlockedUse  = "NETWORK_CHANGE_WAITS"   // it is written down
	BlockedDark = "NETWORK_UNKNOWN"        // like BlockedAll, because the cluster does not say what waits
)

// Made reports whether something was changed all the same.
func (v *Blocked) Made() bool { return v.Code == BlockedSome || v.Code == BlockedUse }

// BlockedBy reads this from an error. It returns nil for any other error, and
// when the user may not see what waits on the cluster.
func BlockedBy(err error) *Blocked {
	var no *Error
	if !errors.As(err, &no) || !slices.Contains([]string{BlockedAll, BlockedSome, BlockedUse, BlockedDark}, no.Code) {
		return nil
	}
	v := &Blocked{}
	if json.Unmarshal(no.Body, v) != nil || v.Cluster == "" {
		return nil
	}
	return v
}

// ErrNotApplied says that a change is made, but that a cluster does not use it
// yet. It is the only error after which a change is done.
var ErrNotApplied = errors.New("the change is written down, but a cluster does not use it yet, because somebody else is changing its network")
