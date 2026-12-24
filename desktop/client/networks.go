package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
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

// ApplyNetworks makes every node use the changes that wait, those of others
// too.
func (c *Client) ApplyNetworks(ctx context.Context, cluster string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onSDN(cluster, "/apply"), nil)
	return err
}
