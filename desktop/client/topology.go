package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// Segment is a network that guests share: a VLAN, a virtual network, or a
// bridge without a VLAN.
type Segment struct {
	Key  string // the same for all of its guests
	Name string
	Via  string // the bridge or zone
}

// Segments reads in which networks guests of a cluster are, by kind and number.
// A guest that did not answer is not there.
func (c *Client) Segments(ctx context.Context, cluster string, guests []Guest) (map[string][]Segment, error) {
	type one struct {
		Cluster string `json:"connId"`
		Kind    string `json:"type"`
		Node    string `json:"node"`
		VMID    string `json:"vmid"`
	}
	var all []one
	for _, g := range guests {
		all = append(all, one{cluster, g.Kind, g.Node, strconv.Itoa(g.VMID)})
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute) // the server reads each guest
	defer cancel()
	body, err := json.Marshal(map[string]any{"vms": all})
	if err != nil {
		return nil, err
	}
	a, err := answer[data[map[string]struct {
		Networks []struct {
			Segment struct {
				Key    string `json:"key"`
				Label  string `json:"label"`
				Bridge string `json:"bridgeLabel"`
				Zone   string `json:"zone"`
			} `json:"segment"`
		} `json:"networks"`
	}]](ctx, c, request{method: http.MethodPost, path: "/api/v1/vms/networks", body: bytes.NewReader(body), kind: "application/json"})
	if err != nil {
		return nil, err
	}
	out := map[string][]Segment{}
	for _, g := range guests {
		found, there := a.Data[fmt.Sprintf("%s:%s:%s:%d", cluster, g.Kind, g.Node, g.VMID)]
		if !there {
			continue
		}
		list := []Segment{}
		for _, n := range found.Networks {
			v := Segment{Key: n.Segment.Key, Name: n.Segment.Label, Via: n.Segment.Bridge}
			switch {
			case v.Key == "no-vlan": // two bridges are not one network
				v.Key, v.Name = "bridge-"+v.Via, v.Via
			case n.Segment.Zone != "":
				v.Via += ", zone " + n.Segment.Zone
			}
			if !slices.ContainsFunc(list, func(o Segment) bool { return o.Key == v.Key }) {
				list = append(list, v)
			}
		}
		out[GuestName(g.Kind, g.VMID)] = list
	}
	return out, nil
}

// GuestName names a guest within its cluster.
func GuestName(kind string, vmid int) string { return kind + "/" + strconv.Itoa(vmid) }
