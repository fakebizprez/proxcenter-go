package guests

import (
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// card is a network card of a guest and the network it is really in.
type card struct {
	Name    string   `json:"iface"`
	Bridge  string   `json:"bridge"`
	Tag     *float64 `json:"vlanTag"`
	IP      *string  `json:"ip"`
	Prefix  *int     `json:"cidr"`
	Segment segment  `json:"segment"`
}

type segment struct {
	Key    string   `json:"key"` // cards with the same key are in one network
	Label  string   `json:"label"`
	VLAN   *float64 `json:"vlan"`
	Tag    *float64 `json:"tag"` // the VLAN, or the number of a VXLAN
	Bridge string   `json:"bridgeLabel"`
	*vnet
}

// vnet is a virtual network of the cluster.
type vnet struct {
	ID       string `json:"vnet"`
	Zone     string `json:"zone"`
	ZoneType string `json:"zoneType"`
	alias    string
	tag      *float64
}

// networkSegments answers POST vms/networks: the network cards of many guests.
func networkSegments(c *api.Call) error {
	if _, err := c.Scope("vm.view"); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	in, err := read(c)
	if err != nil {
		return err
	}
	type networksOf struct {
		Networks []card `json:"networks"`
	}
	// The virtual networks are the provider's. A tenant sees only bridge names.
	_, masked := infra.Mask()
	list, _ := in["vms"].([]any)
	data := map[string]networksOf{}
	var mu sync.Mutex
	err = eachConnection(c, list, func(conn proxmox.Connection, guests []wanted) error {
		if len(guests) == 0 {
			return nil
		}
		var (
			wg    sync.WaitGroup
			vnets map[string]*vnet
			lock  sync.Mutex
			vlans = map[string]map[string]float64{} // by node and bridge
		)
		if !masked {
			wg.Go(func() { vnets = virtualNetworks(c, conn) })
		}
		for _, g := range guests {
			if _, there := vlans[g.node]; there {
				continue
			}
			vlans[g.node] = nil
		}
		nodes := make([]string, 0, len(vlans))
		for node := range vlans {
			nodes = append(nodes, node)
		}
		for _, node := range nodes {
			wg.Go(func() {
				// Without an answer, only the tags of the cards count.
				rows, _ := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/network")
				lock.Lock()
				defer lock.Unlock()
				vlans[node] = bridgeVLANs(rows)
			})
		}
		wg.Wait()
		_, _ = all(guests, func(g wanted) (struct{}, error) {
			config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
			if err != nil {
				return struct{}{}, nil
			}
			cards := cardsOf(config, g.kind)
			for i, n := range cards {
				cards[i].Segment = segmentOf(n, vnets, vlans[g.node])
			}
			mu.Lock()
			defer mu.Unlock()
			data[g.key()] = networksOf{cards}
			return struct{}{}, nil
		})
		return nil
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(data))
}

var wholePrefix = regexp.MustCompile(`^\s*[+-]?[0-9]+`)

// cardsOf reads the network cards of a guest that name a bridge.
func cardsOf(config object, kind string) []card {
	out := []card{}
	for _, name := range networkCards(config) {
		line, ok := config[name].(string)
		if !ok {
			continue
		}
		n := card{Name: name}
		address := func(value string) {
			ip, prefix, found := strings.Cut(value, "/")
			if ip == "" {
				ip, found = value, false
			}
			n.IP = &ip
			if bits, err := strconv.Atoi(strings.TrimSpace(wholePrefix.FindString(prefix))); found {
				n.Prefix = nil
				if err == nil {
					n.Prefix = &bits
				}
			}
		}
		for _, option := range strings.Split(line, ",") {
			key, value, _ := strings.Cut(option, "=")
			value, _, _ = strings.Cut(value, "=")
			switch {
			case key == "bridge":
				n.Bridge = value
			case key == "tag" && strings.Contains(option, "="):
				if tag, ok := loose.Numeric(value); ok {
					n.Tag = &tag
				}
			case key == "ip" && kind == "lxc" && value != "":
				address(value)
			}
		}
		if initial, ok := config["ipconfig"+strings.TrimPrefix(name, "net")].(string); ok && kind != "lxc" {
			for _, option := range strings.Split(initial, ",") {
				if value, ok := strings.CutPrefix(option, "ip="); ok && value != "" {
					address(value)
				}
			}
		}
		if n.Bridge != "" {
			out = append(out, n)
		}
	}
	return out
}

// segmentOf finds the network of a card. A virtual network has its own tag. A
// card without a tag is in the VLAN of its bridge, if that has one.
func segmentOf(n card, vnets map[string]*vnet, vlans map[string]float64) segment {
	if v := vnets[n.Bridge]; v != nil {
		name := v.alias
		if name == "" {
			name = v.ID
		}
		s := segment{Key: "vnet-" + v.ID, Label: name, Tag: v.tag, Bridge: name, vnet: v}
		switch vlan := v.ZoneType == "vlan" || v.ZoneType == "qinq"; {
		case v.tag == nil:
		case vlan:
			s.VLAN, s.Label = v.tag, "VLAN "+loose.Text(*v.tag)
		case v.ZoneType == "vxlan" || v.ZoneType == "evpn":
			s.Label = "VNI " + loose.Text(*v.tag)
		}
		return s
	}
	tag, found := vlans[n.Bridge]
	if n.Tag != nil && *n.Tag > 0 && *n.Tag == math.Trunc(*n.Tag) {
		tag, found = *n.Tag, true
	}
	if !found {
		return segment{Key: "no-vlan", Label: "No VLAN", Bridge: n.Bridge}
	}
	text := loose.Text(tag)
	return segment{Key: "vlan-" + text, Label: "VLAN " + text, VLAN: &tag, Tag: &tag, Bridge: n.Bridge}
}

// virtualNetworks reads the virtual networks of a cluster with the type of
// their zone. A cluster without any gives none.
func virtualNetworks(c *api.Call, conn proxmox.Connection) map[string]*vnet {
	rows, err := proxmox.Get[[]any](c.Context(), c.Proxmox, conn, "/cluster/sdn/vnets")
	if err != nil {
		return nil
	}
	zones, _ := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/cluster/sdn/zones")
	types := map[string]string{}
	for _, z := range zones {
		types[loose.Text(z["zone"])] = loose.Text(z["type"])
	}
	out := map[string]*vnet{}
	for _, row := range rows {
		r, _ := row.(map[string]any)
		id, _ := r["vnet"].(string)
		if id == "" {
			continue
		}
		v := &vnet{ID: id, Zone: loose.Text(r["zone"]), alias: loose.Text(r["alias"])}
		v.ZoneType = types[v.Zone]
		if tag, ok := loose.Whole(r["tag"]); ok && tag > 0 {
			t := float64(tag)
			v.tag = &t
		}
		out[id] = v
	}
	return out
}

var vlanSuffix = regexp.MustCompile(`\.([0-9]+)$`)

func validVLAN(text string) (float64, bool) {
	id, err := strconv.Atoi(strings.TrimSpace(wholePrefix.FindString(text)))
	return float64(id), err == nil && id >= 1 && id <= 4094
}

// bridgeVLANs returns the VLAN of each bridge whose ports are all in the same
// one, such as a bridge on "bond0.20".
func bridgeVLANs(rows []object) map[string]float64 {
	suffix := func(name string) (float64, bool) {
		m := vlanSuffix.FindStringSubmatch(name)
		if m == nil {
			return 0, false
		}
		return validVLAN(m[1])
	}
	first := func(r object, a, b string) string {
		if r[a] != nil {
			return loose.Text(r[a])
		}
		return loose.Text(r[b])
	}
	byName := map[string]float64{}
	for _, r := range rows {
		name := loose.Text(r["iface"])
		id, ok := validVLAN(first(r, "vlan-id", "vlan_id"))
		if !ok {
			id, ok = suffix(name)
		}
		if ok {
			byName[name] = id
		}
	}
	out := map[string]float64{}
	for _, r := range rows {
		ports := strings.Fields(first(r, "bridge_ports", "ovs_ports"))
		if kind := r["type"]; kind != "bridge" && kind != "OVSBridge" || len(ports) == 0 || r["iface"] == nil {
			continue
		}
		var vlan float64
		same := true
		for i, port := range ports {
			id, ok := byName[port]
			if !ok {
				id, ok = suffix(port)
			}
			same = same && ok && (i == 0 || id == vlan)
			vlan = id
		}
		if same {
			out[loose.Text(r["iface"])] = vlan
		}
	}
	return out
}
