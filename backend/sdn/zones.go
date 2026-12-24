package sdn

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func zonePath(name string) string { return "/cluster/sdn/zones/" + proxmox.Escape(name) }

// zones lists the zones with their staged changes.
func zones(r *request) error {
	rows, err := get[[]Row](r, "/cluster/sdn/zones?pending=1")
	if err != nil {
		return err
	}
	rows = some(rows)
	if r.own != nil {
		vnets, err := get[[]Row](r, "/cluster/sdn/vnets?pending=1")
		if err != nil {
			return err
		}
		rows = zonesOf(rows, r.ownVNets(vnets))
		for i, z := range rows {
			rows[i] = tenant.ViewSDNZone(z) // without the addresses of the nodes
		}
		return r.data(http.StatusOK, Row{"zones": rows})
	}
	owners, err := r.managedZones()
	if err != nil {
		return err
	}
	for _, z := range rows {
		name, _ := z["zone"].(string)
		if by, ok := owners[name]; ok {
			z["managedBy"] = by
		}
	}
	return r.data(http.StatusOK, Row{"zones": rows})
}

var (
	sdnID      = regexp.MustCompile(`^[a-z][a-z0-9]{0,6}[a-z0-9]$`)
	bridgeName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)
	nodeName   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	ipamID     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)
	separators = regexp.MustCompile(`[\s,;]+`)
)

func zoneID(v any) (string, error) {
	s, _ := v.(string)
	if s = strings.TrimSpace(s); !sdnID.MatchString(s) {
		return "", bad("Zone ID: 2 to 8 lowercase letters or digits, starting with a letter.")
	}
	return s, nil
}

// blank reports whether a field was left empty.
func blank(v any) bool {
	s, isText := v.(string)
	return v == nil || isText && strings.TrimSpace(s) == ""
}

// words of a list, or of a text that separates them, each once.
func split(v any) []string {
	var parts []string
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			parts = append(parts, loose.Text(e))
		}
	case string:
		parts = separators.Split(v, -1)
	}
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// form collects the fields of a change. A field left empty is cleared, unless
// the object is new.
type form struct {
	proxmox.Form
	create  bool
	cleared []string
}

func (f *form) set(name, value string) {
	if value != "" {
		f.Add(name, value)
	} else if !f.create {
		f.cleared = append(f.cleared, name)
	}
}

func (f *form) done() proxmox.Form {
	if len(f.cleared) > 0 {
		f.Add("delete", strings.Join(f.cleared, ","))
	}
	if f.Form == nil {
		return proxmox.Form{}
	}
	return f.Form
}

// zoneForm checks the wishes for a zone. The type of one that exists stays.
func zoneForm(o loose.Object, create bool, kind any) (proxmox.Form, error) {
	if kind != "simple" && kind != "vlan" && kind != "vxlan" {
		if create {
			return nil, bad("Type: Simple, VLAN or VXLAN. EVPN zones are declared from Settings > Virtual Datacenters > EVPN zones.")
		}
		return nil, bad("This zone type is managed in Proxmox.")
	}
	f := &form{create: create}
	if create {
		id, err := zoneID(o["zone"])
		if err != nil {
			return nil, err
		}
		f.Add("zone", id)
		f.Add("type", kind.(string))
	}
	members := split(o["nodes"])
	for _, n := range members {
		if !nodeName.MatchString(n) {
			return nil, bad(fmt.Sprintf(`Nodes: "%s" is not a node name.`, n))
		}
	}
	f.set("nodes", strings.Join(members, ","))
	mtu := ""
	if v := o["mtu"]; !blank(v) {
		n, ok := loose.Whole(v)
		if !ok || n < 1280 || n > 65520 {
			return nil, bad("MTU: an integer between 1280 and 65520, or empty for the Proxmox default.")
		}
		mtu = strconv.Itoa(n)
	}
	f.set("mtu", mtu)
	ipam := ""
	if v := o["ipam"]; !blank(v) {
		if ipam = strings.TrimSpace(loose.Text(v)); !ipamID.MatchString(ipam) {
			return nil, bad("IPAM: not an IPAM id.")
		}
	}
	f.set("ipam", ipam)

	if kind == "simple" {
		server := ""
		if o["dhcp"] == true || o["dhcp"] == "dnsmasq" {
			if server = "dnsmasq"; ipam == "" {
				return nil, bad("DHCP needs an IPAM: select the pve IPAM.")
			}
		}
		f.set("dhcp", server)
	} else if o["dhcp"] == true {
		return nil, bad("DHCP is only available on a Simple zone.")
	}
	if kind == "vlan" {
		bridge := strings.TrimSpace(o.String("bridge"))
		if !bridgeName.MatchString(bridge) {
			return nil, bad("Bridge: select the bridge that carries the VLANs.")
		}
		f.Add("bridge", bridge)
	}
	if kind == "vxlan" {
		peers := split(o["peers"])
		for _, p := range peers {
			if ip, err := netip.ParseAddr(p); err != nil || ip.Zone() != "" {
				return nil, bad(fmt.Sprintf(`Peers: "%s" is not an IP address.`, p))
			}
		}
		if len(peers) == 0 {
			return nil, bad("Peers: at least one address, usually every node of the cluster.")
		}
		f.Add("peers", strings.Join(peers, ","))
	}
	return f.done(), nil
}

func addZone(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	id, err := zoneID(o["zone"])
	if err != nil {
		return err
	}
	if err := r.freeZone(id); err != nil {
		return err
	}
	form, err := zoneForm(o, true, o["type"])
	if err != nil {
		return err
	}
	if err := r.send("POST", "/cluster/sdn/zones", form); err != nil {
		return err
	}
	return r.data(http.StatusCreated, Row{"zone": id})
}

// zone returns the zone in the path, when it may be changed here.
func (r *request) zone() (string, error) {
	id, err := zoneID(r.Param("zone"))
	if err != nil {
		return "", err
	}
	return id, r.freeZone(id)
}

func changeZone(r *request) error {
	id, err := r.zone()
	if err != nil {
		return err
	}
	o, err := r.body()
	if err != nil {
		return err
	}
	now, err := get[Row](r, zonePath(id)+"?pending=1")
	if err != nil {
		return err
	}
	form, err := zoneForm(o, false, now["type"])
	if err != nil {
		return err
	}
	if err := r.send("PUT", zonePath(id), form); err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"zone": id})
}

func deleteZone(r *request) error {
	id, err := r.zone()
	if err != nil {
		return err
	}
	if err := r.send("DELETE", zonePath(id), nil); err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"zone": id})
}

type nodeChoice struct {
	Node   string  `json:"node"`
	IP     *string `json:"ip"`
	Online bool    `json:"online"`
}

type bridgeChoice struct {
	Name      string   `json:"iface"`
	Nodes     []string `json:"nodes"`
	VLANAware bool     `json:"vlanAware"`
}

// zoneOptions lists what a new zone can use: the nodes with their addresses,
// and the bridges of those that run.
func zoneOptions(r *request) error {
	members, err := get[[]Row](r, "/cluster/status")
	if err != nil {
		r.Log.Warn("cannot read the addresses of the nodes", "connection", r.id, "error", err)
	}
	rows, err := get[[]Row](r, "/nodes")
	if err != nil {
		return err
	}
	ips := map[string]*string{}
	for _, m := range members {
		name, named := m["name"].(string)
		if ip, ok := m["ip"].(string); ok && named && m["type"] == "node" {
			ips[name] = &ip
		}
	}
	choices := []nodeChoice{}
	for _, n := range rows {
		if name := loose.Text(n["node"]); name != "" {
			choices = append(choices, nodeChoice{name, ips[name], n["status"] == "online"})
		}
	}
	slices.SortStableFunc(choices, func(a, b nodeChoice) int { return loose.Compare(a.Node, b.Node) })

	found := map[string]*bridgeChoice{}
	for _, n := range choices {
		if !n.Online {
			continue
		}
		cards, err := get[[]Row](r, "/nodes/"+proxmox.Escape(n.Node)+"/network?type=any_bridge")
		if err != nil {
			r.Log.Warn("cannot list the bridges of a node", "connection", r.id, "node", n.Node, "error", err)
		}
		for _, card := range cards {
			name := loose.Text(card["iface"])
			if name == "" || card["type"] != "bridge" && card["type"] != "OVSBridge" {
				continue
			}
			b := found[name]
			if b == nil {
				b = &bridgeChoice{Name: name}
				found[name] = b
			}
			b.Nodes = append(b.Nodes, n.Node)
			b.VLANAware = b.VLANAware || truth(card["bridge_vlan_aware"]) || card["type"] == "OVSBridge"
		}
	}
	bridges := []bridgeChoice{}
	for _, b := range found {
		bridges = append(bridges, *b)
	}
	slices.SortFunc(bridges, func(a, b bridgeChoice) int { return loose.Compare(a.Name, b.Name) })
	return r.data(http.StatusOK, Row{"nodes": choices, "bridges": bridges})
}

// truth reads a flag of Proxmox, which may be a number or a text.
func truth(v any) bool {
	n, ok := loose.Numeric(v)
	return ok && n != 0
}
