package clusters

import (
	"cmp"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// atOnce is how many requests go to a cluster at the same time. A node has few
// workers, and people use them too.
const atOnce = 15

// each runs f for every index below n, a few at a time.
func each(n int, f func(int)) {
	var (
		work sync.WaitGroup
		slot = make(chan struct{}, atOnce)
	)
	for i := range n {
		slot <- struct{}{}
		work.Go(func() {
			defer func() { <-slot }()
			f(i)
		})
	}
	work.Wait()
}

func fingerprint(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	k, err := open(c, view)
	if err != nil {
		return err
	}
	// A single node has no such configuration, so errors mean nothing here.
	var print, node, source string
	v, _ := k.get("/cluster/config/join")
	join, _ := v.(row)
	if print = text(join["fingerprint"]); print != "" {
		source = "cluster/config/join"
	} else if nodes, _ := objects(join["nodelist"]); len(nodes) > 0 && text(nodes[0]["pve_fp"]) != "" {
		print, node, source = text(nodes[0]["pve_fp"]), text(nodes[0]["name"]), "cluster/config/join (nodelist)"
	}
	if print == "" {
		nodes, _, _ := k.rows("/cluster/config/nodes")
		if at := slices.IndexFunc(nodes, func(n row) bool { return text(n["pve_fp"]) != "" }); at >= 0 {
			print, node, source = text(nodes[at]["pve_fp"]), text(nodes[at]["name"]), "cluster/config/nodes"
		}
	}
	u, err := url.Parse(k.conn.BaseURL)
	if err != nil {
		return err
	}
	host, port := u.Hostname(), cmp.Or(u.Port(), "8006")
	// The form a remote migration takes.
	target := "apitoken=PVEAPIToken=***,host=" + host
	if port != "8006" {
		target += ",port=" + port
	}
	if print != "" {
		target += ",fingerprint=" + print
	}
	return c.JSON(http.StatusOK, data{row{"fingerprint": print, "source": source, "nodeName": node, "host": host, "port": port, "connectionName": k.conn.Name, "targetEndpointFormat": target}})
}

func isBridge(r row) bool { return r["type"] == "bridge" || r["type"] == "OVSBridge" }

// first returns the first value that is there.
func first(values ...any) any {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

var (
	leadingInt   = regexp.MustCompile(`^\s*[+-]?[0-9]+`)
	leadingFloat = regexp.MustCompile(`^\s*[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)`)
	vlanSuffix   = regexp.MustCompile(`\.([0-9]+)$`)
	netKey       = regexp.MustCompile(`^net([0-9]+)$`)
	macForm      = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)
)

// startNumber reads the number a text starts with, as parseInt and parseFloat
// do, and gives nil when there is none.
func startNumber(form *regexp.Regexp, s string) any {
	n, err := strconv.ParseFloat(strings.TrimSpace(form.FindString(s)), 64)
	if err != nil {
		return nil
	}
	return n
}

func vlanTag(n any) (int, bool) {
	f, ok := n.(float64)
	return int(f), ok && f >= 1 && f <= 4094
}

// vlanOf returns the VLAN of an interface: the one it states, or the one in its
// name, "bond0.10".
func vlanOf(name string, stated any) (int, bool) {
	if s := loose.Text(stated); s != "" {
		if id, ok := vlanTag(startNumber(leadingInt, s)); ok {
			return id, true
		}
	}
	m := vlanSuffix.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	return vlanTag(startNumber(leadingInt, m[1]))
}

func ports(r row) string {
	return strings.TrimSpace(loose.Text(first(r["bridge_ports"], r["ovs_ports"])))
}

// bridgeVLANs returns the one VLAN of each bridge whose ports all carry the same.
// A bridge on a whole trunk has none.
func bridgeVLANs(ifaces []row) map[string]int {
	named, out := map[string]int{}, map[string]int{}
	for _, r := range ifaces {
		if id, ok := vlanOf(text(r["iface"]), first(r["vlan-id"], r["vlan_id"])); ok {
			named[text(r["iface"])] = id
		}
	}
	for _, r := range ifaces {
		if !isBridge(r) {
			continue
		}
		vlan, one := 0, true
		for _, port := range strings.Fields(ports(r)) {
			id, ok := named[port]
			if !ok {
				id, ok = vlanOf(port, nil)
			}
			one = one && ok && (vlan == 0 || vlan == id)
			vlan = id
		}
		if one && vlan != 0 {
			out[text(r["iface"])] = vlan
		}
	}
	return out
}

// hostBridges lists the bridges of a node.
func hostBridges(node string, ifaces []row, vlans map[string]int) []row {
	out := []row{}
	for _, r := range ifaces {
		name, ok := r["iface"].(string)
		if !ok || !isBridge(r) {
			continue
		}
		b := row{"node": node, "iface": name, "type": r["type"], "active": loose.Truthy(r["active"]), "autostart": loose.Truthy(r["autostart"]), "vlanAware": loose.Truthy(r["bridge_vlan_aware"])}
		if p := ports(r); p != "" {
			b["ports"] = p
		}
		if cidr, ok := r["cidr"].(string); ok {
			b["cidr"] = cidr
		}
		if tag, ok := vlans[name]; ok {
			b["tag"] = tag
		}
		out = append(out, b)
	}
	slices.SortStableFunc(out, func(a, b row) int { return loose.Compare(text(a["iface"]), text(b["iface"])) })
	return out
}

// hostVLANs lists the VLAN interfaces of a node, the first one of each VLAN.
func hostVLANs(node string, ifaces []row) []row {
	out, seen := []row{}, map[int]bool{}
	for _, r := range ifaces {
		name, ok := r["iface"].(string)
		if !ok || r["type"] != "vlan" {
			continue
		}
		tag, ok := vlanOf(name, first(r["vlan-id"], r["vlan_id"]))
		if !ok || seen[tag] {
			continue
		}
		seen[tag] = true
		v := row{"node": node, "iface": name, "tag": tag, "active": loose.Truthy(r["active"]), "autostart": loose.Truthy(r["autostart"])}
		if cidr, ok := r["cidr"].(string); ok {
			v["cidr"] = cidr
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b row) int { return a["tag"].(int) - b["tag"].(int) })
	return out
}

// joinVNets joins the virtual networks of the cluster with their zones.
func joinVNets(vnets, zones []row) []row {
	byName := map[string]row{}
	for _, z := range zones {
		byName[text(z["zone"])] = z
	}
	out := []row{}
	for _, v := range vnets {
		name, ok := v["vnet"].(string)
		if !ok {
			continue
		}
		zone := byName[text(v["zone"])]
		kind := text(zone["type"])
		n := row{"vnet": name, "zone": text(v["zone"]), "zoneType": kind}
		if alias := text(v["alias"]); alias != "" {
			n["alias"] = alias
		}
		if tag, ok := loose.Whole(v["tag"]); ok && tag > 0 {
			n["tag"] = tag
		}
		if kind == "vxlan" || kind == "evpn" {
			if peers := peerList(zone["peers"]); len(peers) > 0 {
				n["peers"] = peers
			}
		}
		out = append(out, n)
	}
	slices.SortStableFunc(out, func(a, b row) int {
		return loose.Compare(text(or(a["alias"], a["vnet"])), text(or(b["alias"], b["vnet"])))
	})
	return out
}

func peerList(v any) (out []string) {
	var parts []string
	switch v := v.(type) {
	case string:
		parts = strings.Split(v, ",")
	case list:
		for _, p := range v {
			parts = append(parts, loose.Text(p))
		}
	}
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// guestNIC reads a network card of a guest: "virtio=AA:..,bridge=vmbr0,tag=5".
func guestNIC(id, line string, bridges map[string]int) row {
	nic := row{"id": id, "model": "unknown", "bridge": "unknown"}
	for i, part := range strings.Split(line, ",") {
		fields := strings.SplitN(part, "=", 3)
		key, value := fields[0], ""
		if len(fields) > 1 {
			value = fields[1]
		}
		switch {
		case value == "" && i == 0:
			nic["model"] = key
		case key == "bridge":
			nic["bridge"] = value
		case key == "tag":
			nic["tag"] = startNumber(leadingInt, value)
		case key == "firewall":
			nic["firewall"] = value == "1"
		case key == "rate":
			nic["rate"] = startNumber(leadingFloat, value)
		case key == "macaddr":
			nic["macaddr"] = value
		case nic["macaddr"] == nil && macForm.MatchString(value):
			nic["model"], nic["macaddr"] = key, value
		}
	}
	// The VLAN the guest is really in: its own, or that of its bridge.
	if tag, ok := nic["tag"]; ok {
		nic["effectiveTag"] = tag
	} else if tag, ok := bridges[text(nic["bridge"])]; ok {
		nic["effectiveTag"] = tag
	}
	return nic
}

func networks(c *api.Call) error {
	k, err := open(c, viewVM)
	if err != nil {
		return err
	}
	out := row{"data": []row{}, "bridges": []row{}, "vlans": []row{}, "sdnVnets": []row{}, "vnetAliases": row{}}
	guests, ok, err := k.rows("/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	if !ok {
		return c.JSON(http.StatusOK, out)
	}
	infra, err := c.Tenants.CallerInfra(k.ctx, c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return err
	}
	scope, masked := infra.Mask()
	var nodes []string
	if masked {
		pools := scope.On(k.id).Pools
		guests = slices.DeleteFunc(guests, func(g row) bool { return !pools.Has(text(g["pool"])) })
		nodes = nodeNames(guests)
	} else {
		// Any part of this may be missing, which leaves the plain names.
		vnets, _, _ := k.rows("/cluster/sdn/vnets")
		zones, _, _ := k.rows("/cluster/sdn/zones")
		aliases := row{}
		for _, v := range vnets {
			if name, alias := text(v["vnet"]), text(v["alias"]); name != "" && alias != "" && alias != name {
				aliases[name] = alias
			}
		}
		out["sdnVnets"], out["vnetAliases"] = joinVNets(vnets, zones), aliases
		rows, _, _ := k.rows("/cluster/resources?type=node")
		nodes = nodeNames(rows)
	}

	ifaces := make([][]row, len(nodes))
	read := make([]bool, len(nodes))
	each(len(nodes), func(i int) {
		var err error
		ifaces[i], _, err = k.rows("/nodes/" + proxmox.Escape(nodes[i]) + "/network")
		read[i] = err == nil
	})
	onNode := map[string]map[string]int{}
	bridges, vlans := []row{}, []row{}
	for i, node := range nodes {
		onNode[node] = bridgeVLANs(ifaces[i])
		if masked || !read[i] {
			continue
		}
		for _, b := range hostBridges(node, ifaces[i], onNode[node]) {
			// Once applied, a virtual network is also a bridge of the node.
			if !slices.ContainsFunc(out["sdnVnets"].([]row), func(v row) bool { return v["vnet"] == b["iface"] }) {
				bridges = append(bridges, b)
			}
		}
		vlans = append(vlans, hostVLANs(node, ifaces[i])...)
	}
	out["bridges"], out["vlans"] = bridges, vlans

	found := make([]row, len(guests))
	each(len(guests), func(i int) {
		g := guests[i]
		kind, vmid, node := "qemu", loose.Text(g["vmid"]), text(g["node"])
		if g["type"] == "lxc" {
			kind = "lxc"
		}
		v, err := k.get("/nodes/" + proxmox.Escape(node) + "/" + kind + "/" + proxmox.Escape(vmid) + "/config")
		if err != nil {
			return
		}
		config, _ := v.(row)
		found[i] = row{"vmid": vmid, "name": or(g["name"], vmid), "node": node, "type": kind, "status": or(g["status"], "unknown"), "nets": guestNICs(config, onNode[node])}
	})
	out["data"] = slices.DeleteFunc(found, func(r row) bool { return r == nil })
	return c.JSON(http.StatusOK, out)
}

func guestNICs(config row, bridges map[string]int) []row {
	keys := []string{}
	for key, value := range config {
		if _, ok := value.(string); ok && netKey.MatchString(key) {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) })
	nics := []row{}
	for _, key := range keys {
		nics = append(nics, guestNIC(key, text(config[key]), bridges))
	}
	return nics
}

// nodeNames returns the nodes these rows name, once each.
func nodeNames(rows []row) (out []string) {
	for _, r := range rows {
		if node := text(r["node"]); node != "" && !slices.Contains(out, node) {
			out = append(out, node)
		}
	}
	return out
}
