package providerconns

import (
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type row = map[string]any

// cluster loads the connection of the request, whoever owns it.
func cluster(c *api.Call) (proxmox.Connection, error) {
	conn, err := c.PVE(c.Param("id"))
	if errors.Is(err, proxmox.ErrNotFound) {
		return conn, api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return conn, err
}

func read(c *api.Call, conn proxmox.Connection, path string) ([]row, error) {
	return proxmox.Get[[]row](c.Context(), c.Proxmox, conn, path)
}

// column reads one column of texts.
func column(c *api.Call, sql string, args ...any) (map[string]bool, error) {
	rows, _ := c.DB.Query(c.Context(), sql, args...)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := map[string]bool{}
	for _, name := range found {
		out[name] = true
	}
	return out, err
}

// pick copies fields under their new names. What Proxmox left out stays out.
func pick(from row, names ...string) row {
	out := row{}
	for i := 0; i < len(names); i += 2 {
		if v, ok := from[names[i]]; ok {
			out[names[i+1]] = v
		}
	}
	return out
}

func orZero(v any) any {
	if !loose.Truthy(v) {
		return 0
	}
	return v
}

// resources lists what a vDC can get: the nodes, the shared storages for disks,
// and the pools that are taken. The storage with the backups of another vDC is
// left out.
func resources(c *api.Call) error {
	conn, err := cluster(c)
	if err != nil {
		return err
	}
	found, err := read(c, conn, "/nodes")
	if err != nil {
		return err
	}
	nodes := []row{}
	for _, n := range found {
		nodes = append(nodes, pick(n, "node", "name", "status", "status", "cpu", "cpu", "maxcpu", "maxcpu", "mem", "mem", "maxmem", "maxmem"))
	}
	configured, err := read(c, conn, "/storage")
	if err != nil {
		return err
	}
	usage := map[string]row{}
	used, err := read(c, conn, "/cluster/resources?type=storage")
	if err != nil {
		c.Log.Warn("cannot read the use of the storages", "connection", conn.ID, "error", err)
	}
	for _, r := range used {
		// Every node tells the same about a shared storage.
		if name := loose.Text(r["storage"]); usage[name] == nil {
			usage[name] = r
		}
	}
	hidden, err := column(c, `SELECT s.pve_storage_name FROM vdc_pbs_pve_storages s JOIN vdc_pbs_namespaces b ON b.id = s.vdc_pbs_namespace_id WHERE s.pve_connection_id = $1 AND b.vdc_id <> $2`, conn.ID, c.R.URL.Query().Get("vdcId"))
	if err != nil {
		return err
	}
	storages := []row{}
	for _, s := range configured {
		name := loose.Text(s["storage"])
		content := strings.Split(strings.ReplaceAll(loose.Text(s["content"]), " ", ""), ",")
		off, isNumber := loose.Integer(s["enabled"])
		if hidden[name] || !loose.Truthy(s["shared"]) || !slices.Contains(content, "images") && !slices.Contains(content, "rootdir") || isNumber && off == 0 {
			continue
		}
		at := pick(s, "storage", "id", "type", "type", "content", "content")
		at["shared"], at["nodes"] = true, nil
		if loose.Truthy(s["nodes"]) {
			at["nodes"] = s["nodes"]
		}
		at["disk"], at["maxdisk"] = orZero(usage[name]["disk"]), orZero(usage[name]["maxdisk"])
		storages = append(storages, at)
	}
	taken, err := read(c, conn, "/pools")
	if err != nil {
		c.Log.Warn("cannot read the pools", "connection", conn.ID, "error", err)
	}
	pools := []any{}
	for _, p := range taken {
		pools = append(pools, p["poolid"])
	}
	return c.JSON(http.StatusOK, data{row{"nodes": nodes, "storages": storages, "pools": pools}})
}

func byInterface(a, b row) int { return loose.Compare(loose.Text(a["iface"]), loose.Text(b["iface"])) }

// bridges lists the bridges of the nodes and the SDN networks that belong to no
// vDC. For a VLAN pool it lists only bridges, also those under an SDN zone.
func bridges(c *api.Call) error {
	conn, err := cluster(c)
	if err != nil {
		return err
	}
	forVLANs := c.R.URL.Query().Get("scope") == "vlan-pool"
	zonesOfVDCs, err := column(c, `SELECT sdn_zone_name FROM vdcs WHERE connection_id = $1 AND sdn_zone_name IS NOT NULL`, conn.ID)
	if err != nil {
		return err
	}
	networksOfVDCs, err := column(c, `SELECT n.pve_name FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE v.connection_id = $1`, conn.ID)
	if err != nil {
		return err
	}
	// What the cluster does not tell about SDN is left out, as in Node.
	left, networks := map[string]bool{}, []row{}
	zones, err := read(c, conn, "/cluster/sdn/zones")
	if err == nil {
		for _, z := range zones {
			if loose.Truthy(z["bridge"]) && !forVLANs {
				left[loose.Text(z["bridge"])] = true
			}
		}
		var vnets []row
		vnets, err = read(c, conn, "/cluster/sdn/vnets")
		for _, n := range vnets {
			name, zone := loose.Text(n["vnet"]), loose.Text(n["zone"])
			if name == "" {
				continue
			}
			left[name] = true
			if forVLANs || zonesOfVDCs[zone] || networksOfVDCs[name] {
				continue
			}
			at := row{"iface": name, "type": "sdn-vnet", "zone": zone}
			if tag, ok := loose.Integer(n["tag"]); ok {
				at["tag"] = tag
			}
			if alias, ok := n["alias"].(string); ok {
				at["alias"] = alias
			}
			networks = append(networks, at)
		}
	}
	if err != nil {
		c.Log.Warn("cannot read the SDN networks", "connection", conn.ID, "error", err)
	}
	nodes, err := read(c, conn, "/nodes")
	if err != nil {
		return err
	}
	out, at := []row{}, map[string]row{}
	for _, n := range nodes {
		node := loose.Text(n["node"])
		if node == "" {
			continue
		}
		found, err := read(c, conn, "/nodes/"+proxmox.Escape(node)+"/network")
		if err != nil {
			c.Log.Warn("cannot read the network of a node", "node", node, "error", err)
			continue
		}
		for _, i := range found {
			name := loose.Text(i["iface"])
			if i["type"] != "bridge" && i["type"] != "OVSBridge" || left[name] {
				continue
			}
			known := at[name]
			if known == nil {
				known = pick(i, "iface", "iface", "type", "type", "active", "active", "comments", "comments")
				known["nodes"] = []string{}
				at[name] = known
				out = append(out, known)
			}
			known["nodes"] = append(known["nodes"].([]string), node)
			if forVLANs {
				known["vlanAware"] = known["vlanAware"] == true || loose.Truthy(i["bridge_vlan_aware"])
			}
		}
	}
	slices.SortStableFunc(out, byInterface)
	slices.SortStableFunc(networks, byInterface)
	return c.JSON(http.StatusOK, data{append(out, networks...)})
}

type port struct {
	Name string   `json:"iface"`
	Type string   `json:"type"`
	MTU  *float64 `json:"mtu"`
	CIDR *string  `json:"cidr"`
}

type node struct {
	Name      string   `json:"name"`
	Online    bool     `json:"online"`
	ClusterIP *string  `json:"clusterIp"`
	Addresses []string `json:"addresses"`
	Ports     []port   `json:"ifaces"`
}

// carriers are the kinds of interface that can carry a VLAN for VXLAN.
var carriers = []string{"eth", "bond", "bridge", "OVSBridge", "OVSBond"}

func (n *node) add(found []row) {
	for _, i := range found {
		for _, key := range []string{"cidr", "cidr6", "address", "address6"} {
			address, _, _ := strings.Cut(strings.TrimSpace(loose.Text(i[key])), "/")
			if address != "" && !slices.Contains(n.Addresses, address) {
				n.Addresses = append(n.Addresses, address)
			}
		}
		p := port{Name: loose.Text(i["iface"]), Type: loose.Text(i["type"])}
		if p.Name == "" || !slices.Contains(carriers, p.Type) {
			continue
		}
		if mtu, ok := loose.Numeric(i["mtu"]); ok && loose.Truthy(i["mtu"]) && !math.IsInf(mtu, 0) {
			p.MTU = &mtu
		}
		if cidr := loose.Text(i["cidr"]); cidr != "" {
			p.CIDR = &cidr
		}
		n.Ports = append(n.Ports, p)
	}
	slices.SortStableFunc(n.Ports, func(a, b port) int { return loose.Compare(a.Name, b.Name) })
}

// addresses shows the addresses of each node and the interfaces that all nodes
// have. A node that does not answer has none.
func addresses(c *api.Call) error {
	conn, err := cluster(c)
	if err != nil {
		return err
	}
	found, err := read(c, conn, "/nodes")
	if err != nil {
		return upstream(err)
	}
	status, err := read(c, conn, "/cluster/status")
	if err != nil {
		c.Log.Warn("cannot read the addresses of the cluster", "connection", conn.ID, "error", err)
	}
	nodes := []*node{}
	for _, n := range found {
		at := &node{Name: loose.Text(n["node"]), Online: strings.EqualFold(loose.Text(n["status"]), "online"), Addresses: []string{}, Ports: []port{}}
		for _, s := range status {
			if ip := loose.Text(s["ip"]); s["type"] == "node" && loose.Text(s["name"]) == at.Name && ip != "" {
				at.ClusterIP = &ip
			}
		}
		if at.Name != "" {
			nodes = append(nodes, at)
		}
	}
	slices.SortStableFunc(nodes, func(a, b *node) int { return loose.Compare(a.Name, b.Name) })
	var wait sync.WaitGroup
	for _, n := range nodes {
		if !n.Online {
			continue
		}
		wait.Go(func() {
			found, err := read(c, conn, "/nodes/"+proxmox.Escape(n.Name)+"/network")
			if err != nil {
				c.Log.Warn("cannot read the network of a node", "node", n.Name, "error", err)
			}
			n.add(found)
		})
	}
	wait.Wait()

	devices, first := []string{}, true
	for _, n := range nodes {
		if len(n.Ports) == 0 {
			continue
		}
		if first {
			for _, p := range n.Ports {
				devices = append(devices, p.Name)
			}
			first = false
			continue
		}
		devices = slices.DeleteFunc(devices, func(name string) bool {
			return !slices.ContainsFunc(n.Ports, func(p port) bool { return p.Name == name })
		})
	}
	return c.JSON(http.StatusOK, data{row{"nodes": nodes, "devices": devices}})
}

// upstream words an error of a server as 502.
func upstream(err error) error {
	var status *proxmox.StatusError
	var connect *proxmox.ConnError
	if errors.As(err, &status) {
		return api.Refuse(http.StatusBadGateway, status.Error())
	}
	if errors.As(err, &connect) {
		return api.Refuse(http.StatusBadGateway, connect.Error())
	}
	return err
}
