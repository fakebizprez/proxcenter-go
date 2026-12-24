package cluster

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
)

// member is what the cluster's configuration says of a node.
type member struct {
	votes       any
	links       []string
	fingerprint string
}

// links are the addresses a node uses inside the cluster, in order.
func links(r row) []string {
	out := []string{}
	for i := range 8 {
		if a, _ := r["ring"+strconv.Itoa(i)+"_addr"].(string); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func members(rows []row) map[string]member {
	out := map[string]member{}
	for _, r := range rows {
		name := loose.Text(or(r["name"], r["node"]))
		if name == "" {
			continue
		}
		m := member{links: links(r)}
		m.fingerprint, _ = r["pve_fp"].(string)
		if votes, isNumber := loose.Numeric(r["quorum_votes"]); isNumber {
			m.votes = votes
		} else if v, there := r["quorum_votes"]; there && v == nil {
			m.votes = 0
		}
		out[name] = m
	}
	return out
}

func config(c *api.Call) error {
	conn, err := open(c, "connection.view")
	if err != nil {
		return err
	}
	ctx := c.Context()
	// Every failure from here on only leaves something out: a node that is in
	// no cluster has little of this.
	rows, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/status")
	var (
		clusterStatus, cluster row
		name                   any = ""
		nodes                      = []row{}
	)
	if err == nil {
		if i := slices.IndexFunc(rows, func(r row) bool { return r["type"] == "cluster" }); i >= 0 {
			cluster = rows[i]
			name = or(cluster["name"], "")
		}
		clusterStatus = row{"quorate": cluster["quorate"] == 1.0}
		for _, key := range []string{"version", "nodes"} {
			if v, ok := cluster[key]; ok {
				clusterStatus[key] = v
			}
		}
		for _, r := range rows {
			if r["type"] != "node" {
				continue
			}
			n := row{"corosyncIp": or(r["ip"], nil), "online": r["online"] == 1.0, "local": r["local"] == 1.0}
			for to, from := range map[string]string{"name": "name", "id": "nodeid"} {
				if v, ok := r[from]; ok {
					n[to] = v
				}
			}
			nodes = append(nodes, n)
		}
	}

	var (
		work        sync.WaitGroup
		configured  map[string]member
		maintenance = map[string]bool{}
		networks    = []row{}
		addresses   = make([]string, len(nodes))
	)
	if cluster != nil {
		work.Go(func() {
			rows, _ := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/config/nodes")
			configured = members(rows)
		})
	}
	if len(nodes) > 0 {
		work.Go(func() {
			rows, _ := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/resources?type=node")
			for _, r := range rows {
				if r["hastate"] == "maintenance" {
					maintenance[loose.Text(r["node"])] = true
				}
			}
		})
	}
	for i, n := range nodes {
		work.Go(func() {
			found, _ := proxmox.Get[[]proxmox.Interface](ctx, c.Proxmox, conn, "/nodes/"+proxmox.Escape(pveform.Field(n, "name"))+"/network")
			addresses[i], _ = proxmox.ManagementIP(found)
		})
	}
	work.Go(func() { networks = usable(c, conn) })
	work.Wait()

	for i, n := range nodes {
		in := configured[loose.Text(n["name"])]
		if len(in.links) == 0 {
			in.links = []string{}
			if ip := loose.Text(n["corosyncIp"]); cluster != nil && ip != "" {
				in.links = []string{ip}
			}
		}
		n["managementIp"] = or(addresses[i], nil)
		n["ip"] = or(addresses[i], n["corosyncIp"], nil)
		n["corosyncLinks"], n["votes"], n["maintenance"] = in.links, in.votes, maintenance[loose.Text(n["name"])]
	}

	// Whoever has the details to join can bring a machine into the cluster.
	var info any
	if cluster != nil && c.Can("connection.manage", authz.Connection(c.Param("id"))) == nil {
		if raw, err := c.Proxmox.PVE(ctx, conn, proxmox.Request{Path: "/cluster/config/join"}); err == nil {
			if info, err = joinInfo(raw, nodes, configured); err != nil {
				return err
			}
		}
	}
	return c.JSON(http.StatusOK, data{row{"isCluster": cluster != nil, "clusterName": name, "clusterStatus": clusterStatus, "nodes": nodes, "joinInfo": info, "networks": networks}})
}

// usable lists the networks of the first node that a new cluster could use.
func usable(c *api.Call, conn proxmox.Connection) []row {
	out := []row{}
	nodes, _ := proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/nodes")
	if len(nodes) == 0 || loose.Text(nodes[0]["node"]) == "" {
		return out
	}
	found, _ := proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(loose.Text(nodes[0]["node"]))+"/network")
	for _, n := range found {
		if !loose.Truthy(n["active"]) || !loose.Truthy(n["address"]) || !slices.Contains([]string{"bridge", "eth", "bond", "vlan"}, loose.Text(n["type"])) {
			continue
		}
		address := pveform.Text(n["address"])
		r := row{"address": n["address"], "cidr": or(n["cidr"], address+"/"+pveform.Text(or(n["netmask"], "24"))), "type": n["type"], "active": n["active"], "comments": or(n["comments"], "")}
		if name, ok := n["iface"]; ok {
			r["iface"] = name
		}
		out = append(out, r)
	}
	return out
}

// joinInfo describes the node a new member contacts, also in the encoded form
// the web interface of Proxmox takes.
func joinInfo(raw json.RawMessage, nodes []row, configured map[string]member) (any, error) {
	var join struct {
		Nodes       any             `json:"nodelist"`
		Preferred   any             `json:"preferred_node"`
		Fingerprint any             `json:"fingerprint"`
		Totem       json.RawMessage `json:"totem"`
	}
	_ = json.Unmarshal(raw, &join)
	var local, target row
	if i := slices.IndexFunc(nodes, func(n row) bool { return n["local"] == true }); i >= 0 {
		local = nodes[i]
	}
	entries, _ := join.Nodes.([]any)
	find := func(name any) row {
		for _, e := range entries {
			if o, _ := e.(row); loose.Text(o["name"]) != "" && loose.Text(o["name"]) == loose.Text(name) {
				return o
			}
		}
		return nil
	}
	if target = find(join.Preferred); target == nil {
		target = find(local["name"])
	}
	if target == nil && len(entries) > 0 {
		target, _ = entries[0].(row)
	}
	ip := or(target["pve_addr"], local["managementIp"], local["ip"], "")
	fingerprint, isText := join.Fingerprint.(string)
	if !isText || fingerprint == "" {
		if fingerprint = loose.Text(target["pve_fp"]); fingerprint == "" {
			fingerprint = configured[loose.Text(target["name"])].fingerprint
		}
	}
	own := links(target)
	numbered := map[string]string{}
	for i, a := range own {
		numbered[strconv.Itoa(i)] = a
	}
	rings := make([]any, 0, len(own))
	for _, a := range own {
		rings = append(rings, a)
	}
	if len(own) == 0 {
		if a := or(local["corosyncIp"], ip); loose.Truthy(a) {
			rings = append(rings, a)
		}
	}
	if nothing(join.Totem) {
		join.Totem = json.RawMessage("{}")
	}
	var text bytes.Buffer
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	err := enc.Encode(struct {
		IP          any               `json:"ipAddress"`
		Fingerprint string            `json:"fingerprint"`
		Links       map[string]string `json:"peerLinks"`
		Rings       []any             `json:"ring_addr"`
		Totem       json.RawMessage   `json:"totem"`
	}{ip, fingerprint, numbered, rings, join.Totem})
	if err != nil {
		return nil, fmt.Errorf("encode the details to join a cluster: %w", err)
	}
	return row{"ipAddress": ip, "fingerprint": fingerprint, "corosyncLinks": own, "encoded": base64.StdEncoding.EncodeToString(bytes.TrimSpace(text.Bytes())), "raw": raw}, nil
}

// form makes a cluster of the node, or joins it to one.
func form(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	if err := c.Can("connection.manage", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	var f proxmox.Form
	path := "/cluster/config"
	switch body["action"] {
	case "create":
		if !loose.Truthy(body["clusterName"]) {
			return bad("Cluster name is required")
		}
		f.Add("clustername", pveform.Text(body["clusterName"]))
	case "join":
		path += "/join"
		if !loose.Truthy(body["joinInfo"]) {
			return bad("Join information is required")
		}
		if !loose.Truthy(body["password"]) {
			return bad("Password is required")
		}
		info, _ := body["joinInfo"].(row)
		f.Add("hostname", pveform.Text(or(info["hostname"], "")))
		f.Add("fingerprint", pveform.Text(or(info["fingerprint"], "")))
		f.Add("password", pveform.Text(body["password"]))
		if encoded, isText := body["joinInfo"].(string); isText {
			f.Add("information", encoded)
		} else if loose.Truthy(info["information"]) {
			f.Add("information", pveform.Text(info["information"]))
		}
	default:
		return bad("Invalid action. Use 'create' or 'join'")
	}
	wanted, _ := body["links"].([]any)
	for _, l := range wanted {
		link, _ := l.(row)
		pveform.Set(&f, "link"+pveform.Field(link, "linkNumber"), pveform.Field(link, "address"))
	}
	task, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "POST", Path: path, Body: f})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{row{"success": true, "upid": task}})
}
