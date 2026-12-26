package lab

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// sdn is the software defined network of a cluster. Like Proxmox it keeps two
// configurations: the one that runs, and the one that everybody changes until
// somebody applies it. Both have the parts of commit_config in pve-network, by
// part and id.
type sdn struct {
	running, staged map[string]map[string]obj
	lacks           map[string]bool
	cards           map[string]*cards
	walls           map[string]bool // networks with their firewall on
	macs            int
}

// cards are the interfaces of a node: what was made here, and what somebody else
// wrote into interfaces.new.
type cards struct {
	running, staged map[string]obj
	other           string
}

// parts name the configurations. The nodes are those of the fabrics.
var parts = []string{"zones", "vnets", "subnets", "controllers", "fabrics", "nodes", "prefix-lists", "route-maps"}

func (c *Cluster) sdn() *sdn {
	if c.net == nil {
		c.net = &sdn{running: map[string]map[string]obj{}, staged: map[string]map[string]obj{}, lacks: map[string]bool{}, cards: map[string]*cards{}, walls: map[string]bool{}}
		for _, part := range parts {
			c.net.running[part], c.net.staged[part] = map[string]obj{}, map[string]obj{}
		}
	}
	return c.net
}

func (s *sdn) node(name string) *cards {
	if s.cards[name] == nil {
		s.cards[name] = &cards{running: map[string]obj{}, staged: map[string]obj{}}
	}
	return s.cards[name]
}

// Stage puts a change aside as somebody else, without applying it. A field that
// is nil is taken away, and nil fields delete the object. part is one of "zones",
// "vnets", "subnets", "controllers", "fabrics", "nodes" of fabrics,
// "prefix-lists" and "route-maps".
func (c *Cluster) Stage(part, id string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sdn().stage(part, id, fields)
}

func (s *sdn) stage(part, id string, fields obj) {
	if fields == nil {
		delete(s.staged[part], id)
		return
	}
	next := maps.Clone(s.staged[part][id])
	if next == nil {
		next = obj{}
	}
	for key, v := range fields {
		if next[key] = v; v == nil {
			delete(next, key)
		}
	}
	s.staged[part][id] = next
}

// Settle applies everything that waits, as somebody else.
func (c *Cluster) Settle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sdn().commit()
	for _, n := range c.nodes {
		c.sdn().node(n).load()
	}
}

func (s *sdn) commit() {
	for _, part := range parts {
		s.running[part] = maps.Clone(s.staged[part])
	}
}

func (n *cards) load() { n.running, n.other = maps.Clone(n.staged), "" }

// changes is what Proxmox says beside the interfaces while interfaces.new is
// there.
func (n *cards) changes() string {
	text := n.other
	for _, name := range slices.Sorted(maps.Keys(n.staged)) {
		if !same(n.staged[name], n.running[name]) {
			text += "+iface " + name + "\n"
		}
	}
	if text == "" {
		return ""
	}
	return "--- /etc/network/interfaces\n+++ /etc/network/interfaces.new\n" + strings.TrimSuffix(text, "\n") + "\n"
}

// Cards puts a change of the interfaces of a node aside as somebody else.
func (c *Cluster) Cards(node, diff string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sdn().node(node).other = diff
}

// Lacks makes parts unknown, as in an older version of Proxmox.
func (c *Cluster) Lacks(parts ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, part := range parts {
		c.sdn().lacks[part] = true
	}
}

// Net returns what runs and what is staged of a part, by id.
func (c *Cluster) Net(part string) (running, staged map[string]map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.sdn().running[part]), maps.Clone(c.sdn().staged[part])
}

// Walled reports whether a network has its firewall on. Proxmox keeps that apart
// from the two configurations.
func (c *Cluster) Walled(vnet string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sdn().walls[vnet]
}

func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// view returns a part as pending_config does, or one of its two configurations.
func (s *sdn) view(part string, form url.Values) map[string]obj {
	running, staged := s.running[part], s.staged[part]
	out := map[string]obj{}
	switch {
	case on(form.Get("running")):
		staged = running
		fallthrough
	case !on(form.Get("pending")):
		for id, row := range staged {
			out[id] = maps.Clone(row)
		}
		return out
	}
	for id, was := range running {
		next, row, changes := staged[id], maps.Clone(was), obj{}
		for key, v := range was {
			if next == nil {
				row["state"] = "deleted"
			} else if next[key] == nil {
				row["state"], changes[key] = "changed", "deleted"
			} else if !same(next[key], v) {
				row["state"] = "changed"
			}
		}
		if row["state"] != nil {
			row["pending"] = changes
		}
		out[id] = row
	}
	for id, next := range staged {
		was, row := running[id], out[id]
		if was == nil {
			row = obj{"state": "new", "pending": obj{}}
			out[id] = row
		}
		for key, v := range next {
			if key == "type" || key == "vnet" {
				row[key] = v
				continue
			}
			if same(was[key], v) && was[key] != nil {
				continue
			}
			if row["state"] == nil {
				row["state"] = "changed"
			}
			if row["pending"] == nil {
				row["pending"] = obj{}
			}
			row["pending"].(obj)[key] = v
		}
	}
	return out
}

func ordered(rows map[string]obj) []any {
	out := []any{}
	for _, id := range slices.Sorted(maps.Keys(rows)) {
		out = append(out, rows[id])
	}
	return out
}

// subnet adds what Proxmox reads from the id of a subnet, such as
// lab-10.0.0.0-24.
func subnet(id string, row obj) obj {
	if p := strings.Split(id, "-"); len(p) == 3 {
		row["cidr"] = p[1] + "/" + p[2]
	}
	row["id"], row["subnet"] = id, id
	return row
}

func fields(form url.Values) obj {
	out := obj{}
	for key := range form {
		if key != "delete" && key != "digest" {
			out[key] = form.Get(key)
		}
	}
	for key := range strings.SplitSeq(form.Get("delete"), ",") {
		if key != "" {
			out[key] = nil
		}
	}
	return out
}

func missing(kind, id string) refusal {
	return refuse(400, "Parameter verification failed. %s: could not find %s '%s'", kind, kind, id)
}

// network answers below /cluster/sdn.
func (c *Cluster) network(method string, path []string, form url.Values, trouble Trouble) any {
	s := c.sdn()
	none := refuse(501, "Method '%s /cluster/sdn/%s' not implemented", method, strings.Join(path, "/"))
	if len(path) == 0 {
		if method != "PUT" {
			return none
		}
		s.commit()
		return c.task(c.nodes[0], "reloadnetworkall", 0, trouble, func() {
			for _, n := range c.nodes {
				if !c.down[n] {
					s.node(n).load()
				}
			}
		}, nil)
	}
	if s.lacks[path[0]] {
		return none
	}
	kind, known := map[string]string{"zones": "zone", "vnets": "vnet", "controllers": "controller"}[path[0]]
	switch call := method + " " + strings.Join(path, "/"); {
	case call == "GET fabrics/all":
		return obj{"fabrics": ordered(s.view("fabrics", form)), "nodes": ordered(s.view("nodes", form))}
	case call == "GET prefix-lists":
		rows := s.view("prefix-lists", form)
		for id, row := range rows {
			if !on(form.Get("verbose")) {
				if rows[id] = (obj{"id": id}); row["state"] != nil {
					rows[id]["state"] = row["state"]
				}
			}
		}
		return ordered(rows)
	case call == "GET route-maps/entries":
		return ordered(s.view("route-maps", form))
	case known && len(path) == 1:
		return s.collection(method, path[0], kind, form)
	case known && len(path) == 2:
		return s.object(method, path[0], kind, path[1], form)
	case path[0] == "vnets" && path[2] == "subnets":
		return s.subnets(method, path[1], path[3:], form)
	case method == "PUT" && path[0] == "vnets" && strings.Join(path[2:], "/") == "firewall/options":
		if s.running["vnets"][path[1]] == nil {
			return missing("vnet", path[1]) // also one that waits to be made
		}
		if v := form.Get("enable"); v != "" {
			s.walls[path[1]] = on(v)
		}
		return nil // it counts at once, and no apply takes it
	}
	return none
}

func (s *sdn) collection(method, part, kind string, form url.Values) any {
	if method == "GET" {
		rows := s.view(part, form)
		for id, row := range rows {
			row[kind] = id
		}
		return ordered(rows)
	}
	id, row := form.Get(kind), fields(form)
	if s.staged[part][id] != nil {
		return refuse(500, "create sdn %s object failed: sdn %s object ID '%s' already defined", kind, kind, id)
	}
	if zone := form.Get("zone"); part == "vnets" && s.staged["zones"][zone] == nil {
		return refuse(500, "create sdn vnet object failed: sdn zone '%s' does not exist", zone)
	}
	delete(row, kind)
	if row["type"] == "evpn" && part == "zones" && row["mac"] == nil {
		s.macs++
		row["mac"] = fmt.Sprintf("BC:24:11:00:00:%02X", s.macs) // Proxmox takes a random one
	}
	s.stage(part, id, row)
	return nil
}

func (s *sdn) object(method, part, kind, id string, form url.Values) any {
	if method == "GET" {
		row := s.view(part, form)[id]
		if row == nil {
			return missing(kind, id)
		}
		row[kind] = id
		return row
	}
	if s.staged[part][id] == nil {
		return missing(kind, id)
	}
	if method == "PUT" {
		s.stage(part, id, fields(form))
		return nil
	}
	for name, v := range s.staged["vnets"] {
		if part == "zones" && v["zone"] == id {
			return refuse(500, "delete sdn zone object failed: zone %s is used by vnet %s", id, name)
		}
	}
	for _, v := range s.staged["subnets"] {
		if part == "vnets" && v["vnet"] == id {
			return refuse(400, "Parameter verification failed. vnet: Can't delete vnet if subnets exists")
		}
	}
	for name, z := range s.staged["zones"] {
		if part == "controllers" && z["controller"] == id {
			return refuse(500, "delete sdn controller object failed: controller %s is used by %s", id, name)
		}
	}
	s.stage(part, id, nil)
	return nil
}

func (s *sdn) subnets(method, vnet string, path []string, form url.Values) any {
	if s.view("vnets", form)[vnet] == nil && s.staged["vnets"][vnet] == nil {
		return missing("vnet", vnet)
	}
	if len(path) == 0 && method == "GET" {
		rows := s.view("subnets", form)
		for id, row := range rows {
			if subnet(id, row); row["vnet"] != vnet {
				delete(rows, id)
			}
		}
		return ordered(rows)
	}
	if len(path) == 0 {
		zone, _ := s.staged["vnets"][vnet]["zone"].(string)
		id, row := zone+"-"+strings.ReplaceAll(form.Get("subnet"), "/", "-"), fields(form)
		if s.staged["subnets"][id] != nil {
			return refuse(500, "create sdn subnet object failed: sdn subnet object ID '%s' already defined", id)
		}
		delete(row, "subnet")
		row["vnet"] = vnet
		s.stage("subnets", id, row)
		return nil
	}
	row := s.view("subnets", form)[path[0]]
	switch {
	case row == nil || row["vnet"] != vnet:
		return missing("subnet", path[0])
	case method == "GET":
		return subnet(path[0], row)
	case method == "PUT":
		s.stage("subnets", path[0], fields(form))
	default:
		s.stage("subnets", path[0], nil)
	}
	return nil
}

// interfaces answers /nodes/{node}/network, where data comes with the changes
// beside it.
func (c *Cluster) interfaces(method, node string, path []string, form url.Values, trouble Trouble) any {
	n := c.sdn().node(node)
	switch {
	case method == "GET" && len(path) == 0:
		rows := append(slices.Clone(c.bridges), ordered(n.staged)...)
		if form.Get("type") == "any_bridge" {
			rows = append(slices.DeleteFunc(rows, func(row any) bool { return row.(obj)["type"] != "bridge" }), c.sdn().vnetsOn(node)...)
		}
		return changed{rows, n.changes()}
	case method == "POST" && len(path) == 0:
		name := form.Get("iface")
		if n.staged[name] != nil {
			return refuse(400, "Parameter verification failed. iface: interface already exists")
		}
		n.staged[name] = fields(form)
	case method == "PUT" && len(path) == 0:
		return c.task(node, "srvreload", 0, trouble, n.load, nil)
	case method == "DELETE" && len(path) == 0:
		n.staged, n.other = maps.Clone(n.running), ""
	case method == "PUT" && n.staged[path[0]] != nil:
		row := fields(form)
		row["iface"] = path[0]
		n.staged[path[0]] = row
	default:
		return refuse(400, "Parameter verification failed. iface: interface does not exist")
	}
	return nil
}

// vnetsOn are the VNets that a node has: those of the zones that it is in.
func (s *sdn) vnetsOn(node string) (out []any) {
	for _, name := range slices.Sorted(maps.Keys(s.running["vnets"])) {
		zone, _ := s.running["vnets"][name]["zone"].(string)
		if z := s.running["zones"][zone]; z != nil && at(z, node) {
			out = append(out, obj{"iface": name, "type": "vnet", "active": 1})
		}
	}
	return out
}

// changed is an answer with the changes that wait beside it.
type changed struct {
	rows []any
	text string
}
