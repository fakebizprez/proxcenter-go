package lab

import (
	"crypto/sha1" //nolint:gosec // as Proxmox does it
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// fire is the firewall of a cluster. It keeps lists as PVE::API2::Firewall does:
// a new rule and a new entry come on top, a digest covers a list, and what is not
// empty is not deleted.
type fire struct {
	options obj
	sets    map[string]*shelf
	groups  map[string]*shelf
	guests  map[int]*wall
	lines   map[string][]string // the log, by node
}

type shelf struct {
	comment string
	rows    []obj
}

type wall struct {
	options obj
	rules   []obj
}

// addressKey hides what the agent of a guest says in its configuration.
const addressKey = "-addresses"

// Speaks makes the agent of a guest tell its addresses, for the card with a MAC.
func (g *Guest) Speaks(mac string, ips ...string) {
	list := []any{}
	for _, ip := range ips {
		list = append(list, obj{"ip-address": ip, "prefix": 24})
	}
	cards, _ := g.Config[addressKey].([]any)
	g.Config[addressKey] = append(slices.Clone(cards), obj{"name": "eth" + strconv.Itoa(len(cards)), "hardware-address": strings.ToLower(mac), "ip-addresses": list})
}

// AddNode adds a node, and Power switches one off or on.
func (c *Cluster) AddNode(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodes = append(c.nodes, name)
}

func (c *Cluster) Power(node string, on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down == nil {
		c.down = map[string]bool{}
	}
	c.down[node] = !on
}

// Firewall switches the firewall of the cluster.
func (c *Cluster) Firewall(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fire.options = obj{"enable": 0}
	if on {
		c.fire.options["enable"] = 1
	}
}

// Wall sets the options and rules of a guest. The first rule comes first.
func (c *Cluster) Wall(vmid int, options map[string]any, rules ...map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.fire.wall(vmid)
	w.options, w.rules = maps.Clone(options), nil
	for _, r := range rules {
		w.rules = append(w.rules, maps.Clone(r))
	}
}

// Logs adds a line to the firewall log of a node.
func (c *Cluster) Logs(node string, lines ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fire.lines == nil {
		c.fire.lines = map[string][]string{}
	}
	c.fire.lines[node] = append(c.fire.lines[node], lines...)
}

// Edit changes a rule list or the entries of a set by hand. where is "guest/100",
// "group/name" or "set/name".
func (c *Cluster) Edit(where string, f func([]map[string]any) []map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kind, name, _ := strings.Cut(where, "/")
	switch kind {
	case "guest":
		vmid, _ := strconv.Atoi(name)
		w := c.fire.wall(vmid)
		w.rules = f(w.rules)
	case "group":
		c.fire.groups[name].rows = f(c.fire.groups[name].rows)
	case "set":
		c.fire.sets[name].rows = f(c.fire.sets[name].rows)
	}
}

// Rules writes the rules of a guest as short texts, in their order.
func (c *Cluster) Rules(vmid int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return brief(c.fire.wall(vmid).rules)
}

func brief(rows []obj) []string {
	out := []string{}
	for _, r := range rows {
		parts := []string{}
		if r["cidr"] == nil && !on(r["enable"]) {
			parts = append(parts, "off")
		}
		for _, key := range []string{"cidr", "type", "action", "source", "proto", "dport", "log", "comment"} {
			if v, _ := r[key].(string); v != "" {
				parts = append(parts, v)
			}
		}
		out = append(out, strings.Join(parts, " "))
	}
	return out
}

// Shelves writes the sets and groups of the cluster with what they hold.
func (c *Cluster) Shelves() map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string][]string{}
	for name, s := range c.fire.sets {
		rows := brief(s.rows)
		slices.Sort(rows)
		out["set/"+name] = rows
	}
	for name, s := range c.fire.groups {
		rows := brief(s.rows)
		slices.Sort(rows)
		out["group/"+name] = rows
	}
	return out
}

// WallOptions returns the options of the firewall of a guest.
func (c *Cluster) WallOptions(vmid int) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.fire.wall(vmid).options)
}

func (f *fire) wall(vmid int) *wall {
	if f.guests == nil {
		f.guests = map[int]*wall{}
	}
	if f.guests[vmid] == nil {
		f.guests[vmid] = &wall{options: obj{}}
	}
	return f.guests[vmid]
}

func (f *fire) copy(from, to int) {
	if w := f.guests[from]; w != nil {
		n := &wall{options: maps.Clone(w.options)}
		for _, r := range w.rules {
			n.rules = append(n.rules, maps.Clone(r))
		}
		f.guests[to] = n
	}
}

func digest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha1.Sum(raw) //nolint:gosec // as Proxmox does it
	return hex.EncodeToString(sum[:])
}

func stale(form url.Values, v any) bool { return form.Has("digest") && form.Get("digest") != digest(v) }

var modified = refuse(500, "detected modified configuration - file changed by other user? Try again.\n")

func listed(rows []obj, numbered bool) []any {
	out, sum := []any{}, digest(rows)
	for i, r := range rows {
		row := maps.Clone(r)
		if row["digest"] = sum; numbered {
			row["pos"] = i
		}
		out = append(out, row)
	}
	return out
}

func (c *Cluster) firewall(method string, path []string, form url.Values) any {
	f := &c.fire
	if f.sets == nil {
		f.sets, f.groups = map[string]*shelf{}, map[string]*shelf{}
	}
	if f.options == nil {
		f.options = obj{}
	}
	switch path[0] {
	case "options":
		if method != "GET" {
			return refuse(501, "nothing here may change the options of the cluster")
		}
		options := maps.Clone(f.options)
		options["digest"] = digest(f.options)
		return options
	case "ipset", "groups":
	case "aliases", "rules":
		return []any{}
	default:
		return refuse(501, "Method '%s /cluster/firewall/%s' not implemented", method, strings.Join(path, "/"))
	}
	all, key := f.sets, "name"
	if path[0] == "groups" {
		all, key = f.groups, "group"
	}
	if len(path) == 1 {
		names := []any{}
		for _, name := range slices.Sorted(maps.Keys(all)) {
			row := obj{key: name}
			if all[name].comment != "" {
				row["comment"] = all[name].comment
			}
			names = append(names, row)
		}
		sum := digest(names)
		if method == "GET" {
			for _, row := range names {
				row.(obj)["digest"] = sum
			}
			return names
		}
		name, rename := form.Get(key), form.Get("rename")
		if key == "group" && len(name) > 18 {
			return refuse(400, "Parameter verification failed. group: value may only be 18 characters long")
		}
		switch {
		case rename != "" && stale(form, names):
			return modified
		case rename != "" && all[rename] == nil:
			return refuse(400, "'%s' does not exist", rename)
		case rename != "" && rename != name:
			return refuse(501, "this stand-in renames nothing")
		case rename != "":
			all[name].comment = form.Get("comment")
		case all[name] != nil:
			return refuse(400, "'%s' already exists", name)
		default:
			all[name] = &shelf{comment: form.Get("comment")}
		}
		return nil
	}
	s := all[path[1]]
	if s == nil {
		return refuse(500, "no such %s '%s'", key, path[1])
	}
	if len(path) == 2 && method == "DELETE" {
		if len(s.rows) > 0 {
			return refuse(500, "'%s' is not empty", path[1])
		}
		delete(all, path[1])
		return nil
	}
	if key == "group" {
		return c.ruleList(&s.rows, method, path[2:], form)
	}
	switch {
	case method == "GET" && len(path) == 2:
		return listed(s.rows, false)
	case method == "POST":
		cidr := strings.TrimSuffix(form.Get("cidr"), "/32")
		if slices.ContainsFunc(s.rows, func(r obj) bool { return r["cidr"] == cidr }) {
			return refuse(400, "address '%s' already exists", cidr)
		}
		row := obj{"cidr": cidr}
		if form.Get("comment") != "" {
			row["comment"] = form.Get("comment")
		}
		s.rows = append([]obj{row}, s.rows...)
		return nil
	case method == "DELETE":
		if stale(form, s.rows) {
			return modified
		}
		s.rows = slices.DeleteFunc(s.rows, func(r obj) bool { return r["cidr"] == path[2] })
		return nil
	}
	return refuse(501, "not implemented")
}

func (c *Cluster) guestWall(method string, vmid int, path []string, form url.Values) any {
	if method != "GET" && c.guests[vmid] == nil {
		c.tb.Errorf("the firewall of a guest that does not exist was changed: %d", vmid)
	}
	w := c.fire.wall(vmid)
	switch path[0] {
	case "rules":
		return c.ruleList(&w.rules, method, path[1:], form)
	case "options":
		if method == "GET" {
			options := maps.Clone(w.options)
			options["digest"] = digest(w.options)
			return options
		}
		if stale(form, w.options) {
			return modified
		}
		for key := range form {
			if key == "enable" {
				n, _ := strconv.Atoi(form.Get(key))
				w.options[key] = n
			} else if key != "digest" {
				w.options[key] = form.Get(key)
			}
		}
		return nil
	}
	return refuse(501, "not implemented")
}

func (c *Cluster) ruleList(rows *[]obj, method string, path []string, form url.Values) any {
	set := func(r obj) any {
		for key := range form {
			switch v := form.Get(key); {
			case key == "digest" || key == "delete" || key == "moveto":
			case v == "":
				delete(r, key)
			case key == "enable":
				r[key], _ = strconv.Atoi(v)
			default:
				r[key] = v
			}
		}
		for key := range strings.SplitSeq(form.Get("delete"), ",") {
			delete(r, key)
		}
		if set, named := strings.CutPrefix(fmt.Sprint(r["source"]), "+"); named && c.fire.sets[strings.TrimPrefix(set, "dc/")] == nil {
			return refuse(400, "Parameter verification failed. source: no such ipset '%s'", set)
		}
		return nil
	}
	if len(path) == 0 {
		if method == "GET" {
			return listed(*rows, true)
		}
		r := obj{"enable": 0}
		if no := set(r); no != nil {
			return no
		}
		*rows = append([]obj{r}, *rows...)
		return nil
	}
	i, _ := strconv.Atoi(path[0])
	switch {
	case stale(form, *rows):
		return modified
	case i >= len(*rows):
		return refuse(500, "no rule at position %d", i)
	case method == "DELETE":
		*rows = slices.Delete(slices.Clone(*rows), i, i+1)
		return nil
	case form.Has("moveto"): // other values are ignored
		to, _ := strconv.Atoi(form.Get("moveto"))
		r, out := (*rows)[i], []obj{}
		for n, other := range *rows {
			if n == i {
				continue
			}
			if n == to {
				out = append(out, r)
			}
			out = append(out, other)
		}
		if to >= len(*rows) {
			out = append(out, r)
		}
		if to != i {
			*rows = out
		}
		return nil
	}
	changed := maps.Clone((*rows)[i])
	if no := set(changed); no != nil {
		return no
	}
	*rows = slices.Clone(*rows)
	(*rows)[i] = changed
	return nil
}

func (f *fire) log(node string, form url.Values) any {
	lines := slices.Clone(f.lines[node])
	for key, keep := range map[string]func(at, limit int64) bool{"since": func(at, limit int64) bool { return at >= limit }, "until": func(at, limit int64) bool { return at <= limit }} {
		if limit, err := strconv.ParseInt(form.Get(key), 10, 64); err == nil {
			lines = slices.DeleteFunc(lines, func(l string) bool {
				parts := strings.SplitN(l, " ", 6)
				at, _ := time.Parse("02/Jan/2006:15:04:05 -0700", parts[3]+" "+parts[4])
				return !keep(at.Unix(), limit)
			})
		}
	}
	start, _ := strconv.Atoi(form.Get("start"))
	limit, _ := strconv.Atoi(form.Get("limit"))
	out := []any{}
	for i := start; i < len(lines) && (limit == 0 || i < start+limit); i++ {
		out = append(out, obj{"n": i + 1, "t": lines[i]})
	}
	return total{out, len(lines)}
}

// total is an answer that also says how much there is.
type total struct {
	rows []any
	n    int
}

// Packet is the first packet of a connection to a guest.
type Packet struct {
	VMID        int
	From, Proto string
	Port        int
	Card        string // net0 when empty
}

// Verdict works out what the nodes do with a packet, from the source of
// pve-firewall: a card without a filter lets it in, rules are asked from top to
// bottom, an ACCEPT of a group counts, and the policy has the rest. logged says
// that a rule wrote it into the log.
func (c *Cluster) Verdict(p Packet) (action string, logged bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.Card == "" {
		p.Card = "net0"
	}
	g, w := c.guests[p.VMID], c.fire.wall(p.VMID)
	card, _ := g.Config[p.Card].(string)
	if !on(c.fire.options["enable"]) || !on(w.options["enable"]) || !strings.Contains(card, "firewall=1") {
		return "ACCEPT", false
	}
	for _, r := range w.rules {
		if !on(r["enable"]) {
			continue
		}
		if r["type"] == "group" {
			s := c.fire.groups[r["action"].(string)]
			if s == nil {
				continue
			}
			for _, inside := range s.rows {
				if on(inside["enable"]) && inside["type"] == "in" && c.fire.fits(inside, p) {
					return inside["action"].(string), inside["log"] != nil
				}
			}
			continue
		}
		if r["type"] == "in" && c.fire.fits(r, p) {
			return r["action"].(string), r["log"] != nil
		}
	}
	if policy, _ := w.options["policy_in"].(string); policy != "" {
		return policy, false
	}
	return "DROP", false
}

func (f *fire) fits(r obj, p Packet) bool {
	if card, _ := r["iface"].(string); card != "" && card != p.Card {
		return false
	}
	if proto, _ := r["proto"].(string); proto != "" && proto != p.Proto {
		return false
	}
	if ports, _ := r["dport"].(string); ports != "" && !slices.ContainsFunc(strings.Split(ports, ","), func(part string) bool {
		from, to, ranged := strings.Cut(part, ":")
		if !ranged {
			to = from
		}
		low, _ := strconv.Atoi(from)
		high, _ := strconv.Atoi(to)
		return p.Port >= low && p.Port <= high
	}) {
		return false
	}
	source, _ := r["source"].(string)
	if source == "" {
		return true
	}
	within := func(net string) bool {
		ip := netip.MustParseAddr(p.From)
		if at, err := netip.ParsePrefix(net); err == nil {
			return at.Contains(ip)
		}
		return net == ip.String()
	}
	name, isSet := strings.CutPrefix(source, "+dc/")
	if !isSet {
		return within(source)
	}
	s := f.sets[name]
	return s != nil && slices.ContainsFunc(s.rows, func(e obj) bool { return within(e["cidr"].(string)) })
}

// Shelve makes a set or a group by hand, or changes its comment.
func (c *Cluster) Shelve(kind, name, comment string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fire.sets == nil {
		c.fire.sets, c.fire.groups = map[string]*shelf{}, map[string]*shelf{}
	}
	all := map[string]map[string]*shelf{"set": c.fire.sets, "group": c.fire.groups}[kind]
	if all[name] == nil {
		all[name] = &shelf{}
	}
	all[name].comment = comment
}

// Copy clones a guest at once, with its firewall as Proxmox does.
func (c *Cluster) Copy(from, to int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.guests[to] = c.guests[from].copy()
	c.fire.copy(from, to)
}
