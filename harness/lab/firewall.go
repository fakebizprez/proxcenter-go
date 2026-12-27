package lab

import (
	"crypto/sha1" //nolint:gosec // as Proxmox does it
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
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
	guests  map[int]*wall       // see wall.go
	lines   map[string][]string // the log, by node
}

type shelf struct {
	comment string
	rows    []obj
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

func brief(rows []obj) []string {
	out := []string{}
	for _, r := range rows {
		parts := []string{}
		if r["cidr"] == nil && !on(r["enable"]) {
			parts = append(parts, "off")
		}
		for _, key := range []string{"cidr", "type", "action", "source", "dest", "proto", "dport", "log", "comment"} {
			v, _ := r[key].(string)
			if key == "cidr" && on(r["nomatch"]) {
				v = "!" + v
			}
			if v != "" {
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

// read is what a comment is after Proxmox wrote it into a .fw file and read it again.
// generic_fw_config_parser takes the blanks from both ends of a line of bytes, and for
// Perl the byte A0 is one, which some letters end with, such as “à”. What is left of
// such a letter becomes U+FFFD.
func read(comment string) string {
	b := []byte(strings.TrimLeft(comment, " \t"))
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == 0xA0) {
		b = b[:len(b)-1]
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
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
	switch {
	case path[0] == "ipset" && len(path) == 1:
		return index(f.sets, "name", method, form)
	case path[0] == "ipset":
		return entries(f.sets, method, path[1:], form)
	case len(path) == 1:
		return index(f.groups, "group", method, form)
	}
	s := f.groups[path[1]]
	switch {
	case s == nil:
		return refuse(500, "no such security group '%s'", path[1])
	case len(path) == 2 && method == "DELETE" && len(s.rows) > 0:
		return refuse(500, "Security group '%s' is not empty", path[1])
	case len(path) == 2 && method == "DELETE":
		delete(f.groups, path[1])
		return nil
	}
	return c.ruleList(&s.rows, nil, method, path[2:], form)
}

// index lists sets or groups, makes one or gives one another name. The digest is
// of the whole list, with the comments. key is the name of their name.
func index(all map[string]*shelf, key, method string, form url.Values) any {
	const wrong = "Parameter verification failed. "
	names, what := []any{}, map[string]string{"name": "IPSet", "group": "Security group"}[key]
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
	switch {
	case key == "group" && len(name) > 18:
		return refuse(400, wrong+"group: value may only be 18 characters long")
	case rename != "" && stale(form, names):
		return modified
	case rename != "" && all[rename] == nil:
		return refuse(400, wrong+"%s: %s '%s' does not exist", key, what, rename)
	case rename != "" && rename != name && all[name] != nil:
		return refuse(400, wrong+"%s: %s '%s' does already exist", key, what, name)
	case rename != "":
		s := all[rename]
		delete(all, rename)
		if all[name] = s; form.Has("comment") {
			s.comment = read(form.Get("comment"))
		}
	case all[name] != nil:
		return refuse(400, wrong+"%s: %s '%s' already exists", key, what, name)
	default:
		all[name] = &shelf{comment: read(form.Get("comment"))}
	}
	return nil
}

// entries lists, changes or deletes one set. An entry has a slash in its path.
func entries(all map[string]*shelf, method string, path []string, form url.Values) any {
	const wrong = "Parameter verification failed. "
	s, one := all[path[0]], strings.Join(path[1:], "/")
	if s == nil {
		return refuse(500, "no such IPSet '%s'", path[0])
	}
	at := slices.IndexFunc(s.rows, func(r obj) bool { return r["cidr"] == one })
	row := obj{}
	if on(form.Get("nomatch")) {
		row["nomatch"] = 1
	}
	if form.Get("comment") != "" {
		row["comment"] = read(form.Get("comment"))
	}
	switch {
	case method == "GET" && one == "":
		return listed(s.rows, false)
	case method == "DELETE" && one == "" && len(s.rows) > 0 && !on(form.Get("force")):
		return refuse(500, "IPSet '%s' is not empty", path[0])
	case method == "DELETE" && one == "":
		delete(all, path[0])
	case method == "POST" && one == "":
		cidr, err := entry(form.Get("cidr"))
		switch {
		case err != nil:
			return refuse(400, wrong+"cidr: value does not look like a valid IP address or CIDR network")
		case slices.ContainsFunc(s.rows, func(r obj) bool { return r["cidr"] == cidr }):
			return refuse(400, wrong+"cidr: address '%s' already exists", cidr)
		case strings.HasSuffix(cidr, "/0"):
			return refuse(400, wrong+"cidr: a zero prefix is not allowed in ipset entries")
		}
		row["cidr"] = cidr
		s.rows = append([]obj{row}, s.rows...)
	case method != "PUT" && method != "DELETE":
		return refuse(501, "not implemented")
	case stale(form, s.rows):
		return modified
	case method == "DELETE": // also of what is not there
		s.rows = slices.DeleteFunc(slices.Clone(s.rows), func(r obj) bool { return r["cidr"] == one })
	case at < 0:
		return refuse(400, wrong+"cidr: no such IP/Network")
	default:
		row["cidr"] = one
		s.rows = slices.Clone(s.rows)
		s.rows[at] = row
	}
	return nil
}

// entry writes an address or a network as clean_cidr and parse_ip_or_cidr do: a
// network without the rest of the address, and a single address without a slash.
func entry(text string) (string, error) {
	net, err := network(text)
	if err != nil || !strings.Contains(text, "/") {
		return text, err
	}
	if net.IsSingleIP() {
		return net.Addr().String(), nil
	}
	return net.String(), nil
}

// ruleList lists and changes rules. sets are those of the guest they are for.
func (c *Cluster) ruleList(rows *[]obj, sets map[string]*shelf, method string, path []string, form url.Values) any {
	set := func(r obj) any {
		for key := range form {
			switch v := form.Get(key); {
			case key == "digest" || key == "delete" || key == "moveto":
			case v == "":
				delete(r, key)
			case key == "enable":
				r[key], _ = strconv.Atoi(v)
			case key == "comment":
				r[key] = read(v)
			default:
				r[key] = v
			}
		}
		for key := range strings.SplitSeq(form.Get("delete"), ",") {
			delete(r, key)
		}
		for _, key := range []string{"source", "dest"} {
			set, named := strings.CutPrefix(fmt.Sprint(r[key]), "+")
			if _, name, scoped := strings.Cut(set, "/"); scoped { // which nobody checks here
				set = name
			}
			if named && c.fire.sets[set] == nil && sets[set] == nil {
				return refuse(400, "Parameter verification failed. %s: no such ipset '%s'", key, set)
			}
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
	c.fire.put(to, c.fire.guests[from].copy())
}
