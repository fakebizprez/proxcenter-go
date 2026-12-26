package lab

import (
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// This file keeps the firewall of a guest: its options, rules and IP sets, which
// Proxmox has in one file for each number. What the nodes make of it is in
// packets.go. It follows PVE::API2::Firewall::VM and IPSet.
type wall struct {
	options obj
	rules   []obj
	sets    map[string]*shelf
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

// GuestSet makes an IP set of a guest by hand, or makes it anew. An entry that
// starts with "!" is an exception.
func (c *Cluster) GuestSet(vmid int, name, comment string, entries ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := &shelf{comment: comment}
	for _, e := range entries {
		cidr, not := strings.CutPrefix(e, "!")
		row := obj{"cidr": cidr}
		if not {
			row["nomatch"] = 1
		}
		s.rows = append(s.rows, row)
	}
	c.fire.wall(vmid).sets[name] = s
}

// Entry adds an entry to an IP set of a guest by hand, and NoSets takes all sets
// away.
func (c *Cluster) Entry(vmid int, name, cidr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.fire.wall(vmid).sets[name]
	s.rows = append([]obj{{"cidr": cidr}}, s.rows...)
}

func (c *Cluster) NoSets(vmid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fire.wall(vmid).sets = map[string]*shelf{}
}

// Rules writes the rules of a guest as short texts, in their order.
func (c *Cluster) Rules(vmid int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return brief(c.fire.wall(vmid).rules)
}

// Sets writes the IP sets of a guest with what they hold. The comment of a set
// stands after its name.
func (c *Cluster) Sets(vmid int) map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string][]string{}
	for name, s := range c.fire.wall(vmid).sets {
		rows := brief(s.rows)
		slices.Sort(rows)
		out[strings.TrimSpace(name+" "+s.comment)] = rows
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
		f.guests[vmid] = &wall{options: obj{}, sets: map[string]*shelf{}}
	}
	return f.guests[vmid]
}

// copy is what a clone and a backup get: clone_vmfw_conf and vzdump copy the
// whole file, if there is one.
func (w *wall) copy() *wall {
	if w == nil {
		return nil
	}
	n := &wall{options: maps.Clone(w.options), rules: copied(w.rules), sets: map[string]*shelf{}}
	for name, s := range w.sets {
		n.sets[name] = &shelf{comment: s.comment, rows: copied(s.rows)}
	}
	return n
}

func (f *fire) put(vmid int, w *wall) {
	if f.guests == nil {
		f.guests = map[int]*wall{}
	}
	if f.guests[vmid] = w; w == nil {
		delete(f.guests, vmid)
	}
}

func copied(rows []obj) (out []obj) {
	for _, r := range rows {
		out = append(out, maps.Clone(r))
	}
	return out
}

func (c *Cluster) guestWall(method string, vmid int, path []string, form url.Values) any {
	if method != "GET" && c.guests[vmid] == nil {
		c.tb.Errorf("the firewall of a guest that does not exist was changed: %d", vmid)
	}
	w := c.fire.wall(vmid)
	switch path[0] {
	case "rules":
		return c.ruleList(&w.rules, w.sets, method, path[1:], form)
	case "ipset":
		if len(path) == 1 {
			return index(w.sets, "name", method, form)
		}
		return entries(w.sets, method, path[1:], form)
	case "options":
		if method == "GET" {
			options := maps.Clone(w.options)
			options["digest"] = digest(w.options)
			return options
		}
		return w.change(form)
	}
	return refuse(501, "not implemented")
}

// guestOptions are those of a guest, with the words each may have. The others
// are switches.
var guestOptions = map[string][]string{
	"enable": nil, "macfilter": nil, "dhcp": nil, "ndp": nil, "radv": nil, "ipfilter": nil,
	"policy_in": {"ACCEPT", "REJECT", "DROP"}, "policy_out": {"ACCEPT", "REJECT", "DROP"},
	"log_level_in": levels, "log_level_out": levels,
}

var levels = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "nolog"}

func (w *wall) change(form url.Values) any {
	const wrong = "Parameter verification failed. "
	if stale(form, w.options) {
		return modified
	}
	options := maps.Clone(w.options)
	for _, key := range strings.FieldsFunc(form.Get("delete"), func(r rune) bool { return strings.ContainsRune(",; ", r) }) {
		if _, known := guestOptions[key]; !known {
			return refuse(400, wrong+"delete: no such option '%s'", key)
		}
		delete(options, key)
	}
	for key := range form {
		if key == "digest" || key == "delete" {
			continue
		}
		words, known := guestOptions[key]
		text := form.Get(key)
		on, err := strconv.ParseBool(text)
		switch {
		case !known:
			return refuse(400, wrong+"%s: property is not defined in schema and the schema does not allow additional properties", key)
		case words != nil && !slices.Contains(words, text):
			return refuse(400, wrong+"%s: value '%s' does not have a value in the enumeration '%s'", key, text, strings.Join(words, ", "))
		case words != nil:
			options[key] = text
		case err != nil:
			return refuse(400, wrong+"%s: type check ('boolean') failed - got '%s'", key, text)
		case on:
			options[key] = 1
		default:
			options[key] = 0
		}
	}
	w.options = options
	return nil
}
