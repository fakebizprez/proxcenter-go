package ceph

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Proxmox gives the OSDs as a tree of roots, hosts and OSDs. Its form changed
// over time, so each reader takes the forms the pages know.

// roots finds the top of the tree, or returns false when there is no tree.
func roots(raw any) (top []any, tree bool) {
	if all := list(raw); len(all) > 0 {
		first := rec(all[0])
		if loose.Truthy(first["children"]) {
			return all, true
		}
		if below := list(rec(first["root"])["children"]); below != nil {
			return below, true
		}
	}
	if below := list(rec(rec(raw)["root"])["children"]); below != nil {
		return below, true
	}
	return nil, false
}

// walk visits every item of a tree, parents first.
func walk(items []any, visit func(Row)) {
	for _, item := range items {
		if o := rec(item); o != nil {
			visit(o)
			walk(list(o["children"]), visit)
		}
	}
}

// osdsIn lists the OSDs of a tree or of a plain list.
func osdsIn(raw any) []Row {
	var out []Row
	top, tree := roots(raw)
	if !tree {
		for _, item := range list(raw) {
			if o := rec(item); o != nil {
				out = append(out, o)
			}
		}
		return out
	}
	walk(top, func(o Row) {
		id, numbered := o["id"].(float64)
		if o["type"] == "osd" || numbered && id >= 0 && !loose.Truthy(o["children"]) {
			out = append(out, o)
		}
	})
	return out
}

func on(v any) bool { return v == 1.0 || v == true || v == "1" }

func isIn(osd Row) bool {
	weight, _ := loose.Numeric(osd["reweight"])
	return on(osd["in"]) || weight > 0
}

func isUp(osd Row) bool {
	return on(osd["up"]) || strings.ToLower(loose.Text(osd["status"])) == "up"
}

func byID(a, b Row) int {
	x, y := number(a["id"]), number(b["id"])
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

// upAndIn is the short list of OSDs of the status.
func upAndIn(raw any) []Row {
	out := []Row{}
	for _, o := range osdsIn(raw) {
		if id, ok := loose.Whole(o["id"]); ok && id >= 0 {
			out = append(out, Row{"id": float64(id), "up": isUp(o), "in": isIn(o)})
		}
	}
	slices.SortStableFunc(out, byID)
	return out
}

// osd is an OSD of one node.
type osd struct {
	ID     int    `json:"id"`
	Status string `json:"status"` // "up", "down" or "unknown"
	In     bool   `json:"in"`
}

// hosted is what a tree tells about one node.
type hosted struct {
	host  string // as Ceph names the node, "" when it has no OSD
	osds  []osd
	flags []string // of the whole cluster
}

var osdName = regexp.MustCompile(`^osd\.\d+$`)

// hostedBy finds the OSDs of a node.
func hostedBy(tree any, node string) hosted {
	found := hosted{flags: splitFlags(loose.Text(rec(tree)["flags"])), osds: []osd{}}
	top := list(rec(tree)["root"])
	if top == nil {
		top = list(rec(rec(tree)["root"])["children"])
	}
	walk(top, func(o Row) {
		if name, _ := o["name"].(string); found.host == "" && o["type"] == "host" && sameHost(name, node) {
			found.host = name
			walk(list(o["children"]), func(o Row) { found.add(o) })
		}
	})
	slices.SortStableFunc(found.osds, func(a, b osd) int { return a.ID - b.ID })
	return found
}

func (h *hosted) add(o Row) {
	name := loose.Text(o["name"])
	if o["type"] != "osd" && !osdName.MatchString(name) {
		return
	}
	id, ok := loose.Whole(given(o["id"], strings.TrimPrefix(name, "osd.")))
	if !ok || id < 0 || slices.ContainsFunc(h.osds, func(other osd) bool { return other.ID == id }) {
		return
	}
	state := strings.ToLower(loose.Text(o["status"]))
	if state == "" {
		state = "unknown"
	}
	h.osds = append(h.osds, osd{id, state, on(o["in"])})
}

func (h *hosted) ids() []int {
	ids := make([]int, len(h.osds))
	for i, o := range h.osds {
		ids[i] = o.ID
	}
	return ids
}

func splitFlags(raw string) []string {
	out := []string{}
	for f := range strings.SplitSeq(raw, ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// scoped are the flags of single hosts and OSDs. Ceph tells them only in the
// text of a health warning.
type scoped struct {
	names []string // the hosts, in the order of the warning
	hosts map[string][]string
	osds  map[string][]string
}

var (
	osdFlags   = regexp.MustCompile(`(?i)^osd\.(\d+) has flags (.+)$`)
	hostFlags  = regexp.MustCompile(`(?i)^host (\S+) has flags (.+)$`)
	classFlags = regexp.MustCompile(`(?i)^device class '([^']+)' has flags (.+)$`)
)

func scopedFlags(status any) scoped {
	out := scoped{hosts: map[string][]string{}, osds: map[string][]string{}}
	warning := rec(rec(rec(rec(status)["health"])["checks"])["OSD_FLAGS"])
	for _, entry := range list(warning["detail"]) {
		line := entry
		if o := rec(entry); o != nil {
			line = o["message"]
		}
		message := strings.TrimSpace(loose.Text(line))
		if m := osdFlags.FindStringSubmatch(message); m != nil {
			out.osds["osd."+m[1]] = splitFlags(m[2])
		} else if classFlags.MatchString(message) {
			continue
		} else if m := hostFlags.FindStringSubmatch(message); m != nil {
			if _, again := out.hosts[m[1]]; !again {
				out.names = append(out.names, m[1])
			}
			out.hosts[m[1]] = splitFlags(m[2])
		}
	}
	return out
}

// of returns the flags of one host.
func (s scoped) of(host string) []string {
	if host != "" {
		if f, ok := s.hosts[host]; ok {
			return f
		}
		for _, name := range s.names {
			if sameHost(name, host) {
				return s.hosts[name]
			}
		}
	}
	return []string{}
}

// size writes a number of bytes as people read it: "1.5 GiB".
func size(n float64, per string) string {
	if n == 0 || math.IsNaN(n) {
		return "0 B" + per
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	i := max(0, min(int(math.Floor(math.Log(n)/math.Log(1024))), len(units)-1))
	return strconv.FormatFloat(hundredths(n/math.Pow(1024, float64(i))), 'f', -1, 64) + " " + units[i] + per
}

// hundredths rounds to two decimals. A value just between two goes up, as in
// JavaScript's toFixed, where strconv takes the even one.
func hundredths(x float64) float64 {
	s := strconv.FormatFloat(x, 'f', 2, 64)
	if eighths := x * 8; eighths == math.Trunc(eighths) { // only these can be halfway
		s = strconv.FormatFloat(math.Floor(x*100+0.5)/100, 'f', 2, 64)
	}
	out, _ := strconv.ParseFloat(s, 64)
	return out
}
