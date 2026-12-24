package dashboard

import (
	"cmp"
	"math"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// monitorNode is the node to ask about Ceph: one that is online and runs a
// monitor, because Proxmox refuses the question on a node that only uses Ceph.
// Without such a node, it is the first one online.
func monitorNode(ceph Row, nodes []Row) string {
	if ceph == nil {
		return ""
	}
	var online []string
	for _, n := range nodes {
		if name := fleet.Text(n["node"]); n["status"] == "online" && name != "" {
			online = append(online, name)
		}
	}
	if len(online) == 0 {
		return ""
	}
	found := map[string]bool{}
	monmap, _ := ceph["monmap"].(Row)
	for _, m := range rows(monmap["mons"]) {
		if node := nodeOf(fleet.Text(m["name"]), online); node != "" {
			found[node] = true
		}
	}
	for _, name := range slices.SortedFunc(slices.Values(online), loose.Compare) {
		if found[name] {
			return name
		}
	}
	return online[0]
}

// nodeOf finds the node a Ceph host stands for. One of the two may have its
// full name. A name that fits several nodes fits none.
func nodeOf(host string, nodes []string) string {
	if host == "" || slices.Contains(nodes, host) {
		return host
	}
	short := func(s string) string { s, _, _ = strings.Cut(s, "."); return s }
	host = strings.ToLower(host)
	fits := slices.DeleteFunc(slices.Clone(nodes), func(n string) bool {
		n = strings.ToLower(n)
		return host != n && short(host) != n && short(n) != host
	})
	if len(fits) != 1 {
		return ""
	}
	return fits[0]
}

type osd struct {
	ID float64 `json:"id"`
	Up bool    `json:"up"`
	In bool    `json:"in"`
}

// osds reads the disks from the tree of Ceph, which Proxmox gives in several
// forms.
func osds(answer any) []osd {
	var found []Row
	var walk func(items []Row)
	walk = func(items []Row) {
		for _, r := range items {
			id, isNumber := r["id"].(float64)
			if _, isBucket := r["children"]; r["type"] == "osd" || isNumber && id >= 0 && !isBucket {
				found = append(found, r)
			}
			walk(rows(r["children"]))
		}
	}
	root := func(r Row) ([]Row, bool) {
		tree, _ := r["root"].(Row)
		_, ok := tree["children"].([]any)
		return rows(tree["children"]), ok
	}
	if all, ok := answer.([]any); ok {
		found = rows(all)
		if len(found) > 0 {
			if children, ok := root(found[0]); ok {
				found = nil
				walk(children)
			} else if loose.Truthy(found[0]["children"]) {
				all := found
				found = nil
				walk(all)
			}
		}
	} else if tree, ok := answer.(Row); ok {
		children, _ := root(tree)
		walk(children)
	}
	out := []osd{}
	yes := func(v any) bool { return v == 1.0 || v == true || v == "1" }
	for _, r := range found {
		id, ok := loose.Numeric(r["id"])
		if !ok || id < 0 || id != math.Trunc(id) {
			continue
		}
		weight, weighed := r["reweight"]
		out = append(out, osd{id, yes(r["up"]) || strings.EqualFold(fleet.Text(r["status"]), "up"), yes(r["in"]) || weighed && fleet.Number(weight) > 0})
	}
	slices.SortStableFunc(out, func(a, b osd) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func cephRow(c *cluster, health Row) Row {
	placement, _ := c.ceph["pgmap"].(Row)
	disks, _ := c.ceph["osdmap"].(Row)
	if inner, ok := disks["osdmap"].(Row); ok {
		disks = inner
	}
	status, checks := health["status"], health["checks"]
	if !loose.Truthy(status) {
		status = "UNKNOWN"
	}
	if !loose.Truthy(checks) {
		checks = Row{}
	}
	list := c.osds
	if list == nil {
		list = []osd{}
	}
	total, used := fleet.Number(placement["bytes_total"]), fleet.Number(placement["bytes_used"])
	return Row{
		"connId": c.ID, "name": c.title, "available": true, "health": status, "healthChecks": checks, "osds": list,
		"osdsTotal": fleet.Number(disks["num_osds"]), "osdsUp": fleet.Number(disks["num_up_osds"]), "osdsIn": fleet.Number(disks["num_in_osds"]),
		"pgsTotal": fleet.Number(placement["num_pgs"]), "bytesTotal": total, "bytesUsed": used, "usedPct": percent(used, total),
		"readBps": fleet.Number(placement["read_bytes_sec"]), "writeBps": fleet.Number(placement["write_bytes_sec"]),
	}
}
