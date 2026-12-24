package tenant

import (
	"maps"
	"regexp"
)

// What an IaaS tenant may read of a provider connection: its name, whether the
// nodes of its vDC are up, the tag colors and its own pools. Never addresses,
// certificates, SSH settings, or the size of the cluster. Most views list what
// stays, so a field Proxmox adds later is hidden until someone decides.

// Row is a JSON object.
type Row = map[string]any

func pick(row Row, keys ...string) Row {
	out := Row{}
	for _, k := range keys {
		if v, ok := row[k]; ok {
			out[k] = v
		}
	}
	return out
}

func omit(row Row, keys ...string) Row {
	out := Row{}
	maps.Copy(out, row)
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

// rows reads a list of objects, and skips anything else.
func rows(v any) []Row {
	switch v := v.(type) {
	case []Row:
		return v
	case []any:
		out := make([]Row, 0, len(v))
		for _, item := range v {
			if row, ok := item.(Row); ok {
				out = append(out, row)
			}
		}
		return out
	}
	return nil
}

// keep returns the rows that pass, never nil, so JSON shows a list.
func keep(from []Row, pass func(Row) bool) []Row {
	out := []Row{}
	for _, row := range from {
		if pass(row) {
			out = append(out, row)
		}
	}
	return out
}

func text(row Row, key string) string {
	s, _ := row[key].(string)
	return s
}

// ViewConnection is a connection. Ceph is never shown.
func ViewConnection(row Row) Row {
	out := pick(row, "id", "name", "type", "subType", "createdAt", "updatedAt")
	out["hasCeph"] = false
	return out
}

// ViewNode is an entry of the node list: whether the node is up.
func ViewNode(row Row) Row { return pick(row, "node", "id", "type", "status", "hastate") }

// ViewNodeStatus keeps the processor counts, which size the graphs of a guest.
func ViewNodeStatus(status Row) Row {
	cpu, _ := status["cpuinfo"].(Row)
	return Row{"cpuinfo": pick(cpu, "cpus", "cores", "sockets")}
}

// ViewClusterOptions keeps the tag style.
func ViewClusterOptions(options Row) Row { return pick(options, "tag-style") }

// ViewStorage blanks where a storage is and removes how large it is.
func ViewStorage(row Row) Row {
	out := omit(row, "total", "used", "avail", "used_fraction", "disk", "maxdisk",
		"usedFormatted", "totalFormatted", "usedPct", "free", "freeFormatted")
	for _, k := range []string{"path", "server", "export", "monhost", "fingerprint"} {
		out[k] = nil
	}
	return out
}

// ViewSDNZone keeps the name, type and state of a network zone.
func ViewSDNZone(zone Row) Row { return pick(zone, "zone", "type", "state", "mtu", "alias", "digest") }

// ViewFirewallNames keeps the names of firewall objects. key is "group" for
// security groups and "name" for the rest.
func ViewFirewallNames(list any, key string) []Row {
	out := []Row{}
	for _, row := range rows(list) {
		if name, ok := row[key].(string); ok {
			out = append(out, Row{key: name})
		}
	}
	return out
}

// ViewPools keeps the tenant's own pools.
func (c *Cluster) ViewPools(pools []Row) []Row {
	return keep(pools, func(p Row) bool {
		id, ok := p["poolid"].(string)
		return ok && c.Pools.Has(id)
	})
}

var mappedNode = regexp.MustCompile(`(?:^|,)node=([^,]+)`)

// ViewMappings keeps the device mappings that cover a node of the tenant, and
// of their entries only the names of those nodes.
func (c *Cluster) ViewMappings(mappings []Row) []Row {
	out := []Row{}
	for _, m := range mappings {
		entries, _ := m["map"].([]any)
		kept, seen := []string{}, Set{}
		for _, e := range entries {
			s, _ := e.(string)
			found := mappedNode.FindStringSubmatch(s)
			if found == nil || !c.Nodes.Has(found[1]) || seen.Has(found[1]) {
				continue
			}
			seen.add(found[1])
			kept = append(kept, "node="+found[1])
		}
		if len(kept) > 0 {
			view := pick(m, "id", "description", "checks", "errors", "error")
			view["map"] = kept
			out = append(out, view)
		}
	}
	return out
}

// MaskCluster reduces an inventory cluster to what the tenant may see. The
// cluster has an id, nodes with guests, and sometimes pools. It is not changed.
// The provider and MSP tenants get it as it is.
func (i Infra) MaskCluster(cluster Row) Row {
	scope, masked := i.Mask()
	if !masked {
		return cluster
	}
	mine := scope.On(text(cluster, "id"))
	out := omit(cluster, "baseUrl", "hosts", "sshEnabled", "behindProxy", "insecureTLS")
	nodes := []Row{}
	for _, node := range rows(cluster["nodes"]) {
		name := text(node, "node")
		if !mine.Nodes.Has(name) {
			continue
		}
		view := omit(node, "ip", "ips", "ipVerified", "ssl_fingerprint", "sshAddress", "sshPort", "hostId",
			"cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "uptime", "loadavg", "iowait",
			"swapUsed", "swapTotal", "rootfsUsed", "rootfsTotal", "cores", "pveVersion", "kernel")
		view["guests"] = keep(rows(node["guests"]), func(g Row) bool { return mine.ShowsGuest(name, text(g, "pool")) })
		nodes = append(nodes, view)
	}
	out["nodes"] = nodes
	if cluster["pools"] != nil {
		out["pools"] = mine.ViewPools(rows(cluster["pools"]))
	}
	return out
}
