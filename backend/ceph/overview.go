package ceph

import (
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const tib = 1 << 40

// overviewError says that there is no Ceph for the errors of Proxmox that mean
// so. It names an unknown connection like any other error.
func overviewError(r *request, err error) error {
	if text := err.Error(); strings.Contains(text, "501") || strings.Contains(text, "not installed") {
		return noCeph("Ceph not installed on this cluster")
	}
	r.Log.Error("ceph: cannot read the cluster", "connection", r.id, "error", err)
	return api.Refuse(http.StatusInternalServerError, "Failed to read the Ceph data")
}

// readings are the answers of one node about Ceph. One that failed is nil.
type readings struct {
	status, osds, mons, pools, mds, rules, fs, mgrs any
	disks                                           []Row
}

func (r *request) readings(node string, m *members) (*readings, error) {
	var (
		out    readings
		failed error
	)
	read := func(to *any, path string) func() { return func() { *to = r.try(at(node, "/ceph/"+path)) } }
	together(
		func() { out.status, failed = r.get(at(node, "/ceph/status")) },
		func() { read(&out.mons, "mon")(); out.disks = r.monitorDisks(out.mons, m) },
		read(&out.osds, "osd"), read(&out.pools, "pool"), read(&out.mds, "mds"), read(&out.rules, "rules"), read(&out.fs, "fs"), read(&out.mgrs, "mgr"),
	)
	if failed != nil && noMonitor.MatchString(failed.Error()) {
		return nil, failed
	}
	return &out, nil
}

// monitorDisks reads how full the disk is that each monitor writes to.
func (r *request) monitorDisks(mons any, m *members) []Row {
	all := list(mons)
	rows := make([]Row, len(all))
	reads := make([]func(), len(all))
	for i, mon := range all {
		reads[i] = func() {
			name, ok := rec(mon)["name"].(string)
			if !ok {
				return
			}
			node := nodeOf(text(rec(mon)["host"]), m.names)
			if node == "" {
				node = nodeOf(name, m.names)
			}
			if m.states[node] != "online" {
				return
			}
			root := rec(rec(r.try(at(node, "/status")))["rootfs"])
			total, free := max(0, number(root["total"])), max(0, number(root["avail"]))
			if total > 0 {
				rows[i] = Row{"mon": name, "node": node, "availBytes": free, "totalBytes": total, "availPct": loose.Round(free/total*100, 1)}
			}
		}
	}
	together(reads...)
	return some(slices.DeleteFunc(rows, func(row Row) bool { return row == nil }))
}

func overview(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	m, err := r.members()
	if err != nil {
		return err
	}
	if m.count == 0 {
		return api.Refuse(http.StatusNotFound, "No nodes found")
	}
	node, found, _, err := firstAble(m.order, func(node string) (*readings, error) { return r.readings(node, m) })
	if err != nil && noMonitor.MatchString(err.Error()) || err == nil && !loose.Truthy(found.status) {
		return noCeph("Ceph not available on this cluster")
	}
	if err != nil {
		return err
	}
	status := rec(found.status)
	use := rec(status["pgmap"])
	states := use["pgs_by_state"]
	if !loose.Truthy(states) {
		states = []any{}
	}
	checks := issues(status)
	quorum := some(list(status["quorum_names"]))
	counts := osdCounts(status)
	reads, writes := number(use["read_bytes_sec"]), number(use["write_bytes_sec"])
	readOps, writeOps := number(use["read_op_per_sec"]), number(use["write_op_per_sec"])
	pools := poolsOf(list(found.pools), filePools(found.fs))
	servers := metadataServers(list(found.mds))
	return r.data(Row{
		"hasCeph": true, "nodeName": node, "pveNodes": some(m.names), "pveNodeStatus": m.states,
		"health":   Row{"status": or(rec(status["health"])["status"], "UNKNOWN"), "checks": checks, "numChecks": len(checks)},
		"capacity": capacity(use, list(found.pools)),
		"performance": Row{
			"readBytesSec": reads, "writeBytesSec": writes, "readOpsSec": readOps, "writeOpsSec": writeOps, "totalIops": readOps + writeOps,
			"readFormatted": size(reads, "/s"), "writeFormatted": size(writes, "/s"),
		},
		"pgs": Row{"total": or(use["num_pgs"], 0), "states": states},
		"osds": Row{
			"total": counts.all, "up": counts.up, "in": counts.in, "down": counts.all - counts.up, "out": counts.all - counts.in,
			"list": osdRows(found.osds),
		},
		"monitors": Row{
			"total": or(rec(status["monmap"])["num_mons"], len(list(found.mons))), "inQuorum": len(quorum), "quorumNames": quorum,
			"list": monitors(list(found.mons), quorum),
		},
		"monDisk": found.disks, "pools": Row{"total": len(pools), "list": pools}, "mds": Row{"total": len(servers), "list": servers},
		"crushTree": crushTree(found.osds), "crushRules": crushRules(list(found.rules)), "managers": managers(rec(status["mgrmap"]), list(found.mgrs)),
	})
}

// issues are the health checks nobody muted.
func issues(status Row) []Row {
	out := []Row{}
	eachCheck(status["health"], func(name string, check Row) {
		if check["muted"] == true {
			return
		}
		detail := check["detail"]
		if !loose.Truthy(detail) {
			detail = []any{}
		}
		out = append(out, Row{"name": name, "severity": or(check["severity"], "UNKNOWN"), "summary": or(rec(check["summary"])["message"], name), "detail": detail})
	})
	return out
}

// eachCheck visits the health checks in the order of their names, which is how
// Ceph lists them.
func eachCheck(health any, visit func(name string, check Row)) {
	checks := rec(rec(health)["checks"])
	names := make([]string, 0, len(checks))
	for name := range checks {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		visit(name, rec(checks[name]))
	}
}

// capacity tells what users can store: the free space shared among the copies
// that the pools keep.
func capacity(use Row, pools []any) Row {
	rawTotal, rawUsed, rawFree := number(use["bytes_total"]), number(use["bytes_used"]), number(use["bytes_avail"])
	copies := 3.0
	if len(pools) > 0 {
		copies = 0
		for _, p := range pools {
			n, _ := loose.Numeric(or(rec(p)["size"], 3.0))
			copies += n
		}
		copies /= float64(len(pools))
	}
	free, used := 0.0, number(use["data_bytes"])
	if rawFree > 0 {
		free = rawFree / copies
	}
	total := used + free
	if total <= 0 {
		total, used, free = rawTotal, rawUsed, rawFree
	}
	share := 0.0
	if total > 0 {
		share = loose.Round(used/total*100, 1)
	}
	return Row{
		"totalBytes": total, "usedBytes": used, "availBytes": free, "usedPct": share, "rawTotalBytes": rawTotal, "rawUsedBytes": rawUsed,
		"totalFormatted": size(total, ""), "usedFormatted": size(used, ""), "availFormatted": size(free, ""),
		"rawTotalFormatted": size(rawTotal, ""), "rawUsedFormatted": size(rawUsed, ""),
	}
}

type osdCount struct{ all, up, in float64 }

// osdCounts reads the numbers of OSDs, which older versions put one level
// deeper.
func osdCounts(status Row) osdCount {
	o := osdMap(status)
	return osdCount{number(o["num_osds"]), number(o["num_up_osds"]), number(o["num_in_osds"])}
}

func osdMap(status Row) Row {
	outer := rec(status["osdmap"])
	return rec(or(outer["osdmap"], outer))
}

func osdRows(raw any) []Row {
	out := []Row{}
	for _, o := range osdsIn(raw) {
		id, ok := o["id"]
		if !ok {
			continue
		}
		used, free := max(0, number(o["bytes_used"])), 0.0
		free = max(0, number(o["total_space"])-used)
		if n := number(o["kb_used"]); n != 0 {
			used = n * 1024
		}
		if n := number(o["kb_avail"]); n != 0 {
			free = n * 1024
		}
		up := isUp(o)
		row := Row{
			"id": id, "name": or(o["name"], "osd."+loose.Text(id)), "host": or(o["host"], rec(o["crush_location"])["host"], "unknown"),
			"status": or(o["status"], map[bool]string{true: "up", false: "down"}[up]), "up": up, "in": isIn(o),
			"deviceClass": or(o["device_class"], o["class"], "unknown"), "totalBytes": number(o["crush_weight"]) * tib, "usedBytes": used, "availBytes": free,
			"usedPct": or(o["percent_used"], 0), "commitLatencyMs": or(o["commit_latency_ms"], 0), "applyLatencyMs": or(o["apply_latency_ms"], 0),
			"version": or(o["ceph_version_short"], o["version"], nil),
			"osdType": filled(o["osdtype"]), "dataDevice": filled(o["blfsdev"]), "dbDevice": filled(o["dbdev"]), "walDevice": filled(o["waldev"]),
		}
		copyTo(row, o, "reweight")
		if pgs := given(o["pgs"], o["num_pgs"]); pgs != nil {
			row["pgs"] = pgs
		} else if _, ok := o["num_pgs"]; ok {
			row["pgs"] = nil
		}
		out = append(out, row)
	}
	slices.SortStableFunc(out, byID)
	return out
}

// filled returns a text that says something, or nil.
func filled(v any) any {
	if strings.TrimSpace(text(v)) == "" {
		return nil
	}
	return v
}

// hostOf names where a daemon runs: what Proxmox says, or its address.
func hostOf(o Row) any { return or(o["host"], before(text(o["addr"]), ":"), "unknown") }

func monitors(all, quorum []any) []Row {
	out := []Row{}
	for _, mon := range all {
		mon := rec(mon)
		name, named := mon["name"]
		row := Row{
			"host": hostOf(mon), "addr": or(mon["addr"], ""), "inQuorum": named && slices.Contains(quorum, name),
			"leader":  len(quorum) > 0 && named && quorum[0] == name || len(quorum) == 0 && !named,
			"version": or(mon["ceph_version_short"], nil), "state": filled(mon["state"]), "storeStats": or(mon["store_stats"], nil),
		}
		copyTo(row, mon, "name", "rank")
		out = append(out, row)
	}
	return out
}

func metadataServers(all []any) []Row {
	out := []Row{}
	for _, s := range all {
		s := rec(s)
		row := Row{"host": hostOf(s), "addr": or(s["addr"], ""), "state": or(s["state"], "unknown"), "version": or(s["ceph_version_short"], nil)}
		copyTo(row, s, "name", "rank")
		out = append(out, row)
	}
	return out
}

// filePools are the pools that hold a file system.
func filePools(fs any) []any {
	var out []any
	for _, f := range list(fs) {
		out = append(out, rec(f)["data_pool"], rec(f)["metadata_pool"])
	}
	return out
}

func poolsOf(all, files []any) []Row {
	out := []Row{}
	for _, p := range all {
		p := rec(p)
		stats, scale := rec(or(p["statistics"], p["stats"])), rec(p["autoscale_status"])
		name := or(p["pool_name"], p["name"], "pool-"+loose.Text(p["pool"]))
		application := "rbd"
		if slices.Contains(files, name) {
			application = "cephfs"
		}
		used, free := or(stats["bytes_used"], p["bytes_used"], 0.0), or(stats["max_avail"], p["max_avail"], 0.0)
		row := Row{
			"name": name, "size": or(p["size"], 3), "minSize": or(p["min_size"], 2), "pgNum": or(p["pg_num"], 0),
			"pgNumTarget": or(scale["pg_num_target"], p["pg_num_target"], p["pg_num"], 0), "pgNumIdeal": scale["pg_num_ideal"],
			"pgNumFinal": given(scale["pg_num_final"], p["pg_num_final"]), "type": or(p["type"], "replicated"), "application": application,
			"crushRule": or(p["crush_rule"], 0), "crushRuleName": or(p["crush_rule_name"], nil), "crushRootId": scale["crush_root_id"],
			"pgAutoscaleMode": or(p["pg_autoscale_mode"], "unknown"), "bytesUsed": used, "maxAvail": free, "objects": or(stats["objects"], p["objects"], 0),
			"bytesUsedFormatted": size(number(used), ""), "maxAvailFormatted": size(number(free), ""), "percentUsed": or(p["percent_used"], 0),
		}
		if id, ok := p["pool"]; ok {
			row["id"] = id
		}
		out = append(out, row)
	}
	return out
}

// crushTree is the tree of the OSDs with only what a page draws.
func crushTree(raw any) []Row {
	top, _ := roots(raw)
	return branches(top)
}

func branches(items []any) []Row {
	out := []Row{}
	for _, item := range items {
		item := rec(item)
		kind := item["type"]
		if !loose.Truthy(kind) {
			kind = "unknown"
			if id, ok := item["id"].(float64); ok && id >= 0 {
				kind = "osd"
			}
		}
		row := Row{"type": kind}
		copyTo(row, item, "id", "name", "type_id")
		if loose.Truthy(item["status"]) {
			row["status"] = item["status"]
		}
		if below, ok := item["children"].([]any); ok {
			row["children"] = branches(below)
		}
		out = append(out, row)
	}
	return out
}

func crushRules(all []any) []Row {
	out := []Row{}
	for _, rule := range all {
		rule := rec(rule)
		steps := []Row{}
		for _, s := range list(rule["steps"]) {
			s := rec(s)
			steps = append(steps, Row{"op": or(s["op"], ""), "type": or(s["type"], ""), "num": given(s["num"], 0), "item": given(s["item"], -1), "item_name": or(s["item_name"], "")})
		}
		out = append(out, Row{"id": given(rule["rule_id"], rule["ruleset"], rule["id"], 0), "name": given(rule["rule_name"], rule["name"], ""), "steps": steps})
	}
	return out
}

// managers puts together what Ceph and Proxmox know. Ceph lists only managers
// that run, and Proxmox also those that stopped.
func managers(ceph Row, known []any) Row {
	short := func(name string) string { return strings.ToLower(before(name, ".")) }
	var running, stopped []string
	if name := loose.Text(ceph["active_name"]); name != "" {
		running = append(running, short(name))
	}
	var standbys []string
	for _, s := range list(ceph["standbys"]) {
		name := loose.Text(s)
		if o := rec(s); o != nil {
			name = loose.Text(o["name"])
		}
		standbys = append(standbys, name)
		running = append(running, short(name))
	}

	down := []Row{}
	details := map[string]Row{}
	for _, m := range known {
		m := rec(m)
		name := loose.Text(m["name"])
		if name == "" {
			continue
		}
		about := Row{"version": or(m["ceph_version_short"], m["version"], nil), "addr": or(m["addr"], nil)}
		details[name] = about
		if strings.ToLower(loose.Text(m["state"])) == "stopped" || len(running) > 0 && !slices.Contains(running, short(name)) {
			stopped = append(stopped, short(name))
			down = append(down, Row{"name": name, "host": or(filled(m["host"]), before(name, ".")), "version": about["version"], "addr": about["addr"]})
		}
	}
	slices.SortStableFunc(down, func(a, b Row) int { return loose.CompareNatural(text(a["name"]), text(b["name"])) })

	entry := func(name string) Row {
		about, ok := details[name]
		if !ok { // another form of the name, when only one matches
			matches := 0
			for other, o := range details {
				if short(other) == short(name) {
					about, matches = o, matches+1
				}
			}
			if matches != 1 {
				about = Row{}
			}
		}
		return Row{"name": name, "host": before(name, "."), "version": about["version"], "addr": about["addr"]}
	}
	out := Row{"active": nil, "standbys": []Row{}, "stopped": down}
	if name := loose.Text(ceph["active_name"]); name != "" && !slices.Contains(stopped, short(name)) {
		out["active"] = entry(name)
	}
	waiting := []Row{}
	for _, name := range standbys {
		if !slices.Contains(stopped, short(name)) {
			waiting = append(waiting, entry(name))
		}
	}
	out["standbys"] = waiting
	return out
}
