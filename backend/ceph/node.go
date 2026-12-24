package ceph

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// nodeState is everything the Ceph page of a node shows, or one section of it.
func nodeState(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	read := func(path string) any { return r.try(at(r.node, path)) }
	status := rec(read("/ceph/status"))
	if !loose.Truthy(status["health"]) {
		return r.JSON(http.StatusOK, Row{"hasCeph": false, "message": "Ceph is not installed on this node"})
	}
	section, _ := or(r.query("section"), "all").(string)
	wants := func(name string) bool { return section == "all" || section == name }
	out := Row{"hasCeph": true}
	if wants("status") {
		out["status"], out["health"] = status, status["health"]
		if v := rec(rec(status["versions"])["overall"])["version"]; loose.Truthy(v) {
			out["version"] = v
		} else {
			copyTo(out, status, "version")
		}
	}
	if wants("config") {
		var raw, database, crush any
		together(func() { raw = read("/ceph/cfg/raw") }, func() { database = read("/ceph/cfg/db") }, func() { crush = read("/ceph/crush") })
		out["config"] = Row{"raw": filled(raw), "global": configOf(status), "database": some(list(database)), "crushMap": crush}
	}
	if wants("mon") {
		out["monitors"], out["managers"] = some(list(read("/ceph/mon"))), nil
		if m := rec(status["mgrmap"]); m != nil {
			mgrs := Row{"standbys": or(m["standbys"], []any{})}
			if v, ok := m["active_name"]; ok {
				mgrs["active"] = v
			}
			if v, ok := m["active_addr"]; ok {
				mgrs["activeAddr"] = v
			}
			out["managers"] = mgrs
		}
	}
	if wants("osd") {
		counts := Row{}
		copyTo(counts, osdMap(status), "num_osds", "num_up_osds", "num_in_osds")
		out["osds"], out["osdStats"] = nodeOSDs(read("/ceph/osd")), counts
	}
	if wants("mds") {
		out["mds"], out["cephfs"] = some(list(read("/ceph/mds"))), some(list(read("/ceph/fs")))
	}
	if wants("pools") {
		out["pools"], out["crushRules"] = some(list(read("/ceph/pool"))), some(list(read("/ceph/rules")))
	}
	if wants("log") {
		lines := r.nodeLog(status)
		out["log"], out["logSource"] = some(lines), "none"
		if len(lines) > 0 {
			out["logSource"] = "syslog"
		}
	}
	h := r.W.Header()
	h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	return r.data(out)
}

// configOf puts the main settings together from the status.
func configOf(status Row) Row {
	monitors := rec(status["monmap"])
	var hosts []string
	for _, m := range list(monitors["mons"]) {
		m := rec(m)
		host := before(text(m["addr"]), "/")
		if host == "" {
			host = before(text(m["public_addr"]), "/")
		}
		if host != "" {
			hosts = append(hosts, host)
		}
	}
	global := Row{"mon_host": strings.Join(hosts, " ")}
	copyTo(global, status, "fsid", "cluster_network", "public_network")
	if loose.Truthy(monitors["fsid"]) {
		global["fsid"] = monitors["fsid"]
	}
	return Row{"global": global, "client": Row{"keyring": "/etc/pve/priv/$cluster.$name.keyring"}}
}

// nodeOSDs lists the OSDs with the names Ceph uses. Out of a tree it takes the
// hosts along, as Node does.
func nodeOSDs(raw any) []Row {
	var all []Row
	top, tree := roots(raw)
	if !tree {
		if nodes, ok := rec(raw)["nodes"]; ok {
			top, tree = list(nodes), true
		}
	}
	if tree {
		walk(top, func(o Row) {
			if _, numbered := o["id"].(float64); numbered || o["type"] == "osd" {
				all = append(all, o)
			}
		})
	} else {
		for _, o := range list(raw) {
			all = append(all, rec(o))
		}
	}
	out := []Row{}
	for _, o := range all {
		id, ok := o["id"]
		if !ok {
			continue
		}
		up := on(o["up"]) || strings.Contains(strings.ToLower(loose.Text(o["status"])), "up")
		share := o["percent_used"]
		if !loose.Truthy(share) {
			share = 0
			if whole, used := number(o["kb"]), number(o["kb_used"]); whole != 0 && used != 0 {
				share = used / whole * 100
			}
		}
		row := Row{
			"id": id, "name": or(o["name"], "osd."+loose.Text(id)), "host": or(o["host"], rec(o["crush_location"])["host"], "unknown"),
			"status": or(o["status"], map[bool]string{true: "up", false: "down"}[up]), "up": up, "in": isIn(o),
			"device_class": or(o["device_class"], o["class"], "nvme"), "osdtype": or(o["osdtype"], o["type_str"], "bluestore"),
			"reweight": given(o["reweight"], 1), "percent_used": share,
		}
		copyTo(row, o, "crush_weight")
		pick(row, "kb", o, "kb", "total_bytes")
		pick(row, "kb_used", o, "kb_used", "used_bytes")
		pick(row, "kb_avail", o, "kb_avail", "avail_bytes")
		pick(row, "num_pgs", o, "num_pgs", "pgs")
		pick(row, "ceph_version_short", o, "ceph_version_short", "version")
		out = append(out, row)
	}
	slices.SortStableFunc(out, byID)
	return out
}

var wholeStart = regexp.MustCompile(`^\s*([+-]?\d+)`)

// nodeLog returns lines about Ceph from the system log, or else the end of the
// log of Ceph, or else its health.
func (r *request) nodeLog(status Row) []string {
	limit, most := "NaN", -1.0 // what Node asks for when the number is none
	if m := wholeStart.FindStringSubmatch(text(or(r.query("logLines"), "100"))); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			limit, most = strconv.Itoa(n), float64(n)
		}
	}
	read := func(path string) []any { return list(r.try(at(r.node, path))) }
	read("/ceph/log?limit=1")

	var out []string
	for _, entry := range read("/syslog?limit=" + limit) {
		o := rec(entry)
		line := text(or(o["t"], o["m"], ""))
		about := strings.Contains(strings.ToLower(line), "ceph")
		for _, daemon := range []string{"mgr.", "osd.", "mon.", "mds."} {
			about = about || strings.Contains(line, daemon)
		}
		if about {
			out = append(out, lineOf(entry))
		}
	}
	if len(out) > 0 {
		return out
	}

	lines := read("/ceph/log?limit=" + limit)
	last := 0.0
	for _, entry := range lines {
		last = max(last, number(rec(entry)["n"]))
	}
	if limit != "NaN" && last > most {
		lines = read("/ceph/log?start=" + loose.Text(last-most) + "&limit=" + limit)
	}
	for _, entry := range slices.Backward(lines) {
		out = append(out, lineOf(entry))
	}
	if len(out) > 0 {
		return out
	}

	eachCheck(status["health"], func(name string, check Row) {
		out = append(out, "["+loose.Text(or(check["severity"], "INFO"))+"] "+name+": "+loose.Text(or(rec(check["summary"])["message"], name)))
		for _, d := range list(check["detail"]) {
			if m := loose.Text(rec(d)["message"]); m != "" {
				out = append(out, "  └─ "+m)
			}
		}
	})
	return out
}

// lineOf is the text of a line, or all of it as JSON.
func lineOf(entry any) string {
	if s, ok := entry.(string); ok {
		return s
	}
	if s := text(rec(entry)["t"]); s != "" {
		return s
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(entry)
	return strings.TrimSpace(b.String())
}
