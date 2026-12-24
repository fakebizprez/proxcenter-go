package ceph

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// status is what Ceph says itself, with some lists in one form for every
// version of Ceph.
func status(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	m, err := r.members()
	if err != nil {
		return err
	}
	if len(m.order) == 0 {
		return api.Refuse(http.StatusNotFound, "No nodes found")
	}
	type answer struct{ status, osds any }
	node, found, _, err := firstAble(m.order, func(node string) (answer, error) {
		var (
			a   answer
			err error
		)
		together(func() { a.status, err = r.get(at(node, "/ceph/status")) }, func() { a.osds = r.try(at(node, "/ceph/osd")) })
		return a, err
	})
	var refusal *proxmox.StatusError
	if errors.As(err, &refusal) && (strings.Contains(refusal.Message, "not found") || strings.Contains(refusal.Message, "500")) {
		return r.JSON(http.StatusOK, Row{"data": nil, "message": "Ceph not configured"})
	}
	if err != nil {
		return err
	}

	raw := rec(found.status)
	checks := []Row{}
	eachCheck(raw["health"], func(name string, check Row) {
		detail := list(check["detail"])
		row := Row{"name": name, "summary": or(rec(check["summary"])["message"], check["message"], name), "detail": some(detail)}
		copyTo(row, check, "severity")
		checks = append(checks, row)
	})
	counts := osdMap(raw)
	data := Row{}
	for k, v := range raw {
		data[k] = v
	}
	data["version"] = or(rec(rec(raw["versions"])["overall"])["version"], raw["version"], nil)
	data["_normalized"] = Row{
		"osd": Row{
			"num_osds": or(counts["num_osds"], 0), "num_up_osds": or(counts["num_up_osds"], 0), "num_in_osds": or(counts["num_in_osds"], 0),
			"list": upAndIn(found.osds),
		},
		"mds":          fileServers(rec(raw["fsmap"]), r.try(at(node, "/ceph/mds"))),
		"healthChecks": checks,
	}
	return r.data(data)
}

// fileServers collects the metadata servers from every place that names some.
func fileServers(fsmap Row, listed any) []Row {
	out := []Row{}
	add := func(s, state any, more ...string) {
		o := rec(s)
		if slices.ContainsFunc(out, func(known Row) bool { return loose.Text(known["name"]) == loose.Text(o["name"]) }) {
			return
		}
		row := Row{"state": state}
		copyTo(row, o, append(more, "name")...)
		out = append(out, row)
	}
	for _, fs := range list(fsmap["filesystems"]) {
		info := rec(rec(rec(fs)["mdsmap"])["info"])
		ids := make([]string, 0, len(info))
		for id := range info {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			add(info[id], or(rec(info[id])["state"], "active"), "addr", "rank")
		}
	}
	for _, s := range list(fsmap["standbys"]) {
		add(s, "standby", "addr", "gid")
	}
	if len(out) == 0 {
		for _, s := range list(fsmap["by_rank"]) {
			row := Row{"state": or(rec(s)["status"], "active")}
			copyTo(row, rec(s), "name")
			out = append(out, row)
		}
	}
	for _, s := range list(listed) {
		add(s, or(rec(s)["state"], "active"), "addr", "host")
	}
	return out
}

// live is the small part of the status that a page asks for every few seconds.
func live(r *request) error {
	if err := r.load(); err != nil {
		return err
	}
	raw, err := r.get("/cluster/ceph/status")
	if err != nil {
		return err
	}
	status := rec(raw)
	use := rec(status["pgmap"])
	checks := []Row{}
	for _, issue := range issues(status) {
		detail := []Row{}
		for _, d := range list(issue["detail"]) {
			detail = append(detail, Row{"message": text(rec(d)["message"])})
		}
		summary, severity := text(issue["summary"]), text(issue["severity"])
		checks = append(checks, Row{"name": issue["name"], "severity": or(severity, "UNKNOWN"), "summary": or(summary, issue["name"]), "detail": detail})
	}
	states, clean := []Row{}, 0.0
	for _, s := range list(use["pgs_by_state"]) {
		name, count := text(rec(s)["state_name"]), number(rec(s)["count"])
		if parts := strings.Split(name, "+"); slices.Contains(parts, "active") && slices.Contains(parts, "clean") {
			clean += count
		}
		states = append(states, Row{"state": name, "count": count})
	}
	counts := osdCounts(status)
	return r.data(Row{
		"health": Row{"status": text(rec(status["health"])["status"]), "checks": checks},
		"pg":     Row{"total": number(use["num_pgs"]), "clean": clean, "byState": states},
		"osd":    Row{"total": counts.all, "up": counts.up, "in": counts.in},
		"io": Row{
			"readOps": number(use["read_op_per_sec"]), "writeOps": number(use["write_op_per_sec"]),
			"readBytes": number(use["read_bytes_sec"]), "writeBytes": number(use["write_bytes_sec"]),
		},
		"recovery": Row{
			"bytesPerSec": number(use["recovering_bytes_per_sec"]), "objectsPerSec": number(use["recovering_objects_per_sec"]),
			"degraded": number(use["degraded_objects"]), "misplaced": number(use["misplaced_objects"]),
		},
		"raw": Row{"used": number(use["bytes_used"]), "total": number(use["bytes_total"])},
		"at":  time.Now().UnixMilli(),
	})
}

const logLines = 500

var logLine = regexp.MustCompile(`^(\S+)\s+(\S+)\s+\([^)]*\)\s+\d+\s*:\s*(\w+)\s+\[(DBG|INF|WRN|ERR|SEC)\]\s?(.*)$`)

func logEntry(line any) Row {
	o := rec(line)
	t := text(o["t"])
	out := Row{"time": nil, "daemon": nil, "channel": nil, "level": nil, "message": t}
	copyTo(out, o, "n")
	if m := logLine.FindStringSubmatch(t); m != nil {
		out["time"], out["daemon"], out["channel"], out["level"], out["message"] = m[1], m[2], m[3], m[4], m[5]
	}
	return out
}

// logPage reads lines of the log. Proxmox says how many there are in all.
func (r *request) logPage(node string, start, limit int) (lines []any, total int, err error) {
	raw, err := r.Proxmox.PVE(r.Context(), r.conn, proxmox.Request{
		Path: at(node, "/ceph/log?start="+strconv.Itoa(start)+"&limit="+strconv.Itoa(limit)), Envelope: true,
	})
	if err != nil {
		return nil, 0, err
	}
	var page struct {
		Total any
		Data  any
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, 0, err
	}
	total, _ = loose.Whole(page.Total)
	return list(page.Data), total, nil
}

// clusterLog reads the end of the log. The monitors write it, so without a
// node in the request it comes from one of theirs, and all of them are named.
func clusterLog(r *request) error {
	asked := r.R.URL.Query().Has("node")
	node := r.query("node")
	if asked {
		if _, err := nodessh.NodeName(node); err != nil {
			return bad("Invalid node name")
		}
	}
	if err := r.load(); err != nil {
		return err
	}
	out := Row{}
	var (
		total int
		err   error
	)
	if asked {
		_, total, err = r.logPage(node, 0, 1)
	} else {
		var nodes, skipped []string
		if nodes, err = r.logNodes(); err != nil {
			return err
		}
		if len(nodes) == 0 {
			return api.Refuse(http.StatusServiceUnavailable, "No online node")
		}
		node, total, skipped, err = firstAble(nodes, func(node string) (int, error) {
			_, total, err := r.logPage(node, 0, 1)
			return total, err
		})
		out["nodes"] = slices.DeleteFunc(nodes, func(n string) bool { return slices.Contains(skipped, n) })
	}
	if err != nil {
		return err
	}
	lines, _, err := r.logPage(node, max(0, total-logLines), logLines)
	if err != nil {
		return err
	}
	entries := make([]Row, len(lines))
	for i, l := range lines {
		entries[i] = logEntry(l)
	}
	out["node"], out["total"], out["entries"] = node, total, entries
	return r.data(out)
}

func (r *request) logNodes() ([]string, error) {
	m, err := r.members()
	if err != nil || len(m.order) == 0 {
		return nil, err
	}
	_, mons, _, err := firstAble(m.order, func(node string) (any, error) { return r.get(at(node, "/ceph/mon")) })
	if err != nil {
		return m.order, nil
	}
	writes := map[string]bool{}
	for _, mon := range list(mons) {
		node := nodeOf(text(rec(mon)["host"]), m.names)
		if node == "" {
			node = nodeOf(text(rec(mon)["name"]), m.names)
		}
		writes[node] = true
	}
	online := slices.DeleteFunc(m.online(), func(n string) bool { return !writes[n] })
	if len(online) == 0 {
		return m.order, nil
	}
	slices.SortStableFunc(online, loose.CompareNatural)
	return online, nil
}
