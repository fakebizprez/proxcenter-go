package nodes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func status(c *api.Call) error {
	id, node := c.Param("id"), c.Param("node")
	if err := c.Can("node.view", authz.Node(id, node)); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	mask, masked := infra.Mask()
	if masked && !mask.On(id).Nodes.Has(node) {
		return api.Refuse(http.StatusNotFound, "Not found")
	}
	r, err := open(c)
	if err != nil {
		return err
	}
	found, err := r.get(r.at("/status"))
	if err != nil {
		return err
	}
	if masked {
		row, _ := found.(Row)
		return r.data(tenant.ViewNodeStatus(row))
	}
	return r.data(found)
}

func power(r *request) error {
	command := anyBody(r.Call).String("command")
	if command != "reboot" && command != "shutdown" {
		return api.Refuse(http.StatusBadRequest, "Invalid command. Valid: reboot, shutdown")
	}
	result, err := r.send(http.MethodPost, r.at("/status"), proxmox.Form{{"command", command}})
	if err != nil {
		return err
	}
	return r.data(result)
}

// maxPoints is how many points a graph has for each period.
var maxPoints = map[string]int{"hour": 70, "day": 288, "week": 336}

type point struct {
	TS     float64  `json:"ts"`
	T      string   `json:"t"`
	CPU    float64  `json:"cpu"`
	RAM    float64  `json:"ram"`
	ARC    *float64 `json:"arc"`
	ARCPct *float64 `json:"arcPct"`
}

func trends(r *request) error {
	in := anyBody(r.Call)
	period := "hour"
	if in["timeframe"] != nil {
		period = text(in["timeframe"])
	}
	var (
		mu  sync.Mutex
		out = map[string][]point{}
	)
	each(list(in["items"]), func(_ int, item any) {
		if item == nil {
			return
		}
		row, _ := item.(Row)
		node := ""
		if loose.Truthy(row["node"]) {
			node = text(row["node"])
		}
		found, err := r.get("/nodes/" + proxmox.Escape(node) + "/rrddata?timeframe=" + proxmox.Escape(period) + "&cf=AVERAGE")
		if err != nil {
			found = nil
		}
		mu.Lock()
		defer mu.Unlock()
		out["node:"+node] = points(rows(found), period)
	})
	return r.data(out)
}

func points(rrd []Row, period string) []point {
	rrd = slices.DeleteFunc(rrd, func(p Row) bool { _, ok := p["time"].(float64); return !ok })
	most := maxPoints[period]
	if most == 0 {
		most = 70
	}
	if len(rrd) > most {
		rrd = rrd[max(0, len(rrd)-2*most):]
		step, kept := float64(len(rrd))/float64(most), make([]Row, most)
		for i := range kept {
			kept[i] = rrd[int(float64(i)*step)]
		}
		rrd = kept
	}
	layout := "15:04"
	if period == "week" {
		layout = "02/01 15:04"
	}
	number := func(p Row, names ...string) float64 {
		for _, name := range names {
			if p[name] != nil {
				n, _ := loose.Numeric(p[name])
				return n
			}
		}
		return 0
	}
	percent := func(part float64) float64 { return max(0, min(100, part*100)) }
	out := make([]point, len(rrd))
	for i, p := range rrd {
		at := p["time"].(float64)
		used, total := number(p, "mem", "memused"), number(p, "maxmem", "memtotal")
		out[i] = point{TS: at, T: time.UnixMilli(int64(at * 1000)).Format(layout), CPU: loose.Round(percent(number(p, "cpu")), 1)}
		if total > 0 {
			out[i].RAM = loose.Round(percent(used/total), 0)
		}
		// Only nodes of Proxmox VE 9 with ZFS have a cache to show.
		if arc := number(p, "arcsize"); arc > 0 {
			out[i].ARC = &arc
			if total > 0 {
				share := loose.Round(percent(arc/total), 1)
				out[i].ARCPct = &share
			}
		}
	}
	return out
}

func packages(r *request) error {
	var (
		work       sync.WaitGroup
		nodeStatus Row
	)
	work.Go(func() { nodeStatus, _ = fetch[Row](r, proxmox.Request{Path: r.at("/status")}) })
	found, err := r.get(r.at("/apt/update"))
	work.Wait()
	current := version(nodeStatus)
	if err != nil {
		text, _ := words(err)
		empty := map[string]any{"data": []any{}, "count": 0, "nodeVersion": current}
		switch {
		case containsAny(text, "no package", "apt update", "596"):
			empty["needsRefresh"], empty["warning"] = true, "Package list not available. Run apt update first."
		case containsAny(text, "403", "Permission"):
			empty["permissionError"], empty["warning"] = "Sys.Modify", "Insufficient permissions to check updates."
		default:
			return err
		}
		return r.JSON(http.StatusOK, empty)
	}
	out := []Row{}
	for _, p := range rows(found) {
		row := Row{"package": or(p["Package"], p["package"], "Unknown")}
		for to, from := range map[string]string{"title": "Title", "description": "Description", "currentVersion": "OldVersion", "newVersion": "Version", "origin": "Origin", "priority": "Priority", "section": "Section"} {
			row[to] = or(p[from], p[strings.ToLower(from)], nil)
		}
		out = append(out, row)
	}
	return r.JSON(http.StatusOK, map[string]any{"data": out, "count": len(out), "nodeVersion": current})
}

func containsAny(text string, parts ...string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(text, p) })
}

func refreshPackages(r *request) error {
	result, err := r.send(http.MethodPost, r.at("/apt/update"), nil)
	if err != nil {
		if text, _ := words(err); containsAny(text, "403", "Permission", "Sys.Modify") {
			return &api.Refusal{Status: http.StatusForbidden, Body: map[string]string{"error": "permissionDenied", "requiredPermission": "Sys.Modify",
				"message": "The Proxmox API token does not have the Sys.Modify permission on this node, which is required to refresh package lists."}}
		}
		return err
	}
	if upid, _ := result.(string); upid != "" {
		// How the task ends does not matter: the next read tells.
		_, _, _ = r.Proxmox.WaitForTaskStopped(r.Context(), r.conn, r.node, upid, proxmox.TaskWait{Timeout: 30 * time.Second, Interval: 2 * time.Second})
	}
	return r.data(result)
}

func repositories(r *request) error {
	found, err := r.get(r.at("/apt/repositories"))
	if err != nil {
		return err
	}
	row, _ := found.(Row)
	standard := row["standard-repos"]
	if standard == nil {
		standard = row["standard_repos"]
	}
	return r.data(map[string]any{"standard_repos": list(standard), "errors": list(row["errors"])})
}

// upgradeTerminal opens a terminal on the node, where the user runs the upgrade.
// Node also returned the ticket of that terminal, which is a root shell, to
// anyone who may manage the node (docs/security-fixes.md).
func upgradeTerminal(r *request) error {
	if err := r.Can("node.console", authz.Node(r.id, r.node)); err != nil {
		return err
	}
	kind := text(or(anyBody(r.Call)["type"], "xterm"))
	result, err := fetch[Row](r, proxmox.Request{Method: http.MethodPost, Path: r.at("/termproxy"), ContentType: "application/x-www-form-urlencoded"})
	if err != nil {
		return err
	}
	out := pick(result, "port", "user", "upid")
	out["consoleType"], out["node"] = kind, r.node
	out["consoleUrl"] = fmt.Sprintf("/api/v1/connections/%s/nodes/%s/console?type=%s", r.id, r.node, kind)
	return r.data(out)
}

func updates(r *request) error {
	empty := map[string]any{"updates": []any{}, "count": 0, "version": nil, "release": nil}
	found, err := r.get(r.at("/apt/update"))
	if err != nil {
		return beside(err, empty)
	}
	release, err := fetch[Row](r, proxmox.Request{Path: r.at("/version")})
	if err != nil {
		return beside(err, empty)
	}
	all := list(found)
	return r.data(map[string]any{"updates": all, "count": len(all), "version": or(release["version"], nil), "release": or(release["release"], nil)})
}

func report(r *request) error {
	found, err := r.get(r.at("/report"))
	if err != nil {
		return err
	}
	return r.data(found)
}

func hardware(kind string) func(*request) error {
	return func(r *request) error {
		found, err := r.get(r.at("/hardware/" + kind))
		if err != nil {
			return err
		}
		return r.data(list(found))
	}
}

func syslog(r *request) error {
	q := r.R.URL.Query()
	query := proxmox.Form{{"limit", q.Get("limit")}}
	if query[0][1] == "" {
		query[0][1] = "100"
	}
	for _, name := range []string{"start", "since", "until", "service"} {
		if v := q.Get(name); v != "" {
			query.Add(name, v)
		}
	}
	lines, err := r.log(r.at("/syslog?" + query.Encode()))
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"data": lines, "total": len(lines)})
}

// log reads lines of a log, which Proxmox gives as {n, t}.
func (r *request) log(path string) ([]string, error) {
	raw, err := fetch[json.RawMessage](r, proxmox.Request{Path: path})
	if err != nil {
		return nil, err
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return []string{}, nil
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		var line struct{ T string }
		if json.Unmarshal(e, &out[i]) == nil {
			continue
		}
		if json.Unmarshal(e, &line) == nil && line.T != "" {
			out[i] = line.T
			continue
		}
		var b bytes.Buffer
		_ = json.Compact(&b, e)
		out[i] = b.String()
	}
	return out, nil
}

func disks(r *request) error {
	q := r.R.URL.Query()
	section, out := q.Get("section"), map[string]any{}
	wants := func(name string) bool { return section == "" || section == "all" || section == name }
	// What cannot be read is shown as empty, because many tokens may not read
	// all of it.
	table := func(path string, row func(Row) Row) []Row {
		found, _ := r.get(r.at("/disks/" + path))
		out := []Row{}
		for _, e := range rows(found) {
			out = append(out, row(e))
		}
		return out
	}
	if wants("disks") {
		out["disks"] = table("list", func(d Row) Row {
			return pick(d, "devpath", "serial", "size", "model", "vendor", "wwn", "health", "type", "rpm", "wearout", "gpt", "used", "osdid", "mounted", "filesystem")
		})
	}
	if wants("lvm") {
		out["lvm"] = table("lvm", func(g Row) Row {
			row := pick(g, "size", "free")
			for name, from := range map[string][2]string{"name": {"vg", "name"}, "lvcount": {"lvcount", "lv_count"}, "pvcount": {"pvcount", "pv_count"}} {
				first, second := g[from[0]], pick(g, from[1])
				if loose.Truthy(first) {
					row[name] = first
				} else if v, ok := second[from[1]]; ok {
					row[name] = v
				}
			}
			row["children"] = or(g["children"], g["pvs"], []any{})
			return row
		})
	}
	if wants("lvmthin") {
		out["lvmthin"] = table("lvmthin", func(p Row) Row {
			return pick(p, "lv", "vg", "lv_size", "used", "metadata_size", "metadata_used")
		})
	}
	if wants("directory") {
		out["directory"] = table("directory", func(d Row) Row { return pick(d, "path", "device", "options", "type", "unitfile") })
	}
	if wants("zfs") {
		pools := table("zfs", func(p Row) Row { return pick(p, "name", "size", "alloc", "free", "frag", "dedup", "health") })
		for _, p := range pools {
			found, _ := r.get(r.at("/disks/zfs/" + proxmox.Escape(field(loose.Object(p), "name"))))
			details, _ := found.(Row)
			p["state"], p["scan"], p["errors"], p["children"] = details["state"], details["scan"], details["errors"], list(details["children"])
		}
		out["zfs"] = pools
	}
	if disk := q.Get("disk"); disk != "" {
		out["smart"], _ = r.get(r.at("/disks/smart?disk=" + proxmox.Escape(disk)))
	}
	return r.data(out)
}

func subscription(r *request) error {
	s, err := fetch[Row](r, proxmox.Request{Path: r.at("/subscription")})
	if err != nil {
		return err
	}
	out := Row{"status": or(s["status"], "unknown"), "type": or(s["productname"], "Unknown"), "lastChecked": nil}
	for to, from := range map[string]string{"key": "key", "serverId": "serverid", "sockets": "sockets", "nextDueDate": "nextduedate", "level": "level", "url": "url", "regdate": "regdate"} {
		out[to] = or(s[from], nil)
	}
	if at, err := strconv.ParseInt(loose.Text(s["checktime"]), 10, 64); err == nil && at != 0 {
		out["lastChecked"] = web.Time{Time: time.Unix(at, 0)}
	}
	return r.data(out)
}

func checkSubscription(r *request) error { return r.changeSubscription(http.MethodPost, nil) }

func deleteSubscription(r *request) error { return r.changeSubscription(http.MethodDelete, nil) }

func setSubscription(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	if !loose.Truthy(in["key"]) {
		return api.Refuse(http.StatusBadRequest, "Subscription key is required")
	}
	return r.changeSubscription(http.MethodPut, proxmox.Form{{"key", text(in["key"])}})
}

// changeSubscription makes a change and answers with what the node says after
// it.
func (r *request) changeSubscription(method string, form any) error {
	q := proxmox.Request{Method: method, Path: r.at("/subscription"), Body: form}
	if method == http.MethodPost {
		q.ContentType = "application/x-www-form-urlencoded"
	}
	if _, err := fetch[any](r, q); err != nil {
		return err
	}
	return subscription(r)
}

// lost turns a connection that does not exist into a 404, for a route where
// Node does.
func lost(err error) error {
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return err
}
