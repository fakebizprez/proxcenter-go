package pbs

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// formatBytes writes a size as people read it: "1.5 GiB".
func formatBytes(n float64) string {
	if n == 0 || math.IsNaN(n) {
		return "0 B"
	}
	if n < 0 {
		return "NaN undefined" // as Node shows it
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	i := max(0, min(int(math.Floor(math.Log(n)/math.Log(1024))), len(units)-1))
	s := strconv.FormatFloat(n/math.Pow(1024, float64(i)), 'f', 2, 64)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".") + " " + units[i]
}

// visible keeps the datastores where the tenant has a namespace.
func visible(all []row, places []tenant.Namespace, whole bool) []row {
	if whole {
		return all
	}
	mine := stores(places)
	return slices.DeleteFunc(all, func(r row) bool { return !mine.Has(storeName(r)) })
}

// storeStatus asks for the status of each datastore. One without a name, or that
// cannot be read, has none.
func (s server) storeStatus(all []row) []row {
	return each(all, func(r row) row {
		name := storeName(r)
		if name == "" {
			return nil
		}
		v, err := s.get(datastore(name) + "/status")
		if err != nil {
			s.Log.Warn("cannot read the status of a datastore", "connection", s.conn.ID, "datastore", name, "error", err)
			return nil
		}
		status, _ := v.(row)
		if status == nil {
			status = row{}
		}
		return status
	})
}

func status(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	// This read shows whether the server is there. The others may fail.
	v, err := s.get("/version")
	if err != nil {
		return err
	}
	version, _ := v.(row)
	found := each([]string{"/status", "/admin/datastore"}, func(path string) any {
		v, err := s.get(path)
		if err != nil {
			c.Log.Warn("cannot read the state of a backup server", "connection", s.conn.ID, "error", err)
		}
		return v
	})
	now, _ := found[0].(row)
	all := visible(objects(found[1]), s.allowed, s.allowed == nil)
	var size, used float64
	for _, st := range s.storeStatus(all) {
		size, used = size+number(st["total"]), used+number(st["used"])
	}
	percent := 0.0
	if size > 0 {
		percent = loose.Round(used/size*100, 0)
	}
	return c.JSON(http.StatusOK, data{row{
		"status": or(now["status"], "unknown"), "version": or(version["version"], "unknown"), "release": or(version["release"], ""), "uptime": or(now["uptime"], 0),
		"bootInfo": or(now["boot-info"], nil), "cpuInfo": or(now["cpuinfo"], nil), "memory": or(now["memory"], nil), "load": or(now["load"], nil), "ksmsharing": or(now["ksmsharing"], nil),
		"datastoreCount": len(all), "totalSize": size, "totalUsed": used, "usagePercent": percent,
	}})
}

func datastores(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	places, whole, err := s.shown(c)
	if err != nil {
		return err
	}
	all, err := s.rows("/admin/datastore", false)
	if err != nil {
		return err
	}
	all = visible(all, places, whole)
	out := make([]row, len(all))
	for i, status := range s.storeStatus(all) {
		ds := all[i]
		total, used := number(or(status["total"], ds["total"], 0.0)), number(or(status["used"], ds["used"], 0.0))
		free := number(or(status["avail"], ds["avail"], total-used))
		percent := 0.0
		if total > 0 {
			percent = loose.Round(used/total*100, 0)
		}
		of := func(kind string) float64 {
			mine, _ := ds["counts"].(row)
			its, _ := status["counts"].(row)
			return number(or(mine[kind], its[kind], 0.0))
		}
		vm, ct, host := of("vm"), of("ct"), of("host")
		out[i] = row{
			"path": or(ds["path"], ""), "comment": or(ds["comment"], ""),
			"total": total, "used": used, "available": free, "usagePercent": percent,
			"totalFormatted": formatBytes(total), "usedFormatted": formatBytes(used), "availableFormatted": formatBytes(free),
			"counts": or(ds["counts"], status["counts"], row{}), "vmCount": vm, "ctCount": ct, "hostCount": host, "backupCount": vm + ct + host,
			"gcStatus": or(status["gc-status"], nil), "verifyStatus": or(status["verify-status"], nil),
		}
		if name := storeName(ds); name != "" {
			out[i]["name"] = name
		}
	}
	return c.JSON(http.StatusOK, data{out})
}

// archives are what a server keeps of a graph, from the finest to the longest.
// Each one ends now, and nothing in between can be asked for.
var archives = []struct {
	name        string
	depth, step int64
}{
	{"hour", 3600, 60}, {"day", 86400, 60}, {"week", 604800, 1800}, {"month", 2592000, 1800}, {"year", 31104000, 21600},
}

// span is a time from and to in seconds.
type span struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// readSpan reads the name of an archive or a time from and to. For the latter it
// picks the finest archive that reaches far enough back.
func readSpan(archive, from, to string, now int64) (string, *span) {
	f, ok := loose.Numeric(from)
	t, ok2 := loose.Numeric(to)
	f, t = math.Floor(f), math.Floor(t)
	if !ok || !ok2 || math.IsInf(f, 0) || math.IsInf(t, 0) || f <= 0 || t <= f {
		for _, a := range archives {
			if a.name == archive {
				return archive, nil
			}
		}
		return "hour", nil
	}
	longest := archives[len(archives)-1]
	s := &span{From: min(max(int64(min(f, 1e15)), now-longest.depth), now-1)}
	s.To = max(min(int64(min(t, 1e15)), now), s.From+1)
	for _, a := range archives {
		// The oldest point of an archive is one step inside it.
		if a.depth-a.step >= now-s.From {
			return a.name, s
		}
	}
	return longest.name, s
}

func pointTime(p row) (float64, bool) {
	t, ok := loose.Numeric(p["time"])
	return t, ok && t > 0 && !math.IsInf(t, 0)
}

// stepOf returns the seconds between the points, and the usual step of the
// archive when there are too few.
func stepOf(points []row, archive string) float64 {
	var gaps []float64
	last := 0.0
	for _, p := range points {
		if t, ok := pointTime(p); ok {
			if last > 0 && t > last {
				gaps = append(gaps, t-last)
			}
			last = t
		}
	}
	if len(gaps) > 0 {
		slices.Sort(gaps)
		return gaps[len(gaps)/2]
	}
	for _, a := range archives {
		if a.name == archive {
			return float64(a.step)
		}
	}
	return 60
}

// share is a part of a whole in percent, with two decimals.
func share(part, whole any) float64 {
	if number(whole) <= 0 {
		return 0
	}
	return loose.Round(number(part)/number(whole)*100, 2)
}

func serverGraph(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	average := or(q.Get("cf"), "AVERAGE").(string)
	archive, window := readSpan(or(q.Get("timeframe"), "hour").(string), q.Get("from"), q.Get("to"), time.Now().Unix())
	query := "?timeframe=" + proxmox.Escape(archive) + "&cf=" + proxmox.Escape(average)
	var points []row
	// The last two are where older servers have it.
	for _, path := range []string{node + "/rrd", "/status/rrd", "/rrd"} {
		if points, err = s.rows(path+query, false); err != nil {
			c.Log.Warn("cannot read a graph of a backup server", "connection", s.conn.ID, "error", err)
		}
		if len(points) > 0 {
			break
		}
	}
	if len(points) == 0 {
		return c.JSON(http.StatusOK, data{[]row{}})
	}
	series := []row{}
	for _, p := range points {
		if t, ok := pointTime(p); window != nil && (!ok || t < float64(window.From) || t > float64(window.To)) {
			continue
		}
		out := row{
			"cpu": loose.Round(number(p["cpu"])*100, 2), "iowait": loose.Round(number(p["iowait"])*100, 2),
			"memUsedPercent": share(p["memused"], p["memtotal"]), "swapUsedPercent": share(p["swapused"], p["swaptotal"]), "rootUsedPercent": share(p["rootused"], p["roottotal"]),
		}
		for _, name := range []string{"loadavg", "memtotal", "memused", "swaptotal", "swapused", "netin", "netout", "diskread", "diskwrite", "roottotal", "rootused"} {
			out[name] = or(p[name], 0)
		}
		copyFields(out, p, "time", "time")
		series = append(series, out)
	}
	return c.JSON(http.StatusOK, row{"data": series, "timeframe": archive, "cf": average,
		"meta": row{"timeframe": archive, "stepSeconds": stepOf(series, archive), "window": window, "points": len(series)}})
}

func storeGraph(c *api.Call) error {
	store := c.Param("store")
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	if s.allowed != nil && !stores(s.allowed).Has(store) {
		return api.Refuse(http.StatusForbidden, "Datastore not accessible for this tenant")
	}
	q := c.R.URL.Query()
	archive, average := or(q.Get("timeframe"), "hour"), or(q.Get("cf"), "AVERAGE")
	v, err := s.get(datastore(store) + "/rrd?timeframe=" + proxmox.Escape(archive.(string)) + "&cf=" + proxmox.Escape(average.(string)))
	if err != nil {
		c.Log.Warn("cannot read the graph of a datastore", "connection", s.conn.ID, "datastore", store, "error", err)
	}
	if v == nil {
		return c.JSON(http.StatusOK, data{[]row{}})
	}
	series := []row{}
	for _, p := range objects(v) {
		out := row{
			"total": or(p["total"], 0), "used": or(p["used"], 0), "available": or(p["avail"], number(p["total"])-number(p["used"])), "usedPercent": share(p["used"], p["total"]),
			"read": or(p["read_bytes"], p["read"], 0), "write": or(p["write_bytes"], p["write"], 0),
			"readIops": or(p["read_ios"], p["io-read"], p["io_read"], 0), "writeIops": or(p["write_ios"], p["io-write"], p["io_write"], 0),
		}
		copyFields(out, p, "time", "time")
		series = append(series, out)
	}
	return c.JSON(http.StatusOK, row{"data": series, "timeframe": archive, "cf": average, "store": store})
}

type day struct {
	Date       string  `json:"date"`
	Total      int     `json:"total"`
	VM         int     `json:"vm"`
	CT         int     `json:"ct"`
	Host       int     `json:"host"`
	Verified   int     `json:"verified"`
	Unverified int     `json:"unverified"`
	Size       float64 `json:"size"`
}

// trends counts the backups of each of the last days.
func trends(c *api.Call) error {
	s, err := openPart(c, "backup.view")
	if err != nil {
		return err
	}
	places, whole, err := s.shown(c)
	if err != nil {
		return err
	}
	days, ok := integer(or(c.R.URL.Query().Get("days"), "30").(string))
	if !ok {
		return api.Refuse(http.StatusInternalServerError, "Invalid time value")
	}
	days = max(-36500, min(days, 90))
	all, err := s.rows("/admin/datastore", false)
	if err != nil {
		return err
	}
	type backup struct {
		at       float64
		kind     string
		size     float64
		verified bool
	}
	var backups []backup
	for _, snaps := range each(visible(all, places, whole), func(r row) []row {
		name := storeName(r)
		if name == "" {
			return nil
		}
		names := slices.DeleteFunc(s.namespaces(name), func(ns string) bool {
			return !whole && !slices.Contains(places, tenant.Namespace{Datastore: name, Namespace: ns})
		})
		type found struct {
			rows []row
			err  error
		}
		var out []row
		for _, f := range each(names, func(ns string) found { rows, err := s.snapshots(name, ns); return found{rows, err} }) {
			if f.err != nil {
				// One namespace that fails hides its whole datastore, as in Node.
				c.Log.Warn("cannot read the backups of a datastore", "connection", s.conn.ID, "datastore", name, "error", f.err)
				return nil
			}
			out = append(out, f.rows...)
		}
		return out
	}) {
		for _, r := range snaps {
			check, _ := r["verification"].(row)
			backups = append(backups, backup{number(r["backup-time"]), loose.Text(r["backup-type"]), number(r["size"]), check["state"] == "ok"})
		}
	}

	now := time.Now()
	local := now.In(zone(c.Kit))
	first := time.Date(local.Year(), local.Month(), local.Day()-int(days), 0, 0, 0, 0, local.Location())
	list := make([]day, max(days, 0)) // oldest first
	byDate := map[string]*day{}
	for i := range list {
		list[i].Date = local.AddDate(0, 0, i-len(list)+1).UTC().Format(time.DateOnly)
		byDate[list[i].Date] = &list[i]
	}
	kinds := map[string]int{"vm": 0, "ct": 0, "host": 0}
	for _, b := range backups {
		if _, known := kinds[b.kind]; known {
			kinds[b.kind]++
		}
		d := byDate[time.Unix(int64(b.at), 0).UTC().Format(time.DateOnly)]
		if d == nil || b.at < float64(first.Unix()) {
			continue
		}
		d.Total++
		d.Size += b.size
		switch b.kind {
		case "vm":
			d.VM++
		case "ct":
			d.CT++
		case "host":
			d.Host++
		}
		if b.verified {
			d.Verified++
		} else {
			d.Unverified++
		}
	}
	return c.JSON(http.StatusOK, data{row{"daily": list, "typeDistribution": kinds, "totalBackups": len(backups),
		"period": row{"days": days, "from": first.UTC().Format(time.DateOnly), "to": now.UTC().Format(time.DateOnly)}}})
}

// namespaces lists the namespaces of a datastore, the root one first. An old
// server has no others.
func (s server) namespaces(store string) []string {
	names := []string{""}
	rows, _ := s.rows(datastore(store)+"/namespace", false)
	for _, r := range rows {
		if ns := loose.Text(r["ns"]); ns != "" {
			names = append(names, ns)
		}
	}
	return names
}

func (s server) snapshots(store, ns string) ([]row, error) {
	return s.rows(datastore(store)+"/snapshots"+inNamespace(ns), true)
}
