package pbs

import (
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// yes reports whether the server says yes, as true or as 1.
func yes(v any) bool { return v == true || v == 1.0 }

// showJob is what every kind of job shows.
func showJob(kind string, j row) row {
	out := row{
		"type": kind, "enabled": !yes(j["disable"]), "schedule": or(j["schedule"], nil), "comment": or(j["comment"], ""), "ns": or(j["ns"], ""),
		"lastRunUpid": or(j["last-run-upid"], nil), "lastRunState": or(j["last-run-state"], nil), "lastRunEndtime": isoTime(j["last-run-endtime"]), "nextRun": isoTime(j["next-run"]),
	}
	copyFields(out, j, "id", "id", "maxDepth", "max-depth")
	return out
}

// jobs answers GET jobs: every job of the server. What cannot be read counts as
// empty, because a server without tapes, for one, has no such path.
func jobs(c *api.Call) error {
	s, err := openPart(c, "backup.job.view")
	if err != nil {
		return err
	}
	places, whole, err := s.shown(c)
	if err != nil {
		return err
	}
	read := func(path string) any {
		v, err := s.get(path)
		if err != nil {
			c.Log.Warn("cannot read the jobs of a backup server", "connection", s.conn.ID, "error", err)
		}
		return v
	}
	names := []string{}
	for _, r := range visible(objects(read("/admin/datastore")), places, whole) {
		if name := storeName(r); name != "" {
			names = append(names, name)
		}
	}
	found := each([]string{"/admin/sync", "/admin/verify", "/admin/prune"}, read)
	tapes := read("/config/tape-backup-job")
	if _, ok := tapes.([]any); !ok {
		tapes = read("/tape/backup")
	}
	garbage := each(names, func(name string) any { return read(datastore(name) + "/gc") })

	// keep shows the jobs of the namespaces the caller may see.
	keep := func(v any, kind string, show func(out, j row)) []row {
		out := []row{}
		for _, j := range objects(v) {
			if !whole && !slices.Contains(places, tenant.Namespace{Datastore: loose.Text(j["store"]), Namespace: loose.Text(j["ns"])}) {
				continue
			}
			shown := showJob(kind, j)
			raw := row{}
			copyFields(raw, j, pairs(j)...)
			if kind == "prune" {
				copyFields(raw, j, "datastore", "store")
			}
			shown["_raw"] = raw
			show(shown, j)
			out = append(out, shown)
		}
		return out
	}
	sync := keep(found[0], "sync", func(out, j row) {
		copyFields(out, j, "store", "store", "remote", "remote", "remoteStore", "remote-store", "rateLimit", "rate-limit")
		out["remoteNs"], out["owner"], out["removeVanished"], out["groupFilter"] = or(j["remote-ns"], ""), or(j["owner"], ""), yes(j["remove-vanished"]), or(j["group-filter"], []any{})
	})
	verify := keep(found[1], "verify", func(out, j row) {
		copyFields(out, j, "store", "store", "outdatedAfter", "outdated-after")
		out["ignoreVerified"], out["groupFilter"] = yes(j["ignore-verified"]), or(j["group-filter"], []any{})
	})
	prune := keep(found[2], "prune", func(out, j row) {
		copyFields(out, j, "datastore", "store", "keepLast", "keep-last", "keepHourly", "keep-hourly", "keepDaily", "keep-daily", "keepWeekly", "keep-weekly", "keepMonthly", "keep-monthly", "keepYearly", "keep-yearly")
	})
	tape := keep(tapes, "tape", func(out, j row) {
		copyFields(out, j, "store", "store", "pool", "pool", "drive", "drive", "notifyUser", "notify-user")
		out["ejectMedia"], out["exportMediaSet"], out["latestOnly"], out["groupFilter"] = yes(j["eject-media"]), yes(j["export-media-set"]), yes(j["latest-only"]), or(j["group-filter"], []any{})
	})
	gc := []row{}
	for i, v := range garbage {
		g, _ := v.(row)
		if v == nil {
			continue
		}
		raw := row{"datastore": names[i]}
		copyFields(raw, g, pairs(g)...)
		gc = append(gc, row{
			"id": "gc-" + loose.Text(raw["datastore"]), "type": "gc", "datastore": raw["datastore"], "schedule": or(g["schedule"], nil), "upid": or(g["upid"], nil), "status": or(g["status"], nil),
			"lastRunUpid": or(g["last-run-upid"], g["upid"], nil), "lastRunState": or(g["last-run-state"], nil), "lastRunEndtime": isoTime(g["last-run-endtime"]), "nextRun": isoTime(g["next-run"]), "_raw": raw,
		})
	}

	all := slices.Concat(sync, verify, prune, gc, tape)
	if all == nil {
		all = []row{}
	}
	disabled := 0
	states := map[string]int{"ok": 0, "error": 0, "warning": 0, "unknown": 0}
	for _, j := range all {
		if j["enabled"] == false {
			disabled++
		}
		state := loose.Text(j["lastRunState"])
		low := strings.ToLower(state)
		if state == "" {
			states["unknown"]++
		} else if _, known := states[low]; known && low != "unknown" && (state == low || state == strings.ToUpper(state)) {
			states[low]++
		}
	}
	return c.JSON(http.StatusOK, data{row{
		"jobs": row{"sync": sync, "verify": verify, "prune": prune, "gc": gc, "tape": tape, "all": all}, "datastores": names,
		"stats": row{"total": len(all), "enabled": len(all) - disabled, "disabled": disabled, "lastRunStates": states,
			"byType": row{"sync": len(sync), "verify": len(verify), "prune": len(prune), "gc": len(gc), "tape": len(tape)}},
	}})
}

// pairs names every field twice, for copyFields.
func pairs(r row) []string {
	out := make([]string, 0, 2*len(r))
	for k := range r {
		out = append(out, k, k)
	}
	return out
}
