package harness

import (
	"testing"
	"time"
)

func init() {
	scenarios["backup-server-overview"] = bkOverview()
	scenarios["backup-server-overview-odd"] = bkOverviewOdd()
	scenarios["backup-server-list"] = bkList()
	scenarios["backup-server-jobs"] = bkJobs()
	scenarios["backup-server-job-changes"] = bkJobChanges()
	scenarios["backup-server-job-runs"] = bkJobRuns()
	scenarios["backup-items"] = bkItems()
	scenarios["backup-item-changes"] = bkItemChanges()
	for _, name := range []string{"backup-server-tokens", "public-backups"} {
		licensed[name] = true
	}
	scenarios["backup-server-tokens"] = bkTokens()
	scenarios["public-backups"] = bkPublic()
	scenarios["backup-storages"] = bkStorages()
	scenarios["backup-coverage"] = bkCoverage()
}

// bkSecondVDC gives acme a second vDC with the root namespace of the datastore
// empty.
const bkSecondVDC = `WITH v AS (INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-two', 'acme', 'c-two', 'Second', 'second', 'two') RETURNING id)
	INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) SELECT 'b3', id, 'c-pbs', 'empty', '' FROM v`

// bkRecent gives every namespace of main backups of the last days.
func bkRecent(t testing.TB, s *Side) {
	bkDays(t, s)
	at := func(days int) int { return int(bkAgo(days)) }
	s.PBS.Answer("GET /admin/datastore/main/snapshots", list{
		pbsSnapshot("vm", "100", at(1), obj{"verification": obj{"state": "ok"}}, "a"), pbsSnapshot("vm", "100", at(1), nil, "a", "b"),
		pbsSnapshot("ct", "200", at(3), obj{"verification": obj{"state": "failed"}}), pbsSnapshot("host", "h", at(29), nil), pbsSnapshot("host", "h", at(60), nil), obj{"backup-type": "odd", "backup-time": at(2)}, obj{}})
	s.PBS.Answer("GET /admin/datastore/main/snapshots?ns=tenant-a", list{pbsSnapshot("vm", "100", at(2), nil, "a")})
	s.PBS.Answer("GET /admin/datastore/main/snapshots?ns=tenant-b", list{pbsSnapshot("vm", "100", at(4), nil, "a")})
}

// bkGraph gives the graph of the server, and the times {{from}}, {{middle}} and {{to}}.
func bkGraph(_ testing.TB, s *Side) {
	now := time.Now().Truncate(time.Hour).Unix()
	points := list{}
	for i, name := range []string{"from", "middle", "to"} {
		at := now - int64(3-i)*7200
		s.variables[name] = encode(at)
		s.mask.numbers[encode(at)] = "<" + name + ">"
		points = append(points, obj{"time": at, "cpu": 0.12345, "iowait": 0.001, "loadavg": 0.5, "memtotal": 3000, "memused": 1000, "swaptotal": 0, "netin": 1.5, "netout": 2, "diskread": 3, "diskwrite": 4, "roottotal": 7, "rootused": 2})
	}
	s.PBS.Answer("GET /nodes/localhost/rrd", append(points, obj{"cpu": 1, "swaptotal": 4, "swapused": 1}))
}

func bkOverview() []Step {
	const stores, rrd, store, trends = "/datastores", "/rrd", "/datastores/main/rrd", "/backups/trends"
	get := func(name, path string) Step { return tnGet(name, "admin", bkPBS+path, 200) }
	steps := bkStage("nobody", "elsewhere", "acme", "other")
	steps = cnJoin(steps, get("set the stage", "/info").tnBefore(cnAll(tnSQL(tnSecondConnection, bkSecondVDC), bkRecent, bkGraph)))
	for _, p := range []string{"/status", stores, rrd, store, trends} {
		steps = cnJoin(steps, get("GET "+p, p), bkRefused("GET", bkPBS+p, nil),
			tnGet("GET "+p+" as a tenant", "acme", bkPBS+p, 200), tnGet("GET "+p+" as another tenant", "other", bkPBS+p, 200))
	}
	return cnJoin(steps,
		bkView(tnGet("datastores", "acme", bkPBS+stores, 200), "v-two"),
		bkView(tnGet("status", "acme", bkPBS+"/status", 200), "v-two"),
		bkView(tnGet("trends", "acme", bkPBS+trends, 200), "v-two"),
		tnGet("the graph of a datastore of nobody as a tenant", "other", bkPBS+"/datastores/empty/rrd", 403),
		get("the graph of a datastore that is not there", "/datastores/nope/rrd"),
		get("the graph of a datastore, odd", store+"?timeframe=decade&cf=MAX"),
		get("the graph between two times", rrd+"?from={{middle}}&to={{to}}&timeframe=year"),
		get("the graph between two times, back to front", rrd+"?from={{to}}&to={{from}}&timeframe=week&cf=MAX"),
		get("the graph of an odd span", rrd+"?timeframe=decade&from=x"),
		get("trends of a week", trends+"?days=7"),
		get("trends of many days", trends+"?days=1000"),
		get("trends of no days", trends+"?days=0"),
		tnGet("trends of a word", "admin", bkPBS+trends+"?days=x", 500).tnBut("backup server", "Go looks at the number of days before it asks the server."),
		tnLost("the database is lost", "acme", bkPBS+stores).tnBut("body.error", tnHidden),
	)
}

func bkOverviewOdd() []Step {
	steps := bkStage("other", "acme")
	last := len(steps) - 1
	steps[last].Before = tnBoth(steps[last].Before, bkOddServers("403", "null", "object", "none"))
	for _, p := range []string{"/status", "/datastores", "/rrd", "/datastores/main/rrd", "/backups/trends?days=1", "/backups", "/jobs"} {
		for _, server := range []string{"c-403", "c-null", "c-none"} {
			s := Step{Name: "GET " + p + " of " + server, As: "admin", Method: "GET", Path: "/api/v1/pbs/" + server + p}
			if server == "c-403" && p == "/status" {
				s.Before = bkDays
			}
			if server != "c-403" && p == "/backups" {
				s = s.tnBut("body.error", tnHidden)
			}
			steps = append(steps, s)
		}
		steps = append(steps, Step{Name: "GET " + p + " of a server the tenant has no part in", As: "acme", Method: "GET", Path: "/api/v1/pbs/c-403" + p, Status: 403},
			Step{Name: "GET " + p + " of an unknown server", As: "admin", Method: "GET", Path: "/api/v1/pbs/nope" + p, Status: 500})
	}
	get := func(name, path string) Step { return tnGet(name, "admin", bkPBS+path, 200) }
	return cnJoin(steps,
		get("the old graph", "/rrd").tnBefore(cnPBS("GET /nodes/localhost/rrd", list{}, "GET /status/rrd", list{}, "GET /rrd", list{obj{"time": 1765670400, "cpu": 1}, obj{"time": 1765670460}, obj{"time": 1765670520}})),
		get("datastores with counts", "/datastores").tnBefore(cnPBS("GET /admin/datastore", list{obj{"name": "main", "counts": obj{"vm": 3, "ct": 2}, "path": "/mnt/x", "comment": "c"}, obj{"store": "gone", "total": 1000, "used": 250}, obj{"path": "/unnamed"}})),
		get("status with odd datastores", "/status"),
		get("status as before version 4", "/status").tnBefore(cnPBS("GET /status", obj{"status": "ok", "uptime": 5, "load": list{1}, "memory": obj{"total": 5}, "cpuinfo": obj{"cpus": 1}, "boot-info": obj{"mode": "efi"}, "ksmsharing": 1})),
		tnGet("status as an owner", "other", "/api/v1/pbs/c-own/status", 200).tnBefore(tnSQL(`DELETE FROM vdcs WHERE id = 'v-globex'`, `UPDATE tenants SET operating_model = 'msp' WHERE id = 'globex'`,
			`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'c-own', 'globex', 'own', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = 'c-pbs'`)),
		tnGet("services as an owner", "other", "/api/v1/pbs/c-own/services", 200),
		tnGet("status of the server of someone else as an owner", "other", bkPBS+"/status", 403),
		tnGet("status while the server is down", "admin", bkPBS+"/status", 500).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
	)
}

func bkList() []Step {
	const path = bkPBS + "/backups"
	get := func(name, query string) Step { return tnGet(name, "admin", path+query, 200) }
	german := func(s Step) Step { s.Header = map[string]string{"Cookie": "NEXT_LOCALE=de"}; return s }
	return cnJoin(bkStage("nobody", "elsewhere", "acme", "other"),
		get("list", "").tnBefore(cnAll(tnSQL(tnSecondConnection, bkSecondVDC), func(_ testing.TB, s *Side) {
			s.PBS.Answer("GET /admin/datastore/main/snapshots", list{
				pbsSnapshot("vm", "100", pbsDay2, obj{"comment": " web ", "protected": true, "verification": obj{"state": "ok", "upid": "UPID:x", "last-run": pbsDay2 + 5}}, "qemu-server.conf.blob", "drive-scsi0.img.fidx"),
				pbsSnapshot("vm", "100", pbsDay1, obj{"verification": obj{"state": "failed", "upid": "UPID:y"}}, "a"),
				pbsSnapshot("ct", "20", pbsDay1+60, nil, "pct.conf.blob"), pbsSnapshot("ct", "3", pbsDay1+120, nil), pbsSnapshot("host", "Pve", pbsDay1, nil),
				obj{"backup-type": "host", "backup-id": "bare"}})
		})),
		bkRefused("GET", path, nil),
		get("list from the cache", "?page=1&pageSize=2"),
		get("list the second page", "?page=2&pageSize=2"),
		get("list past the end", "?page=9&pageSize=2"),
		get("list a page before the first", "?page=-1&pageSize=2"),
		get("list words for pages", "?page=x&pageSize=y"),
		get("list pages of nothing", "?pageSize=0"),
		get("list one datastore", "?datastore=empty"),
		get("list the root namespace", "?namespace="),
		get("list one namespace", "?namespace=tenant-b"),
		get("list one kind", "?type=ct"),
		get("search a note", "?search=WEB"),
		get("search a number", "?search=100&type=vm&slim=1"),
		get("list by machine", "?groupBy=machine&pageSize=2"),
		get("list by machine, second page", "?groupBy=machine&pageSize=2&page=2"),
		german(get("list again in German", "?noCache=1&pageSize=1")),
		tnGet("list as a tenant", "acme", path, 200),
		tnGet("list the namespace of another tenant", "acme", path+"?namespace=tenant-b", 200),
		bkView(tnGet("list", "acme", path, 200), "v-two"),
		tnGet("list as another tenant", "other", path, 200),
		get("list while one datastore cannot be read", "?noCache=1&pageSize=1").tnBefore(cnPBS("GET /admin/datastore", list{obj{"store": "gone"}, obj{"name": "main"}, obj{}})),
		get("list what was kept with its warnings", "?pageSize=1"),
		tnGet("list while the server is down", "admin", path+"?noCache=1", 500).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		get("list what was kept while the server is down", "?pageSize=1"),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func bkJobs() []Step {
	const path = bkPBS + "/jobs"
	job := func(more obj) obj {
		out := obj{"id": "x", "store": "main", "schedule": "daily", "last-run-state": "ERROR", "last-run-endtime": pbsDay1, "next-run": pbsDay2}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	return cnJoin(bkStage("nobody", "elsewhere", "acme", "other"),
		tnGet("list", "admin", path, 200).tnBefore(tnSQL(tnSecondConnection, bkSecondVDC)),
		bkRefused("GET", path, nil),
		tnGet("list as a tenant without jobs", "acme", path, 200),
		tnGet("list many", "admin", path, 200).tnBefore(cnPBS(
			"GET /admin/sync", list{job(obj{"ns": "tenant-a", "disable": true, "remove-vanished": 1, "remote-ns": "r", "rate-limit": 5, "max-depth": 0, "group-filter": list{"all"}}), job(obj{"ns": "tenant-b"}), job(nil), job(obj{"store": "empty"})},
			"GET /admin/verify", list{job(obj{"ns": "tenant-a", "ignore-verified": 1, "disable": 1, "outdated-after": 0, "last-run-state": "ok"}), job(obj{"ns": "tenant-b", "last-run-state": "WARNING"})},
			"GET /admin/prune", list{job(obj{"ns": "tenant-a", "keep-last": 1, "keep-hourly": 2, "keep-daily": 3, "keep-weekly": 4, "keep-monthly": 5, "keep-yearly": 6, "comment": "c"}), job(obj{"ns": "tenant-b", "last-run-state": "warning"}), obj{}},
			"GET /config/tape-backup-job", list{job(obj{"ns": "tenant-a", "pool": "p", "drive": "d", "export-media-set": true}), job(obj{"ns": "tenant-b"})})),
		tnGet("list as a tenant", "acme", path, 200),
		tnGet("list as another tenant", "other", path, 200),
		bkView(tnGet("list", "acme", path, 200), "v-two"),
		tnGet("list with little to read", "admin", path, 200).tnBefore(cnPBS("GET /admin/sync", nil, "GET /admin/verify", list{}, "GET /admin/prune", list{}, "GET /config/tape-backup-job", obj{"a": 1}, "GET /tape/backup", list{job(nil)}, "GET /admin/datastore", list{obj{"name": "main"}, obj{"store": "gone"}, obj{}})),
		tnGet("list while the server is down", "admin", path, 200).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

var bkJobBodies = map[string]obj{
	"sync":   {"id": "j1", "store": "main", "remote": "offsite", "remoteStore": "tank"},
	"verify": {"id": "j1", "store": "main"},
	"prune":  {"id": "j1", "store": "main", "schedule": "daily"},
	"tape":   {"id": "j1", "store": "main", "pool": "weekly", "drive": "lto"},
}

func bkJobChanges() []Step {
	steps := bkStage("nobody", "elsewhere", "acme")
	more := map[string][2]obj{ // everything, and everything emptied
		"sync": {{"remoteNs": "r", "schedule": "hourly", "removeVanished": 1, "ns": "a", "comment": "c", "maxDepth": "3", "disable": 0, "more": true},
			{"store": "", "remote": nil, "remoteStore": "", "remoteNs": "", "schedule": nil, "removeVanished": nil, "disable": "x", "ns": "", "comment": "", "maxDepth": ""}},
		"verify": {{"schedule": "daily", "ignoreVerified": "", "outdatedAfter": "30", "ns": "a", "comment": "c", "maxDepth": 0, "disable": true},
			{"store": "", "schedule": "", "ignoreVerified": false, "outdatedAfter": nil, "disable": nil, "ns": nil, "comment": nil, "maxDepth": nil}},
		"prune": {{"disable": 1, "keepLast": 3, "keepHourly": "4", "keepDaily": 0, "keepWeekly": -1, "keepMonthly": "x", "keepYearly": nil, "ns": "a", "comment": "c", "maxDepth": "deep"},
			{"store": "", "datastore": "other", "schedule": "", "keepLast": 0, "keepHourly": "", "keepDaily": nil, "keepWeekly": "5", "keepMonthly": "x", "ns": ""}},
		"tape": {{"schedule": "sat", "notifyUser": "root@pam", "ejectMedia": true, "exportMediaSet": 1, "latestOnly": 0, "ns": "a", "comment": "c", "maxDepth": 7, "disable": true},
			{"store": "", "pool": "", "drive": "", "schedule": "", "notifyUser": "", "ejectMedia": false, "exportMediaSet": nil, "latestOnly": "x", "comment": ""}},
	}
	for _, kind := range []string{"sync", "verify", "prune", "tape"} {
		path := bkPBS + "/jobs/" + kind
		all := obj{}
		for k, v := range bkJobBodies[kind] {
			all[k] = v
		}
		for k, v := range more[kind][0] {
			all[k] = v
		}
		steps = cnJoin(steps,
			bkRefused("POST", path, bkJobBodies[kind]),
			tnSend("add a "+kind+" job as a tenant", "acme", "POST", path, bkJobBodies[kind], 404),
			tnSend("add a "+kind+" job", "admin", "POST", path, bkJobBodies[kind], 200),
			tnSend("add a "+kind+" job with everything", "admin", "POST", path, all, 200),
			tnSend("add a "+kind+" job with nothing", "admin", "POST", path, obj{"id": "j1"}, 400),
			tnSend("change a "+kind+" job", "admin", "PUT", path+"/j1", all, 200),
			tnSend("empty a "+kind+" job", "admin", "PUT", path+"/j1", more[kind][1], 200))
	}
	return cnJoin(steps,
		tnRaw("add a job with broken JSON", "admin", "POST", bkPBS+"/jobs/sync", "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("add a job with null", "admin", "POST", bkPBS+"/jobs/sync", "null", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("add a job on an unknown server", "admin", "POST", "/api/v1/pbs/nope/jobs/sync", bkJobBodies["sync"], 404),
	)
}

func bkJobRuns() []Step {
	steps := bkStage("nobody", "elsewhere", "acme")
	for _, kind := range []string{"sync", "verify", "prune", "tape"} {
		path := bkPBS + "/jobs/" + kind
		steps = cnJoin(steps,
			bkRefused("PUT", path+"/j1", obj{"comment": "x"}),
			bkRefused("DELETE", path+"/j1", nil),
			tnSend("change a "+kind+" job as a tenant", "acme", "PUT", path+"/j1", obj{"comment": "x"}, 404),
			tnSend("delete a "+kind+" job as a tenant", "acme", "DELETE", path+"/j1", nil, 404),
			tnSend("delete a "+kind+" job", "admin", "DELETE", path+"/j1", nil, 200))
	}
	for _, run := range [][2]string{{"sync", "s-offsite"}, {"verify", "v-nightly"}, {"tape", "t-weekly"}, {"gc", "gc-main"}} {
		path := bkPBS + "/jobs/" + run[0] + "/" + run[1] + "/run"
		steps = cnJoin(steps, bkRefused("POST", path, nil),
			tnSend("run a "+run[0]+" job as a tenant", "acme", "POST", path, nil, 500),
			tnSend("run a "+run[0]+" job", "admin", "POST", path, nil, 200))
	}
	odd := func(name, method, path string, body any) Step {
		return tnSend(name, "admin", method, bkPBS+path, body, 500).tnBut("status", bkFormOnly, "body", bkFormOnly, "backup server", bkFormOnly, "database.audit_logs.added.0", bkFormOnly)
	}
	return cnJoin(steps,
		tnSend("collect garbage by the name of the datastore", "admin", "POST", bkPBS+"/jobs/gc/main/run", nil, 200),
		tnSend("change an unknown job", "admin", "PUT", bkPBS+"/jobs/sync/nope", obj{"comment": "x"}, 500),
		tnSend("delete an unknown job", "admin", "DELETE", bkPBS+"/jobs/sync/nope", nil, 500),
		tnSend("run an unknown job", "admin", "POST", bkPBS+"/jobs/sync/nope/run", nil, 500),
		odd("change a job with an odd name", "PUT", "/jobs/sync/a%2Fb", obj{"comment": "x"}),
		odd("delete a job with an odd name", "DELETE", "/jobs/sync/a%2Fb", nil),
		odd("run a job with an odd name", "POST", "/jobs/sync/a%2Fb/run", nil),
	)
}

const (
	bkID    = "main%2Fvm%2F100%2F1765756800"
	bkMine  = "main%2Ftenant-a%2Fvm%2F100%2F1765756800"
	bkOther = "main%2Ftenant-b%2Fvm%2F100%2F1765670400"
)

func bkItems() []Step {
	const backups = bkPBS + "/backups/"
	const content, file = "/content", "/download?file=qemu-server.conf.blob"
	catalog := list{obj{"filename": "etc", "type": "d", "leaf": false}, obj{"text": "Zed", "type": "f", "size": 1536, "mtime": 1765670400, "leaf": true}, obj{"filename": "alpha", "type": "f", "size": 0, "mtime": 0},
		obj{"filename": "link", "type": "l"}, obj{"filename": "hard", "type": "h", "size": 5}, obj{"filename": "Bin", "leaf": false}, obj{"type": "f"}}
	steps := bkStage("nobody", "elsewhere", "acme", "other")
	last := len(steps) - 1
	steps[last].Before = cnAll(steps[last].Before, bkOddServers("400", "403", "text"),
		cnPBS("GET /admin/datastore/main/catalog", catalog, "GET /admin/datastore/main/download-decoded", []byte("name: web\ncores: 4\n\x00")))
	for _, p := range []string{content, file} {
		steps = cnJoin(steps,
			tnGet("open "+p, "admin", backups+bkID+p, 200),
			bkRefused("GET", backups+bkID+p, nil),
			tnGet("open "+p+" as a tenant", "acme", backups+bkMine+p, 200),
			tnGet("open "+p+" of another tenant", "acme", backups+bkOther+p, 403),
			tnGet("open "+p+" of nobody as a tenant", "acme", backups+bkID+p, 403),
			tnGet("open "+p+" in another datastore as a tenant", "acme", backups+"empty%2Ftenant-a%2Fvm%2F100%2F1765756800"+p, 403),
			tnGet("open "+p+" of a tenant as the other", "other", backups+bkMine+p, 403),
			tnGet("open "+p+" with half an id", "admin", backups+"main%2F100"+p, 400),
			tnGet("open "+p+" with an id escaped twice", "admin", backups+"main%252Fvm%252F100%252F1"+p, 400),
			Step{Name: "open " + p + " on an unknown server", As: "admin", Method: "GET", Path: "/api/v1/pbs/nope/backups/" + bkID + p, Status: 500},
			Step{Name: "open " + p + " that the token may not", As: "admin", Method: "GET", Path: "/api/v1/pbs/c-403/backups/" + bkID + p},
			Step{Name: "open " + p + " of a server that talks nonsense", As: "admin", Method: "GET", Path: "/api/v1/pbs/c-text/backups/" + bkID + p})
	}
	const archive = "?archive=root.pxar.didx"
	return cnJoin(steps,
		tnGet("another namespace in the query as a tenant", "acme", backups+bkMine+content+"?ns=tenant-b", 403),
		tnGet("the own namespace in the query", "acme", backups+bkID+content+"?ns=tenant-a", 200),
		tnGet("another namespace of a file in the query as a tenant", "acme", backups+bkMine+file+"&ns=tenant-b", 403),
		tnGet("a backup of another time", "admin", backups+"main%2Fvm%2F100%2F5"+content, 404),
		tnGet("an archive", "admin", backups+bkID+content+archive, 200),
		tnGet("a folder of an archive", "admin", backups+bkID+content+archive+"&filepath=/etc/caf%C3%A9", 200),
		tnGet("an archive as a tenant", "acme", backups+bkMine+content+archive, 200),
		tnGet("an archive of another tenant", "acme", backups+bkOther+content+archive, 403),
		tnGet("an archive the token may not open", "admin", "/api/v1/pbs/c-403/backups/"+bkID+content+archive, 200),
		tnGet("a file without a name", "admin", backups+bkID+"/download", 400),
		tnGet("a disk", "admin", backups+bkID+"/download?file=drive-scsi0.img.fidx", 400),
		tnGet("a file with an odd name", "admin", backups+bkID+"/download?file=a%22b%20c.blob", 200),
		tnGet("a file that is not there", "admin", backups+"empty%2Fvm%2F1%2F1"+file, 404),
		tnGet("a file while the server is down", "admin", backups+bkID+file, 500).tnBefore(cnBreakPBS(Down)).tnBut("backup server", tnRepeated),
		tnLost("the database is lost", "admin", backups+bkID+content).tnBut("body.error", tnHidden),
	)
}

func bkItemChanges() []Step {
	const backups = bkPBS + "/backups/"
	remove := func(name, as, path string, status int) Step { return tnSend(name, as, "DELETE", path, nil, status) }
	verify := func(name, as, path string, status int) Step {
		return tnSend(name, as, "POST", path+"/verify", nil, status)
	}
	steps := bkStage("nobody", "elsewhere", "acme", "other")
	last := len(steps) - 1
	steps[last].Before = cnAll(steps[last].Before, bkOddServers("400", "403"))
	steps = cnJoin(steps, tnGet("fill the cache", "admin", backups[:len(backups)-1]+"?pageSize=1", 200),
		bkRefused("DELETE", backups+bkID, nil), bkRefused("POST", backups+bkID+"/verify", nil))
	for _, try := range []struct {
		what string
		do   func(name, as, path string, status int) Step
	}{{"delete", remove}, {"verify", verify}} {
		steps = cnJoin(steps,
			try.do(try.what+" a backup of another tenant", "acme", backups+bkOther, 403),
			try.do(try.what+" a backup of nobody as a tenant", "acme", backups+bkID, 403),
			try.do(try.what+" a backup of a tenant as the other", "other", backups+bkMine, 403),
			try.do(try.what+" with half an id", "admin", backups+"main%2F100", 400),
			try.do(try.what+" with an id escaped twice", "admin", backups+"main%252Fvm%252F100%252F1", 400),
			try.do(try.what+" a backup as a tenant", "acme", backups+bkMine, 200),
			try.do(try.what+" a backup", "admin", backups+bkID, 200),
			try.do(try.what+" a backup at an odd time", "admin", backups+"main%2Fvm%2F100%2F0x10", 200),
			try.do(try.what+" a protected backup", "admin", "/api/v1/pbs/c-400/backups/"+bkID, 500),
			try.do(try.what+" a backup the token may not", "admin", "/api/v1/pbs/c-403/backups/"+bkID, 500),
			try.do(try.what+" on an unknown server", "admin", "/api/v1/pbs/nope/backups/"+bkID, 500),
			try.do(try.what+" in a datastore that is not there", "admin", backups+"nope%2Fvm%2F100%2F1", 500))
	}
	return cnJoin(steps,
		tnSend("delete with another namespace in the query", "acme", "DELETE", backups+bkMine+"?ns=tenant-b", nil, 403),
		tnSend("delete with the own namespace in the query", "acme", "DELETE", backups+bkID+"?ns=tenant-a", nil, 200),
		tnSend("verify with another namespace in the query", "acme", "POST", backups+bkMine+"/verify?ns=tenant-b", nil, 403),
		tnGet("the cache is empty after a deletion", "admin", backups[:len(backups)-1]+"?pageSize=1", 200),
		remove("delete while the server is down", "admin", backups+bkID, 500).tnBefore(cnBreakPBS(Down)),
		verify("verify while the server is down", "admin", backups+bkID, 500),
	)
}

func bkTokens() []Step {
	const backups = bkPBS + "/backups"
	steps := cnJoin(bkStage(),
		tnGet("list", "", backups+"?pageSize=1", 200).tnWith("reader").tnBefore(tnTokens("reader: backups:read", "writer: backups:write", "eraser: backups:delete", "narrow: backups:read backups:write backups:delete", "guests: vms:read")),
		tnGet("list on a server outside the token", "", backups, 403).tnWith("narrow"),
		tnGet("list without the scope", "", backups, 403).tnWith("guests"),
		tnSend("delete", "", "DELETE", backups+"/"+bkID, nil, 200).tnWith("eraser"),
		tnSend("delete without the scope", "", "DELETE", backups+"/"+bkID, nil, 403).tnWith("writer"),
		tnSend("delete on a server outside the token", "", "DELETE", backups+"/"+bkID, nil, 403).tnWith("narrow"),
		tnSend("verify", "", "POST", backups+"/"+bkID+"/verify", nil, 200).tnWith("writer"),
		tnSend("verify without the scope", "", "POST", backups+"/"+bkID+"/verify", nil, 403).tnWith("reader"),
		Step{Name: "read what tokens may not", Method: "GET", Path: bkPBS + "/services"}.tnWith("reader"),
		tnGet("list the jobs, which tokens may not", "", bkPBS+"/jobs", 401).tnWith("reader"))
	for _, kind := range []string{"sync", "verify", "prune", "tape"} {
		path := bkPBS + "/jobs/" + kind
		steps = cnJoin(steps,
			tnSend("add a "+kind+" job", "", "POST", path, bkJobBodies[kind], 200).tnWith("writer"),
			tnSend("change a "+kind+" job", "", "PUT", path+"/j1", obj{"comment": "x"}, 200).tnWith("writer"),
			tnSend("delete a "+kind+" job", "", "DELETE", path+"/j1", nil, 200).tnWith("writer"),
			tnSend("add a "+kind+" job without the scope", "", "POST", path, bkJobBodies[kind], 403).tnWith("reader"),
			tnSend("add a "+kind+" job on a server outside the token", "", "POST", path, bkJobBodies[kind], 403).tnWith("narrow"))
	}
	for _, run := range [][2]string{{"sync", "s-offsite"}, {"verify", "v-nightly"}, {"tape", "t-weekly"}, {"gc", "gc-main"}} {
		path := bkPBS + "/jobs/" + run[0] + "/" + run[1] + "/run"
		steps = cnJoin(steps, tnSend("run a "+run[0]+" job", "", "POST", path, nil, 200).tnWith("writer"),
			tnSend("run a "+run[0]+" job without the scope", "", "POST", path, nil, 403).tnWith("reader"))
	}
	return steps
}

const (
	bkLive     = "Node answers from its inventory cache, which is empty at first and may be old. Go asks the clusters."
	bkOnlySeen = "Node shows every guest of the tenant to anyone with backup.view on any one object. Go shows the guests where the caller holds it."
)

func bkPublic() []Step {
	const path = "/api/v1/public/backups"
	live := func(s Step) Step { return s.tnBut("proxmox", bkLive) }
	cold := func(s Step) Step {
		return s.tnBut("proxmox", bkLive, "backup server", bkLive, "body.data.pending", bkLive)
	}
	return cnJoin(bkStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		cold(tnGet("before the cache is warm", "admin", path, 200).tnBefore(cnAll(tnSQL(tnSecondConnection), tnTokens("reader: backups:read", "narrow: backups:read", "guests: vms:read"), cnMeasured("ageSeconds"),
			cnPBS("GET /admin/datastore/main/snapshots?ns=tenant-a", list{pbsSnapshot("vm", "100", pbsDay2+5, obj{"verification": obj{"state": "ok"}}, "a")})))).cnAlso("body.data.guests", bkLive, "database", "Node writes the nodes of a cluster into its vDCs while it reads the inventory."),
		live(tnGet("every guest", "admin", path, 200)),
		tnGet("every guest as a visitor", "", path, 401),
		tnGet("every guest without the permission", "nobody", path, 403),
		live(tnGet("every guest with a grant on another connection", "elsewhere", path, 200)).cnAlso("body.data.guests", bkOnlySeen),
		cold(tnGet("every guest as a tenant, before the cache is warm", "acme", path, 200)).cnAlso("body.data.guests", bkLive),
		live(tnGet("every guest as a tenant", "acme", path, 200)),
		live(tnGet("every guest as a tenant with a grant on another connection", "acme-else", path, 200)).cnAlso("body.data.guests", bkOnlySeen),
		cold(tnGet("every guest as another tenant, before the cache is warm", "other", path, 200)),
		live(tnGet("every guest as another tenant", "other", path, 200)),
		live(tnGet("every guest with a token", "", path, 200).tnWith("reader")),
		live(tnGet("every guest with a token for one cluster", "", path, 200).tnWith("narrow")),
		tnGet("every guest without the scope", "", path, 403).tnWith("guests"),
		tnLost("the database is lost", "admin", path).tnBut("body", "Node sends an empty answer.", "headers.Content-Type", "Node sends an empty answer."),
	)
}

const bkOnce = "Node asks for the list of storages again for each Backup Server storage. Go asks once."

func bkStorages() []Step {
	const all, some = "/api/v1/pbs-storages", bkPBS + "/pve-storages?datastore=main"
	print := "46:81:74:FD:18:AE:99:0A:0A:1E:10:56:8E:30:F9:81:9A:8A:CD:23:22:4C:31:9F:4E:C3:EB:4F:6F:29:80:D9"
	st := func(name, server string, more obj) obj {
		out := obj{"storage": name, "type": "pbs", "server": server, "datastore": "main", "content": "backup"}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	at := func(node, name string) obj { return obj{"type": "storage", "node": node, "storage": name} }
	return cnJoin(bkStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("every storage", "admin", all, 200).tnBefore(cnAll(
			tnSQL(`INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs2', 'v-acme', 'pbs-a')`, `UPDATE "Connection" SET fingerprint = '`+print+`' WHERE id = 'c-pbs'`),
			cnPVE("GET /storage", list{st("pbs-root", "127.0.0.1", nil), st("pbs-a", " 127.0.0.1 ", obj{"namespace": "tenant-a", "nodes": "pve1, pve2,", "disable": 1}), st("pbs-print", "pbs.example.test", obj{"fingerprint": print, "username": "u@pbs", "content": 5}), st("pbs-b", "127.0.0.1", obj{"namespace": "tenant-b"}),
				st("elsewhere", "10.0.0.6", obj{"datastore": "tank"}), obj{"storage": "bare", "type": "pbs"}, obj{"storage": "local", "type": "dir"}},
				"GET /cluster/resources", list{at("pve1", "pbs-root"), at("pve2", "pbs-root"), at("pve1", "local"), at("", "pbs-a")}))).tnBut("proxmox", bkOnce),
		tnGet("every storage as a visitor", "", all, 401),
		tnGet("every storage without the permission", "nobody", all, 403),
		tnGet("every storage with a grant on another connection", "elsewhere", all, 200),
		tnGet("every storage as a tenant with a vDC", "acme", all, 200),
		tnGet("storages of a datastore", "admin", some, 200),
		bkRefused("GET", some, nil),
		tnGet("storages of a namespace", "admin", some+"&ns=tenant-a", 200),
		tnGet("storages without a datastore", "admin", bkPBS+"/pve-storages?datastore=%20", 400),
		tnGet("storages as a tenant", "acme", some+"&ns=tenant-a", 200),
		tnGet("storages of the namespace of another tenant", "acme", some+"&ns=tenant-b", 403),
		tnGet("storages of the root namespace as a tenant", "acme", some, 403),
		tnGet("storages as another tenant", "other", some+"&ns=tenant-b", 200),
		tnGet("storages with a grant on the server alone", "elsewhere", some, 200).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_target = 'c-pbs' WHERE id = 'g2'`)),
		tnGet("every storage with a grant on the server alone", "elsewhere", all, 200),
		tnGet("every storage with a grant on the cluster alone", "elsewhere", all, 200).tnBut("proxmox", bkOnce).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_target = '{{conn}}' WHERE id = 'g2'`)),
		tnGet("storages of an unknown server", "admin", "/api/v1/pbs/nope/pve-storages?datastore=main", 500),
		tnGet("every storage without a list of where they are", "admin", all, 200).tnBut("proxmox", bkOnce).tnBefore(cnPVE("GET /cluster/resources", PVERefusal{500, "no"})),
		tnGet("every storage of a cluster that is down", "admin", all, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("storages of a cluster that is down", "admin", some, 200),
		tnLost("the database is lost", "admin", all).tnBut("body.error", tnHidden),
	)
}

const (
	bkFailing = "Node lists the clusters in the order they fail, Go by age."
	bkSkipped = "Go asks only the clusters where the caller may hold guests. Node also names the others when they fail."
)

func bkCoverage() []Step {
	const path = "/api/v1/backups/coverage"
	settings := func(value string) string {
		return `INSERT INTO settings (key, tenant_id, value) VALUES ('alert_thresholds', 'default', '` + value + `') ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value`
	}
	jobs := list{obj{"id": "b-off", "enabled": 0, "all": 1}, obj{"id": "b-pool", "pool": "apps", "node": "pve2"}, obj{"id": "b-all", "all": "1", "exclude": "300, 301;302", "node": "pve2"}, obj{"id": "b-some", "vmid": "400 401"}, obj{"all": 0}}
	now := time.Now().Unix()
	task := func(kind string, id any, start int64) obj { return obj{"type": kind, "id": id, "starttime": start} }
	return cnJoin(bkStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("without a job", "admin", path, 200).tnBefore(tnSQL(tnSecondConnection)).tnBut("body.data.errors", bkFailing),
		tnGet("with jobs", "admin", path, 200).tnBefore(cnAll(tnSQL(settings(`{"backup_coverage_grace_hours": 48, "backup_coverage_exclude_tag": " No-Backup "}`)), guAnswers(
			"GET /cluster/backup", jobs,
			"GET /cluster/tasks", list{task("vzcreate", "200", now-3600), task("qmcreate", 401, now-3600), task("qmrestore", "302", 1000), task("qmrestore", "302", 1765670400), task("qmstart", "300", now), nil},
			"GET /nodes/pve1/qemu/100/config", obj{"meta": "creation-qemu=9.2,ctime=1765670400"},
			"GET /nodes/pve2/qemu/300/config", obj{"meta": "creation-qemu=9.2,ctime=" + encode(now-60)},
			"GET /nodes/pve2/qemu/301/config", obj{"meta": "ctime=0"},
			"GET /cluster/resources", list{
				guGuest("qemu", 100, "pve1", "apps", "prod;web"), guGuest("lxc", 200, "pve1", "", ""), guGuest("qemu", 300, "pve2", "", "x"), guGuest("qemu", 301, "pve2", "", "a,NO-BACKUP"), guGuest("qemu", 302, "pve2", "", ""),
				guGuest("qemu", 303, "pve2", "", ""), guGuest("qemu", 304, "pve1", "", "", "template", 1), guGuest("lxc", 400, "pve1", "", ""), guGuest("qemu", 9, "pve1", "apps", "", "name", ""), obj{"id": "node/x", "type": "node"}}))),
		tnGet("of one cluster", "admin", path+"?connId=c-two", 200),
		tnGet("of every cluster by name", "admin", path+"?connId=*", 200),
		tnGet("of an unknown cluster", "admin", path+"?connId=nope", 200),
		tnGet("as a visitor", "", path, 401),
		tnGet("without the permission", "nobody", path, 403),
		tnGet("with a grant on another connection", "elsewhere", path, 200).tnBut("proxmox", bkSkipped),
		tnGet("with a grant on one guest", "elsewhere", path, 200).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'vm', scope_target = '{{conn}}:pve1:qemu:9' WHERE id = 'g2'`)).tnBut("proxmox", bkSkipped),
		tnGet("as a tenant", "acme", path, 200),
		tnGet("as a tenant with a grant on another connection", "acme-else", path, 200).tnBut("proxmox", bkSkipped),
		tnGet("as another tenant", "other", path, 200),
		tnGet("with odd settings", "admin", path+"?connId=c-two", 200).tnBefore(tnSQL(settings(`{"backup_coverage_grace_hours": "0", "backup_coverage_exclude_tag": "a b"}`))),
		tnGet("with settings out of bounds", "admin", path+"?connId=c-two", 200).tnBefore(tnSQL(settings(`{"backup_coverage_grace_hours": 99999, "backup_coverage_exclude_tag": ""}`))),
		tnGet("with settings that are no numbers", "admin", path+"?connId=c-two", 200).tnBefore(tnSQL(settings(`{"backup_coverage_grace_hours": "many", "backup_coverage_exclude_tag": 5}`))),
		tnGet("without the tasks", "admin", path+"?connId=c-two", 200).tnBefore(guAnswers("GET /cluster/tasks", PVERefusal{500, "no"}, "GET /nodes", PVERefusal{500, "no"})),
		tnGet("without the jobs", "admin", path, 200).tnBefore(guAnswers("GET /cluster/backup", PVERefusal{403, "no"})),
		tnGet("while Proxmox is down", "admin", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated, "body.data.errors", bkFailing),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}
