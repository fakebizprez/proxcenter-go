package harness

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// PBSToken is the API token the stand-in accepts. Proxmox Backup Server puts
// a colon before the secret where Proxmox VE has an equals sign.
const PBSToken = "root@pam!harness:66666666-7777-8888-9999-000000000000"

// PBS stands in for a Proxmox Backup Server 4. It logs every call.
//
// Field names and types come from the published API schema. Filters, refusals
// and what a plain read leaves out follow the published server source. The
// values are invented, and no real server has confirmed any of it. Data that
// neither source settles is marked "unconfirmed".
type PBS struct {
	URL string

	mu      sync.Mutex
	fault   Fault
	answers map[string]any
	tokens  map[string]string // id to secret
	calls   []string
}

func newPBS(t testing.TB) *PBS {
	id, secret, _ := strings.Cut(PBSToken, ":")
	p := &PBS{answers: map[string]any{}, tokens: map[string]string{id: secret}}
	for call, data := range pbsAnswers() {
		p.Answer(call, data)
	}
	s := httptest.NewTLSServer(p)
	t.Cleanup(s.Close)
	p.URL = s.URL
	return p
}

// 2025-12-14 and the day after, at midnight UTC. The times are fixed so that
// two runs give the same answers. A test of recent backups sets its own.
const (
	pbsDay1 = 1765670400
	pbsDay2 = pbsDay1 + 86400
)

func pbsAnswers() map[string]any {
	const node, store = "/nodes/localhost", "/admin/datastore/main"
	backup := pbsTask(0x2A1, pbsDay2, 120, "backup", "main:vm/100", "OK")
	verify := pbsTask(0x2B2, pbsDay2+3600, 300, "verificationjob", "main:v-nightly", "verification failed - please check the log for details")
	gc := pbsTask(0x2C3, pbsDay2+7200, 60, "garbage_collection", "main", "OK")
	prune := pbsTask(0x2D4, pbsDay2+10800, 5, "prunejob", "main:p-daily", "OK")
	sync := pbsTask(0x2E5, pbsDay2+14400, 0, "syncjob", "offsite:tank:main::s-offsite", "") // still running; the id's format is unconfirmed

	gcStatus := obj{
		"upid": gc["upid"], "index-file-count": 5, "index-data-bytes": 107374182400, "disk-bytes": 21474836480, "disk-chunks": 10240,
		"removed-bytes": 0, "removed-chunks": 0, "pending-bytes": 0, "pending-chunks": 0, "removed-bad": 0, "still-bad": 0,
		"cache-stats": obj{"hits": 100, "misses": 10},
	}
	gcJob := obj{"store": "main", "schedule": "daily", "duration": 60, "last-run-endtime": gc["endtime"], "last-run-state": "OK", "next-run": pbsDay2 + 86400}
	for k, v := range gcStatus {
		gcJob[k] = v
	}
	// lastRun adds the fields that /admin has and /config leaves out.
	lastRun := func(job, task obj) obj {
		out := obj{"next-run": pbsDay2 + 86400, "last-run-upid": task["upid"]}
		if task["endtime"] != nil {
			out["last-run-endtime"], out["last-run-state"] = task["endtime"], task["status"]
		}
		for k, v := range job {
			out[k] = v
		}
		return out
	}
	pruneJob := obj{"id": "p-daily", "store": "main", "schedule": "daily", "keep-last": 3, "keep-daily": 7, "comment": "nightly"}
	syncJob := obj{"id": "s-offsite", "store": "main", "remote": "offsite", "remote-store": "tank", "schedule": "hourly", "owner": "root@pam", "remove-vanished": false}
	verifyJob := obj{"id": "v-nightly", "store": "main", "schedule": "daily", "ignore-verified": true, "outdated-after": 30}

	verified := func(state string) obj { return obj{"state": state, "upid": verify["upid"]} }
	return map[string]any{
		// ProxCenter's tests note a real server answering "4.2" here, without the
		// patch number. That the patch number is the release is unconfirmed.
		"GET /version": obj{"version": "4.1", "release": "2", "repoid": "0123456789abcdef"},
		"GET " + node + "/status": obj{
			"cpu": 0.05, "wait": 0.001, "uptime": 864000, "loadavg": list{0.1, 0.2, 0.3},
			"cpuinfo":        obj{"model": "Example CPU", "sockets": 1, "cpus": 8},
			"memory":         obj{"total": 17179869184, "used": 4294967296, "free": 12884901888},
			"swap":           obj{"total": 0, "used": 0, "free": 0},
			"root":           obj{"total": 107374182400, "used": 10737418240, "avail": 96636764160},
			"boot-info":      obj{"mode": "efi", "secureboot": false},
			"current-kernel": obj{"sysname": "Linux", "release": "6.17.2-1-pve", "version": "#1 SMP PREEMPT_DYNAMIC", "machine": "x86_64"},
			"kversion":       "Linux 6.17.2-1-pve #1 SMP PREEMPT_DYNAMIC", // format unconfirmed
			"info":           obj{"fingerprint": "AA:BB"},
		},
		// Node reads server health here, but the path only lists what is below it.
		"GET /status": list{obj{"subdir": "datastore-usage"}, obj{"subdir": "metrics"}},
		"GET /status/datastore-usage": list{
			// Whether the history is this short on a new server is unconfirmed.
			obj{"store": "main", "total": 1099511627776, "used": 274877906944, "avail": 824633720832, "backend-type": "filesystem", "mount-status": "nonremovable", "gc-status": gcStatus, "history-start": pbsDay1, "history-delta": 86400, "history": list{0.24, 0.25}, "estimated-full-date": pbsDay2 + 75*86400},
			obj{"store": "empty", "total": 1099511627776, "used": 0, "avail": 1099511627776, "backend-type": "filesystem", "mount-status": "nonremovable"},
		},

		"GET /admin/datastore": list{
			obj{"store": "empty", "backend-type": "filesystem", "mount-status": "nonremovable"},
			obj{"store": "main", "comment": "nightly backups", "backend-type": "filesystem", "mount-status": "nonremovable"},
		},
		"GET /config/datastore": list{
			obj{"name": "empty", "path": "/mnt/datastore/empty"},
			obj{"name": "main", "path": "/mnt/datastore/main", "comment": "nightly backups", "gc-schedule": "daily"},
		},
		// The server leaves out counts and gc-status unless asked for more.
		"GET " + store + "/status": obj{
			"total": 1099511627776, "used": 274877906944, "avail": 824633720832, "backend-type": "filesystem", "gc-status": gcStatus,
			"counts": obj{"vm": obj{"groups": 2, "snapshots": 3}, "ct": obj{"groups": 1, "snapshots": 1}, "host": obj{"groups": 1, "snapshots": 1}},
		},
		// The root namespace is listed too, under an empty name.
		"GET " + store + "/namespace": list{obj{"ns": ""}, obj{"ns": "tenant-a"}},
		"GET " + store + "/groups": list{
			obj{"backup-type": "vm", "backup-id": "100", "backup-count": 2, "last-backup": pbsDay2, "owner": "root@pam", "comment": "web", "files": list{"qemu-server.conf.blob", "drive-scsi0.img.fidx", "client.log.blob", "index.json.blob"}},
			obj{"backup-type": "ct", "backup-id": "200", "backup-count": 1, "last-backup": pbsDay1, "owner": "root@pam", "files": list{"pct.conf.blob", "root.pxar.didx", "index.json.blob"}},
			obj{"backup-type": "host", "backup-id": "pve1", "backup-count": 1, "last-backup": pbsDay1, "owner": "root@pam", "files": list{"etc.pxar.didx", "index.json.blob"}},
		},
		"GET " + store + "/groups?ns=tenant-a": list{
			obj{"backup-type": "vm", "backup-id": "100", "backup-count": 1, "last-backup": pbsDay2, "owner": "root@pam!harness", "files": list{"qemu-server.conf.blob", "drive-scsi0.img.fidx", "index.json.blob"}},
		},
		"GET " + store + "/snapshots": list{
			pbsSnapshot("vm", "100", pbsDay2, obj{"comment": "web", "verification": verified("ok"), "protected": true}, "qemu-server.conf.blob", "drive-scsi0.img.fidx"),
			pbsSnapshot("vm", "100", pbsDay1, obj{"verification": verified("failed")}, "qemu-server.conf.blob", "drive-scsi0.img.fidx"),
			pbsSnapshot("ct", "200", pbsDay1, obj{"comment": "dns"}, "pct.conf.blob", "root.pxar.didx"),
			pbsSnapshot("host", "pve1", pbsDay1, nil, "etc.pxar.didx"),
		},
		"GET " + store + "/snapshots?ns=tenant-a": list{
			pbsSnapshot("vm", "100", pbsDay2, obj{"comment": "tenant web", "owner": "root@pam!harness"}, "qemu-server.conf.blob", "drive-scsi0.img.fidx"),
		},
		"GET " + store + "/gc": gcJob,

		"GET /admin/datastore/empty/status":    obj{"total": 1099511627776, "used": 0, "avail": 1099511627776, "backend-type": "filesystem"},
		"GET /admin/datastore/empty/namespace": list{obj{"ns": ""}},
		"GET /admin/datastore/empty/groups":    list{},
		"GET /admin/datastore/empty/snapshots": list{},
		"GET /admin/datastore/empty/gc": obj{
			"store": "empty", "index-file-count": 0, "index-data-bytes": 0, "disk-bytes": 0, "disk-chunks": 0,
			"removed-bytes": 0, "removed-chunks": 0, "pending-bytes": 0, "pending-chunks": 0, "removed-bad": 0, "still-bad": 0,
		},

		// Newest first, as the server lists them.
		"GET " + node + "/tasks": list{sync, prune, gc, verify, backup},
		"GET " + node + "/tasks/" + backup["upid"].(string) + "/status": obj{
			"upid": backup["upid"], "node": "localhost", "pid": backup["pid"], "pstart": backup["pstart"], "starttime": backup["starttime"],
			"type": "backup", "id": `main\x3avm-100`, "user": "root@pam", "status": "stopped", "exitstatus": "OK", // the escaped id is unconfirmed
		},
		// The schema gives no shape for the log. This one is unconfirmed.
		"GET " + node + "/tasks/" + backup["upid"].(string) + "/log": list{obj{"n": 1, "t": "starting new backup"}, obj{"n": 2, "t": "TASK OK"}},

		"GET /admin/gc":               list{gcJob},
		"GET /admin/prune":            list{lastRun(pruneJob, prune)},
		"GET /admin/sync":             list{lastRun(syncJob, sync)},
		"GET /admin/verify":           list{lastRun(verifyJob, verify)},
		"GET /config/prune":           list{pruneJob},
		"GET /config/sync":            list{syncJob},
		"GET /config/verify":          list{verifyJob},
		"GET /config/tape-backup-job": list{},
	}
}

// pbsTask is one row of the task list. A task without a status is running.
func pbsTask(pid, start, seconds int, kind, id, status string) obj {
	escaped := strings.NewReplacer("-", `\x2d`, ":", `\x3a`, "/", "-").Replace(id)
	task := obj{
		"upid": fmt.Sprintf("UPID:pbs:%08X:%08X:%08X:%08X:%s:%s:root@pam:", pid, 0x61C, 0, start, kind, escaped),
		"node": "localhost", "pid": pid, "pstart": 0x61C, "starttime": start, "worker_type": kind, "worker_id": id, "user": "root@pam",
	}
	if status != "" {
		task["endtime"], task["status"] = start+seconds, status
	}
	return task
}

func pbsSnapshot(kind, id string, at int, extra obj, archives ...string) obj {
	// The schema calls these names, but the source sends an object for each.
	files, size := list{}, 0
	for _, name := range append(archives, "index.json.blob") {
		files, size = append(files, obj{"filename": name, "crypt-mode": "none", "size": 1048576}), size+1048576
	}
	out := obj{"backup-type": kind, "backup-id": id, "backup-time": at, "files": files, "size": size, "owner": "root@pam", "protected": false}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// Answer sets the data returned for "METHOD /path". Groups and snapshots of a
// namespace are set with "?ns=name" after the path. Bytes are sent as they
// are, for downloads. An API token answered to a POST is accepted from then on.
func (p *PBS) Answer(call string, data any) {
	if _, raw := data.([]byte); !raw {
		// A copy as JSON gives the filters one kind of list, whatever the test
		// passed, and keeps later changes to it out.
		copied, err := decode([]byte(encode(data)))
		if err != nil {
			panic(fmt.Sprintf("answer for %s is not JSON: %v", call, err))
		}
		data = copied
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[call] = data
}

// Break sets how the server misbehaves.
func (p *PBS) Break(f Fault) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fault = f
}

func (p *PBS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path, query := strings.TrimPrefix(r.URL.Path, "/api2/json"), r.URL.Query()
	call := obj{"method": r.Method, "path": r.URL.EscapedPath(), "query": query, "authorization": r.Header.Get("Authorization")}
	if len(body) > 0 {
		call["type"], call["body"] = r.Header.Get("Content-Type"), string(body)
		if form, err := url.ParseQuery(string(body)); err == nil && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			call["body"] = form
		}
	}
	p.mu.Lock()
	p.calls = append(p.calls, encode(call))
	fault := p.fault
	p.mu.Unlock()

	switch fault {
	case Down:
		panic(http.ErrAbortHandler)
	case Slow:
		// Longer than the 45 seconds Node allows a slow read by default.
		select {
		case <-r.Context().Done():
		case <-time.After(time.Minute):
		}
		return
	}
	// The real server waits three seconds before this refusal.
	if fault == Unauthorized || !p.accepts(r.Header.Get("Authorization")) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "authentication failed")
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	refuse := func(status int, message string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, message) // plain text, whatever the type says
	}
	inDatastore := r.Method == http.MethodGet && strings.HasPrefix(path, "/admin/datastore/")
	groups, snapshots := inDatastore && strings.HasSuffix(path, "/groups"), inDatastore && strings.HasSuffix(path, "/snapshots")
	key := r.Method + " " + path
	if groups || snapshots {
		// Node sends max-depth with snapshots, which the server refuses.
		for _, name := range slices.Sorted(maps.Keys(query)) {
			if name != "ns" && (groups || name != "backup-type" && name != "backup-id") {
				refuse(http.StatusBadRequest, "parameter verification failed - '"+name+"': schema does not allow additional properties.")
				return
			}
		}
		if ns := query.Get("ns"); ns != "" {
			key += "?ns=" + ns
		}
	}
	data, known := p.answer(key)
	if !known {
		// The real server words a missing datastore, namespace or task in other
		// ways, and answers 400 for some. Those are unconfirmed.
		refuse(http.StatusNotFound, "Path '"+r.URL.Path+"' not found.")
		return
	}
	if raw, ok := data.([]byte); ok {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(raw)
		return
	}

	out := obj{"data": data}
	switch {
	case snapshots:
		out["data"] = keep(data, func(row obj) bool {
			return (!query.Has("backup-type") || row["backup-type"] == query.Get("backup-type")) && (!query.Has("backup-id") || row["backup-id"] == query.Get("backup-id"))
		})
	case inDatastore && strings.HasSuffix(path, "/status") && !on(query, "verbose"):
		if status, ok := data.(obj); ok {
			short := obj{}
			for k, v := range status {
				if k != "counts" && k != "gc-status" {
					short[k] = v
				}
			}
			out["data"] = short
		}
	case key == "GET /nodes/localhost/tasks":
		out["data"], out["total"] = pbsTasks(data, query)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// answer looks up a call, and keeps the accepted tokens in step with the
// calls that make and delete them.
func (p *PBS) answer(key string) (any, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, known := p.answers[key]
	method, path, _ := strings.Cut(key, " ")
	user, name, isToken := strings.Cut(strings.TrimPrefix(path, "/access/users/"), "/token/")
	if known && isToken && strings.HasPrefix(path, "/access/users/") {
		switch method {
		case http.MethodPost:
			made, _ := data.(obj)
			id, _ := made["tokenid"].(string)
			if secret, _ := made["value"].(string); id != "" && secret != "" {
				p.tokens[id] = secret
			}
		case http.MethodDelete:
			delete(p.tokens, user+"!"+name)
		}
	}
	return data, known
}

func (p *PBS) accepts(header string) bool {
	token, ok := strings.CutPrefix(header, "PBSAPIToken=")
	id, secret, _ := strings.Cut(token, ":")
	p.mu.Lock()
	defer p.mu.Unlock()
	return ok && secret != "" && p.tokens[id] == secret
}

// pbsTasks filters and pages the task list as the server does. The type is a
// plain search, so "backup,verify" finds nothing.
func pbsTasks(data any, query url.Values) (any, int) {
	number := func(name string, missing int64) int64 {
		if n, err := strconv.ParseInt(query.Get(name), 10, 64); err == nil {
			return n
		}
		return missing
	}
	since, until := number("since", 0), number("until", 1<<62)
	rows := keep(data, func(row obj) bool {
		text := func(k string) string { s, _ := row[k].(string); return s }
		start, _ := row["starttime"].(json.Number)
		at, _ := start.Int64()
		running, failed := text("status") == "", text("status") != "" && text("status") != "OK"
		return at >= since && at <= until &&
			strings.Contains(text("user"), query.Get("userfilter")) && strings.Contains(text("worker_type"), query.Get("typefilter")) &&
			(running || !on(query, "running")) && (failed || !on(query, "errors"))
	})
	tasks, ok := rows.(list)
	if !ok {
		return rows, 0
	}
	start := min(max(number("start", 0), 0), int64(len(tasks)))
	tasks = tasks[start:]
	total := int(start) + len(tasks)
	if limit := number("limit", 50); limit > 0 && int64(len(tasks)) >= limit {
		tasks = tasks[:limit]
		total = int(start+limit) + 1 // the server's hint that there may be more
	}
	return tasks, total
}

// keep returns the rows that pass. Data that is not a list is left alone, so a
// test can still answer with something odd.
func keep(data any, pass func(obj) bool) any {
	rows, ok := data.(list)
	if !ok {
		return data
	}
	out := list{}
	for _, r := range rows {
		if row, ok := r.(obj); !ok || pass(row) {
			out = append(out, r)
		}
	}
	return out
}

func on(query url.Values, name string) bool {
	return slices.Contains([]string{"1", "true", "yes", "on"}, strings.ToLower(query.Get(name)))
}

// take returns the calls since the last time, in a fixed order because the
// server may make them at once.
func (p *PBS) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	calls := p.calls
	p.calls = nil
	slices.Sort(calls)
	return calls
}
