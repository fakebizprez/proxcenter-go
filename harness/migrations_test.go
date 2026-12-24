package harness

import (
	"strconv"
	"strings"
	"testing"
)

func init() {
	scenarios["migrations-read"] = mgReads()
	scenarios["migrations-signals"] = mgSignals()
	scenarios["migrations-intervals"] = mgIntervals()
	scenarios["migrations-tests"] = mgTests()
	scenarios["migrations-batches"] = mgBatches()
	scenarios["migrations-rates"], licensed["migrations-rates"] = mgRates(), true
}

const (
	mgAt    = "/api/v1/migrations"
	mgBatch = mgAt + "/batches"
	mgForm  = "Go says when the source connection is missing or not allowed. Node answers with the interval of a connection without a setting. See docs/security-fixes.md."

	// Node would start the jobs of a running batch on its own.
	mgHoldPump = `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ('migration-batches', 'the test', now() AT TIME ZONE 'UTC' + interval '1 day')
		ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at`
)

// The migration scenarios add to cnStage: scoped holds every permission on the
// source "vsource001" and on the node pve1 of the target alone, and mia owns
// the source "miasource1" and the target "miatarget1".
func mgStage(more ...func(testing.TB, *Side)) []Step {
	steps := cnStage("nobody", "elsewhere", "scoped", "mia", "acme")
	last := &steps[len(steps)-1]
	last.Before = cnAll(append([]func(testing.TB, *Side){
		hySource("vsource001", "vmware", "", "https://127.0.0.1:1", true), hySource("vcsource01", "vmware", "vcenter", "https://127.0.0.1:1", true),
		hySource("xensource1", "xcpng", "xapi", "https://127.0.0.1:1", true), hySource("miasource1", "vmware", "", "https://127.0.0.1:1", true, "tenant", "mia"), hySource("miatarget1", "pve", "", "https://127.0.0.1:1", true, "tenant", "mia"),
		tnSQL(mgHoldPump, `UPDATE rbac_user_roles SET scope_target = 'vsource001' WHERE id = 'h2'`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('h5', 'scoped', 'r_all', 'node', '{{conn}}:pve1', 'default', now())`,
			`UPDATE "Connection" SET "migrationSyncIntervalSec" = 300, "migrationCopyRateLimitPerHostMBps" = 100 WHERE id = 'vsource001'`),
	}, more...)...)
	return steps
}

// mgJob adds a job. more are columns and SQL values, which replace the defaults.
func mgJob(id, status string, more ...string) func(testing.TB, *Side) {
	values := map[string]string{
		"id": "'" + id + "'", "status": "'" + status + "'", "current_step": "'" + status + "'", "source_connection_id": "'vsource001'", "source_vm_id": "'vm-" + id + "'", "source_vm_name": "'name of " + id + "'",
		"target_connection_id": "'{{conn}}'", "target_node": "'pve1'", "target_storage": "'local-lvm'", "started_at": "now() AT TIME ZONE 'UTC'", "created_at": "now() AT TIME ZONE 'UTC'", "updated_at": "now() AT TIME ZONE 'UTC'",
	}
	for i := 0; i < len(more); i += 2 {
		values[more[i]] = more[i+1]
	}
	var names, fields []string
	for name, value := range values {
		names, fields = append(names, name), append(fields, value)
	}
	return tnSQL("INSERT INTO migration_jobs (" + strings.Join(names, ", ") + ") VALUES (" + strings.Join(fields, ", ") + ")")
}

func mgAgo(minutes string) string {
	return "now() AT TIME ZONE 'UTC' - interval '" + minutes + " minutes'"
}

const (
	mgWarm = `'{"migrationType": "warm", "cutoverMode": "manual", "sourceType": "vmware", "convertGuest": false, "networkBridge": "vmbr0", "syncIntervalSec": 120, "copyRateLimit": {"mbps": 40, "extra": 1}}'`
	mgAuto = `'{"migrationType": "warm", "cutoverMode": "auto", "sourceType": "xcpng"}'`
	mgCold = `'{"migrationType": "cold", "sourceType": "vcenter", "v2vRootCandidates": [{"index": 1, "device": "/dev/sda1", "description": "a"}, {"device": " /dev/system/root "}, {"device": "/dev/$(x)"}, {"device": 5}, null]}'`
	mgLogs = `'[{"ts": "2026-12-01T10:00:00.000Z", "msg": "one", "level": "info"}, {"msg": "two"}, {"msg": "three"}]'`
)

func mgOne(id, rest string) string { return mgAt + "/" + id + rest }

// mgNotTheirs are callers who may not know of the migration "hold" or the
// batch "wave", of tenant default between vsource001 and {{conn}}.
func mgNotTheirs(what, method, path string, body any) []Step {
	return []Step{
		tnSend(what+" as a visitor", "", method, path, body, 401),
		tnSend(what+" without the permission", "nobody", method, path, body, 403),
		tnSend(what+" with a grant on another connection", "elsewhere", method, path, body, 404),
		tnSend(what+" of another tenant", "mia", method, path, body, 404),
		tnSend(what+" as a tenant with a virtual datacenter", "acme", method, path, body, 404),
	}
}

func mgReads() []Step {
	jobs := []func(testing.TB, *Side){
		mgJob("hold", "delta_sync", "config", mgWarm, "logs", mgLogs, "progress", "42", "bytes_transferred", "5000000000", "total_bytes", "0", "projected_downtime_sec", "30", "sync_measure", `'{"passSec": 1}'`, "created_by", "'{{admin id}}'", "created_at", mgAgo("5")),
		mgJob("away", "transferring", "target_node", "'pve2'", "config", mgCold, "logs", `'{"not": "a list"}'`, "created_at", mgAgo("6")),
		mgJob("done", "completed", "bytes_transferred", "7000", "source_vm_id", "'vm-hold'", "completed_at", mgAgo("1"), "source_vm_name", "NULL", "created_at", mgAgo("7")),
		mgJob("done2", "completed", "bytes_transferred", "9000000000000", "created_at", mgAgo("8")),
		mgJob("done3", "completed", "source_connection_id", "'xensource1'", "created_at", mgAgo("9")),
		mgJob("bad", "failed", "error", "'no room'", "bytes_transferred", "77", "created_at", mgAgo("10")),
		mgJob("stopped", "cancelled", "source_connection_id", "'vcsource01'", "created_at", mgAgo("11")),
		mgJob("waits", "queued", "started_at", "NULL", "created_at", mgAgo("12")),
		mgJob("lost", "failed", "source_connection_id", "'long-gone'", "created_at", mgAgo("13")),
		mgJob("hers", "completed", "tenant_id", "'mia'", "source_connection_id", "'miasource1'", "target_connection_id", "'miatarget1'", "bytes_transferred", "5", "created_at", mgAgo("14")),
	}
	const maps = mgAt + "/network-maps"
	pair := func(source, target string) string {
		return maps + "?sourceConnectionId=" + source + "&targetConnectionId=" + target
	}
	save := func(source, target any, networks any) obj {
		return obj{"sourceConnectionId": source, "targetConnectionId": target, "networkMap": networks}
	}
	table := list{obj{"source": " VM Network ", "bridge": "vmbr1", "vlanTag": "12", "more": 1}, obj{"source": "DMZ", "bridge": "dmz.1", "vlanTag": ""}, obj{"source": "Back", "bridge": "vnet5", "vlanTag": 7}}
	return cnJoin(mgStage(jobs...),
		tnGet("list as a visitor", "", mgAt, 401),
		tnGet("list without the permission", "nobody", mgAt, 403),
		tnGet("list with a grant on another connection", "elsewhere", mgAt, 200),
		tnGet("list with a grant on the source and a node", "scoped", mgAt, 200),
		tnGet("list of another tenant", "mia", mgAt, 200),
		tnGet("list of a tenant with a virtual datacenter", "acme", mgAt, 200),
		tnGet("list", "admin", mgAt, 200),
		tnGet("list of a machine", "admin", mgAt+"?sourceVmId=vm-hold", 200),
		tnGet("list of a machine of a connection", "admin", mgAt+"?sourceVmId=vm-hold&sourceConnectionId=xensource1", 200),
		tnGet("list of a connection", "admin", mgAt+"?sourceVmId=&sourceConnectionId=vcsource01", 200),
		mgNotTheirs("job", "GET", mgOne("hold", ""), nil),
		tnGet("job", "scoped", mgOne("hold", ""), 200),
		tnGet("job to another node", "scoped", mgOne("away", ""), 404),
		tnGet("job without a list of lines", "admin", mgOne("away", "?after=1"), 200),
		tnGet("job after two lines", "admin", mgOne("hold", "?after=2"), 200),
		tnGet("job after all lines", "admin", mgOne("hold", "?after=3"), 200),
		tnGet("job after more lines than it has", "admin", mgOne("hold", "?after=4"), 200),
		tnGet("job after an odd number of lines", "admin", mgOne("hold", "?after=-1"), 200),
		tnGet("job of the tenant", "mia", mgOne("hers", ""), 200),
		tnGet("job that is gone", "admin", mgOne("nope", ""), 404),
		tnLost("list without a database", "admin", mgAt).tnBut("body.error", tnHidden),
		tnGet("counts as a visitor", "", mgAt+"/stats", 401),
		tnGet("counts without the permission", "nobody", mgAt+"/stats", 403),
		tnGet("counts with a grant on another connection", "elsewhere", mgAt+"/stats", 200),
		tnGet("counts with a grant on the source and a node", "scoped", mgAt+"/stats", 200),
		tnGet("counts of another tenant", "mia", mgAt+"/stats", 200),
		tnGet("counts of a tenant with a virtual datacenter", "acme", mgAt+"/stats", 200),
		tnGet("counts", "admin", mgAt+"/stats", 200),
		tnGet("networks as a visitor", "", pair("vsource001", "{{conn}}"), 401),
		tnGet("networks without the permission", "nobody", pair("vsource001", "{{conn}}"), 403),
		tnGet("networks with a grant on the source alone", "scoped", pair("vsource001", "{{conn}}"), 403),
		tnGet("networks of nothing", "admin", pair("", "{{conn}}"), 400),
		tnGet("networks of an odd connection", "admin", pair("vsource001", "NOPE-NOPE"), 400),
		tnGet("networks before any are saved", "admin", pair("vsource001", "{{conn}}"), 200),
		tnSend("save networks as a visitor", "", "PUT", maps, save("vsource001", "{{conn}}", table), 401),
		tnSend("save networks without the permission", "nobody", "PUT", maps, save("vsource001", "{{conn}}", table), 403),
		tnSend("save networks with a grant on the source alone", "scoped", "PUT", maps, save("vsource001", "{{conn}}", table), 403),
		tnSend("save networks of another tenant", "mia", "PUT", maps, save("vsource001", "{{conn}}", table), 404),
		tnSend("save networks", "admin", "PUT", maps, save("vsource001", "{{conn}}", table), 200),
		tnGet("saved networks", "admin", pair("vsource001", "{{conn}}"), 200),
		tnGet("saved networks of another tenant", "mia", pair("vsource001", "{{conn}}"), 200),
		tnSend("save other networks", "admin", "PUT", maps, save("vsource001", "{{conn}}", table[1:2]), 200),
		tnSend("save networks from another type", "admin", "PUT", maps, save("xensource1", "{{conn}}", table), 404),
		tnSend("save networks to another type", "admin", "PUT", maps, save("vsource001", "vcsource01", table), 404),
		tnSend("save networks without a target", "admin", "PUT", maps, save("vsource001", nil, table), 400),
		tnSend("save networks that are no list", "admin", "PUT", maps, save("vsource001", "{{conn}}", obj{}), 400),
		tnSend("save networks that are no objects", "admin", "PUT", maps, save("vsource001", "{{conn}}", list{"x"}), 400),
		tnSend("save networks without a name", "admin", "PUT", maps, save("vsource001", "{{conn}}", list{obj{"source": " ", "bridge": "vmbr0"}}), 400),
		tnSend("save networks twice", "admin", "PUT", maps, save("vsource001", "{{conn}}", list{obj{"source": "a\"<é", "bridge": "vmbr0"}, obj{"source": "a\"<é ", "bridge": "vmbr0"}}), 400),
		tnSend("save networks with an odd bridge", "admin", "PUT", maps, save("vsource001", "{{conn}}", list{obj{"source": "a", "bridge": "vmbr0;x"}}), 400),
		tnSend("save networks with an odd tag", "admin", "PUT", maps, save("vsource001", "{{conn}}", list{obj{"source": "a", "bridge": "vmbr0", "vlanTag": 4095}}), 400),
		tnRaw("save networks without JSON", "admin", "PUT", maps, "{", 400),
		tnSend("save networks of the tenant", "mia", "PUT", maps, save("miasource1", "miatarget1", table), 200),
		tnSend("remove the networks", "admin", "PUT", maps, save("vsource001", "{{conn}}", nil), 200),
	)
}

func mgSignals() []Step {
	const root, off = "/root-choice", "/force-poweroff"
	jobs := []func(testing.TB, *Side){
		mgJob("hold", "delta_sync", "config", mgWarm), mgJob("auto", "awaiting_cutover", "config", mgAuto), mgJob("again", "delta_sync", "config", mgWarm), mgJob("bare", "delta_sync"),
		mgJob("tested", "delta_sync", "config", mgWarm, "test_state", `'{"phase": "running"}'`), mgJob("asked", "delta_sync", "config", mgWarm, "test_request", `'{"storage": "x"}'`), mgJob("was-tested", "delta_sync", "config", mgWarm, "test_state", `'{"phase": "ended"}'`),
		mgJob("parked", "converting_disks", "current_step", "'awaiting_root_choice'", "config", mgCold), mgJob("away", "converting_disks", "current_step", "'awaiting_root_choice'", "config", mgCold, "target_node", "'pve2'"),
		mgJob("parked2", "converting_disks", "current_step", "'awaiting_root_choice'"), mgJob("stuck", "cutover", "current_step", "'awaiting_power_off'", "config", mgWarm),
	}
	return cnJoin(mgStage(jobs...),
		mgNotTheirs("cut over", "POST", mgOne("hold", "/cutover"), obj{}),
		tnSend("cut over a job to another node", "scoped", "POST", mgOne("away", "/cutover"), nil, 404),
		tnSend("cut over with an odd choice", "admin", "POST", mgOne("hold", "/cutover"), obj{"convertGuest": "yes"}, 400),
		tnSend("cut over with a choice", "scoped", "POST", mgOne("hold", "/cutover"), obj{"convertGuest": true}, 200),
		tnRaw("cut over without JSON", "admin", "POST", mgOne("auto", "/cutover"), "{", 200),
		tnSend("cut over with a choice nobody offered", "admin", "POST", mgOne("auto", "/cutover"), obj{"convertGuest": true}, 400),
		tnSend("cut over once more", "admin", "POST", mgOne("hold", "/cutover"), obj{"convertGuest": nil}, 200),
		tnSend("cut over a job without a config", "admin", "POST", mgOne("bare", "/cutover"), nil, 200),
		tnSend("cut over during a test", "admin", "POST", mgOne("tested", "/cutover"), nil, 409),
		tnSend("cut over when a test was asked for", "admin", "POST", mgOne("asked", "/cutover"), nil, 409),
		tnSend("cut over after a test", "admin", "POST", mgOne("was-tested", "/cutover"), nil, 200),
		tnSend("cut over too early", "admin", "POST", mgOne("parked", "/cutover"), nil, 400),
		mgNotTheirs("choose a root", "POST", mgOne("parked", root), obj{"root": "/dev/sda1"}),
		tnSend("choose a root of a job to another node", "scoped", "POST", mgOne("away", root), obj{"root": "/dev/sda1"}, 404),
		tnSend("choose no root", "admin", "POST", mgOne("nope", root), obj{"root": " "}, 400),
		tnRaw("choose a root without JSON", "admin", "POST", mgOne("parked", root), "{", 400),
		tnSend("choose a root nobody listed", "admin", "POST", mgOne("parked", root), obj{"root": "/dev/sdb1"}, 400),
		tnSend("choose a root that is listed but odd", "admin", "POST", mgOne("parked", root), obj{"root": "/dev/$(x)"}, 400),
		tnSend("choose a root without a list", "admin", "POST", mgOne("parked2", root), obj{"root": "/dev/sda1"}, 400),
		tnSend("choose a root for a job that does not wait", "admin", "POST", mgOne("hold", root), obj{"root": "/dev/sda1"}, 400),
		tnSend("choose a root", "scoped", "POST", mgOne("parked", root), obj{"root": " /dev/system/root"}, 200),
		mgNotTheirs("power off", "POST", mgOne("stuck", off), nil),
		tnSend("power off a job to another node", "scoped", "POST", mgOne("away", off), nil, 404),
		tnSend("power off a job that does not wait", "admin", "POST", mgOne("hold", off), nil, 400),
		tnSend("power off", "scoped", "POST", mgOne("stuck", off), nil, 200),
		tnSend("power off a job that is gone", "admin", "POST", mgOne("nope", off), nil, 404),
	)
}

func mgIntervals() []Step {
	const own, setting = "/sync-interval", mgAt + "/sync-interval?sourceConnectionId="
	measure := `'{"changeRateBytesPerSec": 1000, "throughputBytesPerSec": 50000000.5, "passOverheadSec": 3, "fixedDowntimeSec": 60, "targetDowntimeSec": 120, "more": true}'`
	jobs := []func(testing.TB, *Side){
		mgJob("hold", "delta_sync", "config", mgWarm, "suggested_sync_interval_sec", "600", "sync_measure", measure), mgJob("away", "delta_sync", "config", mgWarm, "target_node", "'pve2'"),
		mgJob("auto", "delta_sync", "config", mgAuto, "source_connection_id", "'xensource1'", "sync_measure", `'{"changeRateBytesPerSec": -1, "throughputBytesPerSec": 5, "passOverheadSec": 3, "fixedDowntimeSec": 60}'`),
		mgJob("cutting", "delta_sync", "config", mgWarm, "cutover_requested_at", "now()", "sync_measure", `'{"changeRateBytesPerSec": 0, "throughputBytesPerSec": 5, "passOverheadSec": 3, "fixedDowntimeSec": 60, "targetDowntimeSec": 0}'`),
		mgJob("queued", "queued", "config", `'{"migrationType": "warm", "cutoverMode": "manual", "syncIntervalSec": 5}'`), mgJob("over", "completed", "config", mgWarm), mgJob("bare", "delta_sync", "config", "'[1]'"),
	}
	set := func(name, as, id string, seconds any, status int) Step {
		return tnSend(name, as, "PATCH", mgOne(id, own), obj{"syncIntervalSec": seconds}, status)
	}
	return cnJoin(mgStage(jobs...),
		tnGet("setting as a visitor", "", setting+"vsource001", 401),
		tnGet("setting without the permission", "nobody", setting+"vsource001", 403),
		tnGet("setting with a grant on another connection", "elsewhere", setting+"vsource001", 200).tnBut("status", mgForm, "body", mgForm),
		tnGet("setting of another tenant", "mia", setting+"vsource001", 200).tnBut("status", mgForm, "body", mgForm),
		tnGet("setting", "scoped", setting+"vsource001", 200),
		tnGet("setting of the tenant", "mia", setting+"miasource1", 200),
		tnGet("setting that nobody made", "admin", setting+"xensource1", 200),
		tnGet("setting of a connection that is gone", "admin", setting+"nope", 200).tnBut("status", mgForm, "body", mgForm),
		tnGet("setting of nothing", "admin", setting, 400),
		mgNotTheirs("interval", "GET", mgOne("hold", own), nil),
		tnGet("interval", "scoped", mgOne("hold", own), 200),
		tnGet("interval of a job to another node", "scoped", mgOne("away", own), 404),
		tnGet("interval of an automatic cutover", "admin", mgOne("auto", own), 200),
		tnGet("interval after the cutover was asked for", "admin", mgOne("cutting", own), 200),
		tnGet("interval of a job that waits in a queue", "admin", mgOne("queued", own), 200),
		tnGet("interval of a job that is over", "admin", mgOne("over", own), 200),
		tnGet("interval of a job with an odd config", "admin", mgOne("bare", own), 200),
		mgNotTheirs("change the interval", "PATCH", mgOne("hold", own), obj{"syncIntervalSec": 900}),
		set("change the interval of a job to another node", "scoped", "away", 900, 404),
		set("change the interval", "scoped", "hold", 900, 200),
		set("change the interval to the setting", "admin", "hold", nil, 200),
		set("change the interval to a text", "admin", "hold", "900", 400),
		set("change the interval to a fraction", "admin", "hold", 60.5, 400),
		set("change the interval to too little", "admin", "hold", 59, 400),
		set("change the interval to too much", "admin", "hold", 86401, 400),
		tnSend("change the interval to nothing", "admin", "PATCH", mgOne("hold", own), obj{}, 400),
		tnRaw("change the interval without JSON", "admin", "PATCH", mgOne("hold", own), "{", 400),
		set("change the interval in a queue", "admin", "queued", 86400, 200),
		set("change the interval of an automatic cutover", "admin", "auto", 900, 400),
		set("change the interval after the cutover was asked for", "admin", "cutting", 900, 400),
		set("change the interval of a job that is over", "admin", "over", 900, 400),
	)
}

func mgTests() []Step {
	const test = "/test"
	const waits = `'{"migrationType": "warm", "cutoverMode": "manual"}'`
	jobs := []func(testing.TB, *Side){
		mgJob("hold", "delta_sync", "config", waits), mgJob("again", "delta_sync", "config", waits, "test_state", `'{"phase": "failed", "reason": "no room"}'`, "test_stop_requested_at", "now()"), mgJob("away", "delta_sync", "config", waits, "target_node", "'pve2'"),
		mgJob("runs", "delta_sync", "config", waits, "test_state", `'{"phase": "running", "testVmid": 900}'`), mgJob("auto", "delta_sync", "config", mgAuto), mgJob("cold", "delta_sync", "config", `'{"migrationType": "cold", "cutoverMode": "manual"}'`),
		mgJob("odd", "delta_sync", "config", waits, "test_state", `'{"phase": "flying"}'`), mgJob("cutting", "delta_sync", "config", waits, "cutover_requested_at", "now()"), mgJob("gone", "delta_sync", "config", waits, "target_connection_id", "'long-gone'"),
		mgJob("hers", "delta_sync", "config", waits, "tenant_id", "'mia'", "source_connection_id", "'miasource1'", "target_connection_id", "'miatarget1'"),
		cnPVE("GET /nodes/pve1/storage", list{
			obj{"storage": "files", "type": "dir", "avail": 5000, "content": "images"}, obj{"storage": "local-lvm", "type": "lvmthin", "avail": 7}, obj{"storage": "share", "type": "nfs", "avail": "12"}, obj{"storage": "odd", "type": "cifs"}},
			"GET /nodes/pve1/network", list{obj{"iface": "vmbr1"}, obj{"iface": "vmbr0"}, obj{"type": "bridge"}, obj{"iface": "Zbr"}},
			"GET /nodes/pve1/status", obj{"memory": obj{"available": 3221225472, "free": 5}},
			"GET /nodes/pve2/storage", list{obj{"storage": "files", "type": "dir"}}, "GET /nodes/pve2/network", list{}, "GET /nodes/pve2/status", obj{"memory": obj{"free": 1048575}}),
	}
	ask := func(storage, bridge, tag, seconds any) obj {
		return obj{"storage": storage, "bridge": bridge, "vlanTag": tag, "maxSec": seconds}
	}
	start := func(name, as, id string, body obj, status int) Step {
		return tnSend(name, as, "POST", mgOne(id, test), body, status)
	}
	good := ask("files", "vmbr1", 12, 3600)
	return cnJoin(mgStage(jobs...),
		mgNotTheirs("test", "GET", mgOne("hold", test), nil),
		tnGet("test", "scoped", mgOne("hold", test), 200),
		tnGet("test of a job to another node", "scoped", mgOne("away", test), 404),
		tnGet("test on a node with little", "admin", mgOne("away", test), 200),
		tnGet("test that runs", "admin", mgOne("runs", test), 200),
		tnGet("test with an odd state", "admin", mgOne("odd", test), 200),
		tnGet("test on a target that is gone", "admin", mgOne("gone", test), 200),
		tnGet("test while Proxmox is down", "admin", mgOne("hold", test), 200).tnBefore(breakPVE(Down)).tnBut(onlyReads, tnRepeated),
		mgNotTheirs("start a test", "POST", mgOne("hold", test), good)[1:],
		start("start a test as a visitor", "", "hold", good, 401).tnBefore(breakPVE(Healthy)),
		start("start a test of a job to another node", "scoped", "away", good, 404),
		start("start a test without a storage", "admin", "hold", ask(" ", nil, nil, 3600), 400),
		start("start a test on an odd storage", "admin", "hold", ask("a;b", nil, nil, 3600), 400),
		start("start a test on an odd bridge", "admin", "hold", ask("files", "a b", nil, 3600), 400),
		start("start a test with an odd tag", "admin", "hold", ask("files", "vmbr0", 0, 3600), 400),
		start("start a test with a tag alone", "admin", "hold", ask("files", " ", 5, 3600), 400),
		start("start a test for an odd time", "admin", "hold", ask("files", nil, nil, 60), 400),
		tnRaw("start a test without JSON", "admin", "POST", mgOne("hold", test), "[", 400),
		start("start a second test", "admin", "runs", good, 409),
		start("start a test of an automatic cutover", "admin", "auto", good, 400),
		start("start a test of a cold migration", "admin", "cold", good, 400),
		start("start a test after the cutover was asked for", "admin", "cutting", good, 400),
		start("start a test on a storage of blocks", "admin", "hold", ask("local-lvm", nil, nil, 3600), 400),
		start("start a test on a bridge that is not there", "admin", "hold", ask("files", "vmbr9", nil, 3600), 400),
		start("start a test", "scoped", "hold", good, 200),
		start("start a test at once again", "admin", "hold", good, 409),
		start("start a test without a network", "admin", "again", ask(" files ", nil, "", "14400"), 200),
		mgNotTheirs("stop a test", "DELETE", mgOne("runs", test), nil),
		tnSend("stop a test of a job to another node", "scoped", "DELETE", mgOne("away", test), nil, 404),
		tnSend("stop a test", "scoped", "DELETE", mgOne("runs", test), nil, 200),
		tnSend("stop a test that does not run", "admin", "DELETE", mgOne("odd", test), nil, 409),
	)
}

func mgWave(more ...func(testing.TB, *Side)) []Step {
	age := 0 // lists show the newest first, and two of the same age in any order
	batch := func(id, status, tenant, source, target, cap string) string {
		age++
		return `INSERT INTO migration_batches (id, tenant_id, created_by, source_connection_id, target_connection_id, concurrency, copy_rate_limit, status, created_at, updated_at)
			VALUES ('` + id + `', '` + tenant + `', '{{admin id}}', '` + source + `', '` + target + `', 2, ` + cap + `, '` + status + `', ` + mgAgo(strconv.Itoa(age)) + `, now() AT TIME ZONE 'UTC')`
	}
	in := func(id, status, batch, order, config string, more ...string) func(testing.TB, *Side) {
		return mgJob(id, status, append([]string{"batch_id", "'" + batch + "'", "batch_order", order, "config", config}, more...)...)
	}
	return mgStage(append([]func(testing.TB, *Side){
		tnSQL(`UPDATE rbac_user_roles SET scope_type = 'connection', scope_target = '{{conn}}' WHERE id = 'h5'`,
			`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at) SELECT 'half', tenant_id, 'half@example.test', password, 'half', role, auth_provider, true, now(), now() FROM users WHERE id = 'scoped'`,
			`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('half', 'default', true, now())`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('h6', 'half', 'r_all', 'connection', 'vsource001', 'default', now()), ('h7', 'half', 'r_all', 'node', '{{conn}}:pve1', 'default', now())`,
			batch("wave", "running", "default", "vsource001", "{{conn}}", `'{"mbps": 20, "schedule": {"from": "08:00", "to": "18:00", "tz": "Europe/Paris", "offHoursMbps": 0}}'`)),
		tnSQL(batch("still", "paused", "default", "vcsource01", "{{conn}}", "NULL"), batch("over", "completed", "default", "xensource1", "{{conn}}", "'{\"mbps\": -1}'"), batch("shut", "cancelled", "default", "long-gone", "{{conn}}", "NULL"),
			batch("theirs", "running", "mia", "miasource1", "miatarget1", "NULL")),
		in("w1", "delta_sync", "wave", "0", mgWarm, "logs", mgLogs), in("w2", "awaiting_cutover", "wave", "1", mgAuto, "logs", mgLogs, "bytes_transferred", "12"), in("w3", "queued", "wave", "2", `'{"cutoverMode": "manual", "migrationType": "warm"}'`, "started_at", "NULL"),
		in("w4", "completed", "wave", "3", mgWarm), in("w5", "failed", "wave", "4", mgWarm), in("w6", "delta_sync", "wave", "5", mgWarm, "test_state", `'{"phase": "running"}'`, "source_vm_name", "NULL"), in("w7", "queued", "wave", "6", mgCold, "started_at", "NULL"),
		in("s1", "queued", "still", "0", mgCold, "started_at", "NULL", "source_connection_id", "'vcsource01'"), in("s2", "queued", "still", "1", mgCold, "started_at", "NULL", "source_connection_id", "'vcsource01'"),
		in("o1", "completed", "over", "0", mgCold), in("c1", "transferring", "shut", "0", mgCold), in("c2", "cancelled", "shut", "1", mgCold), in("t1", "delta_sync", "theirs", "0", mgWarm, "tenant_id", "'mia'", "source_connection_id", "'miasource1'"),
	}, more...)...)
}

func mgBatches() []Step {
	const wave = mgBatch + "/wave"
	send := func(name, as, path string, body any, status int) Step {
		return tnSend(name, as, "POST", mgBatch+path, body, status)
	}
	return cnJoin(mgWave(), signIn("half", "half@example.test"),
		tnGet("batches as a visitor", "", mgBatch, 401),
		tnGet("batches without the permission", "nobody", mgBatch, 403),
		tnGet("batches with a grant on another connection", "elsewhere", mgBatch, 200),
		tnGet("batches with a grant on the source and a node", "half", mgBatch, 200),
		tnGet("batches with a grant on both ends", "scoped", mgBatch, 200),
		tnGet("batches of another tenant", "mia", mgBatch, 200),
		tnGet("batches of a tenant with a virtual datacenter", "acme", mgBatch, 200),
		tnGet("batches", "admin", mgBatch, 200),
		tnGet("batches that are not over", "admin", mgBatch+"?active=1", 200),
		tnGet("batches of a source", "admin", mgBatch+"?active=0&sourceConnectionId=vcsource01", 200),
		mgNotTheirs("batch", "GET", wave, nil),
		tnGet("batch with a grant on the source and a node", "half", wave, 404),
		tnGet("batch", "scoped", wave, 200),
		tnGet("batch after some lines", "admin", wave+"?logsAfter=2,3,0,0,0,0,9", 200),
		tnGet("batch after lines of other jobs", "admin", wave+"?logsAfter=2,3", 200),
		tnGet("batch after odd lines", "admin", wave+"?logsAfter=2,x,0,0,0,0,0", 200),
		tnGet("batch without a manual cutover", "admin", mgBatch+"/still", 200),
		tnGet("batch that is gone", "admin", mgBatch+"/nope", 404),
		mgNotTheirs("change the interval of a batch", "POST", wave+"/sync-interval", obj{"syncIntervalSec": 600}),
		send("change the interval of a batch with half the rights", "half", "/wave/sync-interval", obj{"syncIntervalSec": 600}, 404),
		send("change the interval of a batch", "scoped", "/wave/sync-interval", obj{"syncIntervalSec": 600}, 200),
		send("change the interval of some", "admin", "/wave/sync-interval", obj{"syncIntervalSec": nil, "jobIds": list{"w1", "w4"}}, 200),
		send("change the interval of a batch to nothing", "admin", "/wave/sync-interval", obj{}, 400),
		send("change the interval of a job elsewhere", "admin", "/wave/sync-interval", obj{"syncIntervalSec": 60, "jobIds": list{"w1", "s1"}}, 400),
		send("change the interval of none", "admin", "/wave/sync-interval", obj{"syncIntervalSec": 60, "jobIds": list{}}, 400),
		mgNotTheirs("cut a batch over", "POST", wave+"/cutover", nil),
		send("cut a batch over with half the rights", "half", "/wave/cutover", nil, 404),
		send("cut some over", "admin", "/wave/cutover", obj{"jobIds": list{"w1", "w3"}}, 200),
		send("cut a batch over", "scoped", "/wave/cutover", nil, 200),
		send("cut odd jobs over", "admin", "/wave/cutover", obj{"jobIds": "w1"}, 400),
		send("cut a job elsewhere over", "admin", "/wave/cutover", obj{"jobIds": list{"t1"}}, 400),
		mgNotTheirs("pause", "POST", wave+"/pause", nil),
		send("pause with half the rights", "half", "/wave/pause", nil, 404),
		send("pause", "scoped", "/wave/pause", nil, 200),
		send("pause once more", "admin", "/wave/pause", nil, 409),
		mgNotTheirs("cancel what waits", "POST", wave+"/cancel-queued", nil),
		send("cancel what waits with half the rights", "half", "/wave/cancel-queued", nil, 404),
		send("cancel what waits", "scoped", "/wave/cancel-queued", nil, 200),
		send("cancel what waits once more", "admin", "/wave/cancel-queued", nil, 409),
	)
}

func mgRates() []Step {
	const rate = "/copy-rate"
	const wave = mgBatch + "/wave" + rate
	day := obj{"from": "08:00", "to": "18:30", "tz": "Europe/Paris", "offHoursMbps": 0}
	limit := func(mbps, schedule any) obj { return obj{"copyRateLimit": obj{"mbps": mbps, "schedule": schedule}} }
	more := []func(testing.TB, *Side){
		mgJob("hold", "delta_sync", "config", mgWarm, "copy_active_at", "now() AT TIME ZONE 'UTC'"), mgJob("free", "delta_sync", "config", `'{"migrationType": "warm"}'`), mgJob("over", "completed", "config", mgWarm), mgJob("cold", "transferring", "config", mgCold),
		mgJob("xen", "delta_sync", "config", mgAuto, "source_connection_id", "'xensource1'", "copy_active_at", "now() AT TIME ZONE 'UTC'"), mgJob("away", "delta_sync", "config", mgWarm, "target_node", "'other'", "target_connection_id", "'not-used'"),
		tnSQL(`UPDATE migration_jobs SET copy_active_at = now() AT TIME ZONE 'UTC' WHERE id IN ('w1', 'w2')`),
	}
	set := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PATCH", mgOne(id, rate), body, status)
	}
	share := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "POST", mgBatch+"/"+id+rate, body, status)
	}
	return cnJoin(mgWave(more...),
		mgNotTheirs("cap", "GET", mgOne("hold", rate), nil),
		tnGet("cap", "scoped", mgOne("hold", rate), 200),
		tnGet("cap of a job elsewhere", "scoped", mgOne("away", rate), 404),
		tnGet("cap of a job that has none", "admin", mgOne("free", rate), 200),
		tnGet("cap of a job without any", "admin", mgOne("xen", rate), 200),
		tnGet("cap of a job of a batch", "admin", mgOne("w1", rate), 200),
		tnGet("cap of a job that is over", "admin", mgOne("over", rate), 200),
		mgNotTheirs("change the cap", "PATCH", mgOne("hold", rate), limit(5, nil)),
		set("change the cap", "scoped", "hold", limit(5, day), 200),
		set("change the cap to nothing", "admin", "hold", obj{"copyRateLimit": nil}, 200),
		set("change the cap to no limit", "admin", "hold", limit(0, nil), 200),
		set("change the cap to a text", "admin", "hold", limit("5", nil), 400),
		set("change the cap to too much", "admin", "hold", limit(100001, nil), 400),
		set("change the cap at an odd time", "admin", "hold", limit(5, obj{"from": "24:00", "to": "18:30", "tz": "Europe/Paris", "offHoursMbps": 0}), 400),
		set("change the cap in an odd zone", "admin", "hold", limit(5, obj{"from": "08:00", "to": "18:30", "tz": "Mars/Base", "offHoursMbps": 0}), 400),
		set("change the cap without a value", "admin", "hold", obj{}, 400),
		set("change the cap of a cold job", "admin", "cold", limit(5, nil), 400),
		set("change the cap of a job that is over", "admin", "over", limit(5, nil), 400),
		set("change the cap of a job of a batch", "admin", "w1", limit(5, nil), 409),
		mgNotTheirs("cap of a batch", "GET", wave, nil),
		tnGet("cap of a batch", "scoped", wave, 200),
		tnGet("cap of a batch with an odd cap", "admin", mgBatch+"/over"+rate, 200),
		tnGet("cap of a batch whose source is gone", "admin", mgBatch+"/shut"+rate, 200),
		mgNotTheirs("change the cap of a batch", "POST", wave, limit(7, nil)),
		share("change the cap of a batch", "scoped", "wave", limit(7, day), 200),
		share("change the cap of a paused batch to nothing", "admin", "still", obj{"copyRateLimit": nil}, 200),
		share("change the cap of a batch to a list", "admin", "wave", obj{"copyRateLimit": list{}}, 400),
		share("change the cap of a batch that is over", "admin", "over", limit(7, nil), 409),
	)
}
