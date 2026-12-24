package harness

import (
	"net/url"
	"testing"
)

func init() {
	scenarios["dashboard"] = ivDashboard()
	scenarios["dashboard-alerts"] = ivAlerts()
}

const ivLater = 4102444800 // in the year 2100, so always within the last day

func ivBackupOf(kind, id string, at int64) obj {
	return obj{"backup-type": kind, "backup-id": id, "backup-time": at, "size": 5, "files": list{}, "owner": "root@pam", "protected": false}
}

func ivJob(kind, id, status string, start int64) obj {
	return obj{"node": "localhost", "upid": "UPID:localhost:" + id, "worker_type": kind, "worker_id": id, "user": "root@pam", "starttime": start, "endtime": start + 5, "status": status, "pid": 1, "pstart": 1}
}

// ivRename gives the cluster an id that is the same in every run. The
// fingerprint of an alert is a hash of it.
func ivRename(t testing.TB, s *Side) {
	tnSQL(`UPDATE "Connection" SET id = 'c-lab' WHERE id = '{{conn}}'`, `UPDATE rbac_user_roles SET scope_target = replace(scope_target, '{{conn}}', 'c-lab')`)(t, s)
	s.variables["conn"] = "c-lab"
}

// ivBoard is a cluster with Ceph and a backup server with a few tasks.
var ivBoard = guAll(ivTreeStage, ivRename, tnSQL(`UPDATE "Connection" SET "hasCeph" = true WHERE id = '{{conn}}'`), guAnswers(
	"GET /cluster/status", list{obj{"type": "cluster", "name": "lab-cluster", "quorate": 1, "votes": 3, "expected_votes": 3}, obj{"type": "node", "name": "pve1", "online": 1}},
	"GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_WARN", "checks": obj{"OSD_DOWN": obj{"severity": "HEALTH_WARN"}}}, "monmap": obj{"mons": list{obj{"name": "pve9"}, obj{"name": "PVE2.example.test"}}},
		"osdmap": obj{"num_osds": 3, "num_up_osds": 2, "num_in_osds": 3}, "pgmap": obj{"num_pgs": 128, "bytes_total": 3000, "bytes_used": 1000, "read_bytes_sec": 7, "write_bytes_sec": 8}},
	"GET /nodes/pve2/ceph/osd", obj{"root": obj{"children": list{obj{"id": -1, "type": "root", "children": list{obj{"id": -2, "type": "host", "children": list{
		obj{"id": 2, "type": "osd", "status": "down", "in": 1}, obj{"id": 0, "type": "osd", "status": "up", "reweight": 1}, obj{"id": 1, "up": 1, "in": 0}}}}}}}},
	"GET /nodes/pve1/status", obj{"cpu": 0.25, "cpuinfo": obj{"cores": 8, "sockets": 2, "cpus": 32}, "memory": obj{"used": 85, "total": 100}, "rootfs": obj{"used": 3, "total": 4}, "uptime": 100},
	"GET /nodes/pve2/status", obj{"cpu": 0.95, "cpuinfo": obj{"cores": 4}, "memory": obj{"used": 5, "total": 1000}, "uptime": 200},
), ivBoardPBS, tnSQL(`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('vp1', 'v-acme', 'c-pbs', 'main', 'tenant-a')`))

var ivBoardPBS = cnPBS("GET /admin/datastore/main/snapshots", list{ivBackupOf("vm", "100", ivLater), ivBackupOf("vm", "101", ivLater), ivBackupOf("ct", "200", 5)},
	"GET /admin/datastore/main/snapshots?ns=tenant-a", list{ivBackupOf("vm", "100", ivLater)},
	"GET /nodes/localhost/tasks", list{ivJob("backup", "a", "OK", ivLater), ivJob("backup", "b", "no space", ivLater), ivJob("verify", "c", "OK", ivLater), ivJob("verify", "d", "bad", ivLater), ivJob("garbage_collection", "e", "stopped", ivLater), ivJob("backup", "f", "old", 5)})

func ivDashboard() []Step {
	const path = "/api/v1/dashboard"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"), ivBackups("default"),
		tnGet("read", "admin", path, 200).tnBefore(ivBoard),
		tnGet("read again", "admin", path, 200),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read without a permission", "nobody", path, 200),
		tnGet("read with another permission", "viewer", path, 200),
		tnGet("read with a grant on another connection", "elsewhere", path, 200),
		tnGet("read with a grant on the connection", "scoped", path, 200),
		tnGet("read with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")),
		tnGet("read with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("read with a grant on a tag", "scoped", path, 200).tnBefore(ivScope("tag", "infra")),
		tnGet("read with a grant on a backup server", "scoped", path, 200).tnBefore(ivScope("connection", "c-pbs")),
		tnGet("read with a grant on a storage", "scoped", path, 200).tnBefore(ivScope("storage", "{{conn}}:nfs")),
		tnGet("read with a grant on a pool", "member", path, 200),
		tnGet("read as an IaaS tenant", "acme", path, 200),
		tnGet("read as an MSP tenant", "mia", path, 200),
		tnGet("read a tenant without anything", "mia", path, 200).tnBefore(tnSQL(`DELETE FROM "Connection" WHERE id = 'c-mia'`)),
		tnGet("the cluster says little", "admin", path, 200).tnBefore(guAnswers("GET /cluster/status", list{}, "GET /storage", PVERefusal{500, "no"}, "GET /cluster/ceph/status", obj{"health": "HEALTH_OK"}, "GET /nodes/pve1/status", PVERefusal{500, "no"}, "GET /nodes/pve1/ceph/osd", PVERefusal{500, "no"})),
		tnGet("one node with Ceph", "admin", path, 200).tnBefore(guAnswers("GET /nodes", list{pveNode("pve1")}, "GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_OK"}, "osdmap": obj{"osdmap": obj{"num_osds": 1}}})),
		tnGet("the cluster refuses", "admin", path, 200).tnBefore(breakPVE(Unauthorized)),
		tnGet("both are down", "admin", path, 200).tnBefore(guAll(breakPVE(Down), cnBreakPBS(Down))).tnBut("proxmox", tnRepeated, "backup server", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func ivAlerts() []Step {
	const path = "/api/v1/dashboard"
	busy := func(cpu, memory float64) func(url.Values) any {
		return func(url.Values) any {
			return obj{"cpu": cpu, "cpuinfo": obj{"cores": 4, "sockets": 1}, "memory": obj{"used": memory, "total": 100}, "uptime": 5}
		}
	}
	return cnJoin(cnStage("scoped", "acme", "mia"), ivBackups("default"),
		tnGet("the first alerts", "admin", path, 200).tnBefore(guAll(ivBoard, guAnswers("GET /nodes/pve1/status", PVEReply(busy(0.95, 95)), "GET /nodes/pve2/status", PVEReply(busy(0.85, 85))),
			cnPBS("GET /admin/datastore/main/status", obj{"total": 100, "used": 95, "avail": 5}))),
		tnGet("the same alerts", "admin", path, 200),
		tnGet("with other limits", "admin", path, 200).tnBefore(tnSQL(`INSERT INTO settings (key, tenant_id, value) VALUES ('alert_thresholds', 'default', '{"cpu_warning": 90, "cpu_critical": 99, "memory_warning": "1", "memory_critical": 80, "storage_warning": 10, "storage_critical": 96}')`)),
		tnGet("with some that are muted", "admin", path, 200).tnBefore(tnSQL(
			`INSERT INTO alert_silences (id, tenant_id, fingerprint, silenced_by, silenced_until) VALUES ('s1', 'default', md5('lab|crit|node|pve1|ram'), 'x', NULL), ('s2', 'default', md5('lab|crit|node|pve2|ram'), 'x', now() - interval '1 day'),
				('s3', 'default', md5('lab|crit|node|pve3|status'), 'x', now() + interval '1 day'), ('s4', 'mia', md5('lab|warn|node|pve1|cpu'), 'x', NULL)`)),
		tnGet("a problem is gone", "admin", path, 200).tnBefore(guAll(tnSQL(`UPDATE frontend_alerts SET last_seen_at = now() AT TIME ZONE 'UTC' - interval '5 minutes'`), guAnswers("GET /nodes/pve1/status", PVEReply(busy(0.1, 10))))),
		tnGet("it is back at once", "admin", path, 200).tnBefore(guAnswers("GET /nodes/pve1/status", PVEReply(busy(0.95, 95)))),
		tnGet("it is back after a while", "admin", path, 200).tnBefore(tnSQL(`UPDATE frontend_alerts SET resolved_at = now() AT TIME ZONE 'UTC' - interval '10 minutes' WHERE status = 'resolved'`)),
		tnGet("an acknowledged one stays so", "admin", path, 200).tnBefore(tnSQL(`UPDATE frontend_alerts SET status = 'acknowledged' WHERE entity_id = 'pve3'`)),
		tnGet("someone who sees a part leaves them alone", "scoped", path, 200).tnBefore(tnSQL(`UPDATE frontend_alerts SET last_seen_at = now() AT TIME ZONE 'UTC' - interval '5 minutes'`)),
		tnGet("no quorum", "admin", path, 200).tnBefore(guAnswers("GET /cluster/status", list{obj{"type": "cluster", "name": "lab-cluster", "quorate": 0, "votes": 1, "expected_votes": 3}}, "GET /cluster/ceph/status", obj{"health": obj{"status": "HEALTH_ERR"}})),
		tnGet("of an IaaS tenant", "acme", path, 200),
		tnGet("of an MSP tenant", "mia", path, 200),
		tnGet("a cluster that cannot be read keeps its alerts", "admin", path, 200).tnBefore(guAll(tnSQL(`UPDATE frontend_alerts SET last_seen_at = now() AT TIME ZONE 'UTC' - interval '5 minutes'`), guAnswers("GET /cluster/resources", PVERefusal{500, "no"}))),
		tnGet("a server that is down", "admin", path, 200).tnBefore(guAll(tnSQL(`UPDATE frontend_alerts SET last_seen_at = now() AT TIME ZONE 'UTC' - interval '5 minutes'`), cnBreakPBS(Down))).tnBut("backup server", tnRepeated),
	)
}
