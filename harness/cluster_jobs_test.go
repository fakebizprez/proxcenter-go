package harness

import (
	"testing"
)

func init() {
	scenarios["backup-jobs"] = oursNames(clJobs(), []string{"add for all guests"})
	scenarios["backup-job"] = oursNames(clJob(), []string{"change to all guests without exceptions", "change to some guests", "change to a pool", "change nothing", "delete"})
	scenarios["backup-jobs-storage"] = oursNames(clStorageJobs(), []string{"change a job for all guests"})
	scenarios["backup-jobs-tenant"] = clTenantJobs()
	scenarios["backup-job-run"] = oursNames(clRunJob(), []string{"run for all guests", "run while a node refuses", "run while every node refuses", "run while every node is off"})
	scenarios["backup-job-quota"] = clQuota()
	scenarios["backup-job-tokens"], licensed["backup-job-tokens"] = clJobTokens(), true
}

const clJobsPath = clConn + "/backup-jobs"

const clListed = "Node checks a storage or node only when it is a text, but sends what a list holds. Go checks what is sent."

var (
	clNightly = obj{"id": "nightly", "type": "vzdump", "enabled": 1, "all": 1, "exclude": "100, 300", "storage": "local", "schedule": "02:00", "mode": "snapshot", "compress": "zstd",
		"prune-backups": obj{"keep-last": "3", "keep-daily": "7"}, "fleecing": obj{"enabled": 1, "storage": "local-lvm"}, "next-run": 1900000000, "notes-template": "{{guestname}}", "comment": "All", "exclude-path": list{"/tmp", "/var/log"}}
	clListedJob = obj{"id": "two", "enabled": 0, "vmid": "100,200", "storage": "pbs", "node": "pve1", "prune-backups": "keep-last=5,keep-weekly=2", "fleecing": "enabled=1,storage=nvme", "repeat-missed": "1",
		"notification-mode": "notification-system", "bwlimit": 1000, "zstd": 4, "pbs-change-detection-mode": "metadata", "protected": 1, "mailto": "a@example.test"}
	clPoolJob  = obj{"id": "acme", "enabled": 1, "pool": "apps", "storage": "local-lvm", "schedule": "daily", "maxfiles": 2, "fleecing": 1}
	clOtherJob = obj{"id": "foreign", "enabled": 1, "pool": "secret", "storage": "local"}

	// clJobSetup is a cluster with four jobs. The vDC of acme keeps its backups on "pbs".
	clJobSetup = clAll(tnSQL(append(append([]string{}, tnAcmeVDC...), `INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ('vs2', 'v-acme', 'pbs')`, `INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id) VALUES ('vi1', 'v-acme', 'local')`)...),
		clAnswers("GET /cluster/backup", list{clNightly, clListedJob, clPoolJob, clOtherJob}, "POST /cluster/backup", nil,
			"GET /cluster/backup/nightly", clNightly, "GET /cluster/backup/two", clListedJob, "GET /cluster/backup/acme", clPoolJob, "GET /cluster/backup/foreign", clOtherJob,
			"PUT /cluster/backup/nightly", nil, "PUT /cluster/backup/two", nil, "PUT /cluster/backup/acme", nil, "PUT /cluster/backup/foreign", nil,
			"DELETE /cluster/backup/nightly", nil, "DELETE /cluster/backup/two", nil, "DELETE /cluster/backup/acme", nil, "DELETE /cluster/backup/foreign", nil,
			"GET /storage", list{obj{"storage": "local", "type": "dir", "content": "iso,backup"}, obj{"storage": "local-lvm", "type": "lvmthin", "content": "images,backup", "enabled": 0, "shared": 1},
				obj{"storage": "pbs", "type": "pbs", "content": "backup", "namespace": "/tenant-a/", "datastore": "main"}, obj{"storage": "nvme", "content": "images"}, obj{"storage": "odd"}},
			"GET /storage/pbs", obj{"storage": "pbs", "type": "pbs", "namespace": "tenant-a"}, "GET /storage/local", obj{"storage": "local"},
			"GET /nodes/pve1/storage", list{obj{"storage": "local", "total": 100, "used": 40, "avail": 60}}))
	clNoJob = clRefuse("GET /cluster/backup/gone", 404, "not there")
)

var clBackupServer = Step{Name: "add a backup server", As: "admin", Method: "POST", Path: "/api/v1/connections", Status: 201, Save: map[string]string{"pbs conn": "data.id"},
	JSON: obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}}

func clAddJob(name, as string, body any, status int) Step {
	return tnSend(name, as, "POST", clJobsPath, body, status)
}

func clChangeJob(name, as, job string, body any, status int) Step {
	return tnSend(name, as, "PUT", clJobsPath+"/"+job, body, status)
}

func clJobs() []Step {
	const path = clJobsPath
	return clSteps(clStage("nobody", "elsewhere", "viewer", "msp"),
		tnGet("list", "admin", path, 200).tnBefore(clJobSetup),
		tnGet("list as someone who may only look", "viewer", path, 200),
		tnGet("list without an online node", "admin", path, 200).tnBefore(clAnswers("GET /nodes", list{obj{"node": "pve1", "status": "offline"}}, "GET /cluster/backup", nil, "GET /storage", nil)),
		tnGet("list while the use of the storages is not known", "admin", path, 200).tnBefore(clAnswers("GET /nodes", list{pveNode("pve2")}, "GET /cluster/backup", list{obj{"id": "bare"}, obj{"id": "none", "all": 0, "exclude": "1", "enabled": "1", "prune-backups": "keep-daily=1", "fleecing": obj{"enabled": 0}}})),
		tnGet("list for an unknown connection", "admin", clUnknown+"/backup-jobs", 500),
		tnGet("list for the owner of other clusters", "msp", path, 500),
		clRefused("list", "GET", path, nil, 0)[:3],

		clAddJob("add for all guests", "admin", obj{"storage": "local", "schedule": "02:00", "node": "pve1", "mode": "snapshot", "compress": "zstd", "selectionMode": "all", "excludedVmids": list{100, "200"}, "enabled": true, "comment": "Nightly & more",
			"mailto": "a@example.test", "mailnotification": "failure", "notificationMode": "auto", "keepLast": 3, "keepHourly": 1, "keepDaily": 7, "keepWeekly": "4", "keepMonthly": 0, "keepYearly": 1, "maxfiles": 9,
			"notesTemplate": "{{guestname}}", "bwlimit": 1000, "zstd": 2, "ioWorkers": 8, "fleecing": true, "fleecingStorage": "local-lvm", "repeatMissed": true, "pbsChangeDetectionMode": "metadata"}, 200),
		clAddJob("add for some guests", "admin", obj{"storage": "pbs", "selectionMode": "include", "vmids": list{"100", 200}, "keepAll": true, "keepLast": 3, "maxfiles": "4", "fleecing": 1, "pbsChangeDetectionMode": "default", "namespace": " /tenant-a/ "}, 200),
		clAddJob("add for a pool", "admin", obj{"storage": "local", "selectionMode": "pool", "pool": "apps", "maxfiles": 0}, 200),
		clAddJob("add for nothing", "admin", obj{"storage": "local", "selectionMode": "include", "vmids": list{}}, 200),
		clAddJob("add for a pool that is not named", "admin", obj{"storage": "local", "selectionMode": "pool"}, 400),
		clAddJob("add without a storage", "admin", obj{"selectionMode": "all"}, 400),
		clAddJob("add in another namespace", "admin", obj{"storage": "pbs", "selectionMode": "all", "namespace": "other"}, 400),
		clAddJob("add in a namespace of a storage that has none", "admin", obj{"storage": "local", "selectionMode": "all", "namespace": "other"}, 400),
		clAddJob("add in a namespace of an unknown storage", "admin", obj{"storage": "unknown", "selectionMode": "all", "namespace": "other"}, 200),
		clAddJob("Proxmox refuses a job", "admin", obj{"storage": "local", "selectionMode": "all"}, 500).tnBefore(clRefuse("POST /cluster/backup", 400, "schedule: property is missing")),
		tnRaw("add with no JSON", "admin", "POST", path, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		clAddJob("add as someone who may only look", "viewer", obj{"storage": "local", "selectionMode": "all"}, 403),
		clRefused("add", "POST", path, obj{"storage": "local", "selectionMode": "all"}, 0)[:3],
		tnGet("Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func clJob() []Step {
	const path = clJobsPath
	guest := func(name, as, job string, body any, status int) Step {
		return tnSend(name, as, "POST", path+"/"+job+"/guests", body, status)
	}
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer"),
		tnGet("read", "viewer", path+"/nightly", 200).tnBefore(clAll(clJobSetup, clNoJob)),
		tnGet("read an unknown job", "admin", path+"/gone", 404),
		tnGet("read a job Proxmox does not show", "admin", path+"/odd", 500),
		tnGet("read a job whose name has 404 in it", "admin", path+"/backup-404a", 404).tnBut("status", clOnlyFound, "body", clOnlyFound),
		clRefused("read", "GET", path+"/nightly", nil, 404),

		clChangeJob("change to all guests", "admin", "two", obj{"storage": "local", "schedule": "03:00", "node": "", "mode": "stop", "compress": "lzo", "selectionMode": "all", "excludedVmids": list{"5"}, "enabled": false, "comment": "", "mailto": "",
			"mailnotification": "always", "notificationMode": "auto", "maxfiles": 9, "notesTemplate": "x", "bwlimit": 5, "zstd": 1, "ioWorkers": 2, "fleecing": true, "repeatMissed": false, "pbsChangeDetectionMode": "legacy"}, 200),
		clChangeJob("change to all guests without exceptions", "admin", "nightly", obj{"selectionMode": "all", "maxfiles": "4", "comment": "x", "mailto": "b@example.test", "node": "pve2", "schedule": nil, "keepAll": true}, 200),
		clChangeJob("change to some guests", "admin", "nightly", obj{"selectionMode": "include", "vmids": list{100}, "keepWeekly": 3, "maxfiles": 4, "repeatMissed": true, "enabled": 1}, 200),
		clChangeJob("change to a pool", "admin", "nightly", obj{"selectionMode": "pool", "pool": "apps", "fleecing": true, "fleecingStorage": "nvme"}, 200),
		clChangeJob("change nothing", "admin", "nightly", obj{}, 200),
		clChangeJob("change to a namespace of the storage", "admin", "two", obj{"namespace": "tenant-a"}, 200),
		clChangeJob("change to another namespace", "admin", "two", obj{"namespace": "other"}, 400),
		clChangeJob("change an unknown job", "admin", "gone", obj{"comment": "x"}, 404),
		clChangeJob("Proxmox refuses a change", "admin", "foreign", obj{"schedule": "x"}, 500).tnBefore(clRefuse("PUT /cluster/backup/foreign", 400, "invalid schedule")),
		tnRaw("change with no JSON", "admin", "PUT", path+"/nightly", "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		clChangeJob("change as someone who may only look", "viewer", "nightly", obj{"comment": "x"}, 403),
		clRefused("change", "PUT", path+"/nightly", obj{"comment": "x"}, 404),

		guest("add a guest to a job for some", "admin", "two", obj{"vmid": 101}, 200).tnBefore(clAnswers("GET /cluster/resources", list{obj{"type": "qemu", "vmid": 100, "node": "pve1", "name": "web"}, obj{"type": "qemu", "vmid": 101, "node": "pve1"},
			obj{"type": "lxc", "vmid": 200, "node": "pve2", "name": "dns"}})),
		guest("add a guest that a job leaves out", "admin", "nightly", obj{"vmid": " 100 "}, 200),
		guest("add the last guest a job leaves out", "admin", "one", obj{"vmid": "100"}, 200).tnBefore(clAnswers("GET /cluster/backup/one", obj{"id": "one", "all": "1", "exclude": "100"}, "PUT /cluster/backup/one", nil, "GET /cluster/backup/empty", obj{"id": "empty"})),
		guest("add a guest a job has", "admin", "two", obj{"vmid": "100"}, 409),
		guest("add a guest all jobs have", "admin", "nightly", obj{"vmid": "200"}, 409),
		guest("add a guest on another node", "admin", "two", obj{"vmid": "200"}, 409),
		guest("add a guest to a pool job", "admin", "acme", obj{"vmid": "100"}, 409),
		guest("add a guest to a job for nothing", "admin", "empty", obj{"vmid": "100"}, 409),
		guest("add an unknown guest", "admin", "two", obj{"vmid": 999}, 404),
		guest("add a guest to an unknown job", "admin", "gone", obj{"vmid": 100}, 404),
		guest("add a guest that is none", "admin", "two", obj{"vmid": "web"}, 400),
		tnRaw("add a guest with no JSON", "admin", "POST", path+"/two/guests", "{", 400),
		guest("Proxmox refuses a guest", "admin", "two", obj{"vmid": 101}, 500).tnBefore(clRefuse("PUT /cluster/backup/two", 500, "no lock")),
		guest("add a guest as someone who may only look", "viewer", "two", obj{"vmid": 101}, 403),
		clRefused("add a guest", "POST", path+"/two/guests", obj{"vmid": 101}, 403),

		tnSend("delete", "admin", "DELETE", path+"/nightly", nil, 200),
		tnSend("delete an unknown job", "admin", "DELETE", path+"/gone", nil, 404),
		tnSend("Proxmox refuses to delete", "admin", "DELETE", path+"/foreign", nil, 500).tnBefore(clRefuse("DELETE /cluster/backup/foreign", 500, "no lock")),
		tnSend("delete as someone who may only look", "viewer", "DELETE", path+"/nightly", nil, 403),
		clRefused("delete", "DELETE", path+"/nightly", nil, 404),
	)
}

// clStorageJobs is about keeper, who has the job permissions on one storage.
func clStorageJobs() []Step {
	const path = clJobsPath
	mine := obj{"id": "mine", "enabled": 1, "vmid": "100", "storage": "local"}
	return clSteps(clStage("keeper"),
		tnGet("list", "keeper", path, 200).tnBefore(clAll(clJobSetup, clAnswers("GET /cluster/backup/mine", mine, "PUT /cluster/backup/mine", nil, "DELETE /cluster/backup/mine", nil, "POST /nodes/pve1/vzdump", "UPID:pve1:00000001:00000002:65000000:vzdump:100:root@pam:"))),
		tnGet("read", "keeper", path+"/mine", 200),
		tnGet("read a job on another storage", "keeper", path+"/two", 403),
		clAddJob("add", "keeper", obj{"storage": "local", "selectionMode": "include", "vmids": list{"100"}}, 200),
		clAddJob("add for a guest without the right", "keeper", obj{"storage": "local", "selectionMode": "include", "vmids": list{"100", "200"}}, 403),
		clAddJob("add for an unknown guest", "keeper", obj{"storage": "local", "selectionMode": "include", "vmids": list{"999"}}, 403),
		clAddJob("add for all guests", "keeper", obj{"storage": "local", "selectionMode": "all"}, 403),
		clAddJob("add for a pool", "keeper", obj{"storage": "local", "selectionMode": "pool", "pool": "apps"}, 403),
		clAddJob("add for nobody", "keeper", obj{"storage": "local"}, 403),
		clAddJob("add on another storage", "keeper", obj{"storage": "pbs", "selectionMode": "include", "vmids": list{"100"}}, 403),
		clAddJob("add without a storage", "keeper", obj{"selectionMode": "include", "vmids": list{"100"}}, 403),
		clAddJob("add with another storage for fleecing", "keeper", obj{"storage": "local", "selectionMode": "include", "vmids": list{"100"}, "fleecing": true, "fleecingStorage": "local-lvm"}, 403),
		clAddJob("add with a list as the storage for fleecing", "keeper", obj{"storage": "local", "selectionMode": "include", "vmids": list{"100"}, "fleecing": true, "fleecingStorage": list{"local-lvm"}}, 200).
			tnBut("status", clListed, "body", clListed, "proxmox", clListed, "database.audit_logs.added.0", clListed),
		clChangeJob("change", "keeper", "mine", obj{"comment": "x"}, 200),
		clChangeJob("change to a guest without the right", "keeper", "mine", obj{"selectionMode": "include", "vmids": "100,200"}, 403),
		clChangeJob("change a job for all guests", "keeper", "nightly", obj{"comment": "x"}, 403),
		clChangeJob("change a pool job", "keeper", "foreign", obj{"comment": "x"}, 403),
		clChangeJob("change to another storage", "keeper", "mine", obj{"storage": "pbs"}, 403),
		clChangeJob("change to a list as storage", "keeper", "mine", obj{"storage": list{"pbs"}}, 200).tnBut("status", clListed, "body", clListed, "proxmox", clListed, "database.audit_logs.added.0", clListed),
		clChangeJob("change a job on another storage", "keeper", "two", obj{"comment": "x"}, 403),
		tnSend("add a guest", "keeper", "POST", path+"/mine/guests", obj{"vmid": 200}, 403),
		tnSend("run", "keeper", "POST", path+"/mine?action=run", nil, 200),
		tnSend("run a job on another storage", "keeper", "POST", path+"/two?action=run", nil, 403),
		tnGet("the runs", "keeper", path+"/runs", 403),
		tnSend("delete a job on another storage", "keeper", "DELETE", path+"/two", nil, 403),
		tnSend("delete", "keeper", "DELETE", path+"/mine", nil, 200),
	)
}

// clTenantJobs is about a tenant with a vDC, which has only the jobs of its pool.
func clTenantJobs() []Step {
	const path = clJobsPath
	pool := func(more ...any) obj {
		o := obj{"storage": "local-lvm", "selectionMode": "pool", "pool": "apps"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	listed := func(s Step) Step {
		return s.tnBut("status", clListed, "body", clListed, "proxmox", clListed, "database.audit_logs.added.0", clListed)
	}
	chosen := func(s Step) Step { s.Header = map[string]string{"Cookie": "pc_vdc_context=v-two"}; return s }
	return clSteps(clStage("acme", "other"), clBackupServer,
		tnGet("list", "acme", path, 200).tnBefore(clAll(clJobSetup, tnSQL(`DELETE FROM vdc_nodes WHERE id = 'vn2'`, `INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('vp1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a')`,
			tnSecondConnection, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-two', 'acme', 'c-two', 'Second', 'second', 'two')`))),
		tnGet("list on a cluster without a vDC", "other", path, 500),
		chosen(tnGet("list while looking at another vDC", "acme", path, 200)),
		tnGet("read", "acme", path+"/acme", 200),
		chosen(tnGet("read while looking at another vDC", "acme", path+"/acme", 404)),
		tnGet("read a job of someone else", "acme", path+"/foreign", 404),
		tnGet("read a job for all guests", "acme", path+"/nightly", 404),
		tnGet("read a job for some guests", "acme", path+"/two", 404),

		clAddJob("add", "acme", pool("namespace", "tenant-a", "storage", "pbs", "node", "pve1", "fleecing", true, "fleecingStorage", "local-lvm"), 200),
		clAddJob("add without a node", "acme", pool("node", nil), 200),
		clAddJob("add for all guests", "acme", obj{"storage": "local-lvm", "selectionMode": "all"}, 403),
		clAddJob("add for some guests", "acme", obj{"storage": "local-lvm", "selectionMode": "include", "vmids": list{"100"}}, 403),
		clAddJob("add for a pool that is not named", "acme", obj{"storage": "local-lvm", "selectionMode": "pool"}, 403),
		clAddJob("add for a pool of someone else", "acme", pool("pool", "secret"), 403),
		clAddJob("add for a list of pools", "acme", pool("pool", list{"secret"}), 403),
		clAddJob("add on a storage of someone else", "acme", pool("storage", "nvme"), 403),
		clAddJob("add on an ISO library", "acme", pool("storage", "local"), 403),
		listed(clAddJob("add on a list of storages", "acme", pool("storage", list{"nvme"}), 200)),
		clAddJob("add on a node of someone else", "acme", pool("node", "pve2"), 403),
		listed(clAddJob("add on a list of nodes", "acme", pool("node", list{"pve2"}), 200)),
		clAddJob("add with a storage of someone else for fleecing", "acme", pool("fleecing", true, "fleecingStorage", "nvme"), 403),
		listed(clAddJob("add with a list of storages for fleecing", "acme", pool("fleecing", true, "fleecingStorage", list{"nvme"}), 200)),
		clAddJob("add in a namespace of someone else", "acme", pool("namespace", "tenant-b"), 403),
		chosen(clAddJob("add while looking at another vDC", "acme", pool(), 403)),
		clAddJob("add without a storage", "acme", obj{"selectionMode": "pool", "pool": "apps"}, 400),
		clAddJob("add on a cluster without a vDC", "other", pool(), 500),

		clChangeJob("change", "acme", "acme", obj{"comment": "x", "storage": "pbs"}, 200),
		clChangeJob("change the pool to the same", "acme", "acme", obj{"selectionMode": "pool", "pool": "apps"}, 200),
		clChangeJob("change to all guests", "acme", "acme", obj{"selectionMode": "all"}, 403),
		clChangeJob("change the guests without a mode", "acme", "acme", obj{"vmids": list{200}}, 403),
		clChangeJob("change to a storage of someone else", "acme", "acme", obj{"storage": "nvme"}, 403),
		listed(clChangeJob("change to a list of storages", "acme", "acme", obj{"storage": list{"nvme"}}, 200)),
		clChangeJob("change to a node of someone else", "acme", "acme", obj{"node": "pve2"}, 403),
		clChangeJob("change a job of someone else", "acme", "foreign", obj{"pool": "apps", "selectionMode": "pool"}, 404),
		tnSend("add a guest", "acme", "POST", path+"/acme/guests", obj{"vmid": 100}, 403),
		tnSend("run a job of someone else", "acme", "POST", path+"/foreign?action=run", nil, 404),
		tnSend("delete a job of someone else", "acme", "DELETE", path+"/foreign", nil, 404),
		clChangeJob("Proxmox names a node", "acme", "acme", obj{"comment": "x"}, 500).tnBefore(clRefuse("PUT /cluster/backup/acme", 500, "cluster not ready on pve1 - no quorum")),
		tnSend("delete", "acme", "DELETE", path+"/acme", nil, 200),
	)
}

func clVzdump(node string) string {
	return "UPID:" + node + ":0000A001:00000002:65000000:vzdump::root@pam!harness:"
}

func clRunJob() []Step {
	const path = clJobsPath
	run := func(name, as, job string, status int) Step {
		return tnSend(name, as, "POST", path+"/"+job+"?action=run", nil, status)
	}
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer"),
		run("run for all guests", "admin", "nightly", 200).tnBefore(clAll(clJobSetup, clNoJob, clAnswers("POST /nodes/pve1/vzdump", clVzdump("pve1"), "POST /nodes/pve2/vzdump", clVzdump("pve2"),
			"GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100}, obj{"type": "lxc", "vmid": 200}, obj{"type": "storage", "storage": "x"}, obj{"type": "qemu", "vmid": 7}}},
			"GET /cluster/backup/some", obj{"id": "some", "vmid": "200, 100,7", "storage": "local", "performance": obj{"max-workers": 4, "pbs-entries-max": 5}, "script": "/x", "remove": false, "quiet": 1, "stdexcludes": 1},
			"GET /cluster/backup/lost", obj{"id": "lost", "vmid": "7"}, "GET /cluster/backup/empty", obj{"id": "empty"}, "GET /cluster/backup/pinned", obj{"id": "pinned", "node": "pve2", "pool": "apps", "mailto": "a@example.test; b@example.test"},
			"GET /cluster/backup/pinned-all", obj{"id": "pinned-all", "node": "pve2", "all": 1, "exclude": "100"}, "GET /cluster/backup/number", obj{"id": "number", "vmid": 100}))),
		run("run on one node", "admin", "two", 200),
		run("run a pool on one node", "admin", "pinned", 200),
		run("run everything on one node", "admin", "pinned-all", 200),
		run("run for some guests", "admin", "some", 200),
		run("run for one guest", "admin", "number", 200),
		run("run for a pool", "admin", "acme", 200),
		run("run for a guest that is nowhere", "admin", "lost", 400),
		run("run for nothing", "admin", "empty", 400),
		run("run an unknown job", "admin", "gone", 404),
		tnSend("do something else", "admin", "POST", path+"/nightly?action=stop", nil, 400),
		tnSend("do nothing", "admin", "POST", path+"/nightly", nil, 400),
		run("run while a node refuses", "admin", "nightly", 200).tnBefore(clRefuse("POST /nodes/pve2/vzdump", 500, "no space")),
		run("run while a node is off", "admin", "some", 200).tnBefore(clAnswers("GET /nodes", list{pveNode("pve1"), obj{"node": "pve2", "status": "offline"}})),
		run("run while every node refuses", "admin", "nightly", 502).tnBefore(clRefuse("POST /nodes/pve1/vzdump", 500, "no space")),
		run("run as a tenant while the node refuses", "acme", "acme", 502).tnBut("database.audit_logs.added.0.error_message", "The tenant can read its audit log. Go leaves the name of the node out there too."),
		run("run while every node is off", "admin", "nightly", 400).tnBefore(clAnswers("GET /nodes", list{})),
		run("run as someone who may only look", "viewer", "nightly", 403),
		clRefused("run", "POST", path+"/nightly?action=run", nil, 404),
		run("Proxmox is down", "admin", "nightly", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

// clQuota runs the job of a vDC that may keep a number of backups.
func clQuota() []Step {
	run := func(name string, status int) Step {
		return tnSend(name, "acme", "POST", clJobsPath+"/acme?action=run", nil, status)
	}
	allow := func(n string) func(testing.TB, *Side) { return tnSQL(`UPDATE vdc_quotas SET max_backups = ` + n) }
	return clSteps(clStage("acme"), clBackupServer,
		run("run without a quota", 200).tnBefore(clAll(clJobSetup, clAnswers("POST /nodes/pve1/vzdump", clVzdump("pve1"), "POST /nodes/pve2/vzdump", clVzdump("pve2"),
			"GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100}, obj{"type": "lxc", "vmid": "200"}, obj{"type": "storage", "storage": "x"}}}, "GET /cluster/backup/acme", obj{"id": "acme", "pool": "apps", "storage": "pbs"}),
			tnSQL(`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('vp1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a'), ('vp2', 'v-acme', '{{pbs conn}}', 'main', '')`))),
		run("run on a storage that does not count", 200).tnBefore(tnSQL(`INSERT INTO vdc_quotas (id, vdc_id, max_backups) VALUES ('vq', 'v-acme', 0)`)),
		run("run over the quota", 409).tnBefore(tnSQL(`INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name) VALUES ('vps', 'vp1', '{{conn}}', 'pbs')`)),
		run("run just over the quota", 409).tnBefore(allow("5")),
		run("run up to the quota", 200).tnBefore(allow("6")),
		run("run on one node", 409).tnBefore(clAll(allow("5"), clAnswers("GET /cluster/backup/acme", obj{"id": "acme", "pool": "apps", "storage": "pbs", "node": "pve1"}))),
		run("the backup server is down", 503).tnBefore(clAll(clAnswers("GET /cluster/backup/acme", obj{"id": "acme", "pool": "apps", "storage": "pbs"}), tnSQL(`UPDATE vdcs SET primary_storage = 'x' WHERE id = 'v-acme'`),
			func(_ testing.TB, s *Side) { s.PBS.Break(Down) })).tnBut("backup server", tnRepeated),
		run("a server is not known", 503).tnBefore(clAll(tnSQL(`UPDATE vdc_pbs_namespaces SET datastore = 'gone' WHERE id = 'vp1'`), func(_ testing.TB, s *Side) { s.PBS.Break(Healthy) })),
		run("run without a limit", 200).tnBefore(allow("NULL")),
	)
}

// clJobTokens is what API tokens may do with backup jobs. The one called "tenant"
// belongs to acme.
func clJobTokens() []Step {
	const path = clJobsPath
	get := func(name, token, path string, status int) Step { return tnGet(name, "", path, status).tnWith(token) }
	send := func(name, token, method, path string, body any, status int) Step {
		return tnSend(name, "", method, path, body, status).tnWith(token)
	}
	job := obj{"storage": "local", "selectionMode": "all"}
	return clSteps(clStage(),
		get("list", "reads", path, 200).tnBefore(clAll(clJobSetup, tnTokens("reads: backups:read", "writes: backups:write", "narrow: backups:write", "guests: vms:read", "tenant: backups:write"),
			tnSQL(`UPDATE api_tokens SET tenant_id = 'acme' WHERE id = 'tenant'`),
			clAnswers("GET /cluster/resources", list{obj{"type": "qemu", "vmid": 101, "node": "pve1"}}, "POST /nodes/pve1/vzdump", clVzdump("pve1")))),
		get("list without the scope", "guests", path, 403),
		get("list as a token of a tenant", "tenant", path, 200),
		send("add", "narrow", "POST", path, job, 200),
		send("add without the scope", "reads", "POST", path, job, 403),
		send("add as a token of a tenant", "tenant", "POST", path, job, 403),
		get("read", "reads", path+"/nightly", 200),
		get("read as a token of a tenant", "tenant", path+"/nightly", 404),
		send("change", "writes", "PUT", path+"/nightly", obj{"comment": "x"}, 200),
		send("add a guest", "writes", "POST", path+"/two/guests", obj{"vmid": 101}, 200),
		send("add a guest as a token of a tenant", "tenant", "POST", path+"/two/guests", obj{"vmid": 101}, 403),
		send("run", "writes", "POST", path+"/two?action=run", nil, 200),
		send("delete", "writes", "DELETE", path+"/nightly", nil, 200),
		send("delete without the scope", "reads", "DELETE", path+"/nightly", nil, 403),
		send("another connection than the token has", "narrow", "POST", clUnknown+"/backup-jobs", job, 403),
		get("the runs", "reads", path+"/runs", 401),
	)
}
