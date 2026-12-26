package harness

import (
	"net/url"
	"testing"
	"time"
)

func init() {
	scenarios["fleet-lists"] = ivLists()
	scenarios["storage-overview"], licensed["storage-overview"] = ivStorage(), true
	scenarios["running-tasks"] = ivRunning()
	scenarios["events"] = ivEvents()
	scenarios["events-archive"] = ivArchive()
}

const (
	ivNarrow  = "Node shows more than the caller may see. Go shows only what their grants cover, see docs/security-fixes.md."
	ivClock   = "It counts from the time of the request."
	ivMissing = "Node leaves out what it could not read without a word. Go says that something is missing."
	ivLive    = "Node asks for the members of each pool, and keeps them for a minute. Go takes the pools from the list of guests."
)

// ivPeople is what the list scenarios have in common: a vDC for acme, a cluster
// for mia, and a second connection to the same cluster.
var ivPeople = append(append([]string{}, tnAcmeVDC...), tnSecondConnection,
	`UPDATE "Connection" SET "createdAt" = now() + interval '1 day' WHERE id = 'c-two'`,
	`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
		SELECT 'c-mia', 'mia', 'theirs', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`)

// ivScope moves the grant of the user scoped.
func ivScope(kind, target string) func(testing.TB, *Side) {
	return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'h2'`)
}

func ivStore(node, name string, used, total any, more ...any) obj {
	o := obj{"id": "storage/" + node + "/" + name, "type": "storage", "node": node, "storage": name, "status": "available", "plugintype": "dir", "disk": used, "maxdisk": total}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

func ivNode(name, status string, more ...any) obj {
	o := obj{"id": "node/" + name, "type": "node", "node": name, "status": status}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

// ivCluster is a cluster of three nodes, one of them down.
var ivCluster = guAnswers(
	"GET /cluster/resources", list{
		guGuest("qemu", 100, "pve1", "apps", "prod;web", "name", "web"), guGuest("qemu", 101, "pve2", "", "", "name", "db"), guGuest("lxc", 200, "pve2", "apps", "infra", "name", "dns", "status", "stopped"),
		guGuest("qemu", 900, "pve1", "", "", "name", "golden", "template", 1, "status", "stopped"),
		ivNode("pve2", "online", "cpu", 0.12345, "mem", 1152, "maxmem", 1179648, "disk", 5, "maxdisk", 10, "uptime", 90061, "maxcpu", 8),
		ivNode("pve1", "online", "cpu", 0.1, "mem", 17179869184, "maxmem", 68719476736, "disk", 10737418240, "maxdisk", 107374182400, "uptime", 3700, "maxcpu", 16),
		ivNode("pve3", "offline"),
		ivStore("pve1", "local", 1073741824, 107374182400), ivStore("pve2", "local", 2147483648, 107374182400), ivStore("pve1", "local-lvm", 5, 0),
		ivStore("pve1", "ceph", 0, 0, "status", "unknown"), ivStore("pve2", "ceph", 900, 1000), ivStore("pve1", "nfs", 10, 1000, "shared", 1), ivStore("pve3", "gone", nil, nil, "status", nil),
	},
	"GET /storage", list{
		obj{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup", "path": "/var/lib/vz"}, obj{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir"},
		obj{"storage": "ceph", "type": "rbd", "pool": "rbd", "monhost": "10.0.0.1", "content": "images"}, obj{"storage": "nfs", "type": "nfs", "shared": 1, "server": "10.0.0.9", "export": "/x", "disable": 1, "fs-name": "f", "datastore": "d"},
	},
	"GET /nodes", list{pveNode("pve1"), pveNode("pve2"), obj{"node": "pve3", "status": "offline"}},
)

func ivLists() []Step {
	const clusters, hosts = "/api/v1/clusters", "/api/v1/hosts"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		tnGet("clusters", "admin", clusters, 200).tnBefore(guAll(ivCluster, tnSQL(ivPeople...))),
		tnGet("clusters as a visitor", "", clusters, 401),
		tnGet("clusters without the permission", "nobody", clusters, 403),
		tnGet("clusters with a grant on another connection", "elsewhere", clusters, 200),
		tnGet("clusters as a viewer", "viewer", clusters, 200),
		tnGet("clusters with a grant on the connection", "scoped", clusters, 200),
		tnGet("clusters with a grant on a pool", "member", clusters, 200),
		tnGet("clusters as an IaaS tenant", "acme", clusters, 200),
		tnGet("clusters as an MSP tenant", "mia", clusters, 200),
		tnGet("hosts", "admin", hosts, 200),
		tnGet("hosts of one connection", "admin", hosts+"?connId=c-two", 200),
		tnGet("hosts of all connections", "admin", hosts+"?connId=*", 200),
		tnGet("hosts of an unknown connection", "admin", hosts+"?connId=nope", 200),
		tnGet("hosts as a visitor", "", hosts, 401),
		tnGet("hosts without the permission", "viewer", hosts, 403),
		tnGet("hosts with a grant on another connection", "elsewhere", hosts, 200),
		tnGet("hosts with a grant on the connection", "scoped", hosts, 200),
		tnGet("hosts with a grant on a pool", "member", hosts, 200).tnBut("body.data", cnCache),
		tnGet("hosts with a grant on a node", "scoped", hosts, 200).tnBefore(ivScope("node", "{{conn}}:pve2")),
		tnGet("hosts with a grant on a guest", "scoped", hosts, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("hosts as an IaaS tenant", "acme", hosts, 200),
		tnGet("hosts as an MSP tenant", "mia", hosts, 200),
		tnGet("clusters of one node", "mia", clusters, 200).tnBefore(guAnswers("GET /nodes", list{pveNode("pve1")}, "GET /cluster/status", list{node("pve1", 1, 1)})),
		tnGet("clusters without a name", "mia", clusters, 200).tnBefore(guAnswers("GET /nodes", list{obj{"node": "a", "status": "offline"}, obj{"node": "b"}}, "GET /cluster/status", PVERefusal{500, "no"})),
		tnGet("clusters that refuse", "mia", clusters, 200).tnBefore(breakPVE(Unauthorized)),
		tnGet("hosts that refuse", "mia", hosts, 200),
		tnGet("clusters that are down", "mia", clusters, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("hosts that are down", "mia", hosts, 200),
		tnLost("clusters without a database", "admin", clusters).tnBut("body.error", tnHidden),
		tnLost("hosts without a database", "admin", hosts).tnBut("body.error", tnHidden),
	)
}

func ivStorage() []Step {
	const path = "/api/v1/storage"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		tnGet("nothing", "admin", path, 200).tnBefore(guAnswers("GET /cluster/resources", list{}, "GET /storage", list{})),
		tnGet("list", "admin", path, 200).tnBefore(guAll(ivCluster, tnSQL(ivPeople...), tnTokens("reader: storage:read", "narrow: storage:read", "stranger: vms:read"),
			tnSQL(`INSERT INTO tenants (id, slug, name, operating_model, enabled, created_at, updated_at) VALUES ('able', 'able', 'Able', 'msp', true, now(), now())`))),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "viewer", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list with a grant on the connection", "scoped", path, 200).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list with a grant on a storage", "scoped", path, 200).tnBefore(ivScope("storage", "{{conn}}:local")).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list with a grant on a pool", "member", path, 200).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list as an IaaS tenant", "acme", path, 200),
		tnGet("list as an MSP tenant", "mia", path, 200),
		tnGet("list with a token", "", path, 200).tnWith("reader"),
		tnGet("list with a token for one connection", "", path, 200).tnWith("narrow"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("list without the settings", "mia", path, 200).tnBefore(guAnswers("GET /storage", PVERefusal{500, "no"})),
		tnGet("list when the cluster refuses", "mia", path, 200).tnBefore(breakPVE(Unauthorized)),
		tnGet("list when the cluster is down", "mia", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

// ivStart gives the second it is asked in, early in that second, so that a task
// which has just started has run for 0 seconds on both sides.
func ivStart() int64 {
	if now := time.Now(); now.Nanosecond() > 3e8 {
		time.Sleep(now.Truncate(time.Second).Add(time.Second).Sub(now))
	}
	return time.Now().Unix()
}

func ivTask(node, start, kind, id, user string, more ...any) obj {
	o := obj{"upid": "UPID:" + node + ":0001:0002:" + start + ":" + kind + ":" + id + ":" + user + ":", "node": node, "pid": 1, "pstart": 2, "type": kind, "id": id, "user": user}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

// ivTasks has tasks of every kind. Those without an end have just started.
func ivTasks(url.Values) any {
	now := ivStart()
	return list{
		ivTask("pve1", "6BCD0001", "qmstart", "100", "root@pam", "starttime", 1790010081, "endtime", 1790010085, "status", "OK"),
		ivTask("pve1", "6BCD0002", "qmigrate", "100", "root@pam!harness", "starttime", now),
		ivTask("pve2", "6BCD0003", "vzdump", "101", "root@pam", "starttime", now, "status", ""),
		ivTask("pve2", "6BCD0004", "vzstart", "200", "root@pam", "starttime", 1790010084, "endtime", 1790013690, "status", "start failed on pve2: no space"),
		ivTask("pve2", "6BCD0005", "hamigrate", "vm:100@pve2", "root@pam", "starttime", 1790010085, "endtime", 1790010205, "status", "WARNINGS: 2"),
		ivTask("pve1", "6BCD0006", "srvreload", "networking", "root@pam", "starttime", 1790010086, "endtime", 1790210086, "status", "OK"),
		ivTask("pve1", "6BCD0007", "aptupdate", "", "root@pam", "starttime", now),
		ivTask("pve3", "6BCD0008", "vncshell", "", "root@pam", "starttime", now),
	}
}

var ivPool = guAnswers("GET /pools/apps", obj{"members": list{obj{"id": "qemu/100", "type": "qemu", "vmid": 100}, obj{"id": "lxc/200", "type": "lxc", "vmid": 200}, obj{"id": "storage/x", "type": "storage"}}})

func ivRunning() []Step {
	const path = "/api/v1/tasks/running"
	noCluster := guAnswers("GET /cluster/tasks", PVERefusal{501, "not implemented"}, "GET /nodes", list{obj{"node": "pve1"}, obj{"node": "pve2"}},
		"GET /nodes/pve1/tasks", PVEReply(func(url.Values) any {
			return list{ivTask("pve1", "6BCD0009", "qmclone", "100", "root@pam", "starttime", ivStart())}
		}), "GET /nodes/pve2/tasks", PVERefusal{500, "no"})
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "other", "mia"),
		tnGet("list", "admin", path, 200).tnBefore(guAll(ivCluster, ivPool, tnSQL(ivPeople...), tnSQL(`DELETE FROM "Connection" WHERE id = 'c-two'`, `DELETE FROM "Connection" WHERE id = 'c-mia'`), guAnswers("GET /cluster/tasks", PVEReply(ivTasks)))),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list as a viewer", "viewer", path, 200),
		tnGet("list with a grant on the connection", "scoped", path, 200),
		tnGet("list with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")).tnBut("body", ivNarrow),
		tnGet("list with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")).tnBut("body", ivNarrow),
		tnGet("list with a grant on a pool", "member", path, 200).tnBut("body", ivNarrow, "proxmox", ivNarrow),
		tnGet("list as an IaaS tenant", "acme", path, 200).tnBut("proxmox", ivLive),
		tnGet("list as a tenant without a vDC", "other", path, 200),
		tnGet("list as a tenant without a cluster", "mia", path, 200),
		tnGet("list as an MSP tenant", "mia", path, 200).tnBefore(tnSQL(`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt")
			SELECT 'c-mia', 'mia', 'theirs', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`)),
		tnGet("list of a node without a cluster", "mia", path, 200).tnBefore(noCluster).tnBut("body.meta", ivMissing),
		tnGet("list when the cluster refuses", "mia", path, 200).tnBefore(breakPVE(Unauthorized)).tnBut("body.meta", ivMissing),
		tnGet("list when the cluster is down", "mia", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated, "body.meta", ivMissing),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

// ivJournal says who started two of the tasks.
var ivJournal = tnSQL(`INSERT INTO audit_logs (id, tenant_id, timestamp, user_id, user_email, action, category, details, status, source) VALUES
	('a-1', 'default', to_timestamp(1790010090), 'x', 'x@example.test', 'start', 'vms', '{"upid": "UPID:pve1:0001:0002:6BCD0001:qmstart:100:root@pam:"}', 'success', 'app'),
	('a-2', 'default', to_timestamp(1790010090), 'viewer', 'viewer@example.test', 'start', 'vms', '{"upid": "UPID:pve2:0001:0002:6BCD0004:vzstart:200:root@pam:"}', 'success', 'app'),
	('a-3', 'acme', to_timestamp(1790010090), 'acme', 'acme@example.test', 'start', 'vms', '{"upid": "UPID:pve1:0001:0002:6BCD0001:qmstart:100:root@pam:"}', 'success', 'app')`)

func ivEvents() []Step {
	const path = "/api/v1/events"
	logs := list{
		obj{"uid": 1, "time": 1790010083, "msg": "starting 100", "node": "pve1", "pri": 6, "tag": "pvedaemon", "pid": 5, "user": "root@pam"}, obj{"uid": 2, "time": 1790010087, "msg": "it broke", "node": "pve2", "pri": 3, "tag": "corosync"},
		obj{"uid": 3, "time": 1790010088, "msg": "careful", "node": "", "pri": 4, "tag": "cluster"},
	}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "other", "mia"),
		tnGet("list", "admin", path, 200).tnBefore(guAll(ivCluster, ivPool, tnSQL(ivPeople...), ivJournal, guAnswers("GET /cluster/tasks", PVEReply(ivTasks), "GET /cluster/log", logs))),
		tnGet("list the tasks", "admin", path+"?source=tasks", 200),
		tnGet("list the logs", "admin", path+"?source=logs", 200),
		tnGet("list two", "admin", path+"?limit=2", 200),
		tnGet("list all", "admin", path+"?limit=0", 200),
		tnGet("list many", "admin", path+"?limit=9999", 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200),
		tnGet("list as a viewer", "viewer", path, 200),
		tnGet("list with a grant on the connection", "scoped", path, 200),
		tnGet("list with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")),
		tnGet("list with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("list with a grant on a pool", "member", path, 200).tnBut("body", ivNarrow),
		tnGet("list as an IaaS tenant", "acme", path, 200).tnBut("proxmox", ivLive),
		tnGet("list the logs as an IaaS tenant", "acme", path+"?source=logs", 200),
		tnGet("list as a tenant without a vDC", "other", path, 200),
		tnGet("list as an MSP tenant", "mia", path, 200),
		tnGet("list of a node without a cluster", "mia", path, 200).tnBefore(guAnswers("GET /cluster/tasks", PVERefusal{501, "not implemented"}, "GET /cluster/log", PVERefusal{501, "not implemented"},
			"GET /nodes", list{obj{"node": "pve1"}, obj{"node": "pve2"}}, "GET /nodes/pve1/tasks", list{ivTask("pve1", "6BCD0009", "qmclone", "100", "root@pam", "starttime", 1790010081, "endtime", 1790010082, "status", "OK")}, "GET /nodes/pve2/tasks", PVERefusal{500, "no"})).tnBut("body.meta.unavailable", ivMissing),
		tnGet("list when the cluster refuses", "mia", path, 200).tnBefore(breakPVE(Unauthorized)).tnBut("body.meta.unavailable", ivMissing),
		tnGet("list when the cluster is down", "mia", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated, "body.meta.unavailable", ivMissing),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func ivArchive() []Step {
	const path = "/api/v1/events/archive?since=1790000000&until=1790100000"
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "other", "mia"),
		tnGet("list", "admin", path, 200).tnBefore(guAll(ivCluster, ivPool, tnSQL(ivPeople...), tnSQL(`UPDATE "Connection" SET "createdAt" = now() + interval '2 days' WHERE id = 'c-mia'`), ivJournal, guAnswers(
			"GET /nodes/pve1/tasks", list{
				ivTask("pve1", "6BCD0001", "qmstart", "100", "root@pam", "starttime", 1790010081, "endtime", 1790010085, "status", "OK"),
				ivTask("pve1", "6BCD0006", "srvreload", "networking", "root@pam", "starttime", 1790010086, "endtime", 1790210086, "status", "OK"),
				ivTask("pve1", "6BCD0010", "qmsnapshot", "101", "root@pam", "starttime", 1790010100, "endtime", 1790010160, "status", "unexpected status"),
			},
			"GET /nodes/pve2/tasks", list{
				ivTask("pve2", "6BCD0004", "vzstart", "200", "root@pam", "starttime", 1790010084, "endtime", 1790013690, "status", "start failed on pve2: no space"),
				ivTask("pve2", "6BCD0005", "hamigrate", "vm:100@pve2", "root@pam", "starttime", 1790010085, "endtime", 1790010205, "status", "WARNINGS: 2"),
				ivTask("pve2", "6BCD0011", "vzdump", "", "root@pam", "starttime", 1790010100, "endtime", 1790010100, "status", "OK"),
				ivTask("pve2", "6BCD0012", "vzmigrate", "777", "root@pam", "starttime", 1790010101, "endtime", 1790010102, "status", "OK"),
			}))),
		tnGet("list the usual day", "admin", "/api/v1/events/archive?since=later&until=99999999999&connectionId=nope", 200).tnBut("body.meta.since", ivClock, "body.meta.until", ivClock),
		tnGet("list some families", "admin", path+"&families=power,ha,nope&status=error", 200),
		tnGet("list no families", "admin", path+"&families=", 200),
		tnGet("search", "admin", path+"&q=%20DNS", 200),
		tnGet("list one guest on one node of one connection", "admin", path+"&connectionId=c-two&node=pve1&vmid=100", 200),
		tnGet("list the second page", "admin", path+"&page=9&pageSize=20", 200),
		tnGet("list with odd values", "admin", path+"&page=-2&pageSize=7&status=nope&vmid=1x", 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200),
		tnGet("list as a viewer", "viewer", path, 200),
		tnGet("list with a grant on the connection", "scoped", path, 200),
		tnGet("list with a grant on a node", "scoped", path, 200).tnBefore(ivScope("node", "{{conn}}:pve2")),
		tnGet("list with a grant on a guest", "scoped", path, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("list with a grant on a pool", "member", path, 200).tnBut("body", ivNarrow),
		tnGet("list as an IaaS tenant", "acme", path, 200).tnBut("proxmox", ivLive),
		tnGet("search for a host as an IaaS tenant", "acme", path+"&q=pve1", 200),
		tnGet("list as a tenant without a vDC", "other", path, 200),
		tnGet("list as an MSP tenant", "mia", path, 200),
		tnGet("list when a node fails", "mia", path, 200).tnBefore(guAnswers("GET /nodes/pve2/tasks", PVERefusal{500, "no"}, "GET /cluster/resources", PVERefusal{500, "no"})),
		tnGet("list when the cluster refuses", "mia", path, 200).tnBefore(breakPVE(Unauthorized)),
		tnGet("list when the cluster is down", "mia", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}
