package harness

import (
	"net/url"
	"testing"
)

func init() {
	scenarios["task-detail"], licensed["task-detail"] = ivDetail(), true
	scenarios["task-progress"] = ivProgress()
}

const (
	ivUnlocks = "Reading a finished migration unlocks the guest in Node. In Go, a read changes nothing: see POST .../unlock and docs/security-fixes.md."
	ivStops   = "Node lets a tenant with a virtual datacenter stop any task on the shared cluster. In Go it stops only those of its own guests: ids are checked against the tenant."
	ivOnce    = "Node looks for the tags, pool and node of a guest in its inventory cache, which is empty here. Go asks the cluster."
)

func ivLog(lines ...string) list {
	out := list{}
	for i, line := range lines {
		out = append(out, obj{"n": i + 1, "t": line})
	}
	return out
}

func ivUPID(node, kind, id string) string {
	return "UPID:" + node + ":0001:0002:6ACD0001:" + kind + ":" + id + ":root@pam:"
}

// ivDone sets the state, log and list entry of a task. Its status has no end.
func ivDone(node, kind, id, exit string, lines ...string) func(testing.TB, *Side) {
	upid := ivUPID(node, kind, id)
	status := obj{"upid": upid, "node": node, "pid": 1, "type": kind, "id": id, "user": "root@pam", "starttime": 1790010081, "status": "stopped", "exitstatus": exit}
	at, ended := "GET /nodes/"+node+"/tasks/"+upid, list{obj{"upid": "other"}}
	for _, kind := range []string{"qmstart", "qmigrate", "vzdump"} {
		for _, id := range []string{"100", "101"} {
			ended = append(ended, obj{"upid": ivUPID(node, kind, id), "endtime": 1790010201})
		}
	}
	return guAnswers(at+"/status", status, at+"/log", ivLog(lines...), "GET /nodes/"+node+"/tasks", ended)
}

// ivRuns is a task in progress. Without a start, its age is always nothing.
func ivRuns(node, kind, id string, lines ...string) func(testing.TB, *Side) {
	at := "GET /nodes/" + node + "/tasks/" + ivUPID(node, kind, id)
	return guAnswers(at+"/log", ivLog(lines...), at+"/status", obj{"node": node, "type": kind, "id": id, "user": "root@pam", "status": "running"})
}

func ivDetail() []Step {
	steps := cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia")
	for i := range steps {
		if steps[i].Name == "add a connection" {
			steps[i].JSON = obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken, "sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}
		}
	}
	path := func(connection, node, kind, id string) string {
		return "/api/v1/tasks/" + connection + "/" + node + "/" + url.PathEscape(ivUPID(node, kind, id))
	}
	start, move, own := path("{{conn}}", "pve1", "qmstart", "100"), path("{{conn}}", "pve1", "qmigrate", "100"), path("{{conn}}", "pve2", "qmstart", "101")
	const wrong = "/api/v1/tasks/{{conn}}/pve2/UPID%3Apve1%3A0001%3A0002%3A6ACD0001%3Aqmstart%3A100%3Aroot%40pam%3A"
	return cnJoin(steps,
		tnGet("read", "admin", start, 200).tnBefore(guAll(ivCluster, tnSQL(ivPeople...), tnTokens("writer: vms:power", "mover: vms:migrate", "narrow: vms:power", "reader: vms:read"),
			ivDone("pve1", "qmstart", "100", "OK", "starting", "TASK OK"), ivDone("pve2", "qmstart", "101", "start failed on pve2", "2026-09-21 10:00:00 ERROR: no space on pve2", "TASK ERROR: start failed"),
			ivDone("pve1", "qmigrate", "100", "OK", "TASK OK"), guAnswers("GET /nodes/pve1/qemu/100/config", obj{"name": "web", "lock": "migrate"}))),
		tnGet("read the outcome", "admin", start+"?summary=1", 200),
		tnGet("read without the log", "admin", start+"?log=0", 200),
		tnGet("read a failed one", "admin", own, 200),
		tnGet("read a failed one without the log", "admin", own+"?log=0", 200),
		tnGet("read the end", "admin", start+"?tail=1", 200),
		tnGet("read the end from a line", "admin", start+"?tail=1&from=40", 200),
		tnGet("read a finished migration", "admin", move, 200).tnBut("proxmox", ivUnlocks),
		tnGet("read a finished migration with a token", "", move, 200).tnWith("writer"),
		tnGet("read a finished migration with a token that migrates", "", move, 200).tnWith("mover").tnBut("proxmox", ivUnlocks),
		tnGet("read as a visitor", "", start, 401),
		tnGet("read without the permission", "nobody", start, 403),
		tnGet("read with a grant on another connection", "elsewhere", start, 403),
		tnGet("read as a viewer", "viewer", start, 200),
		tnGet("read with a grant on the connection", "scoped", start, 200),
		tnGet("read with a grant on the node", "scoped", start, 200).tnBefore(ivScope("node", "{{conn}}:pve1")),
		tnGet("read with a grant on another node", "scoped", own, 403).tnBut("proxmox", ivOnce),
		tnGet("read a task of the node from another", "scoped", wrong, 403),
		tnGet("read with a grant on the guest", "scoped", start, 200).tnBefore(ivScope("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("read with a grant on another guest", "scoped", own, 403).tnBut("proxmox", ivOnce),
		tnGet("read with a grant on the pool", "member", start, 403).tnBut("status", ivOnce, "body", ivOnce, "proxmox", ivOnce),
		tnGet("read with a grant on another pool", "member", own, 403).tnBut("proxmox", ivOnce),
		tnGet("read as an IaaS tenant", "acme", start, 200),
		tnGet("read the one of someone else as an IaaS tenant", "acme", own, 403),
		tnGet("read with the wrong node as an IaaS tenant", "acme", wrong, 403),
		tnGet("read one it started as an IaaS tenant", "acme", own, 200).tnBefore(tnSQL(`INSERT INTO audit_logs (id, tenant_id, timestamp, action, category, resource_type, details, status, source)
			VALUES ('a-9', 'acme', now(), 'delete', 'vms', 'qemu', '{"upid": "`+ivUPID("pve2", "qmstart", "101")+`"}', 'success', 'app')`)),
		tnGet("read the one of the provider as an MSP tenant", "mia", start, 500),
		tnGet("read its own as an MSP tenant", "mia", path("c-mia", "pve1", "qmstart", "100"), 200),
		tnGet("read with a token", "", start, 200).tnWith("narrow"),
		tnGet("read on another connection with a token", "", path("c-two", "pve1", "qmstart", "100"), 403).tnWith("narrow"),
		tnGet("read with a token that only reads", "", start, 403).tnWith("reader"),
		tnGet("read on an unknown connection", "admin", path("nope", "pve1", "qmstart", "100"), 500),
		tnGet("read an unknown one", "admin", path("{{conn}}", "pve1", "qmstart", "5"), 500),
		tnSend("stop", "admin", "DELETE", start, nil, 500),
		tnSend("stop one that runs", "admin", "DELETE", start, nil, 200).tnBefore(guAnswers("DELETE /nodes/pve1/tasks/"+ivUPID("pve1", "qmstart", "100"), nil)),
		tnSend("stop as a visitor", "", "DELETE", start, nil, 401),
		tnSend("stop as a viewer", "viewer", "DELETE", start, nil, 403),
		tnSend("stop with a grant on the guest", "scoped", "DELETE", start, nil, 403),
		tnSend("stop with a grant on the connection", "scoped", "DELETE", start, nil, 200).tnBefore(ivScope("connection", "{{conn}}")),
		tnSend("stop as an IaaS tenant", "acme", "DELETE", start, nil, 200).tnBut("proxmox", ivStops),
		tnSend("stop the one of someone else as an IaaS tenant", "acme", "DELETE", path("{{conn}}", "pve2", "qmstart", "102"), nil, 200).tnBefore(guAnswers("DELETE /nodes/pve2/tasks/"+ivUPID("pve2", "qmstart", "102"), nil)).
			tnBut("status", ivStops, "body", ivStops, "proxmox", ivStops, "database", ivStops),
		tnSend("stop as an MSP tenant", "mia", "DELETE", start, nil, 500),
		tnSend("stop on an unknown connection", "admin", "DELETE", path("nope", "pve1", "qmstart", "100"), nil, 500),
		tnGet("the cluster is down", "admin", start, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("the end while the cluster is down", "admin", start+"?tail=1", 502),
		tnLost("the database is lost", "admin", start).tnBut("body.error", tnHidden),
	)
}

func ivProgress() []Step {
	step := func(name, node, kind, id string, before func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", "/api/v1/tasks/{{conn}}/"+node+"/"+url.PathEscape(ivUPID(node, kind, id)), 200).tnBefore(before)
	}
	runs := func(name, kind string, lines ...string) Step {
		return step(name, "pve1", kind, "101", ivRuns("pve1", kind, "101", lines...))
	}
	done := func(name, kind, exit string, lines ...string) Step {
		return step(name, "pve1", kind, "101", ivDone("pve1", kind, "101", exit, lines...))
	}
	return cnJoin(guStage(),
		runs("nothing yet", "qmigrate"),
		runs("a migration starts", "qmigrate", "2026-09-21 10:00:00 starting migration of VM 101 to node 'pve2'"),
		runs("a migration copies its disks", "qmigrate", "2026-09-21 10:00:00 starting storage migration", "drive-scsi0: transferred 0.0 B of 32.0 GiB (0.00%) in 0s", "drive-scsi0: transferred 1.5 GiB of 32.0 GiB (4.69%) in 12s", "scsi1: transferred 512.0 MiB of 1.0 GiB (50.00%)"),
		runs("a migration has copied its disks", "qmigrate", "scsi1: transferred 1.0 GiB of 1.0 GiB (100.00%) in 9s, ready", "scsi0: 32.0 GiB, ready", "all 'mirror' jobs are ready"),
		runs("a migration copies the memory", "qmigrate", "starting online/live migration on tcp:10.0.0.1:60000", "migration active, transferred 113.1 MiB of 4.0 GiB VM-state, 112.8 MiB/s"),
		runs("a migration ends", "qmigrate", "migration active, transferred 4.0 GiB of 4.0 GiB VM-state, 112.8 MiB/s", "average migration speed: 1.1 GiB/s - downtime 31 ms", "migration status: completed"),
		runs("a migration has ended", "qmigrate", "scsi0: transferred 1.0 MiB of 2.0 MiB (50.00%) in 4s", "migration finished successfully (duration 00:00:31)"),
		runs("a migration of another cluster", "vzmigrate", "starting remote migration", "full send of rpool/data/vm-101-disk-0@__migration__ estimated size is 1.50G", "10:00:01   512M   rpool/data/vm-101-disk-0@__migration__", "volume 'local-zfs:vm-101-disk-1' is 'local-zfs:vm-901-disk-1' on the target"),
		runs("a move", "qmmove", "create full clone of drive scsi0", "transferred 512.0 MiB of 1.0 GiB (50.00%) in 1m 5s"),
		runs("a move without a time", "move_volume", "transferred 8.0 GiB of 32.0 GiB (25.00%)"),
		runs("a move in percent", "qmmove", "at 1234% or 12,5% or 33.34%"),
		runs("a move without progress", "qmmove", "wait"),
		runs("a backup", "vzdump", "INFO: starting", "INFO:   3% (1.0 GiB of 32.0 GiB) in 3s, read: 349.5 MiB/s", "INFO: 12.5% done"),
		runs("a download", "download", "  5% 2.22M 4m16s", " 12% 15.3M 1m02s"),
		runs("a copy", "imgcopy", "transferred 1.0 GiB of 2.0 GiB", "TASK OK"),
		runs("a console", "vncproxy"),
		done("it was stopped", "qmstart", "received interrupt"),
		done("it failed for a reason in the log", "qmigrate", "migration aborted", "2026-09-21 10:00:00 ERROR: Problem found while scanning volumes - can't migrate", "2026-09-21 10:00:00 aborting phase 1 - cleanup resources", "2026-09-21 10:00:00 ERROR: migration aborted (duration 00:00:01): Problem found", "TASK ERROR: migration aborted"),
		done("it failed with a loose reason", "vzdump", "job errors", "command failed: exit 1", "INFO: 0 errors", "TASK ERROR: job errors"),
		done("it failed with a long reason", "vzdump", "x", "TASK ERROR: "+guLong[:400]),
		done("it failed without a word", "vzdump", ""),
		done("a migration with problems", "qmigrate", "migration problems", "migration status: completed", "ERROR: nbdstop failed").tnBut("proxmox", ivUnlocks),
		done("a migration that left a lock", "qmigrate", "OK", "TASK OK").tnBefore(guAll(tnSQL(`DELETE FROM "ManagedHost"`, ndAddresses, cnSSHPort), ivDone("pve1", "qmigrate", "101", "OK", "TASK OK"),
			guAnswers("GET /nodes/pve1/qemu/101/config", obj{"name": "db", "lock": "migrate"}))).tnBut("proxmox", ivUnlocks, "ssh", ivUnlocks, "database.ssh_host_keys", ivUnlocks),
		done("a migration with real problems", "qmigrate", "migration finished with problems (duration 1)", "ERROR: it broke"),
		step("little is known", "pve2", "qmstart", "7", guAnswers("GET /nodes/pve2/tasks/"+ivUPID("pve2", "qmstart", "7")+"/status", obj{"status": "stopped", "exitstatus": "OK"},
			"GET /nodes/pve2/tasks/"+ivUPID("pve2", "qmstart", "7")+"/log", PVERefusal{500, "no"})),
		tnGet("the end of a move", "admin", "/api/v1/tasks/{{conn}}/pve1/"+url.PathEscape(ivUPID("pve1", "qmmove", "101"))+"?tail=1", 200).tnBefore(ivRuns("pve1", "qmmove", "101", "mirror-scsi0: transferred 256.0 MiB of 1.0 GiB (25.00%) in 2s", "mirror-scsi0: transferred 512.0 MiB of 1.0 GiB (50.00%) in 1m 5s")),
	)
}
