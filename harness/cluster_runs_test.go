package harness

import (
	"fmt"
	"testing"
	"time"
)

func init() {
	scenarios["backup-runs"] = clRuns()
	scenarios["backup-run"] = clRun()
}

const clRunsPath = clJobsPath + "/runs"

// clSince names the second a history begins at, for the days the steps ask for.
func clSince(days ...int) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		for _, d := range days {
			for i := range 180 {
				at := fmt.Sprint(time.Now().Unix() - int64(d)*86400 + int64(i))
				s.mask.numbers[at], s.mask.fixed[at] = fmt.Sprintf("<%d days ago>", d), fmt.Sprintf("<%d days ago>", d)
			}
		}
	}
}

func clTask(node, id string) string {
	return "UPID:" + node + ":0000" + id + ":00000002:65000000:vzdump::root@pam:"
}

func clLog(lines ...string) list {
	out := list{}
	for i, l := range lines {
		out = append(out, obj{"n": i + 1, "t": l})
	}
	return out
}

const clStartLine = "INFO: starting new backup job: vzdump "

// clHistory answers with vzdump tasks of two nodes.
func clHistory() func(testing.TB, *Side) {
	const at = 1766000000
	task := func(node, id string, start int, more obj) obj {
		o := obj{"upid": clTask(node, id), "node": node, "type": "vzdump", "user": "root@pam", "starttime": start, "endtime": start + 60, "status": "OK"}
		for k, v := range more {
			o[k] = v
			if v == nil {
				delete(o, k)
			}
		}
		return o
	}
	logOf := func(node, id string) string { return "GET /nodes/" + node + "/tasks/" + clTask(node, id) + "/log" }
	all := "--quiet 1 --all 1 --exclude 100,300 --storage local --mode snapshot --compress zstd --prune-backups 'keep-last=3,keep-daily=7' --fleecing 'enabled=1,storage=local-lvm' --notes-template '{{guestname}}' --exclude-path /tmp --exclude-path /var/log"
	nightly := obj{}
	for k, v := range clNightly {
		nightly[k] = v
	}
	nightly["exclude"] = "300,100"
	return clAnswers(
		"GET /cluster/backup", list{nightly, clPoolJob, clOtherJob, obj{"id": "listed", "vmid": "100,200", "storage": "nfs", "node": "pve1"}, obj{"id": "listed-too", "vmid": "100", "storage": "nfs"}},
		"GET /nodes", list{pveNode("pve1"), pveNode("pve2"), obj{"node": "pve3", "status": "offline"}},
		"GET /cluster/resources", list{obj{"type": "qemu", "vmid": 100, "node": "pve1", "pool": "apps"}, obj{"type": "lxc", "vmid": 200, "node": "pve2"}, obj{"type": "qemu", "vmid": 101, "node": "pve2", "pool": "apps"}, obj{"type": "qemu", "vmid": 300, "node": "pve2", "pool": "secret"}},
		"GET /nodes/pve1/tasks", list{task("pve1", "A001", at, nil), task("pve1", "A003", at+5000, obj{"tokenid": "harness", "status": "job errors"}), task("pve1", "A004", at+6000, obj{"endtime": nil, "status": "RUNNING"}), task("pve1", "A005", at+7000, nil),
			task("pve1", "A007", at+8000, nil), task("pve1", "A008", at+8100, nil), obj{"node": "pve1"}},
		"GET /nodes/pve2/tasks", list{task("pve2", "A002", at+10, obj{"endtime": at + 90, "status": "job errors"}), task("pve2", "A006", at+9000, obj{"status": "WARNINGS: 1", "node": nil}), task("pve2", "A009", at+9100, obj{"status": "interrupted by signal"})},
		logOf("pve1", "A001"), clLog(clStartLine+all, "INFO: Starting Backup of VM 200 (lxc)", "INFO: Finished Backup of VM 200 (00:00:12)", "INFO: Backup job finished successfully", "TASK OK"),
		logOf("pve2", "A002"), clLog(clStartLine+all, "INFO: Starting Backup of VM 101 (qemu)", "INFO: Backup started at 2025-12-17 20:33:30", "INFO: VM Name: web", "INFO: archive file size: 1.5GB", "ERROR: prune 'vm/101': permission denied on pve2",
			"ERROR: Backup of VM 101 failed - error pruning backups - check log", "INFO: Failed at 2025-12-17 20:34:30", "INFO: Starting Backup of VM 300 (qemu)", "ERROR: Backup of VM 300 failed - no space on pve2", "TASK ERROR: job errors"),
		logOf("pve1", "A003"), clLog(clStartLine+"100 --node pve1 --storage local-lvm --maxfiles 2 --fleecing 1", "INFO: Starting Backup of VM 100 (qemu)", "INFO: Backup started at 2025-12-17 21:56:40", "INFO: VM Name: web",
			"INFO: creating Proxmox Backup Server archive 'vm/100/2025-12-17T20:56:40Z'", "INFO: transferred 10.00 GiB in 20 seconds (512.0 MiB/s)", "INFO: backup was done incrementally, reused 9.50 GiB (95%)", "WARNING: slow on pve1",
			"ERROR: hook script failed on pve1", "ERROR: Backup of VM 100 failed - hook script error on pve1", "INFO: Failed at 2025-12-17 21:57:40", "TASK ERROR: job errors on pve1"),
		logOf("pve1", "A004"), clLog(clStartLine+"--pool apps --quiet 1 --storage local-lvm --maxfiles 2 --fleecing 1", "INFO: Starting Backup of VM 100 (qemu)"),
		logOf("pve1", "A007"), clLog(clStartLine+"100 200 --node pve1 --storage nfs"),
		logOf("pve1", "A008"), clLog(clStartLine+"100 --storage nfs --quiet 1"),
		logOf("pve2", "A006"), clLog(clStartLine+"--pool apps --quiet 1 --storage local-lvm --maxfiles 2 --fleecing 1", "INFO: Starting Backup of VM 101 (qemu)", "WARN: old", "INFO: Finished Backup of VM 101 (01:02:03)", "TASK WARNINGS: 1"),
		logOf("pve2", "A009"), clLog(clStartLine+"300 --storage nfs", "INFO: Starting Backup of VM 300 (qemu)"),
		"GET /nodes/pve1/tasks/"+clTask("pve1", "A003")+"/status", obj{"status": "stopped", "exitstatus": "job errors on pve1", "starttime": at + 5000, "endtime": at + 5060, "user": "root@pam"},
		"GET /nodes/pve2/tasks/"+clTask("pve2", "A002")+"/status", obj{"status": "stopped", "exitstatus": "job errors", "starttime": at + 10, "user": "root@pam"},
		"GET /nodes/pve2/tasks/"+clTask("pve2", "A006")+"/status", obj{"status": "stopped", "exitstatus": "WARNINGS: 1", "starttime": at + 9000},
		"GET /nodes/pve1/tasks/"+clTask("pve1", "A004")+"/status", obj{"status": "running", "starttime": at + 6000, "user": "root@pam"},
		"GET /nodes/pve1/time", obj{"timezone": "Europe/Paris", "time": at, "localtime": at + 3600},
		"GET /nodes/pve2/time", obj{"timezone": "Nowhere/Land", "time": at, "localtime": at + 7200},
	)
}

func clRuns() []Step {
	const path = clRunsPath
	return clSteps(clStage("nobody", "elsewhere", "acme", "other", "viewer", "msp"),
		tnGet("the runs", "viewer", path, 200).tnBefore(clAll(tnSQL(tnAcmeVDC...), clHistory(), clSince(30, 1, 90, 7, 8, 9, 10))),
		tnGet("the runs once more", "admin", path+"?days=30&noCache=1", 200),
		tnGet("too few days", "admin", path+"?days=-5", 200),
		tnGet("too many days", "admin", path+"?days=1000", 200),
		tnGet("days that are none", "admin", path+"?days=x&noCache=1", 200),
		tnGet("the runs of a tenant with a vDC", "acme", path+"?days=7", 200).tnBut("body.data.unread", ivMissing),
		tnGet("the runs on a cluster without a vDC", "other", path+"?days=7", 500),
		tnGet("the runs of a node that does not answer", "admin", path+"?days=8", 200).tnBefore(clRefuse("GET /nodes/pve2/tasks", 500, "got timeout")),
		tnGet("the runs of a tenant while a node does not answer", "acme", path+"?days=9", 200).tnBut("body.data.unread", ivMissing),
		tnGet("the runs of an unknown connection", "admin", clUnknown+"/backup-jobs/runs", 500),
		tnGet("the runs for the owner of other clusters", "msp", path, 500),
		clRefused("the runs", "GET", path, nil, 0)[:3],
		tnGet("Proxmox is down", "admin", path+"?days=10", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func clRun() []Step {
	at := func(node, id string) string { return clRunsPath + "/" + node + "/" + clTask(node, id) }
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer"),
		tnGet("a run", "viewer", at("pve1", "A003"), 200).tnBefore(clAll(tnSQL(tnAcmeVDC...), clHistory(), clSince(30, 90, 7))),
		tnGet("a run with several guests", "admin", at("pve2", "A002"), 200),
		tnGet("a run that goes on", "admin", at("pve1", "A004"), 200),
		tnGet("a run Proxmox does not know", "admin", at("pve1", "A001"), 500),
		tnGet("a run of a tenant", "acme", at("pve1", "A003")+"?days=7", 200),
		tnGet("a run of a tenant that goes on", "acme", at("pve1", "A004")+"?days=7", 200).tnBut("proxmox", "Go reads the tasks again. Node remembers them for some seconds."),
		tnGet("a run with a guest of someone else", "acme", at("pve2", "A002")+"?days=7", 404).tnBut("proxmox", "Go reads the tasks again. Node remembers them for some seconds."),
		tnGet("a run of nobody known", "acme", at("pve1", "A0FF")+"?days=90", 404).tnBut("proxmox", "Go reads the tasks again. Node remembers them for some seconds."),
		tnGet("a run on another node", "admin", clRunsPath+"/pve2/"+clTask("pve1", "A003"), 400),
		tnGet("another kind of task", "admin", clRunsPath+"/pve1/UPID:pve1:1:2:3:qmstart:100:root@pam:", 400),
		tnGet("a task id that is encoded twice", "admin", clRunsPath+"/pve1/UPID%253Apve1", 400),
		clRefused("a run", "GET", at("pve1", "A003"), nil, 0)[:3],
		tnGet("Proxmox is down", "admin", at("pve1", "A003"), 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}
