package harness

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const csNodeName = "Node asks Proxmox about any name here. Go checks its form first, as Node does on the other routes."

func csReady(befores ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return ndDo(append([]func(testing.TB, *Side){csCephReady, breakPVE(Healthy), tnSQL(`UPDATE "Connection" SET "sshEnabled" = true WHERE id = '{{conn}}'`)}, befores...)...)
}

// csSince names the moment half a minute ago, from which ProxCenter looks for
// the task of a command.
func csSince(_ testing.TB, s *Side) {
	for i := range 90 {
		s.mask.fixed[fmt.Sprint(time.Now().Unix()-40+int64(i))] = "<30 seconds ago>"
	}
}

func csNodeReads() []Step {
	read := func(name, query string, befores ...func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", csNode+query, 200).tnBefore(csReady(befores...))
	}
	const n = "GET /nodes/pve1/ceph/"
	var recent list
	for i := range 3 {
		recent = append(recent, obj{"n": 150 + i, "t": fmt.Sprint("line ", 150+i)})
	}
	quiet := tnAnswer("GET /nodes/pve1/syslog", list{obj{"n": 1, "t": "sshd"}})
	return append(ndStage(),
		read("everything", "", quiet, tnAnswer(n+"log", list{obj{"n": 1, "t": "first"}, "second", obj{"n": 3, "m": "x"}})),
		read("the status", "?section=status"),
		read("the configuration", "?section=config"),
		read("the configuration without the files", "?section=config", tnSilent(n+"cfg/raw", n+"cfg/db", n+"crush")),
		read("the monitors", "?section=mon"),
		read("the OSDs", "?section=osd"),
		read("the metadata servers", "?section=mds"),
		read("the pools", "?section=pools"),
		read("the log", "?section=log"),
		read("the log in short", "?section=log&logLines=2"),
		read("the log with a wrong length", "?section=log&logLines=x", quiet),
		read("the end of a long log", "?section=log&logLines=100", quiet, tnAnswer(n+"log", recent)),
		read("the health instead of a log", "?section=log", quiet, tnSilent(n+"log")),
		read("no log at all", "?section=log", quiet, tnSilent(n+"log"), tnAnswer(n+"status", obj{"health": obj{}})),
		read("an unknown section", "?section=x"),
		read("OSDs as a list", "?section=osd", tnAnswer(n+"osd", list{obj{"id": 5, "status": "active, UP", "in": true, "crush_location": obj{"host": "pve2"}, "total_bytes": 10, "used_bytes": 5, "avail_bytes": 5, "kb": 0}, obj{"id": 4, "up": "1", "reweight": 0.8, "name": "four", "kb": 10, "kb_used": 4}, obj{"name": "no id"}})),
		read("OSDs as nodes", "?section=osd", tnAnswer(n+"osd", obj{"nodes": list{obj{"id": -2, "name": "h", "children": list{obj{"id": 1, "type": "osd"}}}}})),
		read("OSDs as a list of trees", "?section=osd", tnAnswer(n+"osd", list{obj{"root": obj{"children": list{obj{"id": 2, "type": "osd", "class": "hdd", "type_str": "filestore"}}}}})),
		read("no monitors and managers", "?section=mon", tnSilent(n+"mon"), tnAnswer(n+"status", obj{"health": obj{"status": "HEALTH_OK"}})),
		read("no Ceph", "", tnAnswer(n+"status", PVERefusal{500, csNoMon})),
		read("Proxmox is down", "", breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("a node that does not exist", "admin", csConn+"/nodes/nope/ceph", 200).tnBefore(csReady()),
		tnGet("a wrong node", "admin", csConn+"/nodes/a%20b/ceph", 200).tnBut("status", csNodeName, "body", csNodeName, "proxmox", secFollows),
		tnGet("an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/ceph", 500),
		tnLost("without a database", "admin", csNode).tnBut("body.error", tnHidden),
	)
}

func csServices() []Step {
	const create, service = csNode + "/create", csNode + "/service"
	add := func(name string, body any, status int) Step {
		return tnSend(name, "admin", "POST", create, body, status)
	}
	do := func(name, action, who string, status int) Step {
		return tnSend(name, "admin", "POST", service, obj{"action": action, "service": who}, status)
	}
	unsafe := func(status any) func(testing.TB, *Side) {
		return csReady(tnAnswer("GET /nodes/pve1/ceph/cmd-safety", obj{"safe": false, "status": status}))
	}
	mon := obj{"kind": "mon"}
	return append(ndStage(),
		add("add a monitor", mon, 200).tnBefore(csReady()),
		add("add a monitor with addresses", obj{"kind": "mon", "mon-address": " 10.0.0.11 , fd00::1,"}, 200),
		add("add a monitor with an address of another name", obj{"kind": "mon", "monAddress": "10.0.0.11"}, 200),
		add("add a monitor without an address", obj{"kind": "mon", "mon-address": " , "}, 200),
		add("add a manager", obj{"kind": "mgr"}, 200),
		add("a wrong address", obj{"kind": "mon", "mon-address": "10.0.0.256"}, 400),
		add("an address that is a number", obj{"kind": "mon", "mon-address": 5}, 400),
		add("a wrong kind", obj{"kind": "osd"}, 400),
		tnRaw("broken JSON", "admin", "POST", create, "{", 400),
		tnSend("a node whose name is no id", "admin", "POST", csConn+"/nodes/pve1.lab/ceph/create", mon, 400),
		tnSend("a wrong node", "admin", "POST", csConn+"/nodes/a%20b/ceph/create", mon, 400),
		add("Proxmox refuses the monitor", mon, 500).tnBefore(csReady(tnAnswer("POST /nodes/pve1/ceph/mon/pve1", PVERefusal{500, "monitor 'pve1' already exists"}))),
		tnSend("add to an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/pve1/ceph/create", mon, 404),
		Step{Name: "add without a database", As: "admin", Method: "POST", Path: create, JSON: mon, NoDatabase: true}.tnBut("body.error", tnHidden),

		do("start a monitor", "start", "mon.pve1", 200).tnBefore(csReady()),
		do("stop a manager", "stop", "mgr.pve1", 200),
		do("start an OSD", "start", "osd.0", 200),
		do("restart an OSD", "restart", "osd.0", 200),
		do("stop an OSD that is needed", "stop", "osd.0", 409).tnBefore(unsafe("osd.0 is needed (12 PGs are or would become offline)")),
		do("restart an OSD that is needed", "restart", "osd.0", 409).tnBefore(unsafe("wait")),
		do("restart an OSD without a status", "restart", "osd.0", 409).tnBefore(unsafe(5)),
		tnSend("stop an OSD by force", "admin", "POST", service, obj{"action": "stop", "service": "osd.0", "force": true}, 200),
		do("stop an OSD that nobody knows about", "stop", "osd.0", 409).tnBefore(csReady(tnSilent("GET /nodes/pve1/ceph/cmd-safety"))),
		do("stop an OSD without the state of the cluster", "stop", "osd.0", 200).tnBefore(csReady(tnSilent("GET /cluster/status"))),
		do("stop an OSD without a number", "stop", "osd.x", 200).tnBefore(csReady()),
		do("a wrong action", "kill", "osd.0", 400),
		do("every service", "stop", "ceph.target", 400),
		do("a wrong service", "stop", "osd.0 ", 400),
		do("Proxmox refuses", "start", "mon.pve1", 500).tnBefore(csReady(tnAnswer("POST /nodes/pve1/ceph/start", PVERefusal{500, "no such service"}))),
		do("Proxmox is down", "stop", "osd.0", 409).tnBefore(csReady(breakPVE(Down))).tnBut("proxmox", tnRepeated),
		tnSend("a service of a wrong node", "admin", "POST", csConn+"/nodes/a%20b/ceph/service", nil, 400).tnBefore(csReady()),
		tnSend("a service of an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/pve1/ceph/service", obj{"action": "start", "service": "mon.a"}, 404),
		Step{Name: "a service without a database", As: "admin", Method: "POST", Path: service, NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}

func csOSDs() []Step {
	const osd = csNode + "/osd/0"
	do := func(name, action string, status int) Step {
		return tnSend(name, "admin", "POST", osd, obj{"action": action}, status)
	}
	check := func(name string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnSend(name, "admin", "POST", osd+"/ok-to-stop", nil, status).tnBefore(csReady(befores...))
	}
	unsafe := tnAnswer("GET /nodes/pve1/ceph/cmd-safety", obj{"safe": false, "status": "(1 PG is or would become offline)"})
	return append(ndStage(),
		do("in", "in", 200).tnBefore(csReady()),
		do("out", "out", 200),
		do("scrub", "scrub", 200),
		do("deep scrub", "deep-scrub", 200),
		do("out when it is unsafe", "out", 409).tnBefore(csReady(unsafe)),
		tnSend("out by force", "admin", "POST", osd, obj{"action": "out", "force": true}, 200),
		tnSend("in by force", "admin", "POST", osd, obj{"action": "in", "force": true}, 200),
		do("out without a verdict", "out", 409).tnBefore(csReady(tnAnswer("GET /nodes/pve1/ceph/cmd-safety", obj{}))),
		do("a wrong action", "destroy", 400).tnBefore(csReady()),
		tnRaw("broken JSON", "admin", "POST", osd, "{", 400),
		tnSend("a wrong OSD", "admin", "POST", csNode+"/osd/x", obj{"action": "in"}, 400),
		tnSend("a wrong node", "admin", "POST", csConn+"/nodes/a%20b/ceph/osd/0", obj{"action": "in"}, 400),
		tnSend("an unknown node", "admin", "POST", csConn+"/nodes/nope/ceph/osd/0", obj{"action": "in"}, 404),
		tnSend("an OSD with zeros", "admin", "POST", csNode+"/osd/000", obj{"action": "in"}, 200),
		do("Proxmox refuses", "in", 500).tnBefore(csReady(tnAnswer("POST /nodes/pve1/ceph/osd/0/in", PVERefusal{500, "no such OSD"}))),
		do("Proxmox is down", "in", 500).tnBefore(csReady(breakPVE(Down))).tnBut("proxmox", tnRepeated),
		tnSend("an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/pve1/ceph/osd/0", obj{"action": "in"}, 404).tnBefore(csReady()),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: osd, JSON: obj{"action": "in"}, NoDatabase: true}.tnBut("body.error", tnHidden),

		check("safe to stop", 200),
		check("unsafe to stop", 200, unsafe),
		check("nobody knows whether it is safe", 200, tnSilent("GET /nodes/pve1/ceph/cmd-safety")),
		check("the state of the cluster is unknown", 200, tnSilent("GET /cluster/status")),
		check("Proxmox is down for the check", 200, breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnSend("check an OSD of a node that is off", "admin", "POST", csConn+"/nodes/pve10/ceph/osd/2/ok-to-stop", nil, 200).tnBefore(csReady(tnAnswer("GET /nodes/pve2/ceph/cmd-safety", obj{"safe": true}))),
		tnSend("check on an unknown node", "admin", "POST", csConn+"/nodes/nope/ceph/osd/2/ok-to-stop", nil, 404),
		tnSend("check on a wrong node", "admin", "POST", csConn+"/nodes/a%20b/ceph/osd/2/ok-to-stop", nil, 400),
		tnSend("check a wrong OSD", "admin", "POST", csNode+"/osd/-1/ok-to-stop", nil, 400),
		tnSend("check on an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/pve1/ceph/osd/2/ok-to-stop", nil, 404),
		Step{Name: "check without a database", As: "admin", Method: "POST", Path: osd + "/ok-to-stop", NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}

// csLogOf makes the log of a pveceph command read as told.
func csLogOf(text string) func(testing.TB, *Side) {
	return csShellBut("tail -n 200", SSHReply{Output: text})
}

var csNoSSH = tnSQL(`UPDATE "Connection" SET "sshEnabled" = false WHERE id = '{{conn}}'`)

func csOSDCreate() []Step {
	const path = csNode + "/osd"
	sdb := obj{"dev": "/dev/sdb"}
	post := func(name string, body any, status int, befores ...func(testing.TB, *Side)) Step {
		return tnSend(name, "admin", "POST", path, body, status).tnBefore(csReady(append([]func(testing.TB, *Side){csSince, csTasks(2, "cephcreateosd", "sdb")}, befores...)...))
	}
	disks := func(name string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", csNode+"/disks", status).tnBefore(csReady(befores...))
	}
	return append(ndStage(),
		post("create", sdb, 200),
		post("create with everything", obj{"dev": "/dev/sdb", "dbDev": "/dev/nvme0n1", "dbSizeGiB": 10, "walDev": "/dev/nvme1n1", "walSizeGiB": 65536, "encrypted": true, "deviceClass": "ssd"}, 200),
		post("create with devices alone", obj{"dev": "/dev/sdb", "dbDev": "/dev/nvme0n1", "walDev": "/dev/nvme0n1", "encrypted": "yes", "deviceClass": ""}, 200),
		post("a task that starts late", sdb, 200, csTasks(4, "cephcreateosd", "sdb")),
		post("a disk in a folder", obj{"dev": "/dev/disk/by-id/ata-A_B"}, 200, csTasks(2, "cephcreateosd", "disk/by-id/ata-A_B")),
		post("a command that fails", sdb, 422, csTasks(99, "cephcreateosd", "sdb"), csLogOf("\nunable to use device\n  already in use\nPXC_EXIT:255\n")),
		post("a command that fails and says nothing", sdb, 422, csTasks(99, "cephcreateosd", "sdb"), csLogOf("PXC_EXIT:2")),
		post("a command that ends without a task", sdb, 202, csTasks(99, "cephcreateosd", "sdb"), csLogOf("fine\nPXC_EXIT:0\n")),
		post("a command that takes long", sdb, 202, csTasks(99, "cephcreateosd", "sdb"), csLogOf("working\n")),
		post("tasks nobody can read", sdb, 202, tnSilent("GET /nodes/pve1/tasks"), csLogOf("PXC_EXIT:0\n")),
		post("a folder nobody can write", sdb, 502, csShellBut("nohup", SSHReply{Output: "PXC_NO_LOGDIR\n", Code: 1})),
		post("a folder nobody can write, quietly", sdb, 502, csShellBut("nohup", SSHReply{Output: "PXC_NO_LOGDIR\n"})),
		post("a command that does not start", sdb, 502, csShellBut("nohup", SSHReply{})),
		post("no right to run it", sdb, 412, csShellBut("sudo -n -l", SSHReply{Output: "PXC_NO\n"})),
		post("no SSH", sdb, 502, csNoSSH),
		post("no SSH to a node at another address", sdb, 412, csNoSSH, tnSQL(`UPDATE "ManagedHost" SET "sshAddress" = '127.0.0.2'`)),
		post("another machine answers", sdb, 409, csShellBut("hostname -s", SSHReply{Output: "pve2\n"})),
		post("the check of the rights fails", sdb, 502, csShellBut("sudo -n -l", SSHReply{Error: "broken", Code: 1})),
		post("a wrong device", obj{"dev": "/dev/../sda"}, 400),
		post("a device with a command", obj{"dev": "/dev/sdb;reboot"}, 400),
		post("no device", obj{}, 400),
		post("a wrong DB device", obj{"dev": "/dev/sdb", "dbDev": "sdc"}, 400),
		post("a DB size alone", obj{"dev": "/dev/sdb", "dbSizeGiB": 1}, 400),
		post("a wrong DB size", obj{"dev": "/dev/sdb", "dbDev": "/dev/sdc", "dbSizeGiB": "10"}, 400),
		post("a wrong WAL size", obj{"dev": "/dev/sdb", "walDev": "/dev/sdc", "walSizeGiB": 70000}, 400),
		post("one device for all", obj{"dev": "/dev/sdb", "walDev": "/dev/sdb"}, 400),
		post("a wrong class", obj{"dev": "/dev/sdb", "deviceClass": "SSD"}, 400),
		tnRaw("broken JSON", "admin", "POST", path, "{", 400),
		tnSend("an unknown node", "admin", "POST", csConn+"/nodes/nope/ceph/osd", sdb, 404),
		tnSend("a wrong node", "admin", "POST", csConn+"/nodes/a%20b/ceph/osd", sdb, 400),
		post("Proxmox is down", sdb, 500, breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnSend("an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/pve1/ceph/osd", sdb, 404).tnBefore(csReady()),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: path, JSON: sdb, NoDatabase: true}.tnBut("body.error", tnHidden),

		disks("disks", 200),
		disks("disks without the right to use them", 200, csShellBut("sudo -n -l", SSHReply{Output: "PXC_NO\n"})),
		disks("disks without SSH", 200, csNoSSH),
		disks("disks nobody can read", 500, tnAnswer("GET /nodes/pve1/disks/list", PVERefusal{500, "smartctl failed"})),
		disks("no disks", 200, tnAnswer("GET /nodes/pve1/disks/list", nil)),
		tnGet("disks of an unknown node", "admin", csConn+"/nodes/nope/ceph/disks", 404).tnBefore(csReady()),
		tnGet("disks of a wrong node", "admin", csConn+"/nodes/a%20b/ceph/disks", 400),
		tnGet("disks of an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/ceph/disks", 404),
		tnLost("disks without a database", "admin", csNode+"/disks").tnBut("body.error", tnHidden),
	)
}

func csOSDDestroy() []Step {
	del := func(name, id string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnSend(name, "admin", "DELETE", csNode+"/osd/"+id, nil, status).tnBefore(csReady(append([]func(testing.TB, *Side){csSince, csTasks(2, "cephdestroyosd", "osd.1")}, befores...)...))
	}
	tree := func(osd obj) func(testing.TB, *Side) {
		return tnAnswer("GET /nodes/pve1/ceph/osd", obj{"root": obj{"children": list{obj{"type": "host", "name": "pve1", "children": list{osd}}}}})
	}
	safety := func(data any) func(testing.TB, *Side) {
		return tnAnswer("GET /nodes/pve1/ceph/cmd-safety", data)
	}
	return append(ndStage(),
		del("destroy", "1", 200),
		del("destroy and clean the disk", "1?cleanup=1", 200),
		del("destroy with another value", "1?cleanup=yes", 200),
		del("an OSD that is in and up", "0", 409),
		del("an OSD that is up", "1", 409, tree(csOSD(1, true, false, nil))),
		del("an OSD that is in", "1", 409, tree(csOSD(1, false, true, nil))),
		del("an OSD in an unknown state", "1", 200, tree(obj{"id": 1, "type": "osd"})),
		del("an OSD of another node", "2", 400),
		del("an unknown OSD", "9", 400),
		del("an OSD Ceph still needs", "1", 409, safety(obj{"safe": false, "status": "3 PGs are not clean"})),
		del("no verdict", "1", 409, safety(PVERefusal{500, "timeout"})),
		del("the state of the cluster is unknown", "1", 200, tnSilent("GET /cluster/status")),
		del("the OSDs are unknown", "1", 500, tnSilent("GET /nodes/pve1/ceph/osd")),
		del("a command that fails", "1", 422, csTasks(99, "cephdestroyosd", "osd.1"), csLogOf("osd is in use (up)\nPXC_EXIT:1\n")),
		del("a command that ends without a task", "1", 202, csTasks(99, "cephdestroyosd", "osd.1"), csLogOf("PXC_EXIT:0\n")),
		del("a command that does not start", "1", 502, csShellBut("nohup", SSHReply{Error: "denied", Code: 1})),
		del("no right to run it", "1", 412, csShellBut("sudo -n -l", SSHReply{Output: "PXC_NO\n"})),
		del("another machine answers", "1", 409, csShellBut("hostname -s", SSHReply{Output: "pve2.lab\n"})),
		del("a machine without a name", "1", 409, csShellBut("hostname -s", SSHReply{Output: "\n"})),
		del("no SSH", "1", 502, csNoSSH),
		del("a wrong OSD", "x", 400),
		del("Proxmox is down", "1", 500, breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnSend("a wrong node", "admin", "DELETE", csConn+"/nodes/a%20b/ceph/osd/1", nil, 400).tnBefore(csReady()),
		tnSend("an unknown node", "admin", "DELETE", csConn+"/nodes/nope/ceph/osd/1", nil, 500),
		tnSend("an unknown connection", "admin", "DELETE", "/api/v1/connections/nope/nodes/pve1/ceph/osd/1", nil, 404),
		Step{Name: "without a database", As: "admin", Method: "DELETE", Path: csNode + "/osd/1", NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}

func csInstall() []Step {
	const path = csNode + "/install"
	squid := obj{"version": "squid", "repository": "no-subscription"}
	post := func(name string, body any, status int, befores ...func(testing.TB, *Side)) Step {
		return tnSend(name, "admin", "POST", path, body, status).tnBefore(csReady(befores...))
	}
	read := func(name string, status int, befores ...func(testing.TB, *Side)) Step {
		return tnGet(name, "admin", path, status).tnBefore(csReady(befores...))
	}
	return append(ndStage(),
		post("install", squid, 200),
		post("install another release", obj{"version": "tentacle", "repository": "enterprise"}, 200),
		post("a wrong release", obj{"version": "reef", "repository": "manual"}, 400),
		post("a wrong repository", obj{"version": "squid", "repository": "test"}, 400),
		tnRaw("broken JSON", "admin", "POST", path, "{", 400),
		post("an installation is running", squid, 409, csShellBut("pgrep", SSHReply{Output: "PXC_RUNNING\n"})),
		post("nobody knows whether one is running", squid, 200, csShellBut("pgrep", SSHReply{Error: "no", Code: 1})),
		post("no right to run it", squid, 412, csShellBut("sudo -n -l", SSHReply{Output: "PXC_NO\n"})),
		post("a command that does not start", squid, 502, csShellBut("nohup", SSHReply{Error: "denied", Code: 1})),
		post("another machine answers", squid, 409, csShellBut("hostname -s", SSHReply{Output: "pve2\n"})),
		tnSend("an unknown node", "admin", "POST", csConn+"/nodes/nope/ceph/install", squid, 404).tnBefore(csReady()),
		tnSend("a wrong node", "admin", "POST", csConn+"/nodes/a%20b/ceph/install", squid, 400),
		tnSend("an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/pve1/ceph/install", squid, 404),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: path, JSON: squid, NoDatabase: true}.tnBut("body.error", tnHidden),
		read("no log", 200),
		read("a log that grows", 200, csLogOf("Reading package lists...\n\nBuilding\n")),
		read("an installation that is done", 200, csLogOf(strings.Repeat("a line\n", 45)+"PXC_EXIT:0\n")),
		read("an installation that failed", 200, csLogOf("E: 401 Unauthorized\nPXC_EXIT:100\n")),
		read("a log without SSH", 200, csNoSSH),
		tnGet("the log of an unknown node", "admin", csConn+"/nodes/nope/ceph/install", 404).tnBefore(csReady()),
		tnGet("the log of a wrong node", "admin", csConn+"/nodes/a%20b/ceph/install", 400),
		tnGet("the log of an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/ceph/install", 404),
		tnLost("the log without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}

// csNodeGrants asks as someone whose permissions cover one node, first another
// one and then this one.
func csNodeGrants() []Step {
	routes := []ndRoute{
		{"GET", "", nil}, {"GET", "/noout", nil}, {"GET", "/disks", nil}, {"GET", "/install", nil}, {"POST", "/create", obj{"kind": "mgr"}}, {"POST", "/install", obj{"version": "squid", "repository": "manual"}},
		{"POST", "/noout", nil}, {"DELETE", "/noout?force=1", nil}, {"POST", "/osd", obj{"dev": "/dev/sdb"}}, {"POST", "/osd/0", obj{"action": "in"}}, {"POST", "/osd/2", obj{"action": "in"}}, {"DELETE", "/osd/1", nil}, {"POST", "/osd/0/ok-to-stop", nil},
		{"POST", "/service", obj{"action": "start", "service": "mon.pve1"}}, {"GET", "/exporter?osd=x", nil},
	}
	// What Go does beyond the answer, now that it does something.
	more := map[string][]string{
		"GET /noout": nil, "POST /noout": {"database.ssh_host_keys"}, "DELETE /noout?force=1": nil, "GET /exporter?osd=x": {"status", "body"},
		"GET ": {"status", "body", "headers", "proxmox"}, "GET /disks": {"status", "body", "proxmox", "ssh", "database"}, "GET /install": {"status", "body", "proxmox", "ssh"},
		"POST /install": {"status", "body", "proxmox", "ssh", "database"}, "POST /osd": {"status", "body", "proxmox", "ssh", "database"}, "DELETE /osd/1": {"status", "body", "proxmox", "ssh", "database"},
		"POST /osd/0/ok-to-stop": {"status", "body", "proxmox"},
	}
	steps := ndStage("elsewhere")
	first := len(steps)
	for _, on := range []string{"pve2", "pve1"} {
		for i, r := range routes {
			step := tnSend("a grant on "+on+" "+r.method+" "+r.path, "elsewhere", r.method, csNode+r.path, r.body, 403)
			if on == "pve1" {
				if strings.HasPrefix(r.path, "/noout") {
					step.Status = 200
				}
				places, listed := more[r.method+" "+r.path]
				if !listed {
					places = []string{"status", "body", "proxmox", "database"}
				}
				for _, place := range places {
					step = step.except(place, ndChecksNode)
				}
				switch r.method + " " + r.path {
				case "POST /noout":
					step = step.tnBut("database.ssh_host_keys", csKeyFirst)
				case "POST /osd":
					step = step.tnBefore(csTasks(2, "cephcreateosd", "sdb"))
				case "DELETE /osd/1":
					step = step.tnBefore(csTasks(2, "cephdestroyosd", "osd.1"))
				}
			}
			if i == 0 {
				step = step.tnBefore(ndScope("node", "{{conn}}:"+on))
			}
			steps = append(steps, step)
		}
	}
	steps[first].Before = tnBoth(csReady(csSince), steps[first].Before)
	return append(steps, tnGet("flags with a grant on a node", "elsewhere", csCeph+"/flags", 403), tnSend("a pool with a grant on a node", "elsewhere", "DELETE", csCeph+"/pools/vms", nil, 403))
}

const csKeyFirst = "The first of these steps to use SSH stores the key of the host. For Go, that is the one with the disks."

// csOwners asks as a tenant that owns a whole cluster, about its own and about
// that of the provider.
func csOwners() []Step {
	steps := ndStage("other")
	first := len(steps)
	for _, c := range []struct {
		conn string
		does bool
	}{{"c-msp", true}, {"{{conn}}", false}} {
		status := func(refused int) int { return map[bool]int{true: 200, false: refused}[c.does] }
		at := "/api/v1/connections/" + c.conn
		steps = append(steps,
			tnGet("live of "+c.conn, "other", at+"/ceph/live", status(404)),
			tnGet("overview of "+c.conn, "other", at+"/ceph", status(500)),
			tnGet("a node of "+c.conn, "other", at+"/nodes/pve1/ceph?section=status", status(500)),
			tnSend("a flag of "+c.conn, "other", "PUT", at+"/ceph/flags", obj{"flag": "noout"}, status(500)),
			tnSend("a pool of "+c.conn, "other", "DELETE", at+"/ceph/pools/vms", nil, status(404)),
			tnSend("an OSD of "+c.conn, "other", "POST", at+"/nodes/pve1/ceph/osd/0", obj{"action": "in"}, status(404)),
			tnSend("the loss of an OSD of "+c.conn, "other", "DELETE", at+"/nodes/pve1/ceph/osd/0", nil, map[bool]int{true: 409, false: 404}[c.does]),
		)
	}
	steps[first].Before = tnBoth(csReady(), tnSQL(ndMSP...))
	return steps
}
