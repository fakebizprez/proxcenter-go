package harness

import "testing"

func init() {
	scenarios["guest-power"], licensed["guest-power"] = guestPower(), true
	scenarios["guest-status"], licensed["guest-status"] = guestStatus(), true
	scenarios["guest-delete"], licensed["guest-delete"] = guestDelete(), true
	scenarios["guest-unlock"] = guestUnlock()
}

func guestPower() []Step {
	const start = guVM + "/start"
	do := func(name, as, path string, status int) Step { return guPost(name, as, path, nil, status) }
	steps := append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		do("start", "admin", start, 200).tnBefore(guAll(guReady("power: vms:power", "narrow: vms:power", "reader: vms:read"), guAnswers(
			"POST /nodes/pve2/lxc/200/status/start", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:vzstart:200:root@pam!harness:"))))
	for _, action := range []string{"stop", "shutdown", "reboot", "reset", "suspend", "resume"} {
		steps = append(steps, do(action, "admin", guVM+"/"+action, 200).tnBefore(guAnswers("POST /nodes/pve1/qemu/100/status/"+action, guUPID+"qm"+action+":100:root@pam!harness:")))
	}
	return append(steps,
		do("start a container", "admin", guCT+"/start", 200),
		do("an action it does not have", "admin", guVM+"/explode", 400),
		do("start another type", "admin", guConn+"/guests/other/pve1/100/start", 400),
		do("start on a node with a wrong name", "admin", guConn+"/guests/qemu/pve_1/100/start", 500),
		do("start with a wrong number", "admin", guConn+"/guests/qemu/pve1/10x/start", 400),
		do("start on an unknown connection", "admin", "/api/v1/connections/nope/guests/qemu/pve1/100/start", 500),
		do("start as a visitor", "", start, 401),
		do("start without the permission", "nobody", start, 403),
		do("start with a grant on another connection", "elsewhere", start, 403),
		do("start as the tenant", "acme", start, 200),
		do("start a guest of nobody as the tenant", "acme", guCT+"/start", 404),
		do("start on the wrong node as the tenant", "acme", guConn+"/guests/qemu/pve2/100/start", 403),
		do("start with a grant on another connection as the tenant", "acme-else", start, 403),
		do("start with a grant on another node", "acme-else", start, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		do("start with a grant on another guest", "acme-else", start, 403).tnBefore(guGrant("vm", "{{conn}}:pve1:qemu:101")),
		do("start with a grant on the guest", "acme-else", start, 200).tnBefore(guGrant("vm", "{{conn}}:pve1:qemu:100")),
		do("start with a grant on another pool", "acme-else", start, 403).tnBefore(guGrant("pool", "else")).tnBut("proxmox", guTags),
		do("start as another tenant", "other", start, 500),
		do("start with a token", "", start, 200).tnWith("power"),
		do("start with a token for the connection", "", start, 200).tnWith("narrow"),
		do("start with a token that reads", "", start, 403).tnWith("reader"),
		do("another action with a token", "", guVM+"/explode", 401).tnWith("power"),
		do("start with a token for another connection", "", "/api/v1/connections/c-two/guests/qemu/pve1/100/start", 403).tnWith("narrow").tnBefore(tnSQL(tnSecondConnection)),
		tnGet("read an action", "admin", start, 405),
		do("start what Proxmox does not know", "admin", guConn+"/guests/qemu/pve1/101/start", 500),
		do("start what Proxmox refuses", "admin", start, 500).tnBefore(guAnswers("POST /nodes/pve1/qemu/100/status/start", PVERefusal{500, "VM is locked (backup)\n"})),
		do("start what Proxmox refuses a tenant", "acme", start, 500).tnBefore(guAnswers("POST /nodes/pve1/qemu/100/status/start", PVERefusal{500, "no quorum on pve1 and pve10\n"})),
		do("start while Proxmox is down", "admin", start, 500).tnBefore(breakPVE(Down)),
		do("start as the tenant while Proxmox is down", "acme", start, 503),
		do("start while Proxmox is slow", "admin", start, 500).tnBefore(breakPVE(Slow)),
		Step{Name: "start without a database", As: "admin", Method: "POST", Path: start, NoDatabase: true, Before: guHealthy}.tnBut("body.error", tnHidden),
	)
}

func guestStatus() []Step {
	const status, template = guVM + "/status", guVM + "/template"
	const gone = guConn + "/guests/qemu/pve2/100/status"
	convert := func(name, as string, code int) Step { return guPost(name, as, template, nil, code) }
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("status", "admin", status, 200).tnBefore(guAll(guReady("reader: vms:read", "writer: vms:write", "stranger: tenants:read"), guAnswers(
			"GET /nodes/pve1/qemu/100/status/current", obj{"status": "running", "name": "web", "uptime": 5, "cpu": 0.25, "mem": 1024, "maxmem": 4096, "disk": 0, "maxdisk": 34359738368, "vmid": 100, "qmpstatus": "running"},
			"GET /nodes/pve2/lxc/200/status/current", obj{"vmid": 200},
			"GET /nodes/pve2/qemu/100/status/current", PVERefusal{500, guGone},
			"GET /nodes/pve2/qemu/300/status/current", PVERefusal{500, "Configuration file 'nodes/pve2/qemu-server/300.conf' does not exist\n"},
			"POST /nodes/pve1/qemu/100/template", guUPID+"qmtemplate:100:root@pam!harness:"))),
		tnGet("status of a container", "admin", guCT+"/status", 200),
		tnGet("status of a guest that moved", "admin", gone, 200),
		tnGet("status of a guest that is gone", "admin", guConn+"/guests/qemu/pve2/300/status", 404),
		tnGet("status that Proxmox does not know", "admin", guConn+"/guests/qemu/pve1/101/status", 500),
		tnGet("status of another type", "admin", guConn+"/guests/other/pve1/100/status", 400),
		tnGet("status as a visitor", "", status, 401),
		tnGet("status without the permission", "nobody", status, 403),
		tnGet("status with a grant on another connection", "elsewhere", status, 403),
		tnGet("status as the tenant", "acme", status, 200),
		tnGet("status of a guest that moved as the tenant", "acme", gone, 200),
		tnGet("status of a guest of nobody as the tenant", "acme", guCT+"/status", 404),
		tnGet("status with a grant on the old node", "acme-else", gone, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		tnGet("status with a grant on the node", "acme-else", status, 200).tnBefore(guGrant("node", "{{conn}}:pve1")),
		tnGet("status as another tenant", "other", status, 500),
		tnGet("status with a token", "", status, 200).tnWith("reader"),
		tnGet("status with a token for something else", "", status, 403).tnWith("stranger"),
		convert("convert", "admin", 200),
		guPost("convert a container", "admin", guCT+"/template", nil, 500),
		guPost("convert another type", "admin", guConn+"/guests/other/pve1/100/template", nil, 400),
		convert("convert as a visitor", "", 401),
		convert("convert without the permission", "nobody", 403),
		convert("convert with a grant on another connection", "elsewhere", 403),
		convert("convert as the tenant", "acme", 200),
		guPost("convert a guest of nobody as the tenant", "acme", guCT+"/template", nil, 404),
		convert("convert as another tenant", "other", 500),
		convert("convert with a token", "", 200).tnWith("writer"),
		convert("convert with a token that reads", "", 403).tnWith("reader"),
		tnGet("lock with a token", "", guVM+"/unlock", 200).tnWith("reader"),
		guPost("unlock what has no lock with a token", "", guCT+"/unlock", nil, 200).tnWith("writer").tnBefore(guAnswers("GET /nodes/pve2/lxc/200/config", obj{"hostname": "dns"})),
		guPost("unlock with a token that reads", "", guVM+"/unlock", nil, 403).tnWith("reader"),
		tnGet("status of a guest that moved, but where is unknown", "admin", gone, 500).tnBefore(guAnswers("GET /cluster/resources", PVERefusal{500, "no"})),
		tnGet("status while Proxmox is down", "admin", status, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		convert("convert while Proxmox is down", "admin", 500),
		tnLost("status without a database", "admin", status).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

func guestDelete() []Step {
	remove := func(name, as, path string, status int) Step { return tnSend(name, as, "DELETE", path, nil, status) }
	const both = "?purge=1&destroy-unreferenced-disks=1"
	second := tnSQL(tnSecondConnection)
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		remove("a running guest", "admin", guVM, 400).tnBefore(guAll(guReady("eraser: vms:delete", "reader: vms:read"), guAnswers(
			"GET /nodes/pve1/qemu/100/status/current", obj{"status": "running"},
			"DELETE /nodes/pve1/qemu/100", guUPID+"qmdestroy:100:root@pam!harness:",
			"DELETE /nodes/pve2/lxc/200", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:vzdestroy:200:root@pam!harness:",
			"GET /nodes/pve2/lxc/200/status/current", obj{"status": "stopped"},
			"GET /nodes/pve2/qemu/100/status/current", PVERefusal{500, guGone},
			"GET /nodes/pve2/qemu/300/status/current", PVERefusal{500, "Configuration file 'nodes/pve2/qemu-server/300.conf' does not exist\n"},
			"GET /nodes/pve1/storage", list{obj{"storage": "ceph", "shared": 1, "content": "images,rootdir"}, obj{"storage": "local-lvm", "shared": 0, "content": "images"}, obj{"storage": "nfs", "shared": "1", "content": "iso"}},
			"GET /nodes/pve1/storage/ceph/content", list{obj{"volid": "ceph:vm-100-disk-0", "vmid": 100, "content": "images"}, obj{"volid": "ceph:vm-100-disk-7", "vmid": "100"}, obj{"volid": "ceph:vm-100-state-old", "vmid": 100, "content": "images"}, obj{"volid": "ceph:backup/x", "vmid": 100, "content": "backup"}, obj{"volid": "ceph:vm-101-disk-0", "vmid": 101, "content": "images"}},
			"GET /nodes/pve1/qemu/100/config", obj{"scsi0": "ceph:vm-100-disk-0,size=32G", "name": "web", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"},
			"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}, obj{"name": "old"}},
			"GET /nodes/pve1/qemu/100/snapshot/old/config", obj{"vmstate": "ceph:vm-100-state-old"},
		), tnSQL(
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag, type) VALUES ('n1', 'v-acme', 'aa000001', 5001, 'vxlan')`,
			`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('sn1', 'n1', '10.0.0.0/24', '10.0.0.1')`,
			`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid, hostname) VALUES
				('a1', 'v-acme', 'sn1', 'n1', '{{conn}}', '10.0.0.5', 167772165, 'BC:24:11:00:00:01', 100, 'web'), ('a2', 'v-acme', 'sn1', 'n1', '{{conn}}', '10.0.0.6', 167772166, 'BC:24:11:00:00:02', 101, NULL)`))),
		remove("a locked guest", "admin", guVM, 409).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped", "lock": "backup"})),
		remove("another type", "admin", guConn+"/guests/other/pve1/100", 400),
		remove("a wrong number", "admin", guConn+"/guests/qemu/pve1/0x64", 400),
		remove("a guest that moved", "admin", guConn+"/guests/qemu/pve2/100", 409),
		remove("a guest that is gone", "admin", guConn+"/guests/qemu/pve2/300", 404),
		remove("as a visitor", "", guVM, 401),
		remove("without the permission", "nobody", guVM, 403),
		remove("with a grant on another connection", "elsewhere", guVM, 403),
		remove("as another tenant", "other", guVM, 500),
		remove("a guest of nobody as the tenant", "acme", guCT, 404),
		remove("with a grant on another node", "acme-else", guVM, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		remove("with a token that reads", "", guVM, 403).tnWith("reader"),
		remove("a stopped guest", "admin", guVM, 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"})),
		remove("a container", "admin", guCT+"?purge=1", 200),
		remove("with its orphans", "admin", guVM+both, 200),
		remove("with its orphans as the tenant", "acme", guVM+both, 200),
		remove("with a token", "", guVM+"?purge=0", 200).tnWith("eraser"),
		remove("with its orphans while another cluster has the number", "admin", guVM+both, 200).tnBefore(second),
		remove("with its orphans as the tenant while another cluster has the number", "acme", guVM+both, 200),
		remove("while its storages cannot be read", "admin", guVM+both, 200).tnBefore(guAnswers("GET /nodes/pve1/storage", PVERefusal{500, "no"})),
		remove("without orphans", "admin", guVM+both, 200).tnBefore(guAnswers("GET /nodes/pve1/storage", list{obj{"storage": "local-lvm", "content": "images"}})),
		remove("what Proxmox refuses", "admin", guVM, 500).tnBefore(guAnswers("DELETE /nodes/pve1/qemu/100", PVERefusal{500, "unable to remove VM 100 - used in HA resources\n"})),
		remove("while Proxmox is down", "admin", guVM, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		Step{Name: "without a database", As: "admin", Method: "DELETE", Path: guVM, NoDatabase: true, Before: guHealthy}.tnBut("body.error", tnHidden),
	)
}

func guestUnlock() []Step {
	const path = guVM + "/unlock"
	unlock := func(name, as, path string, status int) Step { return guPost(name, as, path, nil, status) }
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("lock", "admin", path, 200).tnBefore(guAll(guReady(), guAnswers(
			"GET /nodes/pve2/lxc/200/config", obj{"hostname": "dns"},
			"GET /nodes/pve1/network", list{obj{"iface": "vmbr0", "type": "bridge", "address": "127.0.0.1", "gateway": "127.0.0.254"}},
			"GET /nodes/pve2/network", list{obj{"iface": "vmbr0", "type": "bridge", "address": "127.0.0.1", "gateway": "127.0.0.254"}}))),
		tnGet("no lock", "admin", guCT+"/unlock", 200),
		tnGet("lock of another type", "admin", guConn+"/guests/other/pve1/100/unlock", 400),
		tnGet("lock as a visitor", "", path, 401),
		tnGet("lock without the permission", "nobody", path, 403),
		tnGet("lock with a grant on another connection", "elsewhere", path, 403),
		tnGet("lock as the tenant", "acme", path, 200),
		tnGet("lock of a guest of nobody as the tenant", "acme", guCT+"/unlock", 404),
		tnGet("lock as another tenant", "other", path, 500),
		unlock("unlock", "admin", path, 200).tnBefore(func(_ testing.TB, s *Side) { s.SSH.Answer("qm unlock 100", "done\n") }),
		unlock("unlock what has no lock", "admin", guCT+"/unlock", 200),
		unlock("unlock a container", "admin", guCT+"/unlock", 200).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/config", obj{"lock": "snapshot"})),
		unlock("unlock another type", "admin", guConn+"/guests/other/pve1/100/unlock", 400),
		unlock("unlock a wrong number", "admin", guConn+"/guests/qemu/pve1/100;id/unlock", 400),
		unlock("unlock as a visitor", "", path, 401),
		unlock("unlock without the permission", "nobody", path, 403),
		unlock("unlock with a grant on another connection", "elsewhere", path, 403),
		unlock("unlock with a grant on another node", "acme-else", path, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		unlock("unlock as the tenant", "acme", path, 200),
		unlock("unlock a guest of nobody as the tenant", "acme", guCT+"/unlock", 404),
		unlock("unlock as another tenant", "other", path, 500),
		unlock("unlock without SSH", "admin", path, 500).tnBefore(tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`)),
		tnGet("lock while Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		unlock("unlock while Proxmox is down", "admin", path, 500),
		tnLost("lock without a database", "admin", path).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}
