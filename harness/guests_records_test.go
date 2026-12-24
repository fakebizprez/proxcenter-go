package harness

import (
	"strings"
	"testing"
)

func init() {
	scenarios["guest-snapshots"], licensed["guest-snapshots"] = guestSnapshots(), true
	scenarios["guest-rollback"], licensed["guest-rollback"] = guestRollback(), true
	scenarios["guest-notes"], licensed["guest-notes"] = guestNotes(), true
	scenarios["guest-records"], licensed["guest-records"] = guestRecords(), true
}

const guList = guKey + "/snapshots"

func guestSnapshots() []Step {
	const theirs = "/api/v1/guests/{{conn}}:lxc:pve2:200/snapshots"
	create := func(name, as string, body any, status int) Step { return guPost(name, as, guList, body, status) }
	remove := func(name, as, path string, status int) Step { return tnSend(name, as, "DELETE", path, nil, status) }
	quota := func(most string) string {
		return `UPDATE vdc_quotas SET max_snapshots = ` + most + ` WHERE id = 'vq'`
	}
	snap := obj{"name": "before"}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("list", "admin", guList, 200).tnBefore(guAll(guReady("snapper: vms:snapshot", "reader: vms:read"), guAnswers(
			"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current", "digest": "x"}, obj{"name": "a", "snaptime": 1765670400, "description": "first"}, obj{"name": "b", "snaptime": 1765670500, "vmstate": 1, "parent": "a"}, obj{"name": "c"}},
			"GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "current"}},
			"POST /nodes/pve1/qemu/100/snapshot", guUPID+"qmsnapshot:100:root@pam!harness:",
			"POST /nodes/pve2/lxc/200/snapshot", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:vzsnapshot:200:root@pam!harness:",
			"DELETE /nodes/pve1/qemu/100/snapshot/a", guUPID+"qmdelsnapshot:100:root@pam!harness:",
			"DELETE /nodes/pve1/qemu/100/snapshot/x/../y", guUPID+"qmdelsnapshot:100:root@pam!harness:",
			"GET /nodes/pve1/tasks/"+guUPID+"qmdelsnapshot:100:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "OK"},
			"GET /nodes/pve1/tasks/"+guUPID+"qmsnapshot:100:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "OK"},
			"GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100, "node": "pve1", "maxcpu": 1}, obj{"type": "storage"}}}))),
		tnGet("list of a container without any", "admin", theirs, 200),
		tnGet("list with half a key", "admin", "/api/v1/guests/100/snapshots", 400),
		tnGet("list with a wrong type", "admin", "/api/v1/guests/{{conn}}:vm:pve1:100/snapshots", 400),
		tnGet("list with a wrong node", "admin", "/api/v1/guests/{{conn}}:qemu:-pve:100/snapshots", 400),
		tnGet("list with a wrong number", "admin", "/api/v1/guests/{{conn}}:qemu:pve1:x/snapshots", 400),
		tnGet("list with a wrong connection", "admin", "/api/v1/guests/a%20b:qemu:pve1:100/snapshots", 400),
		tnGet("list on an unknown connection", "admin", "/api/v1/guests/nope:qemu:pve1:100/snapshots", 404),
		tnGet("list as a visitor", "", guList, 401),
		tnGet("list without the permission", "nobody", guList, 403),
		tnGet("list with a grant on another connection", "elsewhere", guList, 403),
		tnGet("list as the tenant", "acme", guList, 200),
		tnGet("list of a guest of nobody as the tenant", "acme", theirs, 404),
		tnGet("list as another tenant", "other", guList, 404),
		tnGet("list with a token", "", guList, 200).tnWith("reader"),
		create("create", "admin", obj{"name": "before", "description": "x & y", "vmstate": true}, 200),
		create("create without memory", "admin", obj{"name": "before", "description": "", "vmstate": false}, 200),
		guPost("create of a container", "admin", theirs, obj{"name": "before", "vmstate": true}, 200),
		create("create without a name", "admin", obj{}, 400),
		create("create with a number as name", "admin", obj{"name": 5}, 400),
		create("create with a wrong name", "admin", obj{"name": "a b"}, 400),
		tnRaw("create with broken JSON", "admin", "POST", guList, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		create("create as a visitor", "", snap, 401),
		create("create without the permission", "nobody", snap, 403),
		create("create with a grant on another connection", "elsewhere", snap, 403),
		create("create with a grant on another node", "acme-else", snap, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		create("create as the tenant without a quota", "acme", snap, 200),
		create("create as the tenant below the quota", "acme", obj{"name": "d"}, 200).tnBefore(tnSQL(`INSERT INTO vdc_quotas (id, vdc_id, max_snapshots) VALUES ('vq', 'v-acme', 9)`)),
		create("create as the tenant at the quota", "acme", obj{"name": "e"}, 409).tnBefore(tnSQL(quota("3"))).tnBut("proxmox", guAsked),
		create("create as the tenant with other quotas", "acme", obj{"name": "f"}, 200).tnBefore(tnSQL(quota("NULL"), `UPDATE vdc_quotas SET max_vms = 0, max_vcpus = 0 WHERE id = 'vq'`)).tnBut("proxmox", guNeedless),
		create("create as the tenant while the pool is unknown", "acme", obj{"name": "g"}, 503).tnBefore(guAll(tnSQL(quota("9")), guAnswers("GET /pools/apps", PVERefusal{500, "no such pool"}))),
		create("create as the tenant when Proxmox has no such node in the vDC", "acme", obj{"name": "h"}, 403).tnBefore(tnSQL(`DELETE FROM vdc_nodes WHERE id = 'vn1'`)).tnBut("body.error", guFresh, "database", guFresh, "proxmox", guFresh),
		create("create with a token", "", snap, 200).tnWith("snapper"),
		create("create with a token that reads", "", snap, 403).tnWith("reader"),
		remove("delete", "admin", guList+"?name=a", 200),
		remove("delete and wait", "admin", guList+"?name=a&wait=1", 200),
		remove("delete without a name", "admin", guList, 400),
		remove("delete what Proxmox does not know", "admin", guList+"?name=zz", 500),
		remove("delete as a visitor", "", guList+"?name=a", 401),
		remove("delete without the permission", "nobody", guList+"?name=a", 403),
		remove("delete with a grant on another connection", "elsewhere", guList+"?name=a", 403),
		remove("delete with a token", "", guList+"?name=a", 200).tnWith("snapper"),
		remove("delete as another tenant", "other", guList+"?name=a", 404),
		remove("delete a task that fails", "admin", guList+"?name=a&wait=1", 500).tnBefore(guAnswers("GET /nodes/pve1/tasks/"+guUPID+"qmdelsnapshot:100:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "lock timeout"})),
		tnGet("list while Proxmox is down", "admin", guList, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		create("create while Proxmox is down", "admin", snap, 500),
		tnLost("list without a database", "admin", guList).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

func guestRollback() []Step {
	const path = guList + "/before"
	const theirs = "/api/v1/guests/{{conn}}:lxc:pve2:200/snapshots/before"
	back := func(name, as string, status int) Step { return guPost(name, as, path, nil, status) }
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	taken := func(net string) func(testing.TB, *Side) {
		return guAnswers("GET /nodes/pve1/qemu/100/snapshot/before/config", obj{"net0": net, "scsi0": "nvme:vm-100-disk-0,size=32G", "net": "x"})
	}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		back("roll back", "admin", 200).tnBefore(guAll(guReady("snapper: vms:snapshot", "reader: vms:read"), guAnswers(
			"POST /nodes/pve1/qemu/100/snapshot/before/rollback", guUPID+"qmrollback:100:root@pam!harness:",
			"POST /nodes/pve2/lxc/200/snapshot/before/rollback", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:vzrollback:200:root@pam!harness:",
			"PUT /nodes/pve1/qemu/100/snapshot/before/config", nil,
			"PUT /nodes/pve2/lxc/200/snapshot/before/config", nil,
			"PUT /nodes/pve1/qemu/100/config", nil,
			"GET /nodes/pve1/qemu/100/config", obj{"net0": "virtio=BC:24:11:00:00:01,bridge=aa000001,firewall=1", "scsi0": "nvme:vm-100-disk-0,iops_rd=9,mbps=5,size=32G", "scsi1": "local-lvm:x,size=1G", "ide2": "none,media=cdrom", "virtio0": "nvme:b,iops_rd=5000"},
			"GET /nodes/pve1/tasks/"+guUPID+"qmrollback:100:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "OK"},
		), tnSQL(
			`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd, mbps_wr) VALUES ('sp1', '{{conn}}', 'Fast', 'nvme', 5000, 100)`,
			`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('vsp1', 'v-acme', 'sp1', 102400)`,
		), taken("virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"))),
		guPost("roll a container back", "admin", theirs, nil, 200),
		guPost("roll back to a wrong name", "admin", guList+"/a.b", nil, 400),
		back("roll back as a visitor", "", 401),
		back("roll back without the permission", "nobody", 403),
		back("roll back with a grant on another connection", "elsewhere", 403),
		back("roll back with a grant on another node", "acme-else", 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		back("roll back as another tenant", "other", 404),
		guPost("roll back a guest of nobody as the tenant", "acme", theirs, nil, 404),
		back("roll back to a foreign network as the tenant", "acme", 403).tnBefore(tnSQL(
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, vxlan_tag, type) VALUES ('n1', 'v-acme', 'aa000001', 5001, 'vxlan')`,
			`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('b1', 'v-acme', 'vmbr1')`,
			`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('p1', 'v-acme', 'vmbr1', 100, 110), ('p2', 'v-acme', 'vmbr9', 1, 9)`)),
		back("roll back to no network as the tenant", "acme", 403).tnBefore(taken("virtio=BC:24:11:00:00:01,firewall=1")),
		back("roll back to a tag on a tenant network", "acme", 403).tnBefore(taken("virtio=BC:24:11:00:00:01,bridge=aa000001,tag=5,firewall=1")),
		back("roll back to a tag outside the pool", "acme", 403).tnBefore(taken("virtio=BC:24:11:00:00:01,bridge=vmbr1,trunks=100;109-111,firewall=1")),
		back("roll back to a tag that is none", "acme", 403).tnBefore(taken("virtio=BC:24:11:00:00:01,bridge=vmbr1,tag=x,firewall=1")),
		back("roll back to two tags", "acme", 403).tnBefore(taken("virtio=BC:24:11:00:00:01,bridge=vmbr1,tag=100, TAG=200,firewall=1")),
		back("roll back to another firewall", "acme", 403).tnBefore(taken("virtio=BC:24:11:00:00:01,bridge=vmbr1,tag=105")),
		back("roll back as the tenant", "acme", 200).tnBefore(taken("virtio=BC:24:11:00:00:01,bridge=vmbr1,tag=105,trunks=100;101-103,firewall=1")),
		back("roll back as the tenant while the snapshot cannot be read", "acme", 503).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/snapshot/before/config", PVERefusal{500, "no"})),
		back("roll back with a token", "", 200).tnWith("snapper"),
		back("roll back with a token that reads", "", 403).tnWith("reader"),
		put("describe", "admin", obj{"description": "x=1 & y"}, 200),
		put("describe with nothing", "admin", obj{}, 200),
		put("describe with a number", "admin", obj{"description": 5}, 200),
		tnRaw("describe with broken JSON", "admin", "PUT", path, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		tnRaw("describe with null", "admin", "PUT", path, "null", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		tnSend("describe a wrong name", "admin", "PUT", guList+"/a.b", obj{}, 400),
		put("describe as a visitor", "", obj{}, 401),
		put("describe without the permission", "nobody", obj{}, 403),
		put("describe with a grant on another connection", "elsewhere", obj{}, 403),
		put("describe as the tenant", "acme", obj{"description": "mine"}, 200),
		tnSend("describe a guest of nobody as the tenant", "acme", "PUT", theirs, obj{}, 404),
		put("describe with a token", "", obj{"description": "robot"}, 200).tnWith("snapper"),
		put("describe with a token that reads", "", obj{}, 403).tnWith("reader"),
		back("roll back what Proxmox refuses", "admin", 500).tnBefore(guAnswers("POST /nodes/pve1/qemu/100/snapshot/before/rollback", PVERefusal{500, "snapshot 'before' does not exist\n"})),
		back("roll back while Proxmox is down", "admin", 500).tnBefore(breakPVE(Down)),
		put("describe while Proxmox is down", "admin", obj{}, 500),
		Step{Name: "roll back without a database", As: "admin", Method: "POST", Path: path, NoDatabase: true, Before: guHealthy}.tnBut("body.error", tnHidden),
	)
}

const guBlock = "<!-- pxc-secure:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA:600000:BBBBBBBBBBBBBBBB:Q0NDQ0ND -->"

func guestNotes() []Step {
	const path = guKey + "/notes"
	const theirs = "/api/v1/guests/{{conn}}:lxc:pve2:200/notes"
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	config := func(description any) func(testing.TB, *Side) {
		return guAnswers("GET /nodes/pve1/qemu/100/config", obj{"description": description, "digest": "0123456789abcdef0123456789abcdef01234567"})
	}
	const odd = "<!-- pxc-secure:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA:000001:BBBBBBBBBBBBBBBB:Q0NDQ0ND -->"
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("notes without any", "admin", path, 200).tnBefore(guAll(guReady("reader: vms:read", "writer: vms:write"), guAnswers(
			"GET /nodes/pve2/lxc/200/config", obj{"description": "dns"}, "PUT /nodes/pve1/qemu/100/config", nil, "PUT /nodes/pve2/lxc/200/config", nil))),
		tnGet("notes with a secure block", "admin", path, 200).tnBefore(config("Public \n\n"+odd+"\n"+guBlock+"\n\n after")),
		tnGet("notes of a wrong key", "admin", "/api/v1/guests/100/notes", 400),
		tnGet("notes on an unknown connection", "admin", "/api/v1/guests/nope:qemu:pve1:100/notes", 404),
		tnGet("notes as a visitor", "", path, 401),
		tnGet("notes without the permission", "nobody", path, 403),
		tnGet("notes with a grant on another connection", "elsewhere", path, 403),
		tnGet("notes as the tenant", "acme", path, 200),
		tnGet("notes without the right to the secure block", "acme", path, 200).tnBefore(tnSQL(`DELETE FROM rbac_role_permissions WHERE role_id = 'r_all' AND permission_id = (SELECT id FROM rbac_permissions WHERE name = 'vm.notes.secure')`)),
		tnGet("notes of a guest of nobody as the tenant", "acme", theirs, 404),
		tnGet("notes as another tenant", "other", path, 404),
		tnGet("notes with a token", "", path, 200).tnWith("reader"),
		put("write", "admin", obj{"content": "New notes  "}, 200),
		put("write a secret with another key", "admin", obj{"secret": guBlock}, 409),
		put("write a secret", "admin", obj{"secret": guBlock}, 200).tnBefore(tnSQL(`INSERT INTO secure_notes_keys (tenant_id, salt, iterations, proof_hash) VALUES ('default', 'AAAAAAAAAAAAAAAAAAAAAA', 600000, '0123456789abcdef000000000000000000000000000000000000000000000000')`)),
		put("write both", "admin", obj{"content": "", "secret": guBlock}, 200),
		put("remove the secret", "admin", obj{"content": "Only this", "secret": nil}, 200),
		put("write nothing", "admin", obj{}, 400),
		put("write a number", "admin", obj{"content": 5}, 400),
		put("write null", "admin", obj{"content": nil}, 400),
		put("write a block as public notes", "admin", obj{"content": "x " + odd}, 400),
		put("write a wrong secret", "admin", obj{"secret": odd}, 400),
		put("write too much", "admin", obj{"content": guLong}, 400),
		tnRaw("write broken JSON", "admin", "PUT", path, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		put("write as a visitor", "", obj{"content": "x"}, 401),
		put("write without the permission", "nobody", obj{"content": "x"}, 403),
		put("write with a grant on another connection", "elsewhere", obj{"content": "x"}, 403),
		put("write as the tenant", "acme", obj{"content": "x"}, 200),
		put("write a secret without the right to it", "acme", obj{"secret": nil}, 403),
		put("write with a grant on another node", "acme-else", obj{"content": "x"}, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		tnSend("write to a guest of nobody as the tenant", "acme", "PUT", theirs, obj{"content": "x"}, 404),
		put("write as another tenant", "other", obj{"content": "x"}, 404),
		put("write with a token", "", obj{"content": "robot"}, 200).tnWith("writer"),
		put("write a secret with a token", "", obj{"secret": nil}, 403).tnWith("writer"),
		put("write with a token that reads", "", obj{"content": "x"}, 403).tnWith("reader"),
		put("write over another change", "admin", obj{"content": "x"}, 409).tnBefore(guAnswers("PUT /nodes/pve1/qemu/100/config", PVERefusal{500, "detected modified configuration - file changed by other user? Try again.\n"})),
		put("write what Proxmox refuses", "admin", obj{"content": "x"}, 500).tnBefore(guAnswers("PUT /nodes/pve1/qemu/100/config", PVERefusal{500, "no"})),
		tnGet("notes while Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		put("write while Proxmox is down", "admin", obj{"content": "x"}, 500),
		tnLost("notes without a database", "admin", path).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

var guLong = strings.Repeat("0123456789", 820)

func guestRecords() []Step {
	const tasks, features, refs = guKey + "/tasks", "/api/v1/guests/{{conn}}:lxc:pve2:200/features", guVM + "/disk/snapshot-refs"
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("tasks", "admin", tasks, 200).tnBefore(guAll(guReady("reader: vms:read", "stranger: tenants:read"), guAnswers(
			"GET /nodes/pve1/tasks", list{
				obj{"upid": guUPID + "qmstart:100:root@pam:", "type": "qmstart", "status": "OK", "starttime": 1765670400, "endtime": 1765670405, "user": "root@pam", "node": "pve1"},
				obj{"upid": guUPID + "qmigrate:100:root@pam:", "type": "qmigrate", "status": "no route to pve2 from pve1", "starttime": 1765670500, "endtime": 1765674200, "node": "pve1"},
				obj{"upid": "x", "status": "WARNINGS: 1", "starttime": 1765670450, "endtime": 1765670575}, obj{"upid": "y", "starttime": 1765670460}, obj{"status": "OK", "endtime": 5}},
			"GET /nodes/pve2/lxc/200/feature", obj{"hasFeature": 1, "nodes": list{"pve2"}},
			"GET /nodes/pve1/qemu/100/config", obj{"scsi0": "file=local-lvm:vm-100-disk-0,size=32G", "scsi1": "local-lvm:vm-100-disk-1", "sata0": "", "unused0": "local-lvm:vm-100-disk-9"},
			"GET /nodes/pve2/lxc/200/config", obj{"rootfs": "volume=local-lvm:subvol-200-disk-0,size=8G"},
			"GET /nodes/pve2/lxc/200/snapshot", list{},
			"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}, obj{"name": "one"}, obj{"name": "two"}, obj{"name": "three"}},
			"GET /nodes/pve1/qemu/100/snapshot/one/config", obj{"scsi0": "local-lvm:vm-100-disk-0,size=30G"},
			"GET /nodes/pve1/qemu/100/snapshot/two/config", obj{"unused0": "local-lvm:vm-100-disk-0", "virtio3": "local-lvm:vm-100-disk-1"},
			"GET /nodes/pve1/qemu/100/snapshot/three/config", nil,
		))),
		tnGet("tasks of a wrong key", "admin", "/api/v1/guests/100/tasks", 400),
		tnGet("tasks on an unknown connection", "admin", "/api/v1/guests/nope:qemu:pve1:100/tasks", 404),
		tnGet("tasks as a visitor", "", tasks, 401),
		tnGet("tasks without the permission", "nobody", tasks, 403),
		tnGet("tasks with a grant on another connection", "elsewhere", tasks, 403),
		tnGet("tasks as the tenant", "acme", tasks, 200),
		tnGet("tasks with a grant on another node", "acme-else", tasks, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		tnGet("tasks as another tenant", "other", tasks, 404),
		tnGet("tasks with a token", "", tasks, 200).tnWith("reader"),
		tnGet("tasks with a token for something else", "", tasks, 403).tnWith("stranger"),
		tnGet("features", "admin", features+"?feature=snapshot", 200),
		tnGet("features without a name", "admin", features, 400),
		tnGet("features of a virtual machine", "admin", guKey+"/features?feature=snapshot", 200),
		tnGet("features on an unknown connection", "admin", "/api/v1/guests/nope:lxc:pve1:100/features?feature=x", 404),
		tnGet("features of a wrong key", "admin", "/api/v1/guests/100/features", 400),
		tnGet("features as a visitor", "", features, 401),
		tnGet("features without the permission", "nobody", features+"?feature=snapshot", 403),
		tnGet("features with a grant on another connection", "elsewhere", features+"?feature=snapshot", 403),
		tnGet("features of a guest of nobody as the tenant", "acme", features+"?feature=snapshot", 404),
		tnGet("references of a disk", "admin", refs+"?disk=scsi0", 200),
		tnGet("references of another disk", "admin", refs+"?disk=scsi1", 200),
		tnGet("references of an empty disk", "admin", refs+"?disk=sata0", 200),
		tnGet("references of a disk it does not have", "admin", refs+"?disk=virtio0", 200),
		tnGet("references of a container", "admin", guCT+"/disk/snapshot-refs?disk=rootfs", 200),
		tnGet("references without a disk", "admin", refs, 400),
		tnGet("references of what is no disk", "admin", refs+"?disk=net0", 400),
		tnGet("references as a visitor", "", refs+"?disk=scsi0", 401),
		tnGet("references without the permission", "nobody", refs+"?disk=scsi0", 403),
		tnGet("references with a grant on another connection", "elsewhere", refs+"?disk=scsi0", 403),
		tnGet("references as the tenant", "acme", refs+"?disk=scsi0", 200),
		tnGet("references as another tenant", "other", refs+"?disk=scsi0", 500),
		tnGet("references while a snapshot cannot be read", "admin", refs+"?disk=scsi0", 500).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/snapshot/two/config", PVERefusal{500, "no"})),
		tnGet("tasks while Proxmox is down", "admin", tasks, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("features while Proxmox is down", "admin", features+"?feature=snapshot", 500),
		tnGet("references while Proxmox is down", "admin", refs+"?disk=scsi0", 500),
		tnLost("tasks without a database", "admin", tasks).tnBefore(guHealthy).tnBut("body.error", tnHidden),
		tnLost("references without a database", "admin", refs+"?disk=scsi0").tnBut("body.error", tnHidden),
	)
}
