package harness

import (
	"testing"
	"time"
)

func init() {
	scenarios["guest-prepare"], licensed["guest-prepare"] = guestPrepare(), true
	scenarios["guest-prepare-who"] = guestPrepareWho()
	scenarios["guest-remote-check"] = guestRemoteCheck()
	scenarios["guest-remote-check-more"] = guestRemoteCheckMore()
	scenarios["guest-remote-check-who"], licensed["guest-remote-check-who"] = guestRemoteCheckWho(), true
}

const (
	guPrepare   = guVM + "/remote-migrate/prepare"
	guPrepareCT = guCT + "/remote-migrate/prepare"
	guCheck     = guVM + "/remote-migrate/check"
	guCheckCT   = guCT + "/remote-migrate/check"
)

// guHolding gives the guest everything that keeps it from leaving its cluster.
var guHolding = guAnswers(
	"GET /cluster/ha/resources/vm:100", obj{"sid": "vm:100", "state": "started", "group": "g", "comment": "keep", "max_restart": "2", "max_relocate": 1, "failback": 1, "auto-rebalance": 0},
	"GET /cluster/ha/resources", list{obj{"sid": "vm:100", "state": "started", "group": "g"}, obj{"sid": "ct:200"}},
	"GET /cluster/ha/rules", list{obj{"rule": "apart", "resources": "vm:100, vm:101"}, obj{"rule": "together", "resources": list{"vm:100"}}, obj{"rule": "other", "resources": "vm:101"}},
	"GET /cluster/replication", list{obj{"id": "100-0", "guest": 100, "target": "pve2", "schedule": "*/15", "rate": "10", "comment": "c", "disable": 0}, obj{"id": "100-1", "guest": "100", "target": "pve3"}, obj{"id": "101-0", "guest": 101}},
	"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "one"}, obj{"name": "current"}, obj{"name": "two"}},
)

// guFree is a guest nothing keeps back. Proxmox answers 500 for one that is not
// under high availability.
var guFree = guAnswers(
	"GET /cluster/ha/resources/vm:100", PVERefusal{500, "no such resource 'vm:100'\n"}, "GET /cluster/ha/resources", list{}, "GET /cluster/replication", list{},
	"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}}, "GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "current"}},
)

func guVersions(node, qemu, lxc string) func(testing.TB, *Side) {
	return guAnswers("GET /nodes/"+node+"/apt/versions", list{obj{"Package": "qemu-server", "Version": "99", "OldVersion": qemu}, obj{"Package": "pve-container", "Version": lxc}})
}

func guestPrepare() []Step {
	do := func(name string, body any, status int) Step { return guPost(name, "admin", guPrepare, body, status) }
	snapshotTask := guUPID + "qmdelsnapshot:100:root@pam!harness:"
	return append(guStage(),
		tnGet("what holds a guest", "admin", guPrepare, 200).tnBefore(guAll(guReady("mover: vms:migrate", "reader: vms:read", "all: vms:migrate vms:snapshot nodes:manage"), tnSQL(tnSecondConnection), guHolding)),
		tnGet("what holds a container", "admin", guPrepareCT, 200),
		tnGet("a wrong number", "admin", guConn+"/guests/qemu/pve1/x/remote-migrate/prepare", 400),
		do("clear nothing", obj{}, 200),
		do("clear everything", obj{"removeHa": true, "removeReplication": true, "removeSnapshots": list{"one", "two", "one"}}, 200).tnBefore(guAll(guAnswers(
			"DELETE /cluster/ha/resources/vm:100", nil, "DELETE /cluster/replication/100-0", nil, "DELETE /cluster/replication/100-1", PVERefusal{500, "no such job '100-1'\n"},
			"DELETE /nodes/pve1/qemu/100/snapshot/one", snapshotTask, "DELETE /nodes/pve1/qemu/100/snapshot/two", nil,
			"GET /nodes/pve1/tasks/"+snapshotTask+"/status", obj{"status": "stopped", "exitstatus": "OK"}),
			func(t testing.TB, s *Side) {
				time.AfterFunc(2*time.Second, func() { s.PVE.Answer("GET /cluster/replication", list{}) })
			})),
		do("clear a snapshot that is not there", obj{"removeSnapshots": list{"one", "three", "current"}}, 400),
		do("clear a snapshot that stays", obj{"removeHa": true, "removeSnapshots": list{"two", "one"}}, 500).tnBefore(guAnswers("GET /nodes/pve1/tasks/"+snapshotTask+"/status", obj{"status": "stopped", "exitstatus": "locked"})),
		do("clear high availability that is refused", obj{"removeHa": true}, 500).tnBefore(guAnswers("DELETE /cluster/ha/resources/vm:100", PVERefusal{500, "no\n"})),
		do("clear a replication that is refused", obj{"removeReplication": true}, 500).tnBefore(guAll(guHolding, guAnswers("DELETE /cluster/replication/100-0", PVERefusal{500, "no\n"}))),
		do("clear what is not there", obj{"removeHa": true, "removeReplication": true}, 200).tnBefore(guFree),
		do("clear while replication cannot be read", obj{"removeHa": true}, 500).tnBefore(guAnswers("GET /cluster/replication", PVERefusal{500, "no\n"})),
		tnGet("what holds a guest that cannot be read", "admin", guPrepare, 200),
		do("clear while high availability cannot be read", obj{"removeHa": true}, 500).tnBefore(guAll(guFree, guAnswers("GET /cluster/ha/resources/vm:100", PVERefusal{500, "no\n"}))),
		do("clear for a target", obj{"target": obj{"connectionId": "c-two", "node": "pve2"}}, 200).tnBefore(guFree),
		do("clear for a target that is too old", obj{"target": obj{"connectionId": "c-two", "node": "pve2"}}, 409).tnBefore(guAll(guVersions("pve1", "9.2.24", "6"), guVersions("pve2", "9.2.20~bpo", "6"))),
		do("clear for a wrong target node", obj{"target": obj{"connectionId": "c-two", "node": "a/b"}}, 400),
		do("clear for an unknown target", obj{"target": obj{"connectionId": "nope", "node": "pve2"}}, 500),
		do("clear with a wrong flag", obj{"removeHa": 1}, 400),
		do("clear with wrong snapshots", obj{"removeSnapshots": list{""}}, 400),
		do("clear with a wrong target", obj{"target": obj{"node": "pve2"}}, 400),
		tnRaw("clear without JSON", "admin", "POST", guPrepare, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("clear with null", "admin", "POST", guPrepare, "null", 400),
		guPost("clear a container", "admin", guPrepareCT, obj{}, 400),
		tnGet("what holds a guest with a token", "", guPrepare, 200).tnWith("mover"),
		tnGet("what holds a guest with a token for reading", "", guPrepare, 403).tnWith("reader"),
		do("clear with a token", obj{}, 200).tnWith("mover"),
		do("clear a snapshot with a token that may not", obj{"removeSnapshots": list{"one"}}, 403).tnWith("mover"),
		do("clear with a token for reading", obj{}, 403).tnWith("reader"),
	)
}

func guestPrepareWho() []Step {
	do := func(name, as string, body any, status int) Step { return guPost(name, as, guPrepare, body, status) }
	grant := func(kind, target string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g2'`)
	}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("read as a visitor", "", guPrepare, 401).tnBefore(guAll(guReady(), guHolding)),
		tnGet("read without the permission", "nobody", guPrepare, 403),
		tnGet("read with a grant on another connection", "elsewhere", guPrepare, 403),
		tnGet("read as the tenant", "acme", guPrepare, 403),
		tnGet("read as the tenant with a grant elsewhere", "acme-else", guPrepare, 403),
		tnGet("read as another tenant", "other", guPrepare, 403),
		tnGet("read with a grant on the guest", "elsewhere", guPrepare, 200).tnBefore(grant("vm", "{{conn}}:pve1:qemu:100")),
		do("clear as a visitor", "", obj{}, 401),
		do("clear without the permission", "nobody", obj{}, 403),
		do("clear as the tenant", "acme", obj{"removeHa": true}, 403),
		do("clear a snapshot with a grant on the guest", "elsewhere", obj{"removeSnapshots": list{"none"}}, 400),
		do("clear high availability with a grant on the guest", "elsewhere", obj{"removeHa": true}, 403),
		do("clear for a target with a grant on the guest", "elsewhere", obj{"target": obj{"connectionId": "c-two", "node": "pve2"}}, 403),
		do("clear a snapshot without that permission", "elsewhere", obj{"removeSnapshots": list{"one"}}, 403).tnBefore(tnSQL(
			`DELETE FROM rbac_role_permissions p USING rbac_permissions x WHERE p.role_id = 'r_all' AND x.id = p.permission_id AND x.name = 'vm.snapshot'`)),
		do("clear with a grant on another guest", "elsewhere", obj{}, 403).tnBefore(grant("vm", "{{conn}}:pve1:qemu:101")),
		tnGet("read while Proxmox is down", "admin", guPrepare, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		do("clear while Proxmox is down", "admin", obj{"removeHa": true}, 500),
		tnLost("read without a database", "admin", guPrepare).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

// guSuits is a target on which the guest fits.
var guSuits = guAnswers(
	"GET /nodes/pve2/storage", list{obj{"storage": "ceph", "type": "rbd", "content": "images,rootdir", "avail": 1 << 40}, obj{"storage": "files", "type": "dir", "content": "iso,backup", "avail": 1 << 40},
		obj{"storage": "zfs", "type": "zfspool", "content": "images,rootdir", "avail": 123456789}},
	"GET /nodes/pve2/network", list{obj{"iface": "vmbr0", "type": "bridge", "mtu": "1500"}, obj{"iface": "eno1", "type": "eth"}},
	"GET /nodes/pve2/status", obj{"cpuinfo": obj{"model": " Xeon B ", "cpus": 16}, "memory": obj{"free": 68719476736}},
	"GET /nodes/pve1/status", obj{"cpuinfo": obj{"model": "Xeon A", "cpus": 16}},
	"GET /nodes/pve2/capabilities/qemu/cpu", list{obj{"name": "x86-64-v2-AES"}, obj{"name": "kvm64"}},
	"GET /storage", list{obj{"storage": "local-lvm", "type": "lvmthin"}, obj{"storage": "tank", "type": "zfspool"}},
	"GET /nodes/pve1/qemu/100/config", obj{"cores": 4, "sockets": 2, "memory": "4096", "cpu": "x86-64-v2-aes,flags=+aes", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "net0": "virtio=X,bridge=vmbr0"},
	"GET /nodes/pve1/qemu/100/status/current", obj{"status": "running"},
)

func guTo(more ...any) obj {
	o := obj{"targetConnectionId": "c-two", "targetNode": "pve2", "targetStorage": "ceph", "targetBridge": "vmbr0", "targetVmid": 500}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

func guestRemoteCheck() []Step {
	do := func(name string, body any) Step { return guPost(name, "admin", guCheck, body, 200) }
	config := func(more ...any) func(testing.TB, *Side) {
		o := obj{"scsi0": "local-lvm:vm-100-disk-0,size=32G"}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return guAnswers("GET /nodes/pve1/qemu/100/config", o)
	}
	resources := func(more ...any) func(testing.TB, *Side) {
		return guAnswers("GET /cluster/resources", append(list{guGuest("qemu", 100, "pve1", "apps", ""), guGuest("lxc", 200, "pve2", "", "")}, more...))
	}
	return append(guStage(),
		do("a guest that fits", guTo()).tnBefore(guAll(guReady(), tnSQL(tnSecondConnection), guFree, guSuits)),
		do("a guest that is held back", guTo("targetVmid", 100)).tnBefore(guHolding),
		do("a guest whose holds cannot be read", guTo("targetVmid", 5)).tnBefore(guAnswers("GET /cluster/ha/resources", PVERefusal{500, "no\n"}, "GET /cluster/replication", PVERefusal{500, "no\n"}, "GET /nodes/pve1/qemu/100/snapshot", PVERefusal{500, "no\n"})),
		do("a guest with the processor of the host", guTo()).tnBefore(guAll(guFree, config("cpu", "host", "ide2", "local-lvm:vm-100-cloudinit,media=cdrom", "net0", "virtio=X,bridge=vmbr0,mtu=9000", "net1", "virtio=Y"))),
		do("a guest with the same processor", guTo()).tnBefore(guAll(config("cpu", "MAX"), guAnswers("GET /nodes/pve1/status", obj{"cpuinfo": obj{"model": "Xeon B"}}))),
		do("a guest with an unknown processor", guTo()).tnBefore(guAnswers("GET /nodes/pve1/status", PVERefusal{500, "no\n"})),
		do("a guest with a custom processor", guTo()).tnBefore(config("cpu", "custom-Fast")),
		do("a guest with a processor that is missing", guTo()).tnBefore(config("cpu", "EPYC,flags=x")),
		do("processors that cannot be read", guTo()).tnBefore(guAnswers("GET /nodes/pve2/capabilities/qemu/cpu", PVERefusal{500, "no\n"})),
		do("an unknown node", guTo("targetNode", "pve9")).tnBefore(config()),
		do("an unknown storage", guTo("targetStorage", "nope")),
		do("a storage without images", guTo("targetStorage", "files")),
		do("a copy in another format", guTo("targetStorage", "zfs")).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"})),
		do("a live copy in another format", guTo("targetStorage", "zfs")).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "running"})),
		do("an unknown bridge", guTo("targetBridge", "vmbr9")),
		do("a card instead of a bridge", guTo("targetBridge", "eno1")),
		do("a target that is too small", guTo("targetVmid", "102")).tnBefore(guAll(config("cores", 12, "sockets", 2, "memory", "99999999"), resources(guGuest("qemu", 102, "pve2", "", "")))),
		do("a target that tells little", guTo()).tnBefore(guAnswers("GET /nodes/pve2/storage", PVERefusal{500, "no\n"}, "GET /nodes/pve2/network", PVERefusal{500, "no\n"}, "GET /nodes/pve2/status", PVERefusal{500, "no\n"})),
		do("a node that is off", guTo()).tnBefore(guAll(guSuits, guAnswers("GET /nodes", list{pveNode("pve1"), obj{"node": "pve2", "status": "offline"}}))),
		do("a target that does not answer", guTo()).tnBefore(guAnswers("GET /nodes", PVERefusal{500, "no\n"})),
		do("a guest without a configuration", guTo()).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", PVERefusal{500, "no\n"})),
		do("a target that is too old", guTo()).tnBefore(guAll(guSuits, guAnswers("GET /nodes", list{pveNode("pve1"), pveNode("pve2")}), guVersions("pve1", "9.2.24", "6.1.25"), guVersions("pve2", "9.2", "6.1.24"))),
	)
}

func guestRemoteCheckMore() []Step {
	do := func(name string, body any) Step { return guPost(name, "admin", guCheck, body, 200) }
	ct := func(name string, body any) Step { return guPost(name, "admin", guCheckCT, body, 200) }
	noSSH, bothSSH := tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`), tnSQL(`UPDATE "Connection" SET "sshEnabled" = true, "sshPassEnc" = 'x'`)
	return append(guStage(),
		ct("a container that fits", guTo()).tnBefore(guAll(guReady(), tnSQL(tnSecondConnection), guFree, guSuits, guAnswers(
			"GET /nodes/pve2/lxc/200/config", obj{"rootfs": "local-lvm:vm-200-disk-0,size=8G", "net0": "name=eth0,bridge=vmbr0", "memory": 512},
			"GET /nodes/pve2/lxc/200/status/current", obj{"status": "stopped"}))),
		ct("a container that runs", guTo("targetStorage", "zfs")).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/status/current", obj{"status": "running"},
			"GET /nodes/pve2/lxc/200/config", obj{"rootfs": "local-lvm:vm-200-disk-0,size=8G", "mp0": "tank:x,mp=/x,size=512M", "mp1": "/srv,mp=/srv,size=1T", "dev0": "/dev/sda", "lock": "backup"})),
		ct("a container of a vDC", guTo("targetStorage", "files")).tnBefore(guAll(guAnswers("GET /cluster/resources", list{guGuest("lxc", 200, "pve2", "apps", "")}, "GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "a"}},
			"GET /nodes/pve2/lxc/200/config", obj{"rootfs": "local-lvm:vm-200-disk-0"}))),
		do("without SSH", guTo()).tnBefore(noSSH),
		do("without SSH, with deletion", guTo("deleteSource", true)).tnBefore(guAnswers("GET /access/permissions", obj{"/": obj{"VM.Audit": 1}})),
		do("without SSH, with deletion and the right to it", guTo("deleteSource", true)).tnBefore(guAnswers("GET /access/permissions", obj{"/": obj{"Sys.Modify": 1}})),
		ct("a container without SSH", guTo()),
		do("without a copy", guTo("handover", true)).tnBefore(guAnswers("GET /cluster/options", obj{"next-id": obj{"lower": "50", "upper": 200}}, "GET /cluster/resources", list{guGuest("qemu", 100, "pve1", "apps", "")},
			"GET /nodes/pve1/qemu/100/config", obj{"cpu": "host", "ide2": "local:iso/a.iso,media=cdrom", "hostpci0": "0000:01:00", "usb0": "host=1", "usb1": "spice", "serial0": "/dev/ttyS0", "serial1": "socket", "scsi0": "/dev/sdb", "scsi1": "local-lvm:x", "ide0": "none,media=cdrom", "sata0": "cdrom", "parallel0": "/dev/x"})),
		do("a stopped guest without a copy", obj{"targetConnectionId": "c-two", "targetNode": "pve2", "targetBridge": "vmbr0", "handover": true}).tnBefore(guAll(bothSSH, guAnswers(
			"GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"}, "GET /cluster/options", obj{"next-id": "lower=101"}, "GET /cluster/resources", list{},
			"GET /nodes/pve1/qemu/100/config", obj{"cpu": "kvm64", "scsi0": "local-lvm:x"}))),
		do("a stopped guest without a copy and options", guTo("handover", true)).tnBefore(guAnswers("GET /cluster/options", PVERefusal{500, "no\n"})),
		ct("a container without a copy", guTo("handover", true)).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/config", obj{"rootfs": "local-lvm:x", "mp0": "volume=local-lvm:y,mp=/y", "mp1": "/srv,mp=/srv"}, "GET /cluster/options", obj{})),
	)
}

func guestRemoteCheckWho() []Step {
	do := func(name, as string, body any, status int) Step { return guPost(name, as, guCheck, body, status) }
	grants := func(more string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE rbac_user_roles SET scope_type = 'vm', scope_target = '{{conn}}:pve1:qemu:100' WHERE id = 'g2'`, more)
	}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		guPost("another type", "admin", guConn+"/guests/other/pve1/100/remote-migrate/check", guTo(), 400).tnBefore(guAll(guReady("mover: vms:migrate", "reader: vms:read"), tnSQL(tnSecondConnection), guFree, guSuits)),
		guPost("a wrong number", "admin", guConn+"/guests/qemu/pve1/x/remote-migrate/check", guTo(), 400),
		tnRaw("no JSON", "admin", "POST", guCheck, "{", 400),
		tnRaw("a list", "admin", "POST", guCheck, "[]", 400),
		do("without a storage", "admin", guTo("targetStorage", ""), 400),
		do("with a wrong bridge", "admin", guTo("targetBridge", 5), 400),
		do("with a wrong target node", "admin", guTo("targetNode", "a/b"), 400),
		do("with an unknown target", "admin", guTo("targetConnectionId", "nope"), 500),
		do("as a visitor", "", guTo(), 401),
		do("without the permission", "nobody", guTo(), 403),
		do("with a grant on another connection", "elsewhere", guTo(), 403),
		do("as the tenant", "acme", guTo("targetConnectionId", "{{conn}}"), 403),
		do("as the tenant with a grant elsewhere", "acme-else", guTo(), 403),
		do("as another tenant", "other", guTo(), 403),
		do("with a grant on the guest only", "elsewhere", guTo(), 403).tnBefore(grants(`SELECT 1`)),
		do("with a grant on both, without deletion", "elsewhere", guTo("deleteSource", true), 200).tnBefore(grants(
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g9', 'elsewhere', 'r_all', 'connection', 'c-two', 'default', now()); DELETE FROM rbac_role_permissions p USING rbac_permissions x WHERE p.role_id = 'r_all' AND x.id = p.permission_id AND x.name = 'vm.delete'`)),
		do("with a token", "", guTo(), 200).tnWith("mover"),
		do("with a token and deletion", "", guTo("deleteSource", true), 200).tnWith("mover"),
		do("with a token for reading", "", guTo(), 403).tnWith("reader"),
		do("while Proxmox is down", "admin", guTo(), 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: guCheck, JSON: guTo(), NoDatabase: true}.tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}
