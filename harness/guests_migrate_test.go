package harness

func init() {
	scenarios["guest-migrate"], licensed["guest-migrate"] = guestMigrate(), true
	scenarios["guest-migrate-checks"] = guestMigrateChecks()
}

const (
	guMove   = guVM + "/migrate"
	guMoveCT = guCT + "/migrate"
)

// guStorages has one storage of each kind the checks tell apart.
var guStorages = list{
	obj{"storage": "zfs1", "type": "zfspool"}, obj{"storage": "zfs2", "type": "zfspool"}, obj{"storage": "lvm", "type": "lvmthin"}, obj{"storage": "btr", "type": "btrfs"},
	obj{"storage": "dir", "type": "dir"}, obj{"storage": "chain", "type": "dir", "snapshot-as-volume-chain": 1},
	obj{"storage": "nfs", "type": "nfs"}, obj{"storage": "san", "type": "lvm", "shared": 1, "nodes": "pve2"}, obj{"storage": "far", "type": "dir", "shared": 1, "nodes": " pve1,pve2"},
}

// guMovable gives both guests no snapshots, and disks on several storages.
var guMovable = guAnswers(
	"GET /storage", guStorages,
	"GET /cluster/ha/resources", list{}, "GET /cluster/replication", list{},
	"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "current"}},
	"GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "current"}},
	"GET /nodes/pve1/qemu/100/status/current", obj{"status": "running"},
	"GET /nodes/pve2/lxc/200/status/current", obj{"status": "running"},
	"GET /nodes/pve1/qemu/100/config", obj{"scsi0": "zfs1:vm-100-disk-0,size=32G", "scsi1": "lvm:vm-100-disk-1", "scsi2": "nfs:100/vm-100-disk-2.qcow2", "tpmstate0": "lvm:vm-100-disk-3",
		"ide2": "dir:iso/a.iso,media=cdrom", "unused0": "zfs1:vm-100-disk-9", "scsi10": "zfs1:vm-100-disk-4,replicate=0", "scsi3": "gone:x", "name": "web"},
	"GET /nodes/pve2/lxc/200/config", obj{"rootfs": "zfs1:subvol-200-disk-0,size=8G", "mp0": "/srv/data,mp=/data"},
	"POST /nodes/pve1/qemu/100/migrate", guUPID+"qmigrate:100:root@pam!harness:",
	"POST /nodes/pve2/lxc/200/migrate", "UPID:pve2:0001A2B3:0C4D5E6F:6BCD1234:vzmigrate:200:root@pam!harness:",
)

// guHeld gives both guests snapshots that hold disks on several storages.
var guHeld = guAnswers(
	"GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "one"}, obj{"name": "current"}, obj{"name": "two"}},
	"GET /nodes/pve1/qemu/100/snapshot/one/config", obj{"scsi0": "zfs1:vm-100-disk-0,size=32G", "scsi1": "lvm:vm-100-disk-1", "scsi2": "nfs:100/a.qcow2", "scsi3": "dir:100/a.qcow2", "scsi4": "dir:100/b.raw",
		"scsi5": "chain:100/c.qcow2", "scsi6": "btr:100/d.raw", "scsi7": "btr:100/e.qcow2", "scsi8": "gone:x", "ide2": "dir:iso/a.iso,media=cdrom", "vmstate": "lvm:vm-100-state-one", "unused0": "lvm:z"},
	"GET /nodes/pve1/qemu/100/snapshot/two/config", obj{"scsi0": "zfs1:vm-100-disk-0,size=32G", "virtio0": "zfs2:vm-100-disk-8,replicate=0"},
	"GET /nodes/pve2/lxc/200/snapshot", list{obj{"name": "one"}},
	"GET /nodes/pve2/lxc/200/snapshot/one/config", obj{"rootfs": "zfs1:subvol-200-disk-0", "mp0": "lvm:vm-200-disk-1,mp=/x", "mp1": "/srv/data,mp=/data", "mp2": "btr:200/x"},
)

func guestMigrate() []Step {
	move := func(name, as string, body any, status int) Step { return guPost(name, as, guMove, body, status) }
	ha, noHA := guAnswers("GET /cluster/ha/resources", list{obj{"sid": "vm:100"}, obj{"sid": "ct:200"}}), guAnswers("GET /cluster/ha/resources", list{})
	to := obj{"target": "pve2"}
	return append(guStage("nobody", "elsewhere", "acme", "other"),
		move("migrate", "admin", to, 200).tnBefore(guAll(guReady("mover: vms:migrate", "reader: vms:read"), guMovable)),
		move("migrate offline", "admin", obj{"target": "pve2", "online": false}, 200),
		move("migrate to a storage", "admin", obj{"target": "pve2", "online": true, "targetstorage": "zfs2", "withLocalDisks": true}, 200),
		move("migrate to no storage", "admin", obj{"target": "pve2", "targetstorage": ""}, 200),
		guPost("migrate a container", "admin", guMoveCT, obj{"target": "pve1"}, 200),
		guPost("migrate a container offline", "admin", guMoveCT, obj{"target": "pve1", "online": false, "targetstorage": "zfs2"}, 200),
		guPost("migrate another type", "admin", guConn+"/guests/other/pve1/100/migrate", to, 400),
		move("migrate nowhere", "admin", obj{"target": ""}, 400),
		move("migrate without a target", "admin", obj{"online": "yes", "targetstorage": 5, "withLocalDisks": nil}, 400),
		move("migrate with a list", "admin", list{}, 400),
		tnRaw("migrate with null", "admin", "POST", guMove, "null", 400),
		tnRaw("migrate with broken JSON", "admin", "POST", guMove, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		move("migrate as a visitor", "", to, 401),
		move("migrate without the permission", "nobody", to, 403),
		move("migrate with a grant on another connection", "elsewhere", to, 403),
		move("migrate as the tenant", "acme", to, 403),
		move("migrate as another tenant", "other", to, 403),
		move("migrate with a token", "", to, 200).tnWith("mover"),
		move("migrate with a token that reads", "", to, 403).tnWith("reader"),
		move("migrate a guest under high availability to a storage", "admin", obj{"target": "pve2", "targetstorage": "zfs2"}, 409).tnBefore(ha),
		move("migrate a guest under high availability to a shared storage", "admin", obj{"target": "pve2", "targetstorage": "far"}, 409),
		guPost("migrate a container under high availability to a shared storage", "admin", guMoveCT, obj{"target": "pve1", "targetstorage": "far"}, 409),
		move("migrate a stopped guest under high availability", "admin", obj{"target": "pve2", "targetstorage": "far"}, 409).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"})),
		move("migrate while snapshots hold it back", "admin", to, 409).tnBefore(guAll(noHA, guHeld)),
		guPost("migrate a container while snapshots hold it back", "admin", guMoveCT, obj{"target": "pve1"}, 409),
		move("migrate while the checks fail", "admin", obj{"target": "pve2", "targetstorage": "zfs2"}, 200).tnBefore(guAnswers("GET /storage", PVERefusal{500, "no"})).tnBut("proxmox", guTogether),
		move("migrate what Proxmox refuses", "admin", to, 500).tnBefore(guAll(guMovable, guAnswers("POST /nodes/pve1/qemu/100/migrate", PVERefusal{500, "can't migrate"}))),
		move("migrate while Proxmox is down", "admin", to, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		Step{Name: "migrate without a database", As: "admin", Method: "POST", Path: guMove, JSON: to, NoDatabase: true, Before: guHealthy}.tnBut("body.error", tnHidden),
	)
}

func guestMigrateChecks() []Step {
	const pending, snaps, storage = guMove + "/pending-check", guMove + "/snapshot-check", guMove + "/storage-check"
	replicated := guAnswers("GET /cluster/replication", list{obj{"guest": 100, "target": "pve2"}, obj{"guest": "300", "target": "pve3"}})
	return append(guStage("nobody", "elsewhere", "acme", "other"),
		tnGet("pending changes", "admin", pending, 200).tnBefore(guAll(guReady(), guMovable, guAnswers(
			"GET /nodes/pve1/qemu/100/pending", list{obj{"key": "memory", "value": "2048", "pending": 4096}, obj{"key": "name", "value": "web"}, obj{"key": "net1", "value": "x", "delete": 1}, obj{"key": "scsi1", "pending": "y"}, obj{"key": "z", "delete": "2"}, obj{"value": 1, "pending": 2}},
			"GET /nodes/pve2/lxc/200/pending", nil))),
		tnGet("pending changes of a container", "admin", guMoveCT+"/pending-check", 200),
		tnGet("pending changes of another type", "admin", guConn+"/guests/other/pve1/100/migrate/pending-check", 400),
		tnGet("pending changes with a wrong number", "admin", guConn+"/guests/qemu/pve1/x/migrate/pending-check", 400),
		tnGet("pending changes with a wrong node", "admin", guConn+"/guests/qemu/-pve/100/migrate/pending-check", 400),
		tnGet("pending changes on an unknown connection", "admin", "/api/v1/connections/nope/guests/qemu/pve1/100/migrate/pending-check", 500),
		tnGet("pending changes as a visitor", "", pending, 401),
		tnGet("pending changes without the permission", "nobody", pending, 403),
		tnGet("pending changes with a grant on another connection", "elsewhere", pending, 403),
		tnGet("pending changes as the tenant", "acme", pending, 403),
		tnGet("pending changes as another tenant", "other", pending, 403),
		tnGet("snapshots without any", "admin", snaps+"?target=pve2", 200),
		tnGet("snapshots without a target", "admin", snaps, 400),
		tnGet("snapshots as a visitor", "", snaps+"?target=pve2", 401),
		tnGet("snapshots without the permission", "nobody", snaps+"?target=pve2", 403),
		tnGet("snapshots as the tenant", "acme", snaps+"?target=pve2", 403),
		tnGet("snapshots that hold a guest back", "admin", snaps+"?target=pve2", 200).tnBefore(guHeld),
		tnGet("snapshots and another storage", "admin", snaps+"?target=pve2&targetstorage=btr", 200),
		tnGet("snapshots that hold a container back", "admin", guMoveCT+"/snapshot-check?target=pve1&targetstorage=zfs2", 200),
		tnGet("snapshots and a replicated guest", "admin", snaps+"?target=pve2", 200).tnBefore(replicated),
		tnGet("snapshots and a guest replicated elsewhere", "admin", snaps+"?target=pve3", 200),
		tnGet("storage without one", "admin", storage+"?target=pve2", 200),
		tnGet("storage without a target", "admin", storage+"?targetstorage=zfs2", 400),
		tnGet("storage as a visitor", "", storage+"?target=pve2", 401),
		tnGet("storage with a grant on another connection", "elsewhere", storage+"?target=pve2", 403),
		tnGet("storage as the tenant", "acme", storage+"?target=pve2&targetstorage=zfs2", 403),
		tnGet("storage of a replicated guest", "admin", storage+"?target=pve2&targetstorage=lvm", 200),
		tnGet("storage of a guest replicated elsewhere", "admin", storage+"?target=pve3&targetstorage=lvm", 200),
		tnGet("storage of a replicated guest under high availability", "admin", storage+"?target=pve3&targetstorage=lvm", 200).tnBefore(guAnswers("GET /cluster/ha/resources", list{obj{"sid": "vm:100"}})),
		tnGet("storage that is not shared under high availability", "admin", storage+"?target=pve2&targetstorage=lvm", 200).tnBefore(guAnswers("GET /cluster/replication", nil)),
		tnGet("storage the node does not have", "admin", storage+"?target=pve2&targetstorage=san", 200),
		tnGet("storage and a running guest with a TPM", "admin", storage+"?target=pve2&targetstorage=nfs", 200),
		tnGet("storage of a container under high availability", "admin", guMoveCT+"/storage-check?target=pve1&targetstorage=far", 200),
		tnGet("storage of a stopped guest", "admin", storage+"?target=pve2&targetstorage=far", 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"})),
		tnGet("storage that cannot be read", "admin", storage+"?target=pve2&targetstorage=far", 500).tnBefore(guAnswers("GET /cluster/ha/resources", PVERefusal{500, "no"})).tnBut("proxmox", guTogether),
		tnGet("pending changes while Proxmox is down", "admin", pending, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("snapshots while Proxmox is down", "admin", snaps+"?target=pve2", 500),
		tnLost("pending changes without a database", "admin", pending).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}
