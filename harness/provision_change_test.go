package harness

import (
	"strings"
	"testing"
)

const (
	pvSetup   = guVM + "/config"
	pvSetupDB = guConn + "/guests/qemu/pve1/105/config"
	pvSetupCT = guConn + "/guests/lxc/pve1/200/config"
)

func pvConfig() []Step {
	put := func(name string, status int, more ...any) Step {
		return pvPut(name, "admin", pvSetup, guTest(more), status)
	}
	moved := guAnswers("GET /nodes/pve2/qemu/100/config", PVERefusal{500, guGone})
	return append(tnStage("nobody", "elsewhere", "acme", "other"),
		tnGet("a configuration", "admin", pvSetup, 200).tnBefore(pvReady(pvTokens)),
		tnGet("a configuration of a container", "admin", pvSetupCT, 200),
		tnGet("a configuration of another type", "admin", guConn+"/guests/other/pve1/100/config", 400),
		tnGet("a configuration on an odd node", "admin", guConn+"/guests/qemu/pve1%20x/100/config", 400),
		tnGet("a configuration of an odd number", "admin", guConn+"/guests/qemu/pve1/10x/config", 400),
		tnGet("a configuration of a guest that moved", "admin", guConn+"/guests/qemu/pve2/100/config", 200).tnBefore(moved),
		tnGet("a configuration of a guest that is gone", "admin", guConn+"/guests/qemu/pve2/999/config", 404).tnBefore(guAnswers("GET /nodes/pve2/qemu/999/config", PVERefusal{500, "Configuration file 'nodes/pve2/qemu-server/999.conf' does not exist\n"})),
		tnGet("a configuration as a visitor", "", pvSetup, 401),
		tnGet("a configuration without the permission", "nobody", pvSetup, 403),
		tnGet("a configuration with a grant on another connection", "elsewhere", pvSetup, 403),
		tnGet("a configuration as the tenant", "acme", pvSetup, 200),
		tnGet("a configuration of a guest of someone else", "acme", guConn+"/guests/qemu/pve1/104/config", 404),
		tnGet("a configuration as another tenant", "other", pvSetup, 500),
		tnGet("a configuration with a token", "", pvSetup, 200).tnWith("reader"),
		tnGet("a configuration with notes that are sealed", "admin", pvSetup, 200).tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", obj{"description": "plain\n\n" + guBlock, "digest": "d100", "name": "web"})),
		tnGet("a configuration with sealed notes and a token", "", pvSetup, 200).tnWith("reader"),
		put("notes beside sealed ones", 200, "description", "new notes"),
		put("no notes beside sealed ones", 200, "delete", "description;name"),
		put("a new seal without a key", 409, "description", guBlock[:19]+"fedcba9876543210"+guBlock[35:]),
		put("a broken seal", 400, "description", strings.Replace(guBlock, ":600000:", ":000001:", 1)),
		put("notes that are a list", 400, "description", list{"x"}),
		put("a name", 200, "name", "web2", "cores", 4, "agent", nil, "smbios1", "uuid=x", "digest", "ignored").tnBefore(pvLab),
		put("nothing at all", 400),
		put("nothing that counts", 400, "smbios1", "uuid=x"),
		put("a key for SSH", 200, "sshkeys", "ssh-ed25519 AAAA me@host\n", "ciuser", "ops").tnBut("proxmox", pvOwnRead),
		put("deletions", 200, "delete", " unused0; net0,,"),
		put("deletions as a list", 400, "delete", list{"net0"}),
		put("another image", 200, "ide2", "isos:iso/fedora.iso,media=cdrom", "digest", "d100"),
		put("another image from an old page", 409, "ide2", "none,media=cdrom", "digest", "old"),
		put("another image with an odd digest", 400, "ide2", "none,media=cdrom", "digest", 5),
		put("a tag", 200, "tags", "prod;web;new", "baseTags", "prod;web"),
		put("a tag from an old page", 200, "tags", "prod", "baseTags", "prod;old"),
		put("no tags", 200, "tags", "", "baseTags", "prod;web"),
		put("the same tags", 200, "tags", "web;prod", "baseTags", "web;prod"),
		put("tags that stay", 200, "tags", "prod;web", "baseTags", "prod"),
		put("tags with an odd base", 400, "tags", "a", "baseTags", 5),
		put("a card with an address", 200, "net1", "virtio="+pvMAC+"02,bridge=acmenet,firewall=1", "ipconfig1", "ip=10.0.0.7/28,gw=10.0.0.1").tnBut("proxmox", pvOwnRead),
		put("a card with a taken address", 409, "ipconfig1", "ip=10.0.0.2/28"),
		put("a card that leaves its network", 200, "net1", "virtio="+pvMAC+"02,bridge=vmbr0"),
		put("a card on a full network", 409, "net0", "virtio="+pvMAC+"01,bridge=acmetiny"),
		put("a card that Proxmox refuses", 500, "net0", "virtio="+pvMAC+"41,bridge=acmenet").tnBefore(guAnswers("POST /nodes/pve1/qemu/100/config", PVERefusal{500, "invalid format"})).tnBut("proxmox", pvOwnRead),
		put("tags that changed meanwhile", 409, "tags", "more", "baseTags", "").tnBefore(guAnswers("POST /nodes/pve1/qemu/100/config", PVERefusal{500, "detected modified configuration - checksum mismatch"})),
		pvPut("memory with more to it", "admin", pvSetupDB, obj{"memory": 4096}, 200),
		pvPut("a container", "admin", pvSetupCT, obj{"memory": 1024, "swap": 0, "unprivileged": 0, "rootfs": "local-lvm:9", "net0": "name=eth0,bridge=vmbr0"}, 200),
		tnRaw("broken JSON", "admin", "PUT", pvSetup, "{", 400),
		tnRaw("a list", "admin", "PUT", pvSetup, "[]", 400),
		pvPut("a guest of another type", "admin", guConn+"/guests/other/pve1/100/config", obj{"name": "x"}, 400),
		pvPut("a guest that is gone", "admin", guConn+"/guests/qemu/pve2/100/config", obj{"name": "x"}, 500),
		tnGet("a configuration while Proxmox is down", "admin", pvSetup, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		put("a change while Proxmox is down", 500, "name", "x"),
		put("a change without a database", 0, "name", "x").tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}

func pvConfigRights() []Step {
	put := func(name, as string, status int, more ...any) Step {
		return pvPut(name, as, pvSetup, guTest(more), status)
	}
	may := func(rights string) func(testing.TB, *Side) { return pvRole("vm.view " + rights) }
	return append(tnStage("nobody", "elsewhere", "acme"),
		put("a name as a visitor", "", 401, "name", "x").tnBefore(pvReady(pvTokens)),
		put("a name without the permission", "nobody", 403, "name", "x"),
		put("a name with a grant on another connection", "elsewhere", 403, "name", "x"),
		put("a name with a token", "", 200, "name", "x").tnWith("writer"),
		put("a name with a token that reads", "", 403, "name", "x").tnWith("reader"),
		put("sealed notes with a token", "", 403, "description", guBlock).tnWith("writer"),
		put("a name with a view", "nobody", 403, "name", "x").tnBefore(may("")),
		put("nothing with a view", "nobody", 403),
		put("a link", "nobody", 200, "net0", "virtio="+pvMAC+"01,bridge=vmbr0,firewall=1,link_down=1").tnBefore(may("vm.config.nic.link")).tnBut("proxmox", pvOwnRead),
		put("a bridge with the right to links", "nobody", 403, "net0", "virtio="+pvMAC+"01,bridge=vmbr1,firewall=1"),
		put("a bridge", "nobody", 200, "net0", "virtio="+pvMAC+"01,bridge=vmbr1,firewall=1").tnBefore(may("vm.config.nic")),
		put("a card that goes", "nobody", 200, "delete", "net0"),
		put("a card with a property twice", "nobody", 400, "net0", "virtio,bridge=vmbr1,bridge=vmbr0"),
		put("an image", "nobody", 200, "ide2", "none,media=cdrom").tnBefore(may("vm.config.media")),
		put("an image with more to it", "nobody", 403, "ide2", "isos:iso/a.iso,media=cdrom,ssd=1"),
		put("a drive that goes", "nobody", 403, "delete", "ide2"),
		put("a disk in place of an image", "nobody", 403, "ide2", "local-lvm:5"),
		put("processors", "nobody", 200, "cores", 1, "balloon", 0, "vga", "std", "ide2", "none,media=cdrom").tnBefore(may("vm.config.hardware")),
		put("a boot order with the right to hardware", "nobody", 403, "boot", "order=scsi0"),
		put("a boot order", "nobody", 200, "boot", "order=scsi0", "bios", "ovmf").tnBefore(may("vm.config.boot")),
		put("a disk of someone else", "nobody", 403, "scsi2", "local-lvm:vm-104-disk-0").tnBefore(guAll(may("vm.config.hardware"), tnSQL(`UPDATE rbac_user_roles SET scope_type = 'vm', scope_target = '{{conn}}:pve1:qemu:100' WHERE id = 'g1'`))),
		put("a disk of its own", "nobody", 200, "scsi2", "local-lvm:vm-100-disk-7"),
		put("a disk it does not hold", "nobody", 403, "scsi2", "local-lvm:vm-100-disk-8"),
		put("a copy of a disk of someone else", "nobody", 403, "scsi2", "local-lvm:0,import-from=local-lvm:vm-104-disk-0"),
		put("a copy of its own disk", "nobody", 200, "scsi2", "local-lvm:0,import-from=local-lvm:vm-100-disk-0"),
		put("user data without the right to the storage", "nobody", 403, "cicustom", "user=local:snippets/a.yaml").tnBefore(may("vm.config vm.config.hardware")),
		put("odd user data", "nobody", 400, "cicustom", "x"),
		put("a tag that exists", "nobody", 200, "tags", "prod;web;prod"),
		put("a tag that does not", "nobody", 403, "tags", "prod;web;strange"),
		put("a registered tag", "nobody", 403, "tags", "prod;web;golden"),
		put("no tags at all", "nobody", 200, "delete", "tags"),
		put("tags where none are allowed", "nobody", 403, "tags", "prod").tnBefore(guAnswers("GET /cluster/options", obj{"user-tag-access": "user-allow=none"})),
		put("tags where a list is allowed", "nobody", 200, "tags", "prod;web;listed").tnBefore(guAnswers("GET /cluster/options", obj{"user-tag-access": "user-allow=list,user-allow-list=listed;x", "tag-style": "case-sensitive=1"})),
		put("tags in other letters", "nobody", 403, "tags", "prod;web;Listed"),
		put("tags where all are allowed", "nobody", 200, "tags", "anything").tnBefore(guAnswers("GET /cluster/options", nil)),
		put("a graphics card as the provider", "admin", 200, "hostpci0", "0000:01:00.0"),
	)
}

func pvConfigVDC() []Step {
	at := func(name, as, path string, status int, more ...any) Step {
		return pvPut(name, as, path, guTest(more), status)
	}
	put := func(name string, status int, more ...any) Step {
		return at(name, "acme", pvSetup, status, more...)
	}
	limits := func(sql string) func(testing.TB, *Side) { return tnSQL(`UPDATE vdc_quotas SET ` + sql) }
	cpu := func(models string, advanced string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE vdcs SET cpu_model_mode = 'selected', cpu_allowed_models = '{` + models + `}', cpu_advanced_settings = ` + advanced)
	}
	running := guAnswers("GET /nodes/pve1/qemu/100/pending", list{obj{"key": "hostpci1", "value": "0000:01:00.0", "delete": 1}})
	return append(tnStage("acme", "acme-else", "other"),
		put("a name", 200, "name", "x").tnBefore(pvReady()),
		at("a guest of someone else", "acme", guConn+"/guests/qemu/pve1/104/config", 404, "name", "x"),
		at("a guest as another tenant", "other", pvSetup, 500, "name", "x"),
		put("more of everything", 200, "cores", 3, "memory", "6144").tnBut("proxmox", pvOwnRead),
		put("less of everything", 200, "cores", 1, "memory", 1024),
		put("more than the quota", 409, "cores", 16, "memory", 99999),
		put("more while the pool cannot be read", 503, "cores", 3).tnBefore(guAnswers("GET /pools/apps", PVERefusal{500, "no"})),
		put("a disk", 200, "scsi2", "gold:5,ssd=1", "efidisk0", "local-lvm:1").tnBefore(pvLab),
		put("a disk past the policy", 409, "scsi2", "gold:30"),
		put("a disk past the quota", 409, "scsi2", "local-lvm:0.5,ssd=1", "scsi3", "local-lvm:900"),
		put("a disk on a foreign storage", 403, "scsi2", "san:5"),
		put("a disk in the library", 403, "scsi2", "isos:5"),
		put("a disk with an option twice", 403, "scsi2", "gold:5,ssd=1,ssd=0"),
		put("a disk with an odd option", 403, "scsi2", "gold:5,SSD"),
		put("a disk with an odd volume", 403, "scsi2", "gold:../x"),
		put("a disk of someone else", 403, "scsi2", "local-lvm:vm-104-disk-0"),
		put("a disk of someone else by its folder", 403, "scsi2", "local-lvm:104/vm-104-disk-0.raw"),
		put("a copy of a disk of someone else", 403, "scsi2", "gold:0,import-from=local-lvm:vm-104-disk-0"),
		put("a copy from a foreign storage", 403, "scsi2", "gold:0,import-from=san:x"),
		put("a copy from nowhere", 403, "scsi2", "gold:0,import-from=/etc/passwd"),
		put("a copy of an import", 200, "scsi2", "gold:0,import-from=gold:import/base.qcow2"),
		put("a copy of an import that is not listed", 200, "scsi2", "gold:0,import-from=gold:import/none.qcow2").tnBut("status", pvUnmetered, "body", pvUnmetered, "proxmox", pvUnmetered, "database", pvUnmetered),
		put("its own disk again", 200, "scsi2", "local-lvm:vm-100-disk-7,iops_rd_max=5"),
		put("another image", 200, "ide2", "isos:iso/custom-acme-x.iso,media=cdrom"),
		put("the image of someone else", 403, "ide2", "isos:iso/custom-globex-x.iso,media=cdrom"),
		put("a state on a foreign storage", 403, "vmstatestorage", "san"),
		put("user data on a foreign storage", 403, "cicustom", "user=san:snippets/x"),
		put("a card without the firewall", 200, "net1", "virtio="+pvMAC+"02,bridge=acmenet", "net2", "virtio="+pvMAC+"51,bridge=vmbr1,tag=10"),
		put("a card on a foreign network", 403, "net0", "virtio="+pvMAC+"01,bridge=vmbr0"),
		put("a card with a wrong VLAN", 403, "net2", "virtio="+pvMAC+"51,bridge=vmbr1,trunks=10;11-30"),
		put("a card that takes back a change", 200, "revert", "net1"),
		put("a card that takes back a foreign network", 403, "revert", "net0"),
		put("a graphics card", 409, "hostpci0", "0000:01:00.0"),
		put("another device", 200, "hostpci0", "0000:09:00.0").tnBut("proxmox", pvOwnRead),
		put("a device over a card that still runs", 409, "hostpci1", "0000:09:00.0").tnBefore(running).tnBut("proxmox", pvOwnRead),
		put("a device while they cannot be read", 503, "hostpci1", "0000:09:00.0").tnBefore(guAnswers("GET /nodes/pve1/qemu/100/pending", PVERefusal{500, "no"})),
		at("a device that stays", "acme", pvSetupDB, 200, "hostpci0", "0000:09:00.0", "name", "x"),
		put("the same processor", 200, "cpu", "host").tnBefore(guAll(pvLab, cpu("x86-64-v3", "false"))),
		put("a foreign processor", 400, "cpu", "EPYC"),
		put("the usual processor", 400, "delete", "cpu"),
		put("a locked setting", 400, "cpulimit", 2),
		put("a locked setting that goes", 400, "delete", "numa"),
		at("an address without the right", "acme-else", pvSetup, 403, "net2", "virtio="+pvMAC+"52,bridge=vmbr1").tnBefore(guAll(cpu("host", "true"), pvRole("vm.view vm.config vm.config.nic"))),
		at("a VLAN without the right", "acme-else", pvSetupDB, 403, "net0", "virtio="+pvMAC+"05,bridge=vmbr1,tag=13"),
		at("a bridge without those rights", "acme-else", pvSetupDB, 200, "net0", "virtio="+pvMAC+"05,bridge=vmbr1,tag=12,rate=5"),
		at("a card that goes without those rights", "acme-else", pvSetup, 200, "delete", "net0"),
		put("a container that grows", 200, "memory", 1024, "cores", 2).pvAt(pvSetupCT),
		put("more than nothing", 200, "cores", 9).tnBefore(limits(`max_vcpus = NULL`)),
		put("a node that is not ours", 403, "name", "x").tnBefore(tnSQL(`UPDATE vdc_nodes SET node_name = 'pve9' WHERE node_name = 'pve1'`)).tnBut("proxmox", guFresh, "body.error", guFresh, "database", guFresh),
	)
}

const pvUnmetered = "Node takes the size of an import it cannot find as nothing, so the limit could be passed. Go refuses what it cannot measure."

func pvDisks() []Step {
	move, resize := guVM+"/disk/move", guVM+"/disk/resize"
	to := func(name, as string, status int, more ...any) Step {
		return guPost(name, as, move, guTest(append([]any{"disk", "scsi0", "storage", "gold"}, more...)), status)
	}
	grow := func(name, as string, status int, disk, size any) Step {
		return guPost(name, as, resize, obj{"disk": disk, "size": size}, status)
	}
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		to("move a disk", "admin", 200).tnBefore(pvReady(pvTokens)),
		to("move a disk and keep it", "admin", 200, "deleteSource", false, "format", "qcow2"),
		to("move a volume of a container", "admin", 200, "disk", "rootfs", "format", "raw").pvAt(guConn+"/guests/lxc/pve1/200/disk/move"),
		to("move the state of a TPM", "admin", 409, "disk", "tpmstate0"),
		to("move the state of a stopped TPM", "admin", 200, "disk", "tpmstate0").tnBefore(guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped"})),
		guPost("move nothing", "admin", move, obj{"deleteSource": "yes"}, 400),
		to("move to nowhere", "admin", 400, "disk", "", "storage", ""),
		tnRaw("move with broken JSON", "admin", "POST", move, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		to("move as a visitor", "", 401),
		to("move without the permission", "nobody", 403),
		to("move with a grant on another connection", "elsewhere", 403),
		to("move with a token", "", 200).tnWith("writer"),
		to("move with a token that reads", "", 403).tnWith("reader"),
		to("move as the tenant past the policy", "acme", 409),
		to("move as the tenant", "acme", 200, "disk", "scsi1").tnBut("proxmox", pvReserved),
		to("move as the tenant and keep it", "acme", 200, "disk", "scsi1", "storage", "local-lvm", "deleteSource", false).tnBut("proxmox", pvReserved),
		to("move a container as the tenant", "acme", 200, "disk", "rootfs").pvAt(guConn+"/guests/lxc/pve1/200/disk/move").tnBut("proxmox", pvReserved),
		to("move to a foreign storage", "acme", 403, "storage", "san"),
		to("move to a library", "acme", 403, "storage", "isos"),
		to("move a disk of someone else", "acme", 404).pvAt(guConn+"/guests/qemu/pve1/104/disk/move"),
		to("move with little", "acme-else", 403),
		to("move as another tenant", "other", 500),
		to("move while the pool cannot be read", "acme", 503, "disk", "scsi1").tnBefore(guAnswers("GET /pools/apps", PVERefusal{500, "no"})),
		to("move what Proxmox refuses", "admin", 500).tnBefore(guAll(pvLab, guAnswers("POST /nodes/pve1/qemu/100/move_disk", PVERefusal{500, "you can't move to the same storage with same format"}))),
		to("move whose task fails", "acme", 200, "disk", "scsi1").tnBefore(guAll(pvLab, guAnswers("GET /nodes/pve1/tasks/"+pvDone+"qmmove:1:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "no space"}))).tnBut("proxmox", pvReserved),
		grow("grow a disk", "admin", 200, "scsi0", "+10G").tnBefore(pvLab),
		grow("grow a volume of a container", "admin", 200, "rootfs", "10G").pvAt(guConn+"/guests/lxc/pve1/200/disk/resize"),
		grow("grow nothing", "admin", 400, "", nil),
		tnRaw("grow with broken JSON", "admin", "POST", resize, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		grow("grow as a visitor", "", 401, "scsi0", "+1G"),
		grow("grow without the permission", "nobody", 403, "scsi0", "+1G"),
		grow("grow with a grant on another connection", "elsewhere", 403, "scsi0", "+1G"),
		grow("grow with a token", "", 200, "scsi0", "+1G").tnWith("writer"),
		grow("grow with a token that reads", "", 403, "scsi0", "+1G").tnWith("reader"),
		grow("grow as the tenant", "acme", 200, "scsi1", "+10G").tnBut("proxmox", pvReserved),
		grow("grow to a size", "acme", 200, "scsi1", "12G").tnBut("proxmox", pvReserved),
		grow("grow to a smaller size", "acme", 200, "scsi1", "5G"),
		grow("grow past the policy", "acme", 409, "scsi1", "+30"),
		grow("grow past the quota", "acme", 409, "scsi0", "+1T"),
		grow("grow by an odd size", "acme", 200, "scsi0", "lots").tnBut("status", pvOddSize, "body", pvOddSize, "proxmox", pvOddSize, "database", pvOddSize),
		grow("grow a disk that is not there", "acme", 200, "scsi9", "+1G").tnBut("proxmox", pvReserved),
		grow("grow a disk of someone else", "acme", 404, "scsi0", "+1G").pvAt(guConn+"/guests/qemu/pve1/104/disk/resize"),
		grow("grow on a storage that is not ours", "acme", 403, "scsi7", "+1G").tnBefore(guAnswers("GET /nodes/pve1/qemu/100/config", obj{"scsi7": "san:x,size=1G"})),
		grow("grow what Proxmox refuses", "admin", 500, "scsi0", "+1G").tnBefore(guAnswers("PUT /nodes/pve1/qemu/100/resize", PVERefusal{500, "disk 'scsi0' does not exist"})),
		grow("grow while Proxmox is down", "admin", 500, "scsi0", "+1G").tnBefore(breakPVE(Down)),
		to("move while Proxmox is down", "admin", 500),
		grow("grow without a database", "admin", 0, "scsi0", "+1G").tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
		to("move without a database", "admin", 0).pvLost().tnBut("body.error", tnHidden),
	)
}

const pvOddSize = "Node counts a size it cannot read as nothing and sends it on. Go refuses it for a virtual datacenter."

// pvArchives lets the backups of the lab be read.
func pvArchives(t testing.TB, s *Side) {
	pvLab(t, s)
	guAnswers("GET /nodes/pve1/vzdump/extractconfig", "cores: 2\nmemory: 2048\nmeta: creation-qemu=11,uid=abc\nsmbios1: uuid=11111111-1111-4111-8111-111111111111\nvmgenid: 22222222-2222-4222-8222-222222222222\nscsi0: gold:vm-100-disk-0,size=6G\nrootfs: gold:vm-200-disk-0,size=6G\ntags: prod\n\n[snap]\nscsi1: gold:x,size=99G\n",
		"GET /nodes/pve1/storage", list{obj{"storage": "gold", "type": "rbd"}, obj{"storage": "pbs1", "type": "pbs"}, obj{"storage": "pbs2", "type": "PBS"}, obj{"storage": "pbs3", "type": "pbs"}},
		"GET /storage/pbs1", obj{"server": "elsewhere", "datastore": "main"}, "GET /storage/pbs2", obj{"server": "127.0.0.1", "datastore": "main", "namespace": "acme"}, "GET /storage/pbs3", PVERefusal{500, "no"},
		"GET /nodes/pve1/qemu/300/config", obj{"name": "back", "scsi0": "gold:vm-300-disk-0,size=6G", "tags": "", "net0": "virtio=" + pvMAC + "61,bridge=acmenet", "net1": "virtio=" + pvMAC + "62,bridge=vmbr1,firewall=1"}, "PUT /nodes/pve1/qemu/300/config", nil,
		"GET /nodes/pve1/lxc/300/config", obj{"tags": "prod", "rootfs": "gold:vm-300-disk-0,size=6G", "net0": "name=eth0,bridge=vmbr1"}, "PUT /nodes/pve1/lxc/300/config", nil,
		"POST /nodes/pve1/qemu", pvDone+"qmrestore:1:root@pam!harness:", "POST /nodes/pve1/lxc", pvDone+"vzrestore:1:root@pam!harness:")(t, s)
	config := obj{"name": "web", "meta": "uid=xyz,ctime=1", "smbios1": "uuid=33333333-3333-4333-8333-333333333333", "vmgenid": "44444444-4444-4444-8444-444444444444", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "net0": "virtio=" + pvMAC + "61,bridge=acmenet", "digest": "d"}
	s.PVE.Answer("GET /nodes/pve1/qemu/100/config", config)
}

const pvBack = guConn + "/nodes/pve1/restore"

func pvBackup(name, as string, status int, more ...any) Step {
	return guPost(name, as, pvBack, guTest(append([]any{"vmid", 300, "archive", "gold:backup/vzdump-qemu-100.vma.zst"}, more...)), status)
}

func pvFromServer(server, store, space, path any) []any {
	return []any{"archive", nil, "pbsBackup", obj{"pbsId": server, "datastore": store, "namespace": space, "backupPath": path}}
}

const pvStamped = "backup/vm/100/2026-01-02T03:04:05.678Z"

// pvServer adds a Backup Server.
const pvServer = `INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'pbs-one', 'backups', 'pbs', 'https://127.0.0.1:8007', true, "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`

const pvUnread = "Go says that no limit can be checked. Node checks only the one for graphics cards, and names that."

func pvRestore() []Step {
	remote := func(name, as string, status int, from ...any) Step { return pvBackup(name, as, status, from...) }
	return append(tnStage("nobody", "elsewhere"),
		pvBackup("restore", "admin", 200, "storage", "gold", "bwlimit", 1000, "unique", true, "start", 1, "live", true, "name", "back", "memory", 1024, "cores", "2", "sockets", 1).tnBefore(pvReady(pvArchives, pvTokens, tnSQL(pvServer))),
		pvBackup("restore with nothing else", "admin", 200, "name", "").tnBut("proxmox", pvOwnRead),
		pvBackup("restore without the tags", "admin", 200, "restoreTags", false),
		pvBackup("restore a container", "admin", 200, "type", "lxc", "live", true, "restoreTags", false),
		pvBackup("restore a container to a storage", "admin", 200, "type", "lxc", "storage", "gold"),
		pvBackup("restore a container to its storage", "admin", 200, "type", "lxc").tnBefore(guAnswers("GET /nodes/pve1/storage", list{obj{"storage": "gold", "type": "rbd"}, obj{"storage": "pbs2", "type": "pbs"}})),
		pvBackup("restore a container whose storage is gone", "admin", 400, "type", "lxc").tnBefore(guAnswers("GET /nodes/pve1/storage", list{obj{"storage": "pbs2", "type": "pbs"}})),
		pvBackup("restore a container that cannot be read", "admin", 400, "type", "lxc").tnBefore(guAnswers("GET /nodes/pve1/vzdump/extractconfig", PVERefusal{500, "no"})),
		pvBackup("restore over a guest that is not there", "admin", 200, "force", true).tnBefore(pvArchives),
		pvBackup("restore over another guest", "admin", 409, "force", true, "vmid", 100),
		pvBackup("restore over another guest all the same", "admin", 200, "force", true, "vmid", "100", "allowIdentityMismatch", true),
		pvBackup("restore over a container", "admin", 200, "force", true, "vmid", 200, "type", "lxc", "storage", "gold"),
		pvBackup("restore over what cannot be checked", "admin", 503, "force", true).tnBefore(guAnswers("GET /cluster/resources", PVERefusal{500, "no"})),
		remote("restore from a server", "admin", 200, pvFromServer("pbs-one", "main", " acme ", pvStamped)...).tnBefore(pvArchives),
		remote("restore from a store that is not there", "admin", 409, pvFromServer("pbs-one", "other", "acme", pvStamped)...),
		remote("restore from a store without a name", "admin", 409, pvFromServer("pbs-one", "main", nil, pvStamped)...),
		remote("restore from an unknown server", "admin", 404, pvFromServer("nope", "main", "acme", pvStamped)...),
		remote("restore from half a server", "admin", 400, pvFromServer("pbs-one", "", "", pvStamped)...),
		pvBackup("restore nothing", "admin", 400, "archive", ""),
		pvBackup("restore without a number", "admin", 400, "vmid", nil),
		tnRaw("restore with broken JSON", "admin", "POST", pvBack, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		pvBackup("restore as a visitor", "", 401),
		pvBackup("restore without the permission", "nobody", 403),
		pvBackup("restore with a grant on another connection", "elsewhere", 403),
		pvBackup("restore with a grant on another node", "elsewhere", 403).tnBefore(pvProviderGrant("node", "{{conn}}:pve2")),
		pvBackup("restore with a grant on the node", "elsewhere", 200).tnBefore(pvProviderGrant("node", "{{conn}}:pve1")),
		pvBackup("restore over a guest without the right", "nobody", 403, "force", true, "vmid", 100).tnBefore(pvRole("vm.backup backup.restore")),
		pvBackup("restore with a token", "", 200).tnWith("restorer"),
		pvBackup("restore over a guest with a token", "", 403, "force", true, "vmid", 100).tnWith("restorer"),
		pvBackup("restore with a token that writes", "", 403).tnWith("writer"),
		pvBackup("restore what Proxmox refuses", "admin", 500).tnBefore(guAnswers("POST /nodes/pve1/qemu", PVERefusal{500, "unable to restore VM 300 - VM 300 already exists on node 'pve1'"})),
		pvBackup("restore whose task fails", "admin", 200, "restoreTags", false).tnBefore(guAll(pvArchives, guAnswers("GET /nodes/pve1/tasks/"+pvDone+"qmrestore:1:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "broken"}))),
		pvBackup("restore while Proxmox is down", "admin", 500).tnBefore(breakPVE(Down)),
		pvBackup("restore without a database", "admin", 0).tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}

func pvRestoreVDC() []Step {
	return append(tnStage("acme", "acme-else", "other"),
		pvBackup("restore", "acme", 200, "storage", "local-lvm").tnBefore(pvReady(pvArchives, tnSQL(pvServer, `INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('pn', 'v-acme', 'pbs-one', 'main', 'acme')`))).tnBut("proxmox", pvCounted),
		pvBackup("restore to where it was", "acme", 200).tnBut("proxmox", pvCounted),
		pvBackup("restore a container", "acme", 200, "type", "lxc").tnBut("proxmox", pvCounted),
		pvBackup("restore to a foreign storage", "acme", 403, "storage", "san"),
		pvBackup("restore to a library", "acme", 403, "storage", "isos"),
		pvBackup("restore from a foreign storage", "acme", 403, "archive", "san:backup/x"),
		pvBackup("restore from no storage", "acme", 403, "archive", ":backup/x"),
		pvBackup("restore over a guest of someone else", "acme", 404, "force", true, "vmid", 104),
		pvBackup("restore over its own guest", "acme", 200, "force", true, "vmid", 100, "allowIdentityMismatch", true).tnBut("proxmox", pvCounted),
		pvBackup("restore from the server", "acme", 403, pvFromServer("pbs-one", "main", "acme", pvStamped)...),
		pvBackup("restore from another space", "acme", 403, pvFromServer("pbs-one", "main", "globex", pvStamped)...),
		pvBackup("restore from another server", "acme", 403, pvFromServer("{{conn}}", "main", "acme", pvStamped)...),
		pvBackup("restore past every limit", "acme", 200).tnBefore(tnSQL(`UPDATE vdc_quotas SET max_vms = 3, max_vcpus = 7, max_ram_mb = 7000, max_storage_mb = 70000`)).pvLimited(),
		pvBackup("restore more than was saved", "acme", 200, "cores", 9, "memory", 99999).tnBefore(tnSQL(`UPDATE vdc_quotas SET max_vms = 9, max_vcpus = 16, max_ram_mb = 16384, max_storage_mb = 204800`)).pvLimited(),
		pvBackup("restore past the storage of the policy", "acme", 200).tnBefore(tnSQL(`UPDATE vdc_storage_policies SET quota_mb = 15000`)).pvLimited(),
		pvBackup("restore with a graphics card past the quota", "acme", 409, "storage", "local-lvm").tnBefore(guAll(pvLines(pvAMD), guAnswers("GET /nodes/pve1/vzdump/extractconfig", "cores: 1\nhostpci0: 0000:01:00.0\n"))).tnBut("proxmox", pvCounted),
		pvBackup("restore with a graphics card", "acme", 200, "storage", "local-lvm").tnBefore(pvLines(pvRTX)).tnBut("proxmox", pvCounted),
		pvBackup("restore what cannot be read", "acme", 503).tnBefore(guAnswers("GET /nodes/pve1/vzdump/extractconfig", PVERefusal{500, "no"})).tnBut("body", pvUnread, "database", pvUnread),
		pvBackup("restore on a busy node", "acme", 503).tnBefore(guAnswers("GET /cluster/resources", list{obj{"type": "node", "node": "pve1", "status": "offline"}})),
		pvBackup("restore with little", "acme-else", 403),
		pvBackup("restore as another tenant", "other", 403),
		pvBackup("restore on a node that is not ours", "acme", 403).tnBefore(tnSQL(`UPDATE vdc_nodes SET node_name = 'pve9' WHERE node_name = 'pve1'`)),
	)
}

// pvLimited marks a restore that Node lets pass a limit.
func (s Step) pvLimited() Step {
	const why = "Node checks only graphics cards when a guest is restored. Go checks processors, memory, storage and the number of guests too. See docs/security-fixes.md."
	return s.tnBut("status", why, "body", pvFollow, "proxmox", pvFollow, "database", pvFollow)
}
