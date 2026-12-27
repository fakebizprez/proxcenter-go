package harness

import (
	"strconv"
	"testing"
)

func init() {
	for name, steps := range map[string][]Step{
		"guest-create": pvCreate(), "guest-create-vdc": pvCreateVDC(), "guest-clone": pvClone(), "guest-clone-vdc": pvCloneVDC(),
		"guest-config": pvConfig(), "guest-config-rights": pvConfigRights(), "guest-config-vdc": pvConfigVDC(), "guest-disks": pvDisks(),
		"guest-restore": pvRestore(), "guest-restore-vdc": pvRestoreVDC(),
	} {
		scenarios[name], licensed[name] = steps, true
	}
}

const (
	pvNew  = guConn + "/guests/qemu/pve1"
	pvNewC = guConn + "/guests/lxc/pve1"
	pvDone = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:"
	pvMAC  = "BC:24:11:AA:00:"
)

const (
	pvRandom   = "Both sides give the network card a random address."
	pvFollow   = "Follows from the status."
	pvOwnRead  = "Go reads a list that Node takes from its cache or reads twice."
	pvCounted  = "Go reads the backup and what the guests of the virtual datacenter use, to check the limits, and the task to see when the guest is there. Node reads its cached list of cards again."
	pvReserved = "Go counts what was just asked for until the task has ended, so changes that arrive together cannot pass a limit. It looks at the task to see when that is."
)

const pvAllCores = "A container without cores may use the whole node, so Go reads how many processors that has. Node counts one."

// pvLab is a cluster with guests of acme (100, 105 and 200), of nobody (201)
// and of someone else (104). Every task ends well.
func pvLab(_ testing.TB, s *Side) {
	hosts := list{obj{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "cpu": 0.1, "maxcpu": 16, "mem": 1, "maxmem": 4}, obj{"id": "node/pve2", "type": "node", "node": "pve2", "status": "online", "cpu": 0.2, "maxcpu": 16, "mem": 2, "maxmem": 4, "hastate": "maintenance"}}
	guests := list{guGuest("qemu", 100, "pve1", "apps", "prod;web", "name", "web", "maxcpu", 4, "maxmem", 4294967296), guGuest("qemu", 105, "pve1", "apps", "", "name", "db", "status", "stopped"),
		guGuest("lxc", 200, "pve1", "apps", "", "name", "dns", "maxcpu", 1, "maxmem", 536870912), guGuest("lxc", 201, "pve1", "", "infra", "name", "own"), guGuest("qemu", 104, "pve1", "other", "secret", "name", "theirs"),
		guGuest("qemu", 9000, "pve1", "apps", "", "name", "base", "template", 1, "status", "stopped")}
	p := s.PVE
	p.Answer("GET /cluster/resources", append(guests, hosts...))
	p.Answer("GET /pools/apps", obj{"members": list{guests[0], guests[1], guests[2], obj{"type": "storage", "storage": "gold"}}})
	p.Answer("GET /cluster/options", obj{"tag-style": obj{"case-sensitive": 0}, "registered-tags": list{"golden"}, "user-tag-access": obj{"user-allow": "existing"}})
	configs := map[string]obj{
		"qemu/100": {"name": "web", "cores": 2, "sockets": 2, "memory": "4096", "digest": "d100", "cpu": "host", "tags": "prod;web", "description": "notes", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "scsi1": "gold:vm-100-disk-1,iops_rd=5,size=10G", "ide2": "isos:iso/debian.iso,media=cdrom,size=1G",
			"net0": "virtio=" + pvMAC + "01,bridge=vmbr0,firewall=1", "net1": "virtio=" + pvMAC + "02,bridge=acmenet,firewall=1", "ipconfig1": "ip=10.0.0.3/28,gw=10.0.0.1", "unused0": "local-lvm:vm-100-disk-7", "tpmstate0": "local-lvm:vm-100-disk-2,size=4M"},
		"qemu/105":  {"name": "db", "cores": 2, "memory": "current=2048,hugepages=1", "digest": "d105", "virtio0": "local-lvm:vm-105-disk-0,size=20G", "net0": "virtio=" + pvMAC + "05,bridge=vmbr1,tag=12", "hostpci0": "0000:09:00.0"},
		"qemu/104":  {"name": "theirs", "scsi0": "local-lvm:vm-104-disk-0,size=8G"},
		"lxc/200":   {"hostname": "dns", "cores": 1, "memory": 512, "digest": "d200", "rootfs": "local-lvm:vm-200-disk-0,size=8G", "mp0": "gold:vm-200-disk-1,mp=/data,size=4G", "net0": "name=eth0,bridge=vmbr1,hwaddr=" + pvMAC + "20,ip=dhcp"},
		"lxc/201":   {"hostname": "own", "rootfs": "local-lvm:vm-201-disk-0,size=8G"},
		"qemu/9000": {"name": "base", "template": 1, "memory": "1024", "scsi0": "gold:base-9000-disk-0,size=5G", "digest": "d9000"},
	}
	for guest, config := range configs {
		at := " /nodes/pve1/" + guest
		p.Answer("GET"+at+"/config", config)
		p.Answer("GET"+at+"/pending", list{})
		p.Answer("PUT"+at+"/config", nil)
		p.Answer("POST"+at+"/config", nil)
		p.Answer("GET"+at+"/status/current", obj{"status": "running"})
		p.Answer("POST"+at+"/clone", pvDone+"qmclone:1:root@pam!harness:")
		p.Answer("PUT"+at+"/resize", pvDone+"resize:1:root@pam!harness:")
		p.Answer("POST"+at+"/move_disk", pvDone+"qmmove:1:root@pam!harness:")
		p.Answer("POST"+at+"/move_volume", pvDone+"move_volume:1:root@pam!harness:")
	}
	for _, kind := range []string{"qmclone", "resize", "qmmove", "move_volume", "qmcreate", "vzcreate", "qmrestore", "vzrestore", "download"} {
		p.Answer("GET /nodes/pve1/tasks/"+pvDone+kind+":1:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "OK"})
	}
	p.Answer("POST /nodes/pve1/qemu", pvDone+"qmcreate:1:root@pam!harness:")
	p.Answer("POST /nodes/pve1/lxc", pvDone+"vzcreate:1:root@pam!harness:")
	p.Answer("POST /cluster/ha/resources", nil)
	for name, more := range map[string]obj{"local-lvm": {"type": "lvmthin", "content": "images,rootdir"}, "gold": {"type": "rbd", "shared": 1, "content": "images,rootdir"}, "isos": {"type": "nfs", "shared": 1, "content": "iso"}, "san": {"type": "nfs", "shared": 1, "content": "images"}} {
		more["storage"] = name
		p.Answer("GET /storage/"+name, more)
	}
	p.Answer("GET /nodes/pve1/storage/local-lvm/content/local-lvm:vm-100-disk-7", obj{"size": 1073741824})
	p.Answer("GET /nodes/pve1/storage/local-lvm/content", list{obj{"volid": "local-lvm:vm-100-disk-7", "content": "images", "vmid": 100, "size": 1073741824}, obj{"volid": "local-lvm:vm-100-disk-0", "content": "images", "vmid": 100, "size": 34359738368}, obj{"volid": "local-lvm:vm-104-disk-0", "content": "images", "vmid": 104, "size": 8589934592}})
	p.Answer("GET /nodes/pve1/storage/gold/content", list{obj{"volid": "gold:vm-100-disk-1", "content": "images", "vmid": "100", "size": 10737418240}, obj{"volid": "gold:vm-200-disk-1", "content": "rootdir", "vmid": 200, "size": 4294967296}, obj{"volid": "gold:vm-104-disk-9", "content": "images", "vmid": 104, "size": 99999999999}, obj{"volid": "gold:import/base.qcow2", "content": "import", "size": 5368709120}})
	p.Answer("GET /nodes/pve1/capabilities/qemu/cpu", list{obj{"name": "kvm64"}, obj{"name": "host"}, obj{"name": "fast", "custom": 1}, obj{"name": "custom-big", "custom": 1}})
	p.Answer("GET /nodes/pve1/hardware/pci", list{obj{"id": "0000:01:00.0", "class": "0x030000", "vendor": "0x10de", "device": "0x2204", "device_name": "RTX", "iommugroup": 1}, obj{"id": "0000:09:00.0", "class": "0x020000", "vendor": "0x8086", "device": "0x1", "iommugroup": 9}})
	p.Answer("GET /nodes/pve2/hardware/pci", list{})
	p.Answer("GET /cluster/mapping/pci", list{})
}

// pvAcme gives acme a storage policy, ISO libraries, networks and a quota.
var pvAcme = append(append([]string{}, tnAcmeVDC...), pvHoldCards,
	`UPDATE vdcs SET allow_blank_vms = true, sdn_zone_name = 'acmezone' WHERE id = 'v-acme'`,
	`INSERT INTO storage_policies (id, connection_id, name, storage_id, iops_rd, iops_wr, mbps_rd) VALUES ('p-gold', '{{conn}}', 'Gold', 'gold', 100, 200, 50)`,
	`INSERT INTO vdc_storage_policies (id, vdc_id, policy_id, quota_mb) VALUES ('vp1', 'v-acme', 'p-gold', 40960)`,
	`INSERT INTO vdc_iso_libraries (id, vdc_id, storage_id, allow_uploads) VALUES ('vl1', 'v-acme', 'isos', true)`,
	`INSERT INTO vdc_quotas (id, vdc_id, max_vcpus, max_ram_mb, max_storage_mb, max_vms) VALUES ('vq1', 'v-acme', 16, 16384, 204800, 5)`,
	`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag) VALUES ('n1', 'v-acme', 'acmenet', 'Net', 100), ('n2', 'v-acme', 'acmebare', 'Bare', 101), ('n3', 'v-acme', 'acmetiny', 'Tiny', 102)`,
	`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, dns_servers) VALUES ('s1', 'n1', '10.0.0.0/28', '10.0.0.1', '1.1.1.1, 9.9.9.9'), ('s3', 'n3', '10.0.1.0/30', '10.0.1.1', NULL)`,
	`INSERT INTO vdc_ipam_allocations (id, vdc_id, subnet_id, vnet_id, connection_id, ip, ip_int, mac, vmid, hostname) VALUES
		('a1', 'v-acme', 's1', 'n1', '{{conn}}', '10.0.0.2', 167772162, '`+pvMAC+`99', 300, 'old'), ('a3', 'v-acme', 's3', 'n3', '{{conn}}', '10.0.1.2', 167772418, '`+pvMAC+`98', 301, 'tiny')`,
	`INSERT INTO vdc_shared_bridges (id, vdc_id, bridge) VALUES ('b1', 'v-acme', 'vmbr1')`,
	`INSERT INTO vdc_vlan_pools (id, vdc_id, bridge, range_start, range_end) VALUES ('vl', 'v-acme', 'vmbr1', 10, 20)`,
	`UPDATE rbac_user_roles SET scope_type = 'global', scope_target = NULL, role_id = 'r_little' WHERE id = 'g4'`,
	pvNoWalls,
)

// pvNoWalls keeps new guests from getting a wall, which Node does not have. Then
// every call, row and answer is that of Node, and no step has to explain more. The
// table is only there in Go.
const pvNoWalls = `DO $$ BEGIN IF to_regclass('vdc_walls') IS NOT NULL THEN INSERT INTO vdc_walls (vdc_id, automatic) VALUES ('v-acme', false); END IF; END $$`

func pvReady(more ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return guAll(append([]func(testing.TB, *Side){pvLab, tnSQL(pvAcme...)}, more...)...)
}

// pvTokens are the API tokens of these scenarios.
var pvTokens = tnTokens("writer: vms:write vms:power", "mute: vms:write", "reader: vms:read", "restorer: backups:restore", "narrow: vms:write")

func pvPut(name, as, path string, body any, status int) Step {
	return tnSend(name, as, "PUT", path, body, status)
}

func pvCreate() []Step {
	add := func(name, as string, status int, more ...any) Step {
		return guPost(name, as, pvNew, guTest(append([]any{"vmid", 300}, more...)), status)
	}
	box := func(name, as string, status int, more ...any) Step {
		return guPost(name, as, pvNewC, guTest(append([]any{"vmid", 301}, more...)), status)
	}
	refuse := guAnswers("POST /nodes/pve1/qemu", PVERefusal{500, "VM 300 already exists on node 'pve1'"})
	return append(tnStage("nobody", "elsewhere", "acme", "other"),
		add("a machine", "admin", 200, "name", "new", "cores", 2, "memory", 2048, "scsi0", "local-lvm:32,iothread=1", "net0", "virtio,bridge=vmbr0", "onboot", true).tnBefore(pvReady(pvTokens)),
		add("a machine with a text for its number", "admin", 200, "vmid", "302", "sockets", 1.5, "odd", nil, "deep", obj{"a": 1}),
		add("a machine without a number", "admin", 400, "vmid", nil),
		add("a machine with number 0", "admin", 400, "vmid", 0),
		box("a container", "admin", 200, "ostemplate", "local:vztmpl/debian-13.tar.zst", "rootfs", "local-lvm:8", "hostname", "box"),
		box("a container without a template", "admin", 200),
		box("a container from an odd template", "admin", 400, "ostemplate", "local:iso/debian.iso"),
		box("a container from a backup", "admin", 403, "ostemplate", "local:backup/vzdump-lxc-200.tar.zst"),
		box("a container that restores", "admin", 403, "ostemplate", "local:vztmpl/debian-13.tar.zst", "restore", "yes"),
		add("a machine from a backup", "admin", 403, "archive", "local:backup/vzdump-qemu-100.vma.zst"),
		guPost("another type", "admin", guConn+"/guests/other/pve1", obj{"vmid": 300}, 400),
		tnRaw("a machine from broken JSON", "admin", "POST", pvNew, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		add("a machine with a disk from an image", "admin", 200, "cdrom", "isos:iso/debian.iso"),
		add("a machine with two of the same", "admin", 400, "cdrom", "none", "ide2", "none"),
		add("a machine with the disk of another", "admin", 200, "scsi0", "local-lvm:vm-104-disk-0"),
		add("a machine with a copy of another disk", "admin", 200, "scsi0", "local-lvm:0,import-from=local-lvm:vm-104-disk-0"),
		add("a machine with user data", "admin", 200, "cicustom", "user=local:snippets/a.yaml"),
		add("a machine with odd user data", "admin", 400, "cicustom", "user=/etc/passwd"),
		add("a machine with tags", "admin", 200, "tags", "golden,fresh"),
		add("a machine on a network with addresses", "admin", 200, "name", "wired", "net0", "virtio="+pvMAC+"31,bridge=acmenet"),
		add("the same machine again", "admin", 200, "net0", "virtio="+pvMAC+"31,bridge=acmenet").tnBut(onlyReads, pvOwnRead),
		add("a machine that brings its address", "admin", 200, "net0", "virtio="+pvMAC+"32,bridge=acmenet", "ipconfig0", "ip=10.0.0.9/28,gw=10.0.0.1", "nameserver", "8.8.8.8").tnBut(onlyReads, pvOwnRead),
		add("a machine that brings a taken address", "admin", 409, "net0", "virtio="+pvMAC+"33,bridge=acmenet", "net1", "virtio="+pvMAC+"34,bridge=acmenet", "ipconfig1", "ip=10.0.0.2/28"),
		add("a machine that asks for DHCP", "admin", 200, "net0", "virtio="+pvMAC+"33,bridge=acmenet", "ipconfig0", "ip=dhcp"),
		add("a machine on a full network", "admin", 500, "net0", "virtio="+pvMAC+"35,bridge=acmetiny"),
		add("a machine whose card has no address", "admin", 200, "net0", "e1000,bridge=acmenet").tnBut(onlyMACs, pvRandom, "database.vdc_ipam_allocations.added.0.mac", pvRandom),
		add("a machine that Proxmox refuses", "admin", 500, "net0", "virtio="+pvMAC+"36,bridge=acmenet").tnBefore(refuse),
		add("a machine as a visitor", "", 401).tnBefore(pvLab),
		add("a machine without the permission", "nobody", 403),
		add("a machine with a grant on another connection", "elsewhere", 403),
		add("a machine with a grant on a pool", "elsewhere", 200).tnBefore(guAll(pvProviderGrant("pool", "other"), clWarm)),
		add("a machine in the pool of the grant", "elsewhere", 200, "pool", " other "),
		add("a machine in another pool", "elsewhere", 403, "pool", "apps").tnBut(onlyReads, pvOwnRead),
		add("a machine with a tag that exists", "elsewhere", 200, "tags", "secret"),
		add("a machine with a tag that does not", "elsewhere", 403, "tags", "strange").tnBut(onlyReads, pvOwnRead),
		add("a machine with a registered tag", "elsewhere", 403, "tags", "Golden").tnBut(onlyReads, pvOwnRead),
		add("a machine with the disk of another without the right", "elsewhere", 403, "scsi0", "local-lvm:vm-100-disk-0").tnBut(onlyReads, pvOwnRead),
		add("a machine with the disk of the pool", "elsewhere", 200, "scsi0", "local-lvm:vm-104-disk-0").tnBut(onlyReads, pvOwnRead),
		add("a machine with a disk of nobody", "elsewhere", 403, "scsi0", "local-lvm:vm-777-disk-0").tnBut(onlyReads, pvOwnRead),
		add("a machine with user data without the right", "elsewhere", 403, "cicustom", "user=local:snippets/a.yaml").tnBut(onlyReads, pvOwnRead),
		add("a machine with a grant on a tag", "elsewhere", 200).tnBefore(pvProviderGrant("tag", "prod")),
		add("a machine with a grant on guests without a pool", "elsewhere", 400).tnBefore(pvProviderGrant("tag", "infra")).tnBut(onlyReads, pvOwnRead),
		add("a machine with a grant on a tag nobody has", "elsewhere", 403).tnBefore(pvProviderGrant("tag", "nothing")).tnBut(onlyReads, pvOwnRead),
		add("a machine with a token", "", 200, "name", "robot").tnWith("writer").tnBut(onlyReads, pvOwnRead),
		add("a machine with a token that reads", "", 403).tnWith("reader"),
		add("a machine as another tenant", "other", 500),
		add("a machine on an unknown connection", "admin", 500).pvAt("/api/v1/connections/nope/guests/qemu/pve1"),
		add("a machine while Proxmox is down", "admin", 500).tnBefore(breakPVE(Down)),
		add("a machine without a database", "admin", 0).tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}

func (s Step) pvAt(path string) Step { s.Path = path; return s }

// guTest makes an object from pairs. The last one with a name wins.
func guTest(pairs []any) obj {
	o := obj{}
	for i := 0; i < len(pairs); i += 2 {
		o[pairs[i].(string)] = pairs[i+1]
	}
	return o
}

func pvCreateVDC() []Step {
	add := func(name, as string, status int, more ...any) Step {
		return guPost(name, as, pvNew, guTest(append([]any{"vmid", 300, "cores", 1, "memory", 512}, more...)), status)
	}
	limits := func(sql string) func(testing.TB, *Side) { return tnSQL(`UPDATE vdc_quotas SET ` + sql) }
	cpu := func(mode, models, standard string, advanced bool) func(testing.TB, *Side) {
		return tnSQL(`UPDATE vdcs SET cpu_model_mode = '` + mode + `', cpu_allowed_models = '{` + models + `}', cpu_default_model = ` + standard + `, cpu_advanced_settings = ` + strconv.FormatBool(advanced))
	}
	return append(tnStage("acme", "acme-else", "other"),
		add("a machine", "acme", 200, "name", "new", "scsi0", "local-lvm:32", "scsi1", "gold:4,iops_rd=99999,ssd=1", "net0", "virtio="+pvMAC+"31,bridge=acmenet,firewall=0", "net1", "virtio="+pvMAC+"32,bridge=vmbr1,tag=12").tnBefore(pvReady()),
		add("a machine in the wrong pool", "acme", 200, "pool", "other"),
		add("a machine on a foreign network", "acme", 403, "net0", "virtio="+pvMAC+"33,bridge=vmbr0"),
		add("a machine on no network", "acme", 403, "net0", "virtio="+pvMAC+"33"),
		add("a machine with a wrong VLAN", "acme", 403, "net0", "virtio="+pvMAC+"33,bridge=vmbr1,tag=30"),
		add("a machine with a VLAN on its own network", "acme", 403, "net0", "virtio="+pvMAC+"33,bridge=acmenet,tag=12"),
		add("a machine with a wrong tag", "acme", 400, "net0", "virtio,bridge=vmbr1,tag=5000"),
		add("a machine on a foreign storage", "acme", 403, "scsi0", "san:32"),
		add("a machine with a disk in the library", "acme", 403, "scsi0", "isos:32"),
		add("a machine with an image of the provider", "acme", 200, "ide2", "isos:iso/debian.iso,media=cdrom"),
		add("a machine with its own image", "acme", 200, "ide2", "isos:iso/custom-acme-mine.iso,media=cdrom"),
		add("a machine with the image of another tenant", "acme", 403, "cdrom", "isos:iso/custom-globex-theirs.iso"),
		add("a machine with the disk of another", "acme", 403, "scsi0", "local-lvm:vm-104-disk-0"),
		add("a machine with a copy of another disk", "acme", 403, "scsi0", "local-lvm:0,import-from=local-lvm:vm-100-disk-0"),
		add("a machine with a disk of nobody", "acme", 403, "scsi0", "local-lvm:odd-name"),
		add("a machine with an odd disk", "acme", 403, "scsi0", "/dev/sda"),
		add("a machine from an import", "acme", 200, "scsi0", "gold:0,import-from=gold:import/base.qcow2"),
		add("a machine with foreign user data", "acme", 403, "cicustom", "user=san:snippets/a.yaml"),
		add("a machine that saves elsewhere", "acme", 403, "vmstatestorage", "isos"),
		add("a machine with a graphics card", "acme", 409, "hostpci0", "0000:01:00.0"),
		add("a machine past the storage of a policy", "acme", 409, "scsi0", "gold:30"),
		add("a machine past every limit", "acme", 409, "cores", 20, "memory", 99999, "scsi0", "local-lvm:300").tnBefore(limits(`max_vms = 3`)),
		add("a machine while the pool cannot be read", "acme", 503).tnBefore(guAll(limits(`max_vms = 5`), guAnswers("GET /pools/apps", PVERefusal{500, "no"}))),
		add("a machine while a disk cannot be read", "acme", 200, "scsi0", "local-lvm:1").tnBefore(guAll(pvLab, guAnswers("GET /nodes/pve1/qemu/105/config", PVERefusal{500, "no"}))).tnBut("status", pvDiskUnread, "body", pvFollow, "proxmox", pvFollow, "database", pvFollow),
		add("a machine while a policy cannot be read", "acme", 503, "scsi0", "gold:1").tnBefore(guAll(pvLab, guAnswers("GET /nodes/pve1/storage/gold/content", PVERefusal{500, "no"}))),
		guPost("a container", "acme", pvNewC, obj{"vmid": 301, "ostemplate": "isos:vztmpl/x.tar.zst", "rootfs": "gold:4", "net0": "name=eth0,bridge=vmbr1", "memory": 256}, 200).tnBefore(guAll(pvLab, guAnswers("GET /nodes/pve1/status", obj{"cpuinfo": obj{"cpus": 2}}))).tnBut(onlyReads, pvAllCores),
		guPost("a privileged container", "acme", pvNewC, obj{"vmid": 301, "unprivileged": 0}, 403),
		guPost("a container that says it is not privileged", "acme", pvNewC, obj{"vmid": 301, "unprivileged": "1"}, 200).tnBut(onlyReads, pvAllCores),
		add("a machine on a busy node", "acme", 503).tnBefore(guAnswers("GET /cluster/resources", list{obj{"type": "node", "node": "pve1", "status": "online", "hastate": "maintenance"}})),
		add("a machine on a node that is not ours", "acme", 403).tnBefore(guAll(pvLab, tnSQL(`UPDATE vdc_nodes SET node_name = 'pve9' WHERE node_name = 'pve1'`))),
		add("a machine without a processor", "acme", 200).tnBefore(guAll(tnSQL(`UPDATE vdc_nodes SET node_name = 'pve1' WHERE node_name = 'pve9'`), cpu("selected", "x86-64-v3,host", "NULL", false))),
		add("a machine without a processor and with a usual one", "acme", 200).tnBefore(cpu("selected", "x86-64-v3,host", "'x86-64-v3'", false)),
		add("a machine with a foreign processor", "acme", 400, "cpu", "EPYC"),
		add("a machine with flags", "acme", 400, "cpu", "host,flags=+aes"),
		add("a machine with NUMA", "acme", 400, "cpu", "host", "numa", 1),
		add("a machine with a processor of the provider", "acme", 200).tnBefore(cpu("custom", "", "NULL", true)),
		add("a machine when there is no processor", "acme", 400).tnBefore(cpu("selected", "", "NULL", true)),
		add("a blank machine", "acme", 403).tnBefore(tnSQL(`UPDATE vdcs SET allow_blank_vms = false, cpu_model_mode = 'unrestricted'`)),
		add("a machine outside the numbers of the tenant", "acme", 400).tnBefore(tnSQL(`UPDATE vdcs SET allow_blank_vms = true`, `UPDATE tenants SET vmid_range_start = 100, vmid_range_end = 299 WHERE id = 'acme'`)),
		add("a machine with a number in use", "acme", 409, "vmid", 104),
		add("a machine with a number of the tenant", "acme", 200, "vmid", 299),
		add("a machine with little", "acme-else", 403),
		add("a machine without the right to addresses", "acme-else", 403, "vmid", 299, "net0", "virtio="+pvMAC+"44,bridge=vmbr1").tnBefore(pvRole("vm.create")),
		add("a machine without the right to VLANs", "acme-else", 403, "vmid", 299, "net0", "virtio,bridge=vmbr1,tag=12"),
		add("a machine with an ordinary card", "acme-else", 200, "vmid", 299, "net0", "virtio,bridge=vmbr1"),
		add("a machine as another tenant", "other", 500),
	)
}

const pvDiskUnread = "Node counts only the first disk of a guest that cannot be read, so the limit could be passed. Go refuses, as for a pool that cannot be read."

func pvClone() []Step {
	path := guVM + "/clone"
	clone := func(name, as string, status int, more ...any) Step {
		return guPost(name, as, path, guTest(append([]any{"newid", 300}, more...)), status)
	}
	copied := guAnswers("GET /nodes/pve1/qemu/300/config", obj{"name": "copy", "net0": "virtio=" + pvMAC + "01,bridge=vmbr0", "net1": "virtio=" + pvMAC + "02,bridge=acmenet", "ipconfig1": "ip=10.0.0.3/28,gw=10.0.0.1"},
		"PUT /nodes/pve1/qemu/300/config", nil, "GET /nodes/pve2/qemu/300/config", obj{"net1": "virtio=" + pvMAC + "62,bridge=acmenet"}, "PUT /nodes/pve2/qemu/300/config", PVERefusal{500, "no"})
	plain := guAnswers("GET /nodes/pve1/qemu/100/config", obj{"name": "web", "scsi0": "gold:vm-100-disk-0,size=1G", "ide2": "local:iso/a.iso,media=cdrom", "net0": "virtio=" + pvMAC + "01,bridge=vmbr0"})
	return append(tnStage("nobody", "elsewhere", "acme"),
		clone("a copy", "admin", 200, "name", "copy", "full", true, "storage", "gold", "format", "raw").tnBefore(pvReady(pvTokens, copied)),
		tnGet("the state of the copy", "admin", guConn+"/guests/qemu/pve1/300/config", 200),
		clone("a copy whose addresses fail", "admin", 200, "target", "pve2"),
		tnGet("the state of the copy that failed", "admin", guConn+"/guests/qemu/pve1/300/config", 200),
		clone("a linked copy", "admin", 200, "full", 0, "name", "", "extra", 5).tnBefore(plain),
		clone("a copy with a text for its number", "admin", 200, "newid", "0300", "full", 1),
		guPost("a copy of a container", "admin", guConn+"/guests/lxc/pve1/200/clone", obj{"newid": 300, "name": "box", "format": "raw", "full": true}, 200).tnBut(onlyReads, pvOwnRead),
		clone("a copy under high availability", "admin", 200, "ha", true).tnBut(onlyReads, pvOwnRead),
		tnGet("the state of the copy under high availability", "admin", guConn+"/guests/qemu/pve1/300/config", 200),
		clone("a copy whose high availability fails", "admin", 200, "ha", true, "storage", "san").tnBefore(guAnswers("POST /cluster/ha/resources", PVERefusal{500, "no quorum"})),
		tnGet("the state when high availability fails", "admin", guConn+"/guests/qemu/pve1/300/config", 200),
		clone("a copy under high availability on a local storage", "admin", 400, "ha", true, "storage", "local-lvm"),
		clone("a copy under high availability on an unknown storage", "admin", 400, "ha", true, "storage", "nope"),
		clone("a copy without a number", "admin", 400, "newid", nil),
		clone("a copy with a low number", "admin", 400, "newid", 99),
		clone("a copy with much wrong", "admin", 400, "newid", 1.5, "format", "iso", "ha", "yes", "full", "1", "name", 5),
		tnRaw("a copy from a list", "admin", "POST", path, "[]", 400),
		tnRaw("a copy from broken JSON", "admin", "POST", path, "{", 500).tnBut("body.error", tnHidden, "database", tnHidden),
		guPost("a copy of another type", "admin", guConn+"/guests/other/pve1/100/clone", obj{"newid": 300}, 400),
		clone("a copy as a visitor", "", 401),
		clone("a copy without the permission", "nobody", 403),
		clone("a copy with a grant on another connection", "elsewhere", 403),
		clone("a copy with a grant on the guest", "elsewhere", 200).tnBefore(pvProviderGrant("vm", "{{conn}}:pve1:qemu:100")),
		clone("a copy under high availability without the right", "elsewhere", 403, "ha", true),
		clone("a copy with a token", "", 200).tnWith("writer"),
		clone("a copy with a token that reads", "", 403).tnWith("reader"),
		clone("a copy that Proxmox refuses", "admin", 500).tnBefore(guAnswers("POST /nodes/pve1/qemu/100/clone", PVERefusal{500, "unable to create VM 300: config file already exists"})),
		clone("a copy whose task fails", "admin", 200).tnBefore(guAll(pvLab, guAnswers("GET /nodes/pve1/tasks/"+pvDone+"qmclone:1:root@pam!harness:/status", obj{"status": "stopped", "exitstatus": "disk full"}))),
		tnGet("the state when the task fails", "admin", guConn+"/guests/qemu/pve1/300/config", 200),
		clone("a copy while Proxmox is down", "admin", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", "Node asks for the copy even when it cannot read the guest. Go stops there."),
		clone("a copy without a database", "admin", 0).tnBefore(guHealthy).pvLost().tnBut("body.error", tnHidden),
	)
}

func pvCloneVDC() []Step {
	path := guVM + "/clone"
	clone := func(name, as string, status int, more ...any) Step {
		return guPost(name, as, path, guTest(append([]any{"newid", 300}, more...)), status)
	}
	copied := guAnswers("GET /nodes/pve1/qemu/300/config", obj{"name": "copy", "scsi0": "gold:vm-300-disk-0,size=32G,iops=9", "scsi1": "local-lvm:vm-300-disk-1", "ide2": "gold:vm-300-cloudinit,media=cdrom", "net1": "virtio=" + pvMAC + "72,bridge=acmenet"}, "PUT /nodes/pve1/qemu/300/config", nil,
		"GET /nodes/pve1/lxc/300/config", obj{"rootfs": "gold:vm-300-disk-0,size=8G"})
	return append(tnStage("acme", "acme-else", "other"),
		clone("a copy", "acme", 200, "pool", "other", "full", true).tnBefore(pvReady(copied)).tnBut(onlyReads, pvOwnRead),
		tnGet("the state of the copy", "acme", guConn+"/guests/qemu/pve1/300/config", 404),
		clone("a copy to a storage", "acme", 200, "storage", "local-lvm", "full", true, "net0", "virtio,bridge=acmenet").tnBut(onlyReads, pvOwnRead),
		clone("a copy with a foreign network", "acme", 403, "net0", "virtio,bridge=vmbr0"),
		clone("a copy to a foreign storage", "acme", 403, "storage", "san"),
		clone("a copy to a library", "acme", 403, "storage", "isos"),
		clone("a copy of a guest of someone else", "acme", 404).pvAt(guConn+"/guests/qemu/pve1/104/clone"),
		clone("a copy past the storage of a policy", "acme", 409, "storage", "gold"),
		clone("a linked copy of a template", "acme", 200, "full", false).pvAt(guConn+"/guests/qemu/pve1/9000/clone").tnBefore(guAnswers("GET /nodes/pve1/qemu/9000/pending", list{obj{"key": "name", "value": "base"}})).tnBut(onlyReads, pvOwnRead),
		clone("a copy of a container", "acme", 200).pvAt(guConn+"/guests/lxc/pve1/200/clone"),
		clone("a copy past every limit", "acme", 409).tnBefore(tnSQL(`UPDATE vdc_quotas SET max_vms = 3, max_vcpus = 8, max_ram_mb = 7000, max_storage_mb = 70000`)),
		clone("a copy under high availability", "acme", 403, "ha", true).tnBefore(tnSQL(`UPDATE vdc_quotas SET max_vms = 9, max_vcpus = NULL, max_ram_mb = NULL, max_storage_mb = NULL`)).tnBut(onlyReads, pvOwnRead),
		clone("a copy while the pool cannot be read", "acme", 503).tnBefore(guAnswers("GET /pools/apps", PVERefusal{500, "no"})),
		clone("a copy with a graphics card past the quota", "acme", 409).tnBefore(guAll(pvLab, pvLines(pvAMD), guAnswers("GET /nodes/pve1/qemu/100/pending", list{obj{"key": "hostpci0", "value": "0000:01:00.0"}}))).tnBut(onlyReads, pvOwnRead),
		clone("a copy with a graphics card", "acme", 200).tnBefore(pvLines(pvRTX)).tnBut(onlyReads, pvOwnRead),
		clone("a copy outside the numbers of the tenant", "acme", 400).tnBefore(tnSQL(`UPDATE tenants SET vmid_range_start = 100, vmid_range_end = 299 WHERE id = 'acme'`)),
		clone("a copy with a number in use", "acme", 409, "newid", "104"),
		clone("a copy with little", "acme-else", 403),
		clone("a copy as another tenant", "other", 500),
		clone("a copy on a node that is not ours", "acme", 403, "newid", 299).tnBefore(tnSQL(`UPDATE vdc_nodes SET node_name = 'pve9' WHERE node_name = 'pve1'`)).tnBut(onlyReads, guFresh, "body.error", guFresh, "database", guFresh),
	)
}
