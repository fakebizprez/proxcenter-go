package harness

import (
	"testing"
)

func init() {
	scenarios["guest-list"], licensed["guest-list"] = guestList(), true
	scenarios["guest-list-who"] = guestListWho()
	scenarios["guest-addresses"] = guestAddresses()
	scenarios["guest-networks"] = guestNetworks()
	scenarios["guest-backups"] = guestBackups()
}

const guFleetPath = "/api/v1/vms"

// guFleet is a cluster whose third node is off, with a guest of every sort.
var guFleet = guAll(guAnswers(
	"GET /nodes", list{pveNode("pve1"), pveNode("pve2"), obj{"node": "pve3", "status": "offline"}},
	"GET /cluster/resources", list{
		guGuest("qemu", 100, "pve1", "apps", "prod;web", "name", "web", "cpu", 0.12345, "mem", 1234567890),
		guGuest("qemu", 101, "pve1", "", "", "lock", "migrate", "uptime", 3700),
		guGuest("qemu", 9, "pve2", "", "", "template", 1, "status", "stopped", "uptime", 59, "maxmem", 0),
		guGuest("lxc", 200, "pve2", "", "infra", "netvmid", 5, "status", "paused"),
		guGuest("lxc", 201, "pve2", "apps", "", "status", "stopped"),
		guGuest("qemu", 300, "pve3", "apps", "", "status", "unknown"),
		obj{"type": "qemu", "vmid": 102, "node": "pve1"},
	},
	"GET /nodes/pve1/qemu/100/config", obj{"cpu": "host,flags=+aes", "scsihw": "virtio-scsi-pci", "agent": "0", "bios": "ovmf", "ostype": "l26", "machine": "q35", "meta": "creation-qemu=9.0.2,ctime=1765670400", "onboot": 1, "cores": 4, "sockets": 2, "memory": "4096",
		"description": "The web server\n", "scsi0": "local-lvm:vm-100-disk-0,size=32G", "scsi1": "local-lvm:vm-100-disk-1,size=1.5T,ssd=1", "ide2": "local:iso/a.iso,media=cdrom,size=600M", "efidisk0": "local-lvm:vm-100-disk-2,size=528K", "unused0": "local-lvm:vm-100-disk-3",
		"net0": "virtio=bc:24:11:00:00:01,bridge=vmbr0", "net1": "e1000=BC-24-11-00-00-02,bridge=vmbr0", "net2": "virtio,macaddr=BC:24:11:00:00:01", "net3": "virtio=00:00:00:00:00:00",
		"ipconfig0": "ip=10.0.0.5/24,gw=10.0.0.1,ip6=2001:DB8::5/64", "ipconfig1": "ip=dhcp,ip6=auto", "ipconfig2": "ip=127.0.0.1/8,ip6=fe80::1/64"},
	"GET /nodes/pve1/qemu/101/config", PVERefusal{500, "no"},
	"GET /nodes/pve2/qemu/9/config", obj{"agent": "enabled=1,type=virtio", "memory": 512, "description": "  ", "scsi0": "none"},
	"GET /nodes/pve2/lxc/200/config", obj{"cores": 1, "memory": 512, "ostype": "debian", "rootfs": "local-lvm:vm-200-disk-0,size=8G", "mp0": "local-lvm:vm-200-disk-1,size=100M", "mp1": "/srv,mp=/srv", "net0": "name=eth0,hwaddr=BC:24:11:00:00:09,ip=10.1.1.1/24,ip6=auto"},
	"GET /nodes/pve2/lxc/201/config", obj{"rootfs": "local-lvm:vm-201-disk-0,size=8G", "net0": "name=eth0,ip=manual"},
	"GET /nodes/pve1/qemu/102/config", obj{},
))

func guestList() []Step {
	return append(guStage(),
		tnGet("one connection that is not there", "admin", guFleetPath+"?connId=nope", 200).tnBefore(guAll(guReady("reader: vms:read", "narrow: vms:read", "stranger: tenants:read"), guFleet)),
		tnGet("some guests", "admin", guFleetPath+"?vmids=100,%20200,,x", 200),
		tnGet("all", "admin", guFleetPath, 200),
		tnGet("all again", "admin", guFleetPath+"?connId=*", 200),
		tnGet("read again", "admin", guFleetPath+"?refresh=1", 200).tnBefore(guAnswers(
			"GET /nodes/pve1/qemu/101/config", obj{"agent": 1, "scsi0": "local-lvm:x,size=1G"},
			"GET /nodes/pve1/qemu/100/config", obj{"agent": "1,fstrim_cloned_disks=1", "scsi0": "local-lvm:x,size=20G"},
			"GET /nodes/pve1/qemu/102/config", PVERefusal{500, "no"},
			"GET /nodes/pve1/qemu/100/agent/info", obj{"result": obj{"version": "9.0.2"}},
			"GET /nodes/pve1/qemu/100/agent/get-osinfo", obj{"result": obj{"name": "Debian", "pretty-name": "Debian 13"}},
			"GET /nodes/pve1/qemu/101/agent/info", PVERefusal{500, "QEMU guest agent is not running\n"})),
		tnGet("read again too soon", "admin", guFleetPath+"?refresh=1", 200),
		tnGet("read the list again too soon", "admin", guFleetPath+"?refresh=list", 200),
		tnGet("with the agents", "admin", guFleetPath+"?include=agent&vmids=9,100,101,200", 200),
		tnGet("with the agents again", "admin", guFleetPath+"?include=agent&vmids=9,100,101,200", 200).tnBefore(guAnswers(
			"GET /nodes/pve1/qemu/100/agent/info", obj{}, "GET /nodes/pve1/qemu/100/agent/get-osinfo", PVERefusal{500, "no"})),
		tnGet("with a token", "", guFleetPath, 200).tnWith("reader"),
		tnGet("with a token for the connection", "", guFleetPath, 200).tnWith("narrow"),
		tnGet("with a token for something else", "", guFleetPath, 403).tnWith("stranger"),
	)
}

func guestListWho() []Step {
	grant := func(kind, target string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g2'`)
	}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("while Proxmox is down", "admin", guFleetPath, 200).tnBefore(guAll(guReady(), guFleet, breakPVE(Down))),
		tnGet("nodes that cannot be read", "admin", guFleetPath, 200).tnBefore(guAll(guHealthy, guAnswers("GET /nodes", PVERefusal{500, "no"}))),
		tnGet("guests that cannot be read", "admin", guFleetPath, 200).tnBefore(guAnswers("GET /cluster/resources", PVERefusal{500, "no"})),
		tnGet("one node", "admin", guFleetPath, 200).tnBefore(guAll(guFleet, guAnswers("GET /nodes", list{pveNode("pve1")}))),
		tnGet("as a visitor", "", guFleetPath, 401),
		tnGet("without the permission", "nobody", guFleetPath, 403),
		tnGet("with a grant on another connection", "elsewhere", guFleetPath, 200),
		tnGet("with a grant on a guest", "elsewhere", guFleetPath, 200).tnBefore(grant("vm", "{{conn}}:pve1:qemu:100")),
		tnGet("with a grant on a node", "elsewhere", guFleetPath, 200).tnBefore(grant("node", "{{conn}}:pve1")),
		tnGet("with a grant on a pool", "elsewhere", guFleetPath, 200).tnBefore(grant("pool", "apps")),
		tnGet("with a grant on a tag", "elsewhere", guFleetPath, 200).tnBefore(grant("tag", "infra")),
		tnGet("with a grant on the connection", "elsewhere", guFleetPath, 200).tnBefore(grant("connection", "{{conn}}")),
		tnGet("as the tenant", "acme", guFleetPath, 200),
		tnGet("as the tenant with a grant elsewhere", "acme-else", guFleetPath, 200),
		tnGet("as another tenant", "other", guFleetPath, 200),
		tnLost("without a database", "admin", guFleetPath).tnBut("body.error", tnHidden),
	)
}

// guTwo moves the vDC of acme to a connection with a fixed id, because answers
// use the id as a key.
var guTwo = tnSQL(tnSecondConnection, `UPDATE vdcs SET connection_id = 'c-two' WHERE id = 'v-acme'`)

func guRef(kind, node string, vmid any, status string) obj {
	return obj{"connId": "c-two", "type": kind, "node": node, "vmid": vmid, "status": status}
}

func guestAddresses() []Step {
	const path = "/api/v1/vms/ips"
	ask := func(name, as string, status int, refs ...any) Step {
		return guPost(name, as, path, obj{"vms": append(list{}, refs...)}, status)
	}
	net := func(ip string) obj {
		return obj{"result": list{obj{"name": "lo", "ip-addresses": list{obj{"ip-address": "10.9.9.9", "ip-address-type": "ipv4"}}}, obj{"name": "eth0", "ip-addresses": list{obj{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}, obj{"ip-address": "fe80::1", "ip-address-type": "ipv6"}, obj{"ip-address": ip, "ip-address-type": "ipv4"}}}}}
	}
	refused := PVERefusal{500, "QEMU guest agent is not running\n"}
	web, dns := guRef("qemu", "pve1", 100, "running"), guRef("lxc", "pve2", "200", "running")
	var many list
	for i := range 201 {
		many = append(many, guRef("qemu", "pve1", 1000+i, "stopped"))
	}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		ask("addresses", "admin", 200, web, dns, guRef("qemu", "pve1", 101, "running"), guRef("qemu", "pve1", 102, "running"), guRef("qemu", "pve1", 103, "stopped"), guRef("lxc", "pve2", 201, "running"), guRef("lxc", "pve2", 202, ""), guRef("qemu", "pve1", 104, "running"),
			"x", guRef("other", "pve1", 5, ""), guRef("qemu", "a/b", 5, ""), guRef("qemu", "pve1", "5/6", ""), obj{"connId": 5}, obj{"connId": "nope", "type": "qemu", "node": "pve1", "vmid": 1}).tnBefore(guAll(guReady(), guTwo, guAnswers(
			"GET /nodes/pve1/qemu/100/config", obj{"agent": "1", "ipconfig0": "ip=10.0.0.99/24"}, "GET /nodes/pve1/qemu/100/snapshot", list{obj{"name": "a"}, obj{"name": "current"}},
			"GET /nodes/pve1/qemu/100/agent/network-get-interfaces", net("10.0.0.5"), "GET /nodes/pve1/qemu/100/agent/get-osinfo", obj{"result": obj{"id": "ubuntu", "pretty-name": "Ubuntu 24.04", "version-id": "24.04"}},
			"GET /nodes/pve1/qemu/101/config", obj{"agent": "1", "ipconfig0": "ip=10.0.0.6/24"}, "GET /nodes/pve1/qemu/101/agent/network-get-interfaces", refused, "GET /nodes/pve1/qemu/101/snapshot", list{},
			"GET /nodes/pve1/qemu/102/config", obj{"agent": "0", "ipconfig0": "ip=dhcp"}, "GET /nodes/pve1/qemu/102/snapshot", obj{},
			"GET /nodes/pve1/qemu/103/config", obj{"agent": "1"}, "GET /nodes/pve1/qemu/103/snapshot", list{obj{"name": "b"}},
			"GET /nodes/pve1/qemu/104/config", obj{"agent": "1", "ipconfig0": "ip=10.0.0.7/24"}, "GET /nodes/pve1/qemu/104/agent/network-get-interfaces", obj{"result": list{}}, "GET /nodes/pve1/qemu/104/agent/get-osinfo", refused,
			"GET /nodes/pve2/lxc/200/config", obj{"ostype": "alpine"}, "GET /nodes/pve2/lxc/200/interfaces", list{obj{"name": "lo", "inet": "127.0.0.1/8"}, obj{"name": "eth0", "inet": "10.1.1.9/24"}}, "GET /nodes/pve2/lxc/200/snapshot", list{},
			"GET /nodes/pve2/lxc/201/config", obj{"ostype": "unmanaged", "net0": "name=eth0,ip=10.2.2.2/24"}, "GET /nodes/pve2/lxc/201/interfaces", PVERefusal{500, "no"}))),
		ask("addresses again", "admin", 200, web, dns),
		ask("too many", "admin", 400, many...),
		ask("nothing", "admin", 200),
		guPost("no list", "admin", path, obj{"vms": "x"}, 200),
		tnRaw("no JSON", "admin", "POST", path, "{", 200),
		ask("as a visitor", "", 401, web),
		ask("without the permission", "nobody", 403, web),
		ask("with a grant on another connection", "elsewhere", 200, web, dns),
		ask("with a grant on a pool", "elsewhere", 200, web, dns).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'pool', scope_target = 'apps' WHERE id = 'g2'`)),
		ask("with a grant on a node", "elsewhere", 200, web, dns).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'node', scope_target = 'c-two:pve2' WHERE id = 'g2'`)),
		ask("a guest said to be on that node", "elsewhere", 200, guRef("qemu", "pve2", 100, "running")).tnBut("body.data", guReal, "proxmox", guReal),
		ask("as the tenant", "acme", 200, web, dns),
		ask("as the tenant with a grant elsewhere", "acme-else", 200, web, dns),
		ask("as another tenant", "other", 200, web, dns),
		ask("while Proxmox is down", "admin", 200, guRef("qemu", "pve1", 105, "running")).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		ask("as the tenant while Proxmox is down", "acme", 200, web),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: path, JSON: obj{"vms": list{web}}, NoDatabase: true}.tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

func guestNetworks() []Step {
	const path = "/api/v1/vms/networks"
	ask := func(name, as string, status int, refs ...any) Step {
		return guPost(name, as, path, obj{"vms": append(list{}, refs...)}, status)
	}
	web, dns := guRef("qemu", "pve1", 100, "running"), guRef("lxc", "pve2", "200", "running")
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		ask("networks", "admin", 200, web, dns, guRef("qemu", "pve1", 101, ""), "x", guRef("other", "pve1", 5, ""), guRef("qemu", "a/b", 5, ""), obj{"connId": "nope", "type": "qemu", "node": "pve1", "vmid": 1}).tnBefore(guAll(guReady(), guTwo, guAnswers(
			"GET /nodes/pve1/qemu/100/config", obj{"net10": "virtio=X,bridge=vmbr2", "net0": "virtio=X,bridge=vmbr0,tag=5", "net1": "virtio=X,bridge=lan", "net2": "virtio=X,bridge=wan,tag=9", "net3": "virtio=X,bridge=vmbr1", "net4": "virtio=X", "net5": "virtio=X,bridge=vmbr3,tag=x", "net6": "virtio=X,bridge=lost,tag=0", "net7": "virtio=X,bridge=vmbr4", "net8": "virtio=X,bridge=plain", "net9": "virtio=X,bridge=vmbr5",
				"ipconfig0": "ip=10.0.0.5/24,gw=10.0.0.1", "ipconfig1": "ip=dhcp", "ipconfig2": "ip=10.0.0.6/x"},
			"GET /nodes/pve2/lxc/200/config", obj{"net0": "name=eth0,bridge=vmbr0,ip=10.1.1.1/24", "ipconfig0": "ip=1.2.3.4/24"},
			"GET /cluster/sdn/vnets", list{obj{"vnet": "lan", "alias": "Office", "zone": "vx", "tag": 4242}, obj{"vnet": "wan", "zone": "vl", "tag": "30"}, obj{"vnet": "lost", "zone": "none", "tag": 7}, obj{"vnet": "plain", "zone": "si"}, "x"},
			"GET /cluster/sdn/zones", list{obj{"zone": "vx", "type": "vxlan", "peers": "10.0.0.1"}, obj{"zone": "vl", "type": "vlan"}, obj{"zone": "si", "type": "simple"}},
			"GET /nodes/pve1/network", list{obj{"iface": "bond0", "type": "bond"}, obj{"iface": "bond0.20", "type": "vlan"}, obj{"iface": "uplink", "type": "vlan", "vlan-id": "40"}, obj{"iface": "vmbr0", "type": "bridge", "bridge_ports": "bond0"},
				obj{"iface": "vmbr1", "type": "bridge", "bridge_ports": "bond0.20"}, obj{"iface": "vmbr2", "type": "OVSBridge", "ovs_ports": " uplink  eno1.40 "}, obj{"iface": "vmbr3", "type": "bridge", "bridge_ports": "bond0.20 bond0"},
				obj{"iface": "vmbr4", "type": "bridge", "bridge_ports": "a.20 b.21"}, obj{"iface": "vmbr5", "type": "bridge", "bridge_ports": "a.4095"}, obj{"type": "bridge"}}))),
		ask("without virtual networks", "admin", 200, web).tnBefore(guAnswers("GET /cluster/sdn/vnets", PVERefusal{500, "no"}, "GET /nodes/pve1/network", PVERefusal{500, "no"})),
		ask("without zones", "admin", 200, web).tnBefore(guAnswers("GET /cluster/sdn/vnets", list{obj{"vnet": "lan", "zone": "vx", "tag": 4242}}, "GET /cluster/sdn/zones", PVERefusal{500, "no"})),
		ask("nothing", "admin", 200),
		guPost("no list", "admin", path, obj{"vms": "x"}, 200),
		tnRaw("no JSON", "admin", "POST", path, "{", 500).tnBut("body.error", tnHidden),
		ask("as a visitor", "", 401, web),
		ask("without the permission", "nobody", 403, web),
		ask("with a grant on another connection", "elsewhere", 200, web, dns),
		ask("with a grant on a pool", "elsewhere", 200, web, dns).tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'pool', scope_target = 'apps' WHERE id = 'g2'`)),
		ask("as the tenant", "acme", 200, web, dns),
		ask("as the tenant with a grant elsewhere", "acme-else", 200, web, dns),
		ask("as another tenant", "other", 200, web, dns),
		ask("while Proxmox is down", "admin", 200, web).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		ask("as the tenant while Proxmox is down", "acme", 200, web),
		Step{Name: "without a database", As: "admin", Method: "POST", Path: path, JSON: obj{"vms": list{web}}, NoDatabase: true}.tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

func guestBackups() []Step {
	const path = "/api/v1/guests/100/backups"
	const on = path + "?connectionId={{conn}}"
	grant := func(kind, target string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g2'`)
	}
	server := Step{Name: "add a backup server", As: "admin", Method: "POST", Path: "/api/v1/connections", Status: 201, Save: map[string]string{"pbs conn": "data.id"},
		JSON: obj{"name": "backups", "type": "pbs", "baseUrl": "{{pbs}}", "insecureTLS": true, "apiToken": PBSToken}}
	in := func(s Step, locale string) Step {
		s.Header = map[string]string{"Cookie": "NEXT_LOCALE=" + locale}
		return s
	}
	archive := func(vmid int, name string, more obj) obj {
		o := obj{"volid": "local:backup/" + name, "vmid": vmid, "size": 5368709120, "format": "vma.zst", "content": "backup"}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	storages := list{obj{"storage": "pbs", "type": "pbs", "server": "127.0.0.1", "datastore": "main", "content": "backup"}, obj{"storage": "local", "type": "dir", "content": "iso, backup"}, obj{"storage": "nas", "type": "nfs", "content": "backup"}, obj{"storage": "images", "type": "dir", "content": "images"}, obj{"storage": "cifs", "type": "cifs", "content": "backup"}}
	at := func(storage, node string, more ...any) obj {
		o := obj{"type": "storage", "storage": storage, "node": node}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	guests := list{guGuest("qemu", 100, "pve1", "apps", ""), guGuest("lxc", 200, "pve2", "", ""),
		obj{"type": "node", "node": "pve1", "status": "online"}, obj{"type": "node", "node": "pve2", "status": "online"}, obj{"type": "node", "node": "pve3", "status": "offline"},
		at("local", "pve1", "shared", 0), at("local", "pve2", "shared", 0), at("local", "pve3"), at("nas", "pve1", "shared", 1), at("nas", "pve2", "shared", 1), at("cifs", "pve2")}
	return append(append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"), server),
		tnGet("backups", "admin", path, 200).tnBefore(guAll(guReady(), tnSQL(`INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace) VALUES ('b1', 'v-acme', '{{pbs conn}}', 'main', 'tenant-a'), ('b2', 'v-acme', '{{pbs conn}}', 'gone', '')`),
			guAnswers("GET /cluster/resources", guests, "GET /storage", storages,
				"GET /nodes/pve1/storage/local/content", list{archive(100, "vzdump-qemu-100-2026_01_02-03_04_05.vma.zst", obj{"ctime": 1767323045, "notes": "web", "protected": 1}), archive(100, "vzdump-lxc-100-2026_01_01-03_04_05.tar.zst", nil), archive(100, "other.vma", nil), obj{}},
				"GET /nodes/pve2/storage/local/content", list{archive(100, "vzdump-qemu-100-old.vma", obj{"size": 0}), archive(100, "vzdump-openvz-100-2025_12_31-23_59_59.tar", nil)},
				"GET /nodes/pve2/storage/nas/content", list{archive(100, "vzdump-qemu-100-old.vma", nil)},
				"GET /nodes/pve1/storage/nas/content", list{archive(100, "vzdump-qemu-100-old.vma", nil)},
				"GET /nodes/pve2/storage/cifs/content", PVERefusal{500, "the share is gone\n"}))),
		tnGet("backups of a cluster", "admin", on, 200),
		tnGet("backups with archives", "admin", on+"&scanVzdump=1&node=pve2", 200),
		tnGet("backups of one type", "admin", on+"&scanVzdump=true&type=vm", 200),
		tnGet("backups of the other type", "admin", on+"&scanVzdump=1&type=ct", 200),
		tnGet("without a scan", "admin", on+"&scanVzdump=false", 200),
		tnGet("a scan without a connection", "admin", path+"?scanVzdump=1", 200),
		in(tnGet("in French", "admin", path, 200), "fr"), in(tnGet("in German", "admin", path, 200), "de"), in(tnGet("in Chinese", "admin", path, 200), "zh-CN"),
		in(tnGet("in traditional Chinese", "admin", path, 200), "zh-TW"), in(tnGet("in Korean", "admin", path, 200), "ko"), in(tnGet("in Spanish", "admin", path, 200), "es"), in(tnGet("in another language", "admin", path, 200), "xx"),
		tnGet("a guest without backups", "admin", "/api/v1/guests/5/backups", 200),
		tnGet("a wrong number", "admin", "/api/v1/guests/x/backups", 400),
		tnGet("an unknown connection", "admin", path+"?connectionId=nope", 200),
		tnGet("a cluster that backs up elsewhere", "admin", on, 200).tnBefore(guAnswers("GET /storage", list{obj{"storage": "pbs", "type": "pbs", "server": "10.0.0.1"}, obj{"storage": "p2", "type": "pbs", "fingerprint": "AA:BB"}})),
		tnGet("archives without a list of nodes", "admin", on+"&scanVzdump=1", 200).tnBefore(guAnswers("GET /storage", storages, "GET /cluster/resources", PVERefusal{500, "no list"})),
		tnGet("storages that cannot be read", "admin", on+"&scanVzdump=1", 200).tnBefore(guAnswers("GET /storage", PVERefusal{500, "no storages"}, "GET /cluster/resources", guests)),
		tnGet("a datastore that cannot be read", "admin", path, 200).tnBefore(func(_ testing.TB, s *Side) {
			s.PBS.Answer("GET /admin/datastore", list{obj{"store": "gone"}, obj{"name": "main"}, obj{}})
		}),
		tnGet("as a visitor", "", path, 401),
		tnGet("without the permission", "nobody", path, 403),
		tnGet("with a grant on another connection", "elsewhere", path, 200).tnBut("status", guOwn, "body", guOwn, "backup server", guOwn),
		tnGet("with a grant on another node", "elsewhere", on+"&node=pve2&type=vm", 200).tnBefore(guAll(grant("node", "{{conn}}:pve2"), guAnswers("GET /storage", storages))).tnBut("status", guOwn, "body", guOwn, "backup server", guOwn, "proxmox", guOwn),
		tnGet("with a grant on the guest", "elsewhere", on+"&node=pve1&type=vm&scanVzdump=1", 200).tnBefore(grant("vm", "{{conn}}:pve1:qemu:100")).tnBut("body.data", guReached, "backup server", guReached, "proxmox", guOwn),
		tnGet("as the tenant", "acme", path, 200),
		tnGet("as the tenant with a connection", "acme", on+"&scanVzdump=1", 200),
		tnGet("a guest of nobody as the tenant", "acme", "/api/v1/guests/200/backups?connectionId={{conn}}&type=ct", 404),
		tnGet("as the tenant with a grant elsewhere", "acme-else", on, 200).tnBut("status", guOwn, "body", guOwn, "backup server", guOwn, "proxmox", guOwn),
		tnGet("as another tenant", "other", path, 200),
		tnGet("while Proxmox is down", "admin", on+"&scanVzdump=1", 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("while the backup server is down", "admin", path, 200).tnBefore(func(_ testing.TB, s *Side) { s.PBS.Break(Down) }).tnBut("backup server", tnRepeated),
		tnLost("without a database", "admin", path).tnBut("body.error", tnHidden),
	)
}
