package harness

import (
	"encoding/base64"
	"testing"
)

func init() {
	scenarios["guest-info"] = guestInfo()
	scenarios["guest-green"] = guestGreen()
	scenarios["guest-screenshot"] = guestScreenshot()
	scenarios["guest-trends"] = guestTrends()
}

func guRunning(kind string, vmid, node string, more obj) func(testing.TB, *Side) {
	o := obj{"status": "running", "uptime": 5000, "pid": 4242}
	for k, v := range more {
		o[k] = v
	}
	return guAnswers("GET /nodes/"+node+"/"+kind+"/"+vmid+"/status/current", o)
}

// guAgent sets what the guest agent of a virtual machine on pve1 answers.
func guAgent(vmid string, interfaces, os, filesystems any) func(testing.TB, *Side) {
	const base = "GET /nodes/pve1/qemu/"
	return guAnswers(base+vmid+"/agent/network-get-interfaces", interfaces, base+vmid+"/agent/get-osinfo", os, base+vmid+"/agent/get-fsinfo", filesystems)
}

func guestInfo() []Step {
	at := func(kind, node, vmid string) string {
		return guConn + "/guests/" + kind + "/" + node + "/" + vmid + "/guest"
	}
	path, theirs := at("qemu", "pve1", "100"), at("lxc", "pve2", "200")
	address := func(ips ...string) obj {
		var list_ list
		for _, ip := range ips {
			kind := "ipv4"
			if len(ip) > 15 {
				kind = "ipv6"
			}
			list_ = append(list_, obj{"ip-address": ip, "ip-address-type": kind})
		}
		return obj{"name": "eth", "ip-addresses": list_}
	}
	nets := obj{"result": list{address("127.0.0.1"), obj{"name": "none"}, address("fe80::1234:5678:9abc", "10.0.0.5"), address("10.0.0.6")}}
	disk := list{obj{"bus-type": "scsi"}}
	refused := PVERefusal{500, "QEMU guest agent is not running\n"}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("a stopped guest", "admin", path, 200).tnBefore(guAll(guReady(), guAnswers("GET /nodes/pve1/qemu/100/status/current", obj{"status": "stopped", "uptime": 0}))),
		tnGet("a running guest", "admin", path, 200).tnBefore(guAll(guRunning("qemu", "100", "pve1", nil), guAgent("100", nets,
			obj{"result": obj{"id": "debian", "name": "Debian GNU/Linux", "pretty-name": "Debian GNU/Linux 13 (trixie)", "version": "13 (trixie)", "version-id": "13", "kernel-release": "6.12.1"}},
			obj{"result": list{obj{"type": "ext4", "total-bytes": 1000, "used-bytes": 400, "disk": disk}, obj{"type": "vfat", "total-bytes": 100, "disk": disk}, obj{"type": "ZFS", "total-bytes": 9999, "used-bytes": 9}, obj{"type": "tmpfs", "total-bytes": 50, "disk": disk}, obj{"type": "ext4"}}}))),
		tnGet("a guest with Windows", "admin", path, 200).tnBefore(guAgent("100", obj{"result": list{}},
			obj{"id": "mswindows", "name": "Microsoft Windows", "version-id": "2022"},
			obj{"result": list{obj{"type": "NTFS", "total-bytes": 1000, "used-bytes": 400}}})),
		tnGet("a guest with another system", "admin", path, 200).tnBefore(guAgent("100", obj{}, obj{"result": obj{"name": "FreeBSD"}}, obj{"result": list{obj{"type": "ufs", "total-bytes": 1000, "used-bytes": 400}, obj{"type": "proc", "total-bytes": 5}}})),
		tnGet("a guest with an agent that says little", "admin", path, 200).tnBefore(guAgent("100", nets, refused, refused)),
		tnGet("a guest that boots", "admin", at("qemu", "pve1", "102"), 200).tnBefore(guAll(guRunning("qemu", "102", "pve1", obj{"uptime": 30}), guAgent("102", refused, nil, nil))),
		tnGet("a guest that has booted", "admin", at("qemu", "pve1", "102"), 200).tnBefore(guAgent("102", nets, obj{}, obj{})),
		tnGet("a guest without an agent", "admin", at("qemu", "pve1", "103"), 200).tnBefore(guAll(guRunning("qemu", "103", "pve1", nil), guAgent("103", refused, nil, nil))),
		tnGet("a guest without an agent, again", "admin", at("qemu", "pve1", "103"), 200).tnBefore(guAgent("103", nets, obj{}, obj{})),
		tnGet("a guest Proxmox does not know", "admin", at("qemu", "pve1", "104"), 200),
		tnGet("a stopped container", "admin", theirs, 200).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/config", obj{"ostype": "debian", "net0": "name=eth0,ip=10.1.1.1/24"}, "GET /nodes/pve2/lxc/200/status/current", obj{"status": "stopped"})),
		tnGet("a running container", "admin", theirs, 200).tnBefore(guAll(guRunning("lxc", "200", "pve2", nil), guAnswers(
			"GET /nodes/pve2/lxc/200/interfaces", list{obj{"name": "lo", "inet": "127.0.0.1/8"}, obj{"name": "eth1"}, obj{"name": "eth0", "inet": "10.1.1.9/24"}}))),
		tnGet("a running container with a fixed address", "admin", theirs, 200).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/interfaces", PVERefusal{500, "no"},
			"GET /nodes/pve2/lxc/200/config", obj{"ostype": "unmanaged", "net0": "name=eth0,ip=dhcp", "net1": "name=eth1,ip=10.2.2.2/24", "net2": "name=eth2,ip=10.3.3.3/24"})),
		tnGet("a running container without a configuration", "admin", theirs, 200).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/config", PVERefusal{500, "no"})),
		tnGet("another type", "admin", at("other", "pve1", "100"), 400),
		tnGet("as a visitor", "", path, 401),
		tnGet("without the permission", "nobody", path, 403),
		tnGet("with a grant on another connection", "elsewhere", path, 403),
		tnGet("with a grant on another node", "acme-else", path, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		tnGet("as the tenant", "acme", path, 200),
		tnGet("a guest of nobody as the tenant", "acme", theirs, 404),
		tnGet("as another tenant", "other", path, 500),
		tnGet("while Proxmox is down", "admin", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("without a database", "admin", path).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

// guRRD gives n samples in the year 2099, so that none is ever too old.
func guRRD(n int, sample func(i int) obj) list {
	var out list
	for i := range n {
		o := sample(i)
		o["time"] = 4070908800 + i*1800
		out = append(out, o)
	}
	return out
}

func guestGreen() []Step {
	const path, rrd = guVM + "/green", "GET /nodes/pve1/qemu/100/rrddata"
	busy := func(cpu, mem float64, on int) list {
		return guRRD(20, func(i int) obj {
			if i >= on {
				return obj{"maxcpu": 4, "maxmem": 8589934592}
			}
			return obj{"cpu": cpu, "mem": mem * 8589934592, "maxcpu": 4, "maxmem": 8589934592}
		})
	}
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("without samples", "admin", path, 200).tnBefore(guAll(guReady(), guAnswers(rrd, list{}))),
		tnGet("with too few samples", "admin", path, 200).tnBefore(guAnswers(rrd, busy(0.5, 0.5, 11)[:11])),
		tnGet("with old samples", "admin", path, 200).tnBefore(guAnswers(rrd, func() list {
			old := busy(0.5, 0.5, 20)
			for i := range old {
				old[i].(obj)["time"] = 1765670400 + i
			}
			return old
		}())),
		tnGet("a busy guest", "admin", path+"?days=7", 200).tnBefore(guAnswers(rrd, busy(0.5, 0.5, 20))),
		tnGet("a busy guest, again", "admin", path+"?days=99", 200),
		tnGet("an idle guest", "admin", path+"?days=0", 200).tnBefore(guAnswers(rrd, busy(0.025, 0.5, 15))),
		tnGet("a guest with too much memory", "admin", path+"?days=x", 200).tnBefore(guAnswers(rrd, busy(0.25, 0.111, 20))),
		tnGet("a guest that hardly runs", "admin", path+"?days=5.9", 200).tnBefore(guAnswers(rrd, busy(0.333, 0.777, 5))),
		tnGet("a guest that never runs", "admin", path+"?days=-3", 200).tnBefore(guAnswers(rrd, busy(0, 0, 0))),
		tnGet("a guest in an efficient datacenter", "acme", path, 200).tnBefore(guAll(guAnswers(rrd, busy(0.9, 0.9, 20)), tnSQL(
			`INSERT INTO datacenters (id, tenant_id, name, pue, electricity_price, currency, co2_factor, tdp_per_core_w, watts_per_gb_ram, overhead_per_node_w, is_default, created_at, updated_at) VALUES ('dc', 'default', 'North', 1.11, 0.31, 'SEK', 0.0123, 12, 0.5, 50, false, now(), now())`,
			`INSERT INTO node_green_config (connection_id, node_name, datacenter_id, tdp_per_core_w, updated_at) VALUES ('{{conn}}', 'pve2', 'dc', 15, now())`),
			guAnswers("GET /nodes/pve2/qemu/100/rrddata", busy(0.9, 0.9, 20)))),
		tnGet("a guest that moved to an efficient datacenter", "acme", guConn+"/guests/qemu/pve2/100/green", 200),
		tnGet("a container", "admin", guCT+"/green", 200).tnBefore(guAnswers("GET /nodes/pve2/lxc/200/rrddata", busy(0.5, 0.5, 20))),
		tnGet("another type", "admin", guConn+"/guests/other/pve1/100/green", 200),
		tnGet("a wrong number", "admin", guConn+"/guests/qemu/pve1/x/green", 400),
		tnGet("samples that cannot be read", "admin", path, 200).tnBefore(guAnswers(rrd, PVERefusal{500, "no"})),
		tnGet("as a visitor", "", path, 401),
		tnGet("without the permission", "nobody", path, 403),
		tnGet("with a grant on another connection", "elsewhere", path, 403),
		tnGet("a guest of nobody as the tenant", "acme", guCT+"/green", 404),
		tnGet("with a grant on the guest", "acme-else", path, 403).tnBefore(guGrant("vm", "{{conn}}:pve1:qemu:100")).tnBut("status", guOrder, "body", guOrder, "proxmox", guOrder),
		tnGet("with a grant on another node", "acme-else", path, 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		tnGet("as another tenant", "other", path, 500),
		tnGet("while Proxmox is down", "admin", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("without a database", "admin", path).tnBefore(guHealthy).tnBut("body.error", tnHidden),
	)
}

func guestScreenshot() []Step {
	at := func(node, vmid string) string { return guConn + "/guests/qemu/" + node + "/" + vmid + "/screenshot" }
	guests := guAnswers("GET /cluster/resources", list{
		guGuest("qemu", 100, "pve1", "apps", ""), guGuest("lxc", 200, "pve2", "", ""), guGuest("qemu", 101, "pve1", "", ""), guGuest("qemu", 102, "pve1", "", ""), guGuest("qemu", 103, "pve1", "", ""), guGuest("qemu", 104, "pve1", "", ""),
	}, "GET /nodes/pve1/qemu/101/config", obj{"vga": "serial0"}, "GET /nodes/pve1/qemu/102/config", obj{"vga": " None "}, "GET /nodes/pve1/qemu/103/config", obj{"vga": "std"},
		"GET /nodes/pve1/network", list{obj{"iface": "vmbr0", "type": "bridge", "address": "127.0.0.1", "gateway": "127.0.0.254"}})
	picture := base64.StdEncoding.EncodeToString(append([]byte("P6\n# frame\n16 8\n255\n"), make([]byte, 16*8*3)...))
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("a container", "admin", guConn+"/guests/lxc/pve2/200/screenshot", 200).tnBefore(guAll(guReady(), guests)),
		tnGet("a wrong number", "admin", at("pve1", "0x"), 400),
		tnGet("as a visitor", "", at("pve1", "100"), 401),
		tnGet("a container as a visitor", "", guConn+"/guests/lxc/pve2/200/screenshot", 401),
		tnGet("without the permission", "nobody", at("pve1", "100"), 403),
		tnGet("with a grant on another connection", "elsewhere", at("pve1", "100"), 403),
		tnGet("a guest with a serial console", "admin", at("pve1", "101"), 200),
		tnGet("a guest with a serial console, again", "admin", at("pve1", "101"), 200),
		tnGet("a guest without a screen", "admin", at("pve1", "102"), 200),
		tnGet("nothing comes back", "admin", at("pve1", "103"), 200),
		tnGet("a picture that is broken", "admin", at("pve1", "103"), 200).tnBefore(guScreen("103", "bm90IGEgcGljdHVyZQ==")),
		tnGet("a picture", "admin", at("pve1", "103"), 200).tnBefore(guScreen("103", picture)).tnBut("body", guPicture),
		tnGet("a picture, again", "admin", at("pve1", "103"), 200).tnBut("body", guPicture),
		tnGet("a guest of nobody as the tenant", "acme", at("pve1", "103"), 404),
		tnGet("a picture as the tenant", "acme", at("pve1", "100"), 200).tnBefore(guScreen("100", picture)).tnBut("body", guPicture),
		tnGet("with a grant on another node", "acme-else", at("pve1", "100"), 403).tnBefore(guGrant("node", "{{conn}}:pve2")),
		tnGet("as another tenant", "other", at("pve1", "100"), 500).tnBut("body", guCaught, "headers", guCaught),
		tnGet("without SSH", "admin", at("pve1", "104"), 200).tnBefore(tnSQL(`UPDATE "Connection" SET "sshEnabled" = false`)),
		tnGet("without SSH on a node the guest has left", "acme-else", at("pve2", "100"), 200),
		tnGet("while Proxmox is down", "admin", at("pve1", "104"), 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("without a database", "admin", at("pve1", "104")).tnBefore(guHealthy).tnBut("body", guCaught, "headers", guCaught),
	)
}

// guScreen sets what the node prints for a picture of a screen.
func guScreen(vmid, output string) func(testing.TB, *Side) {
	return func(_ testing.TB, s *Side) {
		file := "/tmp/pxc-screen-" + vmid + ".ppm"
		s.SSH.Answer("trap 'rm -f "+file+"' EXIT; pvesh create /nodes/localhost/qemu/"+vmid+"/monitor --command 'screendump "+file+"' > /dev/null 2>&1 && base64 -w0 "+file, output)
	}
}

func guestTrends() []Step {
	const path, base = guConn + "/guests/trends", "GET /nodes/pve1/qemu/"
	of := func(items ...any) obj { return obj{"items": list(items)} }
	item := func(kind, node string, vmid any) obj { return obj{"type": kind, "node": node, "vmid": vmid} }
	mine, theirs := item("qemu", "pve1", 100), item("lxc", "pve2", "200")
	post := func(name, as string, body any, status int) Step { return guPost(name, as, path, body, status) }
	return append(guStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		post("trends", "admin", of(mine, theirs), 200).tnBefore(guAll(guReady(), guAnswers(
			base+"100/rrddata", append(guRRD(200, func(i int) obj {
				return obj{"cpu": float64(i%10) / 8, "mem": i, "maxmem": 199, "netin": i, "netout": 1.5, "diskread": 0, "diskwrite": 7}
			}), obj{"cpu": 1}),
			"GET /nodes/pve2/lxc/200/rrddata", guRRD(2, func(int) obj { return obj{"memused": 1, "memtotal": 8} }),
			base+"101/rrddata", PVERefusal{500, "no"}, base+"102/rrddata", nil))),
		post("trends of a day", "admin", obj{"items": list{mine}, "timeframe": "day & night"}, 200),
		post("trends of odd items", "admin", of(item("QEMU", "pve1", "100"), item("", "pve1", 100), obj{}, item("qemu", "pve1", 101), item("qemu", "pve1", 102)), 200),
		post("trends of nothing", "admin", of(), 200),
		post("trends without items", "admin", obj{"items": "x"}, 200),
		tnRaw("trends with broken JSON", "admin", "POST", path, "{", 200),
		tnRaw("trends with null", "admin", "POST", path, "null", 200),
		Step{Name: "trends with details", As: "admin", Method: "POST", Path: path, JSON: of(mine, theirs, item("", "", ""), item("qemu", "pve1", 101), item("qemu", "pve1", 102)), Header: map[string]string{"x-debug": "1"}, Status: 200},
		post("trends of an unknown connection", "admin", of(mine), 200),
		guPost("trends on an unknown connection", "admin", "/api/v1/connections/nope/guests/trends", of(mine), 500).tnBut("body", guCaught, "headers", guCaught),
		post("trends as a visitor", "", of(mine), 401),
		post("trends without the permission", "nobody", of(mine), 403),
		post("trends with a grant on another connection", "elsewhere", of(mine), 403),
		post("trends as the tenant", "acme", of(mine, theirs, item("", "pve1", 100), item("storage", "pve1", 100)), 200),
		post("trends with a grant on a node", "acme-else", of(mine), 403).tnBefore(guGrant("node", "{{conn}}:pve1")),
		post("trends with a grant on the connection", "acme-else", of(mine), 200).tnBefore(guGrant("connection", "{{conn}}")),
		post("trends as another tenant", "other", of(mine), 500).tnBut("body", guCaught, "headers", guCaught),
		tnGet("read trends", "admin", path, 405),
		post("trends as the tenant while Proxmox is down", "acme", of(mine), 503).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		post("trends while Proxmox is down", "admin", of(mine), 200),
		Step{Name: "trends without a database", As: "admin", Method: "POST", Path: path, JSON: of(mine), NoDatabase: true, Before: guHealthy}.tnBut("body", guCaught, "headers", guCaught),
	)
}
