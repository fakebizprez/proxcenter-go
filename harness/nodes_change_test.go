package harness

import "testing"

func init() {
	scenarios["nodes-change"] = ndChange()
	scenarios["nodes-network"], licensed["nodes-network"] = ndNetwork(), true
	scenarios["nodes-replication"] = ndReplication()
	scenarios["nodes-ssh"] = ndSSH()
}

func ndChange() []Step {
	const apt, sub, notes, system, upgrade = ndNode + "/apt", ndNode + "/subscription", ndNode + "/notes", ndNode + "/system", ndNode + "/apt/upgrade"
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, path, body, status)
	}
	return append(ndStage("elsewhere", "other"),
		send("refresh the packages", "POST", apt, nil, 200).tnBefore(ndRefuser),
		send("refresh the packages without the right", "POST", ndBad+"/s403/apt", nil, 403),
		send("refresh the packages in vain", "POST", ndBad+"/s500/apt", nil, 500),
		send("refresh without a task", "POST", ndBad+"/good/apt", nil, 200),
		send("open a terminal for the upgrade", "POST", upgrade, obj{"type": "html5"}, 200).tnBut("body.data.ticket", ndTicket),
		tnRaw("open a terminal with broken JSON", "admin", "POST", upgrade, `{`, 200).tnBut("body.data.ticket", ndTicket),
		tnSend("open a terminal with a grant on the node", "elsewhere", "POST", upgrade, obj{}, 200).tnBefore(ndScope("node", "{{conn}}:pve1")).tnBut("body.data.ticket", ndTicket),
		tnSend("open a terminal without the console", "elsewhere", "POST", upgrade, obj{}, 200).tnBefore(tnSQL(`DELETE FROM rbac_role_permissions WHERE role_id = 'r_all' AND permission_id = (SELECT id FROM rbac_permissions WHERE name = 'node.console')`)).tnBut("status", ndTicket, "body", ndTicket, "proxmox", ndTicket, "database", ndTicket),
		send("open a terminal that Proxmox refuses", "POST", ndBad+"/s403/apt/upgrade", obj{}, 500),
		send("check the subscription", "POST", sub, nil, 200),
		send("set the subscription", "PUT", sub, obj{"key": "pve1c-0123 &x"}, 200),
		send("set no subscription", "PUT", sub, obj{"key": ""}, 400),
		tnRaw("set a subscription with broken JSON", "admin", "PUT", sub, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		send("delete the subscription", "DELETE", sub, nil, 200),
		send("set a subscription Proxmox refuses", "PUT", ndBad+"/s400e/subscription", obj{"key": "x"}, 500),
		send("delete a subscription without an answer", "DELETE", ndBad+"/good/subscription", nil, 200),
		send("write notes", "PUT", notes, obj{"notes": "# New\nline é"}, 200),
		send("empty the notes", "PUT", notes, obj{"notes": nil}, 200),
		send("write a number as notes", "PUT", notes, obj{"notes": 5}, 200),
		tnRaw("write notes with broken JSON", "admin", "PUT", notes, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("write null notes", "admin", "PUT", notes, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		send("write notes on an unknown connection", "PUT", "/api/v1/connections/nope/nodes/pve1/notes", obj{"notes": "x"}, 500),
		send("change the name servers", "PUT", system, obj{"section": "dns", "data": obj{"search": "a", "dns1": "1.1.1.1", "dns2": "", "dns3": "9.9.9.9"}}, 200),
		send("change the hosts", "PUT", system, obj{"section": "hosts", "data": obj{"data": "127.0.0.1 localhost\n", "digest": "89ab"}}, 200),
		send("change the time zone", "PUT", system, obj{"section": "time", "data": obj{"timezone": "UTC"}}, 200),
		send("change the options", "PUT", system, obj{"section": "options", "data": obj{"description": "", "wakeonlan": nil, "startall-onboot-delay": 0}}, 200),
		send("change an unknown part", "PUT", system, obj{"section": "nope", "data": obj{"x": 1}}, 400),
		send("change nothing", "PUT", system, obj{"section": "dns"}, 400),
		send("change the name servers to a text", "PUT", system, obj{"section": "dns", "data": "x"}, 200).tnBut("proxmox", "Node finds the search function every JavaScript text has. Go finds no field."),
		send("change a system that Proxmox protects", "PUT", ndBad+"/s403/system", obj{"section": "dns", "data": obj{"search": "a"}}, 500),
		tnRaw("change the system with broken JSON", "admin", "PUT", system, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("write notes as the owner of a cluster", "other", "PUT", "/api/v1/connections/c-msp/nodes/pve1/notes", obj{"notes": "x"}, 200).tnBefore(tnSQL(ndMSP...)),
		tnSend("write notes on the provider's cluster as a tenant", "other", "PUT", notes, obj{"notes": "x"}, 500),
		send("write notes while Proxmox is down", "PUT", notes, obj{"notes": "x"}, 500).tnBefore(breakPVE(Down)),
		send("refresh the packages while Proxmox is down", "POST", apt, nil, 500),
		send("set the subscription while Proxmox is down", "PUT", sub, obj{"key": "k"}, 500),
		send("delete the subscription while Proxmox is slow", "DELETE", sub, nil, 500).tnBefore(breakPVE(Slow)),
		send("write notes without a database", "PUT", notes, obj{"notes": "x"}, 0).tnBefore(breakPVE(Healthy)).ndLost().tnBut("status", ndNoScope, "body.error", ndNoScope),
	)
}

func (s Step) ndLost() Step { s.NoDatabase = true; return s }

func ndNetwork() []Step {
	const path, one = ndNode + "/network", ndNode + "/network/vmbr0"
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, path, body, status)
	}
	bridge := obj{"iface": "vmbr9", "type": "bridge", "address": "10.1.0.1", "netmask": "", "autostart": true, "bridge_ports": "nic1 nic2", "bridge_vlan_aware": 1, "vlan-id": 5, "comments": "a&b", "unknown": 1, "mtu": nil}
	full := func(kind string) obj {
		return obj{"type": kind, "address": "10.0.0.11/24", "netmask": "24", "address6": "fd00::1/64", "netmask6": 64, "gateway": "10.0.0.1", "mtu": 1500, "comments": "", "autostart": 0, "bridge_ports": "nic0", "bridge_vlan_aware": false, "bridge_stp": "on",
			"bond_mode": "802.3ad", "bond-primary": "nic0", "bond_xmit_hash_policy": "layer2", "slaves": "nic0 nic1", "vlan-id": 5, "vlan-raw-device": "nic0", "ovs_bridge": "vmbr1", "ovs_ports": "x", "ovs_tag": 7}
	}
	return append(ndStage("elsewhere", "other"),
		tnGet("interfaces", "admin", path, 200).tnBefore(ndDo(ndRefuser, tnTokens("reader: nodes:read", "writer: network:write", "narrow: network:write", "stranger: tenants:read"))),
		tnGet("no interfaces", "admin", ndBad+"/good/network", 200),
		tnGet("one interface", "admin", one, 200),
		tnGet("an unknown interface", "admin", path+"/nope", 500),
		tnGet("an interface with an odd name", "admin", path+"/a%2Fb", 500),
		tnGet("an interface without an answer", "admin", ndBad+"/good/network/x", 200),
		send("add a bridge", "POST", path, bridge, 200),
		send("add nothing", "POST", path, obj{}, 200),
		tnRaw("add with broken JSON", "admin", "POST", path, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("add null", "admin", "POST", path, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		send("add what Proxmox refuses", "POST", ndBad+"/s400e/network", bridge, 500),
		send("change a bridge", "PUT", one, full("bridge"), 200),
		send("change a bond", "PUT", one, full("bond"), 200),
		send("change a VLAN", "PUT", one, full("vlan"), 200),
		send("change an OVS bridge", "PUT", one, full("OVSBridge"), 200),
		send("change an OVS port", "PUT", one, full("OVSIntPort"), 200),
		send("change a card", "PUT", one, obj{"type": "eth", "address": "10.0.0.5", "netmask": "255.255.255.0"}, 200),
		send("change without a type", "PUT", one, obj{"mtu": 9000}, 200),
		send("change to a type that is a number", "PUT", one, obj{"type": 5}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		send("apply", "PUT", path, nil, 200),
		send("undo", "DELETE", path, nil, 200),
		send("delete an interface", "DELETE", one, nil, 200),
		send("delete an unknown interface", "DELETE", path+"/nope", nil, 500),
		send("apply what Proxmox refuses", "PUT", ndBad+"/s500/network", nil, 500),
		tnSend("apply with a grant on the node", "elsewhere", "PUT", path, nil, 200).tnBefore(ndScope("node", "{{conn}}:pve1")),
		tnSend("apply with a grant on another node", "elsewhere", "PUT", path, nil, 403).tnBefore(ndScope("node", "{{conn}}:pve2")),
		tnGet("interfaces with a token that reads nodes", "", path, 403).tnWith("reader"),
		tnGet("interfaces with a token", "", path, 200).tnWith("writer"),
		tnGet("one interface with a token", "", one, 200).tnWith("narrow"),
		tnSend("add with a token", "", "POST", path, bridge, 200).tnWith("writer"),
		tnSend("add with a token that reads", "", "POST", path, bridge, 403).tnWith("reader"),
		tnSend("change with a token", "", "PUT", one, obj{"type": "eth"}, 200).tnWith("narrow"),
		tnSend("apply with a token", "", "PUT", path, nil, 200).tnWith("narrow"),
		tnSend("undo with a token", "", "DELETE", path, nil, 200).tnWith("writer"),
		tnSend("delete with a token", "", "DELETE", one, nil, 200).tnWith("writer"),
		tnSend("apply with a token for another connection", "", "PUT", ndBad+"/good/network", nil, 403).tnWith("narrow"),
		tnGet("interfaces with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("interfaces of a cluster as its owner", "other", "/api/v1/connections/c-msp/nodes/pve1/network", 200).tnBefore(tnSQL(ndMSP...)),
		tnGet("interfaces of the provider as a tenant", "other", path, 500),
		tnGet("interfaces while Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		send("add while Proxmox is down", "POST", path, bridge, 500),
		tnGet("one interface while Proxmox is slow", "admin", one, 500).tnBefore(breakPVE(Slow)),
		tnLost("interfaces without a database", "admin", path).tnBefore(breakPVE(Healthy)).tnBut("status", ndNoScope, "body.error", ndNoScope),
	)
}

func ndReplication() []Step {
	const path = ndNode + "/replication"
	const one = path + "/100-0"
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, path, body, status)
	}
	jobs := func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /nodes/pve1/replication", list{obj{"id": "100-0", "type": "local", "guest": 100, "target": "pve2", "schedule": "*/15", "rate": 10, "comment": "c", "last_sync": 1765670400, "last_try": 1765670400, "next_sync": 1765671300, "duration": 2.5, "fail_count": 0},
			obj{"id": "101-0", "guest": 101, "target": "pve2", "disable": 1, "fail_count": 3, "error": "broken"}, obj{"id": "102-0", "guest": 102, "last_sync": 0}})
		s.PVE.Answer("GET /nodes/pve1/qemu", list{obj{"vmid": 101, "name": "b", "status": "stopped"}, obj{"vmid": 100, "name": "a", "status": "running"}})
		s.PVE.Answer("GET /nodes/pve1/lxc", list{obj{"vmid": 99, "name": "ct", "status": "running"}})
		s.PVE.Answer("GET /cluster/replication", list{obj{"id": "100-0", "guest": 100}, obj{"id": "100-4", "guest": "100"}, obj{"id": "7-9", "guest": 7}})
		s.PVE.Answer("POST /cluster/replication", nil)
		s.PVE.Answer("PUT /cluster/replication/100-0", nil)
		s.PVE.Answer("DELETE /cluster/replication/100-0", nil)
		s.PVE.Answer("GET /nodes/pve1/replication/100-0/log", list{"plain", obj{"n": 1, "t": "started"}, obj{"n": 2, "t": ""}})
		s.PVE.Answer("POST /nodes/pve1/replication/100-0/schedule_now", nil)
	}
	return append(ndStage("other"),
		tnGet("jobs", "admin", path, 200).tnBefore(ndDo(jobs, ndRefuser)),
		tnGet("jobs of a guest", "admin", path+"?guest=101", 200),
		tnGet("no jobs", "admin", ndBad+"/good/replication", 200),
		tnGet("jobs refused", "admin", ndBad+"/s403/replication", 500),
		tnGet("jobs of an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/replication", 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		send("add a job", "POST", path, obj{"guest": 100, "target": "pve2", "schedule": "*/30", "rate": 5, "comment": "new", "enabled": false}, 200),
		send("add the first job of a guest", "POST", path, obj{"guest": "300", "target": "pve2", "enabled": true}, 200),
		send("add a job without a target", "POST", path, obj{"guest": 100}, 400),
		send("add a job for a guest that is no number", "POST", path, obj{"guest": "1;2", "target": "pve2"}, 400),
		tnRaw("add a job with broken JSON", "admin", "POST", path, `{`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("add a null job", "admin", "POST", path, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		send("add a job without a list of jobs", "POST", ndBad+"/good/replication", obj{"guest": 100, "target": "pve2"}, 200),
		send("change a job", "PUT", path, obj{"jobId": "100-0", "schedule": "daily", "rate": 5, "comment": "x", "enabled": true}, 200),
		send("empty a job", "PUT", path, obj{"jobId": "100-0", "rate": "", "comment": nil, "enabled": false}, 200),
		send("change nothing of a job", "PUT", path, obj{"jobId": "100-0"}, 200),
		send("change no job", "PUT", path, obj{}, 400),
		send("change a job with a wrong id", "PUT", path, obj{"jobId": "100-0/../x"}, 400),
		send("change a job whose id is a number", "PUT", path, obj{"jobId": 100}, 400),
		send("change an unknown job", "PUT", path, obj{"jobId": "5-5"}, 500),
		send("delete a job", "DELETE", path+"?jobId=100-0", nil, 200),
		send("delete no job", "DELETE", path, nil, 400),
		send("delete a job with a wrong id", "DELETE", path+"?jobId=x", nil, 400),
		send("delete an unknown job", "DELETE", path+"?jobId=5-5", nil, 500),
		tnGet("log of a job", "admin", one, 200),
		tnGet("part of the log", "admin", one+"?limit=5", 200),
		tnGet("log with a limit that names something else", "admin", one+"?limit=5%26start=3", 200).tnBut("proxmox", "Node copies the limit into its request as it is. Go escapes it."),
		tnGet("log of a wrong job", "admin", path+"/x", 400),
		tnGet("log of an unknown job", "admin", path+"/5-5", 500),
		send("run a job", "POST", one, nil, 200),
		send("run a wrong job", "POST", path+"/x", nil, 400),
		send("run an unknown job", "POST", path+"/5-5", nil, 500),
		send("run a job now", "POST", one+"/schedule_now", nil, 200),
		send("run a wrong job now", "POST", path+"/x/schedule_now", nil, 400),
		send("run an unknown job now", "POST", path+"/5-5/schedule_now", nil, 500),
		send("delete one job", "DELETE", one, nil, 200),
		send("delete a wrong job", "DELETE", path+"/x", nil, 400),
		send("delete one unknown job", "DELETE", path+"/5-5", nil, 500),
		tnSend("run a job as the owner of a cluster", "other", "POST", "/api/v1/connections/c-msp/nodes/pve1/replication/100-0", nil, 200).tnBefore(tnSQL(ndMSP...)),
		tnSend("run a job of the provider as a tenant", "other", "POST", one, nil, 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		send("add a job while Proxmox is down", "POST", path, obj{"guest": 100, "target": "pve2"}, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		send("delete a job while Proxmox is down", "DELETE", one, nil, 500),
		tnGet("jobs while Proxmox is down", "admin", path, 500),
		tnLost("jobs without a database", "admin", path).tnBefore(breakPVE(Healthy)).tnBut("status", ndNoScope, "body.error", ndNoScope),
	)
}

func ndSSH() []Step {
	const maintenance, upgrade, reboot, sensors, sshfs = ndNode + "/maintenance", ndNode + "/upgrade", ndNode + "/upgrade/reboot", ndNode + "/sensors", ndNode + "/check-sshfs"
	send := func(name, method, path string, body any, status int) Step {
		return tnSend(name, "admin", method, path, body, status)
	}
	get := func(name, path string, status int) Step { return tnGet(name, "admin", path, status) }
	says := func(command, output string) func(testing.TB, *Side) {
		return func(_ testing.TB, s *Side) { s.SSH.Answer(command, output) }
	}
	const hwmon = "grep -H . /sys/class/hwmon/hwmon*/name /sys/class/hwmon/hwmon*/temp*_label /sys/class/hwmon/hwmon*/temp*_input 2>/dev/null || true"
	return append(ndStage("elsewhere", "other"),
		get("sensors", sensors, 200).tnBefore(ndDo(tnSQL(ndAddresses), ndRefuser, says(hwmon, "/sys/class/hwmon/hwmon3/name:k10temp\n/sys/class/hwmon/hwmon3/temp1_label:Tctl\n/sys/class/hwmon/hwmon3/temp1_input:59750\n"+
			"/sys/class/hwmon/hwmon10/name:nvme\n/sys/class/hwmon/hwmon10/temp1_input:61850\n/sys/class/hwmon/hwmon2/name:nvme\n/sys/class/hwmon/hwmon2/temp10_input:41000\n/sys/class/hwmon/hwmon2/temp2_input:40950\n/sys/class/hwmon/hwmon4/name:nct6798\n/sys/class/hwmon/hwmon4/temp1_input:-60000\n/sys/class/hwmon/hwmon4/temp2_input:x\n/sys/class/hwmon/hwmon4/temp3_input:33000\n/sys/class/hwmon/hwmon5/temp1_input:30000\nnoise\n"))),
		get("sensors again", sensors, 200),
		get("no sensors", ndConn+"/pve2/sensors", 200).tnBefore(says(hwmon, "")),
		get("sensors without SSH", ndBad+"/good/sensors", 200),
		get("sensors of an unknown connection", "/api/v1/connections/nope/nodes/pve1/sensors", 500),
		get("SSHFS is missing", sshfs, 200),
		get("SSHFS is there", sshfs, 200).tnBefore(says("which sshfs", "/usr/bin/sshfs\n")),
		get("SSHFS without SSH", ndBad+"/good/check-sshfs", 200),
		tnGet("SSHFS with a grant on the node", "elsewhere", sshfs, 200).tnBefore(ndScope("node", "{{conn}}:pve1")),
		tnGet("SSHFS with a grant on another node", "elsewhere", sshfs, 200).tnBefore(ndScope("node", "{{conn}}:pve2")).tnBut("status", tnRule1, "body", tnRule1, "ssh", tnRule1),
		send("start maintenance", "POST", maintenance, nil, 200),
		send("end maintenance", "DELETE", maintenance, nil, 200),
		send("maintenance without SSH", "POST", ndBad+"/good/maintenance", nil, 500),
		send("maintenance of a node with an odd name", "POST", ndConn+"/a%3Bb/maintenance", nil, 400),
		send("maintenance on an unknown connection", "POST", "/api/v1/connections/nope/nodes/pve1/maintenance", nil, 404),
		tnSend("maintenance with a grant on the node", "elsewhere", "POST", ndConn+"/pve2/maintenance", nil, 200),
		tnSend("maintenance with a grant on another node", "elsewhere", "POST", maintenance, nil, 403),
		send("upgrade a machine without a name", "POST", upgrade, obj{}, 409),
		send("upgrade the wrong machine", "POST", upgrade, obj{}, 409).tnBefore(says("hostname -s", "pve7\n")),
		send("upgrade", "POST", upgrade, nil, 200).tnBefore(says("hostname -s", "PVE1.lab\n")),
		send("upgrade and reboot", "POST", upgrade, obj{"auto_reboot": "yes"}, 200),
		tnRaw("upgrade with a null body", "admin", "POST", upgrade, `null`, 200),
		send("upgrade without SSH", "POST", ndBad+"/good/upgrade", obj{}, 502),
		send("upgrade on an unknown connection", "POST", "/api/v1/connections/nope/nodes/pve1/upgrade", obj{}, 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		send("reboot", "POST", reboot, nil, 200),
		send("reboot without SSH", "POST", ndBad+"/good/upgrade/reboot", nil, 502),
		tnSend("reboot with a grant on another node", "elsewhere", "POST", reboot, nil, 403),
		get("state of the upgrade", upgrade, 200),
		get("state of the upgrade without SSH", ndBad+"/good/upgrade", 500),
		tnSend("maintenance as the owner of a cluster", "other", "POST", "/api/v1/connections/c-msp/nodes/pve1/maintenance", nil, 500).tnBefore(tnSQL(ndMSP...)),
		send("maintenance with a wrong password", "POST", maintenance, nil, 500).tnBefore(tnSQL(`UPDATE "Connection" SET "sshPassEnc" = "apiTokenEnc" WHERE id = '{{conn}}'`)),
		get("state of the upgrade with a wrong password", upgrade, 500),
		send("maintenance without a database", "POST", maintenance, nil, 0).ndLost().tnBut("status", ndNoScope, "body.error", ndNoScope),
	)
}
