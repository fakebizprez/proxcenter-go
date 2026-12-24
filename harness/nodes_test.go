package harness

import "testing"

func init() {
	scenarios["nodes"] = ndList()
	scenarios["nodes-info"] = ndInfo()
	scenarios["nodes-node-grant"] = ndNodeGrant()
	scenarios["nodes-hardware"] = ndHardware()
}

// ndWarm makes Node read its inventory, which it needs for grants on guests.
func ndWarm(as string) Step { return tnGet("inventory for "+as, as, "/api/v1/inventory", 200) }

func ndList() []Step {
	const trends, status = ndConn + "/trends", ndNode + "/status"
	items := func(timeframe any, nodes ...any) obj {
		out := list{}
		for _, n := range nodes {
			out = append(out, obj{"node": n})
		}
		return obj{"items": out, "timeframe": timeframe}
	}
	steps := ndStage("nobody", "elsewhere", "acme", "other")
	return append(steps,
		tnGet("list while Proxmox is down", "admin", ndConn, 500).tnBefore(breakPVE(Down)).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		tnGet("list", "admin", ndConn, 200).tnBefore(breakPVE(Healthy)),
		tnGet("list again", "admin", ndConn, 200),
		tnGet("list as a visitor", "", ndConn, 401),
		tnGet("list without the permission", "nobody", ndConn, 403),
		tnGet("list with a grant on another connection", "elsewhere", ndConn, 200).tnBut("proxmox", ndOneCopy),
		tnGet("list with a grant on a node", "elsewhere", ndConn, 200).tnBefore(ndScope("node", "{{conn}}:pve2")),
		tnGet("list with a grant on a guest", "elsewhere", ndConn, 200).tnBefore(ndScope("vm", "{{conn}}:pve1:qemu:100")),
		ndWarm("admin"),
		tnGet("list with a grant on a tag", "elsewhere", ndConn, 200).tnBefore(ndScope("tag", "infra")).tnBut("proxmox", ndLive),
		tnGet("list with a grant on a pool", "elsewhere", ndConn, 200).tnBefore(ndScope("pool", "apps")).tnBut("proxmox", ndLive),
		tnGet("list with a grant on an empty pool", "elsewhere", ndConn, 200).tnBefore(ndScope("pool", "none")).tnBut("proxmox", ndLive),
		tnGet("list an unknown connection", "admin", "/api/v1/connections/nope/nodes", 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		tnGet("list as a tenant without a vDC", "other", ndConn, 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		tnGet("list as a tenant with a vDC", "acme", ndConn, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), `DELETE FROM vdc_nodes WHERE id = 'vn2'`)...)).tnBut("proxmox", ndOneCopy),
		tnGet("list as the owner of a cluster", "other", "/api/v1/connections/c-msp/nodes", 200).tnBefore(tnSQL(ndMSP...)),
		tnGet("list the cluster of a tenant", "admin", "/api/v1/connections/c-msp/nodes", 200).tnBut("proxmox", ndOneCopy),
		tnGet("list the provider's cluster as a tenant", "other", ndConn, 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		tnLost("list without a database", "admin", "/api/v1/connections/c-msp/nodes").tnBut("body", ndCrash, "headers.Content-Type", ndCrash),

		tnGet("status", "admin", status, 200),
		tnGet("status as a visitor", "", status, 401),
		tnGet("status without the permission", "nobody", status, 403),
		tnGet("status with a grant on another node", "elsewhere", status, 403).tnBefore(ndScope("node", "{{conn}}:pve2")),
		tnGet("status with a grant on the node", "elsewhere", status, 200).tnBefore(ndScope("node", "{{conn}}:pve1")),
		tnGet("status as a tenant", "acme", status, 200),
		tnGet("status of a node outside the vDC", "acme", ndConn+"/pve2/status", 404),
		tnGet("status of an unknown node", "admin", ndConn+"/pve9/status", 500),
		tnGet("status of a node with an odd name", "admin", ndConn+"/a%2F..%2Fb/status", 500),
		tnSend("reboot", "admin", "POST", status, obj{"command": "reboot"}, 200),
		tnSend("shut down with a grant on the node", "elsewhere", "POST", status, obj{"command": "shutdown"}, 200),
		tnSend("an unknown command", "admin", "POST", status, obj{"command": "halt"}, 400),
		tnSend("a command that is a list", "admin", "POST", status, obj{"command": list{"reboot"}}, 400),
		tnRaw("a command that is broken JSON", "admin", "POST", status, `{`, 400),
		tnRaw("a null command", "admin", "POST", status, `null`, 400),

		tnSend("trends", "admin", "POST", trends, items("hour", "pve1", "pve9"), 200),
		tnSend("trends of a week", "admin", "POST", trends, items("week", "pve1"), 200),
		tnSend("trends of a day", "admin", "POST", trends, items("day", "pve1", "pve1"), 200),
		tnSend("trends of another time", "admin", "POST", trends, items("year&x=1", "pve1", nil, 5), 200),
		tnSend("trends of nothing", "admin", "POST", trends, obj{"items": list{}}, 200),
		tnSend("trends of a text", "admin", "POST", trends, obj{"items": "pve1"}, 200),
		tnRaw("trends of broken JSON", "admin", "POST", trends, `{`, 200),
		tnSend("trends of an unknown connection", "admin", "POST", "/api/v1/connections/nope/nodes/trends", items("hour", "pve1"), 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		tnSend("trends while Proxmox is down", "admin", "POST", trends, items("hour", "pve1"), 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("status while Proxmox is down", "admin", status, 500),
		tnSend("reboot while Proxmox is down", "admin", "POST", status, obj{"command": "reboot"}, 500),
		tnLost("status without a database", "admin", status).tnBut("body.error", tnHidden),
	)
}

func ndInfo() []Step {
	get := func(name, path string, status int) Step { return tnGet(name, "admin", ndNode+path, status) }
	bad := func(name, node, path string, status int) Step {
		return tnGet(name, "admin", ndBad+"/"+node+path, status)
	}
	return append(ndStage(),
		get("updates and version", "/apt", 200).tnBefore(ndRefuser),
		bad("updates a token may not see", "s403", "/apt", 200),
		bad("updates never fetched", "s500t", "/apt", 200),
		bad("updates that fail", "s400", "/apt", 500),
		get("repositories", "/apt/repositories", 200),
		bad("repositories without an answer", "good", "/apt/repositories", 200),
		get("updates", "/updates", 200),
		bad("updates without an answer", "good", "/updates", 200),
		bad("updates refused", "s403", "/updates", 500),
		get("notes", "/notes", 200),
		bad("notes without an answer", "good", "/notes", 200),
		get("report", "/report", 200),
		get("log", "/syslog", 200),
		get("part of the log", "/syslog?limit=5&start=10&since=2025-12-01%2000:00&until=2025-12-14&service=pve%26x", 200),
		bad("log without an answer", "good", "/syslog", 200),
		bad("log refused", "s403", "/syslog", 500),
		get("subscription", "/subscription", 200),
		bad("subscription without an answer", "good", "/subscription", 200),
		get("maintenance", "/maintenance", 200),
		get("maintenance of a node in it", "/maintenance", 200).tnBefore(tnAnswer("GET /cluster/resources", list{obj{"type": "node", "node": "pve2"}, obj{"type": "node", "node": "pve1", "hastate": "maintenance"}})),
		tnGet("maintenance on an unknown connection", "admin", "/api/v1/connections/nope/nodes/pve1/maintenance", 404),
		get("system", "/system", 200),
		get("network of the system", "/system?section=network", 200),
		get("time of the system", "/system?section=time", 200),
		get("an unknown part of the system", "/system?section=nope", 200),
		bad("system without an answer", "good", "/system", 200),
		bad("system refused", "s403", "/system", 200),
		get("containers to download", "/aplinfo", 200),
		bad("no containers to download", "good", "/aplinfo", 200),
		get("notes while Proxmox is down", "/notes", 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		get("updates and version while Proxmox is down", "/apt", 500),
		get("report while Proxmox is down", "/report", 500),
		get("log while Proxmox is down", "/syslog", 500),
		get("maintenance while Proxmox is down", "/maintenance", 500),
		get("subscription while Proxmox is down", "/subscription", 500),
		get("containers while Proxmox is down", "/aplinfo", 500),
		get("updates while Proxmox is down", "/updates", 500),
		get("repositories while Proxmox is down", "/apt/repositories", 500),
		tnLost("notes without a database", "admin", ndNode+"/notes").tnBut("status", ndNoScope, "body.error", ndNoScope),
		tnLost("updates without a database", "admin", ndNode+"/updates").tnBut("status", ndNoScope, "body.error", ndNoScope),
	)
}

// ndNodeGrant is about someone who holds everything on the node pve1 and
// nothing on the rest of the connection.
func ndNodeGrant() []Step {
	get := func(path string, status int) Step {
		return tnGet("read"+path, "elsewhere", ndNode+path, status)
	}
	gained := func(s Step) Step {
		return s.tnBut("status", ndChecksNode, "body", ndChecksNode, "proxmox", ndChecksNode)
	}
	changed := func(s Step) Step {
		return s.tnBut("status", ndChecksNode, "body", ndChecksNode, "proxmox", ndChecksNode, "database", ndChecksNode)
	}
	put := func(path string, body any) Step {
		return tnSend("change"+path, "elsewhere", "PUT", ndNode+path, body, 403)
	}
	job := func(name, method, path string, body any) Step {
		return tnSend(name, "elsewhere", method, ndNode+"/replication"+path, body, 403)
	}
	steps := append(ndStage("elsewhere"),
		gained(get("/disks", 403)).tnBefore(ndDo(tnSQL(ndAddresses), ndScope("node", "{{conn}}:pve1"))),
		gained(get("/notes", 403)), gained(get("/report", 403)), gained(get("/syslog", 403)), gained(get("/system", 403)), gained(get("/updates", 403)), gained(get("/replication", 403)), gained(get("/replication/100-0", 403)),
		get("/sensors", 403).tnBut("status", ndChecksNode, "body", ndChecksNode, "ssh", ndChecksNode, "database", ndKeyFirst),
		get("/check-sshfs", 200).tnBut("database", ndKeyFirst), get("/local-vms", 403), get("/aplinfo", 403), get("/san-luns?storage=san", 403),
		get("/apt", 200), get("/network", 200), get("/subscription", 200), get("/machines", 200), get("/cpu-models", 200), get("/storages", 200), get("/hardware/pci", 200),
		changed(put("/notes", obj{"notes": "mine"})), changed(put("/system", obj{"section": "dns", "data": obj{"search": "x"}})),
		job("replicate to a node without a grant", "POST", "", obj{"guest": 100, "target": "pve2"}),
		changed(job("replicate a guest", "POST", "", obj{"guest": 100, "target": "pve1"})),
		job("replicate a guest of another node", "POST", "", obj{"guest": 200, "target": "pve1"}).tnBut("proxmox", ndChecksNode),
		job("replicate an unknown guest", "POST", "", obj{"guest": 999, "target": "pve1"}).tnBut("proxmox", ndChecksNode),
		changed(job("change a job", "PUT", "", obj{"jobId": "100-0", "rate": 5})),
		job("change a job of another node", "PUT", "", obj{"jobId": "200-0", "rate": 5}).tnBut("proxmox", ndChecksNode),
		changed(job("delete a job", "DELETE", "?jobId=100-0", nil)),
		job("delete a job of another node", "DELETE", "?jobId=200-0", nil).tnBut("proxmox", ndChecksNode),
		changed(job("delete one job", "DELETE", "/100-0", nil)),
		job("delete one job of another node", "DELETE", "/200-0", nil).tnBut("proxmox", ndChecksNode),
		changed(job("run a job", "POST", "/100-0", nil)), changed(job("run a job now", "POST", "/100-0/schedule_now", nil)),
	)
	first := len(ndStage("elsewhere"))
	steps[first].Before = ndDo(steps[first].Before, func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /cluster/replication", list{})
		s.PVE.Answer("POST /cluster/replication", nil)
		s.PVE.Answer("GET /nodes/pve1/replication", list{})
		s.PVE.Answer("GET /nodes/pve1/replication/100-0/log", list{"ok"})
		for _, call := range []string{"PUT /cluster/replication/100-0", "DELETE /cluster/replication/100-0", "POST /nodes/pve1/replication/100-0/schedule_now"} {
			s.PVE.Answer(call, nil)
		}
	})
	return steps
}

func ndHardware() []Step {
	const machines, cpus, disks, local = ndNode + "/machines", ndNode + "/cpu-models", ndNode + "/disks", ndNode + "/local-vms"
	get := func(name, path string, status int) Step { return tnGet(name, "admin", path, status) }
	policy := func(mode string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE vdcs SET cpu_model_mode = '` + mode + `', cpu_allowed_models = '{x86-64-v3,"bad model",host}', cpu_default_model = 'host', cpu_advanced_settings = false`)
	}
	guests := func(_ testing.TB, s *Side) {
		s.PVE.Answer("GET /nodes/pve1/qemu", list{obj{"vmid": 100, "name": "web", "status": "running"}, obj{"vmid": 101, "status": "stopped"}, obj{"vmid": 102, "template": 1}, obj{"vmid": 103, "name": "shared", "status": "running"}, obj{"vmid": 104, "name": "broken", "status": "running"}})
		s.PVE.Answer("GET /nodes/pve1/lxc", list{obj{"vmid": 200, "status": "running"}, obj{"vmid": 201, "name": "plain"}, obj{"vmid": 202, "template": 1}})
		s.PVE.Answer("GET /nodes/pve1/qemu/100/config", obj{"scsi0": "local-lvm:vm-100-disk-0,size=32G", "ide2": "local:iso/x.iso,media=cdrom", "scsihw": "virtio-scsi-pci", "sata1": 5, "net0": "virtio"})
		s.PVE.Answer("GET /nodes/pve1/qemu/101/config", obj{"efidisk0": "local-lvm:vm-101-disk-0"})
		s.PVE.Answer("GET /nodes/pve1/qemu/103/config", obj{"scsi0": "ceph:vm-103-disk-0", "scsi1": "thick:x"})
		s.PVE.Answer("GET /nodes/pve1/lxc/200/config", obj{"rootfs": "local-lvm:subvol-200", "mp0": "nfs:x", "mp1": "local:y", "mpx": 5})
		s.PVE.Answer("GET /nodes/pve1/lxc/201/config", nil)
		s.PVE.Answer("GET /nodes/pve1/replication", list{obj{"id": "100-0", "guest": 100}})
	}
	return append(ndStage("nobody", "elsewhere", "acme", "other"),
		get("machine types", machines, 200).tnBefore(ndRefuser),
		tnGet("machine types as a visitor", "", machines, 401),
		tnGet("machine types without the permission", "nobody", machines, 403),
		tnGet("machine types with a grant on another connection", "elsewhere", machines, 403),
		tnGet("machine types with a grant on a tag, unknown to Node", "elsewhere", machines, 403).tnBefore(ndScope("tag", "prod")).tnBut("status", ndLive, "body", ndLive, "proxmox", ndLive),
		ndWarm("admin"),
		tnGet("machine types with a grant on a tag", "elsewhere", machines, 200).tnBut("proxmox", ndLive),
		tnGet("machine types with a grant on an empty pool", "elsewhere", machines, 403).tnBefore(ndScope("pool", "none")).tnBut("proxmox", ndLive),
		tnGet("processor models with a grant on a pool", "elsewhere", cpus, 200).tnBefore(ndScope("pool", "apps")).tnBut("proxmox", ndLive),
		tnGet("processor models with a grant on a guest", "elsewhere", ndConn+"/pve2/cpu-models", 500).tnBefore(ndScope("vm", "{{conn}}:pve1:qemu:100")).tnBut("proxmox", ndLive),
		tnGet("processor models as a visitor", "", cpus, 401),
		tnGet("processor models without the permission", "nobody", cpus, 403),
		get("processor models", cpus, 200),
		get("no processor models", ndBad+"/good/cpu-models", 200),
		get("no machine types", ndBad+"/good/machines", 200),
		tnGet("processor models without a vDC", "other", cpus, 500),
		tnGet("processor models of a vDC", "acme", cpus, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), `DELETE FROM vdc_nodes WHERE id = 'vn2'`)...)),
		tnGet("processor models chosen for a vDC", "acme", cpus, 200).tnBefore(policy("selected")),
		tnGet("own processor models for a vDC", "acme", cpus, 200).tnBefore(policy("custom")),
		tnGet("machine types of a vDC", "acme", machines, 200),
		tnGet("machine types of a node outside the vDC", "acme", ndConn+"/pve2/machines", 403).tnBefore(tnAnswer("GET /nodes/pve2/capabilities/qemu/cpu", list{})),
		tnGet("processor models of a node outside the vDC", "acme", ndConn+"/pve2/cpu-models", 403),
		tnGet("machine types of a cluster as its owner", "other", "/api/v1/connections/c-msp/nodes/pve1/machines", 200).tnBefore(tnSQL(ndMSP...)),
		get("disks", disks, 200),
		get("volume groups and the state of a disk", disks+"?section=lvm&disk=/dev/sda", 200),
		get("an unknown part of the disks", disks+"?section=nope", 200),
		get("disks without an answer", ndBad+"/good/disks", 200),
		get("disks refused", ndBad+"/s403/disks", 200),
		get("PCI devices", ndNode+"/hardware/pci", 200),
		get("USB devices", ndNode+"/hardware/usb", 200),
		get("PCI devices refused", ndBad+"/s500/hardware/pci", 500),
		get("guests on local disks", local, 200).tnBefore(guests),
		get("no guests on local disks", ndBad+"/good/local-vms", 200),
		get("guests on local disks refused", ndBad+"/s403/local-vms", 500),
		get("guests on local disks of an unknown connection", "/api/v1/connections/nope/nodes/pve1/local-vms", 500).tnBut("body", ndCrash, "headers.Content-Type", ndCrash),
		get("disks while Proxmox is down", disks, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		get("USB devices while Proxmox is down", ndNode+"/hardware/usb", 500),
		get("machine types while Proxmox is down", machines, 500),
		get("processor models while Proxmox is down", cpus, 500),
		tnLost("machine types without a database", "admin", machines).tnBut("body.error", tnHidden),
	)
}
