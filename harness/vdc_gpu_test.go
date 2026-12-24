package harness

import "testing"

func init() { scenarios["vdc-gpu"], licensed["vdc-gpu"] = vdcGPU(), true }

// tnGPUs gives pve1 graphics cards of two models, one that splits into virtual
// ones and one that only shows the console.
func tnGPUs(_ testing.TB, s *Side) {
	card := func(id, class, vendor, device, name string, more ...any) obj {
		o := obj{"id": id, "class": class, "vendor": vendor, "device": device, "device_name": name, "vendor_name": "NVIDIA Corporation", "iommugroup": 5}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	s.PVE.Answer("GET /nodes/pve1/hardware/pci", list{
		card("0000:41:00.0", "0x030200", "0x10de", "0x2204", "GA102 [RTX 3090]", "mdev", 1), card("0000:01:00.1", "0x040300", "0x10de", "0x1aef", "Audio"), card("0000:01:00.0", "0x030000", "0x10de", "0x2204", "GA102 [RTX 3090]"),
		card("0000:02:00.0", "0x030000", "0x10DE", "0x2204", ""), card("0000:81:00.0", "0x030200", "0x10de", "0x20b5", "A100"), card("0000:81:00.4", "0x030200", "0x10de", "0x20b5", "A100", "physfn", "0000:81:00.0", "mdev", true),
		card("0000:81:01.0", "0x030200", "0x10de", "0x20b5", "A100", "physfn", "0000:81:00.0"), obj{"id": "0000:03:00.0", "class": "0x030000", "vendor": "0x1a03", "device": "0x2000"}, obj{"id": "0000:04:00.0", "class": "0x030000", "vendor": "0x1002", "device": "0x744c"},
		obj{"id": "odd", "class": "0x030000"}, card("0000:05:00.0", "0x020000", "0x8086", "0x1572", "X710"), card("0000:06:00.0", "0x030000", "0x1002", "0x744c", "Navi 31"),
	})
	s.PVE.Answer("GET /cluster/mapping/pci", list{
		obj{"id": "rtx", "map": list{"node=pve1,path=0000:41:00.0,id=10de:2204", "node=pve1,path=0000:02:00,id=10de:2204", "node=pve2,path=0000:01:00"}}, obj{"id": "a100", "mdev": 1, "map": list{obj{"node": "pve1", "path": "0000:81:00.4;0000:81:01.0"}}},
		obj{"id": "empty"}, obj{"map": list{}}, "odd"})
	vm := func(id any, pool, status string, more ...any) obj {
		o := obj{"id": "qemu/x", "type": "qemu", "vmid": id, "name": "vm", "node": "pve1", "status": status, "pool": pool}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	s.PVE.Answer("GET /cluster/resources", list{vm(105, "other", "running"), vm(100, "apps", "stopped"), vm(101, "apps", "running"), vm(102, "apps", "stopped", "template", 1), vm(103, "apps", "running"), vm(104, "apps", "stopped"), vm(106, "apps", "running", "node", "pve2"), obj{"type": "lxc", "vmid": 200, "node": "pve2"}})
	pending := func(id string, rows ...any) { s.PVE.Answer("GET /nodes/pve1/qemu/"+id+"/pending", list(rows)) }
	pending("100", obj{"key": "hostpci1", "value": "mapping=rtx"}, obj{"key": "hostpci0", "value": "0000:01:00.0,pcie=1"}, obj{"key": "name", "value": "web"})
	pending("101", obj{"key": "hostpci0", "value": "mapping=rtx,pcie=1", "delete": 1}, obj{"key": "memory", "value": "1", "delete": 1})
	pending("102", obj{"key": "hostpci0", "value": "host=06:00"})
	pending("103", obj{"key": "hostpci0", "value": "mapping=a100,mdev=nvidia-471"}, obj{"key": "hostpci1", "pending": "host=0000:99:00.0"})
	s.PVE.Answer("GET /nodes/pve1/qemu/104/config", obj{"hostpci2": "host=0000:04:00.0;0000:06:00.0", "hostpcix": "host=01:00", "hostpci3": 5})
}

func vdcGPU() []Step {
	const quota, candidates, hours = "/api/v1/vdcs/v-acme/gpu/quota", "/api/v1/vdcs/v-acme/gpu/candidates", "/api/v1/vdcs/v-acme/gpu/hours"
	const once = "Node keeps what it read about the cards of a cluster for a minute. Go reads it each time."
	const lost = "Node says that the vDC does not exist when it cannot look it up."
	line := func(kind, model, profile string, count any) obj {
		return obj{"kind": kind, "modelKey": model, "modelName": " Card ", "profileName": profile, "count": count}
	}
	put := func(name, as string, entries any, status int) Step {
		return tnSend(name, as, "PUT", quota, obj{"entries": entries}, status)
	}
	grant := func(kind, target string) func(testing.TB, *Side) {
		return tnSQL(`UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g4'`)
	}
	members := tnAnswer("GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 101, "name": "b", "status": "running", "node": "pve1", "tags": "prod;web"}, obj{"type": "qemu", "vmid": "20", "node": "pve2"}, obj{"type": "qemu", "vmid": 102, "template": 1, "node": "pve1"}, obj{"type": "lxc", "vmid": 200}, obj{"type": "storage"}}})
	return append(tnStage("nobody", "elsewhere", "acme", "acme-else", "other"),
		tnGet("quota without cards", "admin", quota, 200).tnBefore(tnBoth(tnSQL(tnAcmeVDC...), tnTokens("reader: vdcs:read", "writer: vdcs:write", "narrow: vdcs:read", "stranger: tenants:read"))),
		tnGet("candidates without a quota", "acme", candidates, 404),
		put("save", "admin", list{line("whole", "0x10de:0x2204", "", 1), line("vgpu", "0x10de:0x20b5", "A100-20C", 2), line("whole", "0x1002:0x744c", "", 3)}, 200).tnBut("proxmox", once),
		put("save something else with a token", "", list{line("whole", "0x10de:0x2204", "", 2)}, 200).tnWith("writer").tnBut("proxmox", once),
		put("save a line twice", "admin", list{line("whole", "0x10de:0x2204", "", 1), line("whole", "0x10de:0x2204", "", 2)}, 400),
		put("save an unknown kind", "admin", list{line("half", "0x10de:0x2204", "", 1)}, 400),
		put("save a wrong model", "admin", list{line("whole", "10de:2204", "", 1)}, 400),
		put("save a card with a profile", "admin", list{line("whole", "0x10de:0x2204", "A100-20C", 1)}, 400),
		put("save a virtual card without a profile", "admin", list{line("vgpu", "0x10de:0x2204", "", 1)}, 400),
		put("save too many", "admin", list{line("whole", "0x10de:0x2204", "", 65)}, 400),
		put("save half a card", "admin", list{line("whole", "0x10de:0x2204", "", 0.5)}, 400),
		put("save no list", "admin", nil, 400),
		tnRaw("save unreadable JSON", "admin", "PUT", quota, "{", 400),
		put("save as a visitor", "", list{}, 401),
		put("save without the permission", "nobody", list{}, 403),
		put("save with a grant on another connection", "elsewhere", list{}, 403),
		put("save as a tenant", "acme", list{}, 404),
		put("save with a token that reads", "", list{}, 403).tnWith("reader"),
		tnSend("save for an unknown vDC", "admin", "PUT", "/api/v1/vdcs/nope/gpu/quota", obj{"entries": list{}}, 404),
		tnGet("quota as a visitor", "", quota, 401),
		tnGet("quota without the permission", "nobody", quota, 403),
		tnGet("quota as a tenant", "acme", quota, 404),
		tnGet("quota with a token", "", quota, 200).tnWith("reader").tnBut("proxmox", once),
		tnGet("quota with a token for something else", "", quota, 403).tnWith("stranger"),
		tnGet("candidates", "acme", candidates, 200).tnBefore(members),
		tnGet("candidates as the provider", "admin", candidates, 200),
		tnGet("candidates as a visitor", "", candidates, 401),
		tnGet("candidates without the permission", "nobody", candidates, 200),
		tnGet("candidates with a grant on another connection", "acme-else", candidates, 200),
		tnGet("candidates with a grant on a tag", "acme-else", candidates, 200).tnBefore(grant("tag", "prod")),
		tnGet("candidates with a grant on the pool", "acme-else", candidates, 200).tnBefore(grant("pool", "apps")),
		tnGet("candidates as another tenant", "other", candidates, 404),
		tnGet("hours of a month", "acme", hours+"?month=2026-02", 200).tnBefore(tnSQL(`INSERT INTO gpu_usage_hours (id, hour, connection_id, connection_name, node, vmid, vm_name, device_key, model_key, model_name, mdev, vdc_id, running_seconds, reserved_seconds) VALUES
			('h1', '2026-02-01', 'c', 'lab', 'pve1', 100, 'old', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, 'v-acme', 3600, 3600), ('h2', '2026-02-28 23:00', 'c', 'lab', 'pve1', 100, 'web', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, 'v-acme', 100, 3600),
			('h3', '2026-02-02', 'c', 'lab', 'pve2', 101, 'db', 'c:pve2:0000:81:00', '0x10de:0x20b5', 'A100', 'nvidia-471', 'v-acme', 3700, 3700), ('h4', '2026-03-01', 'c', 'lab', 'pve1', 100, 'late', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, 'v-acme', 1, 1),
			('h5', '2026-02-02', 'c', 'lab', 'pve1', 9, 'theirs', 'c:pve1:0000:01:00', '0x10de:0x2204', 'GA102', NULL, 'v-else', 1, 1), ('h6', '2026-02-03', 'c', 'lab', 'pve1', 7, 'a', 'c', '0x10de:0x2204', 'GA102', NULL, 'v-acme', 3700, 0)`)),
		tnGet("hours with a grant on a node", "acme-else", hours+"?month=2026-02", 200).tnBefore(grant("node", "{{conn}}:pve2")),
		tnGet("hours with a grant on a tag", "acme-else", hours+"?month=2026-02", 200).tnBefore(grant("tag", "prod")),
		tnGet("hours of a month that is none", "acme", hours+"?month=2026-13", 400),
		tnGet("hours as the provider", "admin", hours+"?month=2026-02", 200),
		tnGet("hours as a visitor", "", hours, 401),
		tnGet("hours without the permission", "nobody", hours+"?month=2026-02", 200),
		tnGet("hours as another tenant", "other", hours, 404),
		tnGet("candidates while Proxmox is down", "acme", candidates, 502).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("candidates of a disabled vDC", "acme", candidates, 404).tnBefore(tnBoth(breakPVE(Healthy), tnSQL(`UPDATE vdcs SET enabled = false`))),
		tnGet("quota with another cluster", "admin", quota, 200).tnBefore(tnBoth(tnGPUs, tnSQL(tnSecondConnection, `UPDATE vdcs SET connection_id = 'c-two'`,
			`INSERT INTO vdc_gpu_quotas (id, vdc_id, kind, model_key, model_name, profile_name, count, updated_at) VALUES ('q2', 'v-acme', 'vgpu', '0x10de:0x20b5', 'A100', 'A100-20C', 1, now()), ('q3', 'v-acme', 'whole', '0x1002:0x744c', 'Navi', '', 1, now())`))),
		tnGet("quota with a token for another connection", "", quota, 404).tnWith("narrow"),
		tnLost("quota without a database", "admin", quota).tnBut("status", lost, "body", lost),
		tnLost("hours without a database", "acme", hours).tnBut("status", lost, "body", lost),
	)
}
