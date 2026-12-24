package harness

import "testing"

func init() {
	scenarios["datacenters"] = datacenters()
	scenarios["vdc-green"] = vdcGreen()
}

func datacenters() []Step {
	const path = "/api/v1/admin/datacenters"
	const paris, lyon = path + "/{{paris}}", path + "/{{lyon}}"
	full := obj{"name": "Paris", "locationLabel": "Telehouse", "country": "FR", "latitude": 48.85, "longitude": 2.35, "pue": 1.2, "electricityPrice": 0.21, "currency": "EUR",
		"co2Factor": 0.05, "co2CountryPreset": "FR", "tdpPerCoreW": 8, "wattsPerGbRam": 0.3, "overheadPerNodeW": 40, "comment": "main site", "isDefault": true}
	steps := tnStage("nobody", "elsewhere", "acme")
	add := func(s Step, name string) Step { s.Save = map[string]string{name: "data.id"}; return s }
	return append(steps,
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 403),
		tnGet("list as another tenant", "acme", path, 403),
		tnGet("the first list makes one", "admin", path, 200),
		tnGet("list again", "admin", path, 200),
		add(tnSend("add with everything", "admin", "POST", path, full, 200), "paris"),
		add(tnSend("add with a name only", "admin", "POST", path, obj{"name": "Lyon", "pue": "1.2", "country": nil}, 200), "lyon"),
		tnSend("add without a name", "admin", "POST", path, obj{"country": "FR"}, 400),
		tnSend("add with a number as name", "admin", "POST", path, obj{"name": 5}, 400),
		tnSend("add with text as latitude", "admin", "POST", path, obj{"name": "Bad", "latitude": "north"}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.id", "Numbered after an id in the message of Node.", "database.audit_logs.added.0.error_message", tnHidden),
		tnRaw("add with broken JSON", "admin", "POST", path, `{"name":`, 400),
		tnRaw("add with a null body", "admin", "POST", path, `null`, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("add as a visitor", "", "POST", path, full, 401),
		tnSend("add without the permission", "nobody", "POST", path, full, 403),
		tnSend("add as another tenant", "acme", "POST", path, full, 403),
		tnGet("list three", "admin", path, 200),
		tnGet("read one", "admin", paris, 200),
		tnGet("read an unknown one", "admin", path+"/nope", 404),
		tnGet("read without the permission", "nobody", paris, 403),
		tnGet("read as another tenant", "acme", paris, 403),
		tnSend("change some", "admin", "PUT", lyon, obj{"name": "Lyon 2", "pue": 1.3, "comment": nil, "latitude": 45.7, "country": nil, "tdpPerCoreW": "9"}, 200),
		tnSend("change nothing", "admin", "PUT", lyon, obj{}, 200),
		tnRaw("change with broken JSON", "admin", "PUT", lyon, `{`, 200),
		tnSend("change to text as factor", "admin", "PUT", lyon, obj{"pue": "low"}, 400).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("empty the name", "admin", "PUT", lyon, obj{"name": ""}, 200),
		tnSend("change an unknown one", "admin", "PUT", path+"/nope", obj{"name": "x"}, 404),
		tnSend("demote the only default", "admin", "PUT", paris, obj{"isDefault": false}, 400),
		tnSend("promote another", "admin", "PUT", lyon, obj{"isDefault": true, "name": "Lyon"}, 200),
		tnSend("change without the permission", "nobody", "PUT", lyon, obj{"name": "x"}, 403),
		tnSend("change as another tenant", "acme", "PUT", lyon, obj{"name": "x"}, 403),
		tnSend("assign a cluster and a node", "admin", "PUT", paris+"/assignments", obj{"clusters": list{"c-two", ""}, "nodes": list{obj{"connectionId": "c-two", "nodeName": "pve1"}}}, 200).tnBefore(tnSQL(tnSecondConnection)),
		tnGet("read the assignments", "admin", paris+"/assignments", 200),
		tnSend("assign a node elsewhere", "admin", "PUT", lyon+"/assignments", obj{"nodes": list{obj{"connectionId": "c-two", "nodeName": "pve1"}, obj{"nodeName": "pve2"}, nil}}, 200),
		tnGet("read all assignments", "admin", "/api/v1/admin/green-assignments", 200),
		tnGet("read all assignments without the permission", "nobody", "/api/v1/admin/green-assignments", 403),
		tnGet("read all assignments as another tenant", "acme", "/api/v1/admin/green-assignments", 403),
		tnSend("delete one in use", "admin", "DELETE", paris, nil, 409),
		tnSend("assign the cluster over its nodes", "admin", "PUT", lyon+"/assignments", obj{"clusters": list{"c-two"}}, 200),
		tnSend("assign nothing", "admin", "PUT", lyon+"/assignments", obj{}, 200),
		tnSend("assign an unknown cluster", "admin", "PUT", lyon+"/assignments", obj{"clusters": list{"nope"}}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("assign to an unknown datacenter", "admin", "PUT", path+"/nope/assignments", obj{}, 404),
		tnGet("read the assignments of an unknown datacenter", "admin", path+"/nope/assignments", 404),
		tnSend("assign without the permission", "nobody", "PUT", lyon+"/assignments", obj{}, 403),
		tnGet("read the assignments as another tenant", "acme", lyon+"/assignments", 403),
		tnSend("delete the default", "admin", "DELETE", lyon, nil, 409),
		tnSend("delete without the permission", "nobody", "DELETE", paris, nil, 403),
		tnSend("delete as another tenant", "acme", "DELETE", paris, nil, 403),
		tnSend("delete", "admin", "DELETE", paris, nil, 204),
		tnSend("delete again", "admin", "DELETE", paris, nil, 204),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func vdcGreen() []Step {
	const dcs, green = "/api/v1/vdcs/v-acme/datacenters", "/api/v1/vdcs/v-acme/green"
	steps := tnStage("nobody", "elsewhere", "acme", "acme-else", "other")
	grant := func(kind, target string) string {
		return `UPDATE rbac_user_roles SET scope_type = '` + kind + `', scope_target = '` + target + `' WHERE id = 'g4'`
	}
	return append(steps,
		tnGet("datacenters of an unknown vDC", "acme", "/api/v1/vdcs/nope/datacenters", 404).tnBefore(tnSQL(append(tnAcmeVDC, tnSecondConnection,
			`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('green', 'default', '{"pue": 1.6, "currency": "USD", "co2Country": "DE", "co2Factor": 0.4, "electricityPrice": "x", "serverSpecs": {"tdpPerCore": 12}}', now())`,
			`INSERT INTO datacenters (id, name, country, latitude, longitude, pue, electricity_price, co2_factor, comment) VALUES ('d1', 'North', 'NO', 60, 10, 1.1, 0.1, 0.01, 'cold'), ('d2', 'South', NULL, NULL, NULL, 1.9, 0.3, 0.5, NULL)`,
			`INSERT INTO connection_green_config (connection_id, datacenter_id, tdp_per_core_w) VALUES ('{{conn}}', 'd1', 7)`,
			`INSERT INTO node_green_config (connection_id, node_name, datacenter_id, watts_per_gb_ram) VALUES ('{{conn}}', 'pve2', 'd2', 0.5)`,
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-two', 'acme', 'c-two', 'Second', 'second', 'apps')`,
			`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('vn3', 'v-two', 'pve1'), ('vn4', 'v-two', 'pve3')`)...)),
		tnGet("green of an unknown vDC", "acme", "/api/v1/vdcs/nope/green", 404),
		tnGet("green with sites", "acme", green, 200).tnBefore(func(_ testing.TB, s *Side) {
			s.PVE.Answer("GET /cluster/resources", list{
				obj{"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve1", "status": "running", "pool": "apps", "maxcpu": 4, "maxmem": 4294967296, "cpu": 0.35},
				obj{"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve2", "status": "running", "pool": "apps", "maxcpu": 64, "maxmem": 137438953472, "cpu": 0.81},
				obj{"id": "lxc/200", "type": "lxc", "vmid": 200, "node": "pve2", "status": "stopped", "pool": "apps", "maxcpu": 2, "maxmem": 536870912, "cpu": 0},
				obj{"id": "qemu/300", "type": "qemu", "vmid": 300, "node": "pve1", "status": "running", "pool": "theirs", "maxcpu": 8, "maxmem": 536870912, "cpu": 0.5},
				obj{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"}, obj{"id": "node/pve2", "type": "node", "node": "pve2", "status": "offline"},
			})
		}),
		tnGet("datacenters with sites", "acme", dcs, 200),
		tnGet("green from the default datacenter", "acme", "/api/v1/vdcs/v-two/green", 200),
		tnGet("datacenters from the default", "acme", "/api/v1/vdcs/v-two/datacenters", 200),
		tnGet("datacenters as a visitor", "", dcs, 401),
		tnGet("green as a visitor", "", green, 401),
		tnGet("datacenters as the provider", "admin", dcs, 403),
		tnGet("green as the provider", "admin", green, 403),
		tnGet("datacenters without the permission", "nobody", dcs, 403),
		tnGet("green without the permission", "nobody", green, 403),
		tnGet("datacenters as another tenant", "other", dcs, 403),
		tnGet("green as another tenant", "other", green, 403),
		tnGet("datacenters with a grant on another connection", "acme-else", dcs, 200).tnBut("status", tnRule1, "body", "Follows from the status.", "proxmox", "Go refuses before it asks the cluster."),
		tnGet("green with a grant on another connection", "acme-else", green, 200).tnBut("status", tnRule1, "body", "Follows from the status.", "proxmox", "Go refuses before it asks the cluster."),
		tnGet("datacenters with a grant on the connection", "acme-else", dcs, 200).tnBefore(tnSQL(grant("connection", "{{conn}}"))),
		tnGet("green with a grant on the pool", "acme-else", green, 200).tnBefore(tnSQL(grant("pool", "apps"))),
		tnGet("datacenters while Proxmox is down", "acme", dcs, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("green while Proxmox is down", "acme", green, 200),
		tnGet("green while Proxmox refuses the token", "acme", green, 200).tnBefore(breakPVE(Unauthorized)),
		tnGet("green when nothing runs", "acme", green, 200).tnBefore(tnBoth(breakPVE(Healthy), tnSQL(`UPDATE vdcs SET pve_pool_name = 'empty'`))),
		tnGet("datacenters without nodes", "acme", dcs, 200).tnBefore(tnSQL(`DELETE FROM vdc_nodes`)),
		tnLost("datacenters without a database", "acme", dcs).tnBut("body.error", tnHidden),
		tnLost("green without a database", "acme", green).tnBut("body.error", tnHidden),
	)
}
