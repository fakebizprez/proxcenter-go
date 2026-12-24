package harness

func init() {
	scenarios["ha"] = clHA()
	scenarios["ha-rules"] = clRules()
	scenarios["ha-auto"] = clAutoHA()
	scenarios["ha-tokens"], licensed["ha-tokens"] = clHATokens(), true
}

const clService = "A service id becomes part of a Proxmox address, so Go checks its form before a change. See docs/security-fixes.md."

func clHA() []Step {
	const path, web = clConn + "/ha", clConn + "/ha/vm:100"
	resources := list{obj{"sid": "vm:100", "type": "vm", "state": "started", "max_restart": 1}}
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", web, body, status) }
	missing := clRefuse("GET /cluster/ha/resources/vm:100", 500, "no such resource 'vm:100'")
	return clSteps(clStage("nobody", "elsewhere", "acme", "other", "viewer", "msp"),
		tnGet("nothing is known", "viewer", path, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("high availability", "admin", path, 200).tnBefore(clAnswers("GET /cluster/ha/resources", resources, "GET /cluster/ha/rules", list{obj{"rule": "r1", "resources": "vm:100,ct:200"}},
			"GET /cluster/ha/groups", nil, "GET /cluster/ha/status/current", list{obj{"id": "quorum", "type": "quorum"}, obj{"sid": "vm:100"}})),
		tnGet("an older Proxmox", "admin", path, 200).tnBefore(clAnswers("GET /version", obj{"release": "8.4"}, "GET /cluster/ha/groups", list{obj{"group": "g1", "nodes": "pve1"}})),
		tnGet("a version that is none", "admin", path, 200).tnBefore(clAnswers("GET /version", obj{"version": "x"})),
		tnGet("high availability of an unknown connection", "admin", clUnknown+"/ha", 500),
		tnGet("high availability for the owner of other clusters", "msp", path, 500),
		clRefused("high availability", "GET", path, nil, 404),

		tnGet("a service", "viewer", web, 200).tnBefore(clAnswers("GET /cluster/ha/resources/vm:100", resources[0], "GET /cluster/ha/resources/ct:200", obj{"sid": "ct:200"})),
		tnGet("a service of the own vDC", "acme", web, 200),
		tnGet("a service of someone else", "acme", clConn+"/ha/ct:200", 404),
		tnGet("a service on a cluster without a vDC", "other", web, 500),
		tnGet("a service id that is none", "admin", clConn+"/ha/qemu:100", 400),
		tnGet("a guest without high availability", "viewer", web, 200).tnBefore(missing),
		tnGet("a guest Proxmox does not know", "viewer", web, 200).tnBefore(clRefuse("GET /cluster/ha/resources/vm:100", 404, "nothing")),
		tnGet("a service Proxmox does not show", "viewer", web, 500).tnBefore(clRefuse("GET /cluster/ha/resources/vm:100", 500, "got timeout")),
		tnGet("a service whose number has 404 in it", "viewer", clConn+"/ha/vm:4040", 200).tnBut("status", clOnlyFound, "body", clOnlyFound),
		clRefused("a service", "GET", web, nil, 200)[:3],

		post("protect a guest", "admin", obj{"group": "g1", "state": "started", "max_restart": 0, "max_relocate": "2", "failback": false, "comment": "x"}, 200).
			tnBefore(clAll(missing, clAnswers("POST /cluster/ha/resources", nil, "PUT /cluster/ha/resources/vm:100", nil, "DELETE /cluster/ha/resources/vm:100", nil))),
		post("protect a guest with nothing said", "admin", obj{}, 200),
		post("change a service", "admin", obj{"state": "stopped", "group": "", "max_restart": nil, "failback": 1}, 200).tnBefore(clRefuse("GET /cluster/ha/resources/vm:100", 0, "")),
		post("protect while Proxmox does not say what is there", "admin", obj{"state": "started"}, 200).tnBefore(clRefuse("GET /cluster/ha/resources/vm:100", 500, "got timeout")).
			tnBut("status", clOnlyFound, "body", clOnlyFound, "proxmox", clOnlyFound, "database.audit_logs.added.0", clOnlyFound),
		tnSend("protect a guest with a wrong id", "admin", "POST", clConn+"/ha/web", obj{"state": "started"}, 200).tnBut("status", clService, "body", clService, "proxmox", clService, "database.audit_logs.added.0", clService),
		post("Proxmox refuses to protect", "admin", obj{"state": "odd"}, 500).tnBefore(clAll(missing, clRefuse("POST /cluster/ha/resources", 400, "Parameter verification failed."))),
		tnRaw("protect with no JSON", "admin", "POST", web, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		post("protect as someone who may only look", "viewer", obj{"state": "started"}, 403),
		clRefused("protect", "POST", web, obj{"state": "started"}, 403),

		tnSend("release a guest", "admin", "DELETE", web, nil, 200),
		tnSend("release an unknown guest", "admin", "DELETE", clConn+"/ha/vm:5", nil, 500),
		tnSend("release a wrong id", "admin", "DELETE", clConn+"/ha/web", nil, 500).tnBut("status", clService, "body", clService, "proxmox", clService, "database.audit_logs.added.0", clService),
		tnSend("release as someone who may only look", "viewer", "DELETE", web, nil, 403),
		clRefused("release", "DELETE", web, nil, 403),
		tnGet("Proxmox is down", "admin", path, 200).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnGet("Proxmox is down for a service", "acme", web, 503),
	)
}

func clRules() []Step {
	const path = clConn + "/ha/affinity-rules"
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	put := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/apart", body, status)
	}
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer"),
		tnGet("rules an old Proxmox does not have", "viewer", path, 500).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("rules that are not found", "viewer", path, 200).tnBefore(clRefuse("GET /cluster/ha/rules", 404, "no path")),
		tnGet("rules", "viewer", path, 200).tnBefore(clAll(clRefuse("GET /cluster/ha/rules", 0, ""), clAnswers("GET /cluster/ha/rules", list{obj{"rule": "apart", "type": "resource-affinity", "resources": "vm:100, ct:200", "affinity": "negative"}}))),
		tnGet("rules of an unknown connection", "admin", clUnknown+"/ha/affinity-rules", 200),
		clRefused("rules", "GET", path, nil, 404),
		tnGet("a rule", "viewer", path+"/apart", 200).tnBefore(clAnswers("GET /cluster/ha/rules/apart", obj{"rule": "apart", "type": "resource-affinity"}, "POST /cluster/ha/rules", nil, "PUT /cluster/ha/rules/apart", nil, "DELETE /cluster/ha/rules/apart", nil)),
		tnGet("an unknown rule", "viewer", path+"/nope", 404).tnBefore(clRefuse("GET /cluster/ha/rules/nope", 500, "HA rule 'nope' does not exist")),
		tnGet("a rule Proxmox does not show", "viewer", path+"/odd", 500),
		clRefused("a rule", "GET", path+"/apart", nil, 404),

		post("keep guests on nodes", "admin", obj{"type": "node-affinity", "rule": "home", "resources": "vm:100", "nodes": "pve1:2,pve2", "strict": true, "affinity": "negative", "disable": false, "comment": "x"}, 200),
		post("keep guests on nodes with an odd affinity", "admin", obj{"type": "node-affinity", "rule": "home", "nodes": "", "strict": 0, "affinity": "odd"}, 200),
		post("keep guests apart", "admin", obj{"type": "resource-affinity", "rule": "apart", "nodes": "pve1", "strict": true, "affinity": "negative", "disable": 1}, 200),
		post("a rule without a type", "admin", obj{"rule": "x"}, 400),
		post("a rule without a name", "admin", obj{"type": "node-affinity"}, 400),
		tnRaw("a rule with no JSON", "admin", "POST", path, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		post("Proxmox refuses a rule", "admin", obj{"type": "odd", "rule": "x"}, 500).tnBefore(clRefuse("POST /cluster/ha/rules", 400, "type: value 'odd' does not have a value in the enumeration")),
		post("add a rule as someone who may only look", "viewer", obj{"type": "node-affinity", "rule": "x"}, 403),
		clRefused("add a rule", "POST", path, obj{"type": "node-affinity", "rule": "x"}, 404),

		put("change a rule", "admin", obj{"comment": nil, "disable": true, "delete": "strict", "digest": "d1"}, 200),
		put("change a rule and its type", "admin", obj{"type": "node-affinity", "resources": "vm:100", "nodes": list{"pve1", "pve2"}, "strict": false, "affinity": "positive", "digest": ""}, 200),
		put("change a rule to an odd type", "admin", obj{"type": "odd"}, 400),
		tnSend("change an unknown rule", "admin", "PUT", path+"/nope", obj{"comment": "x"}, 404),
		tnSend("change a rule Proxmox does not show", "admin", "PUT", path+"/odd", obj{"comment": "x"}, 500),
		tnSend("change an unknown rule and its type", "admin", "PUT", path+"/nope", obj{"type": "node-affinity"}, 500),
		put("change a rule as someone who may only look", "viewer", obj{"comment": "x"}, 403),
		clRefused("change a rule", "PUT", path+"/apart", obj{"comment": "x"}, 404),

		tnSend("delete a rule", "admin", "DELETE", path+"/apart", nil, 200),
		tnSend("delete an unknown rule", "admin", "DELETE", path+"/nope", nil, 500),
		clRefused("delete a rule", "DELETE", path+"/apart", nil, 404),
		tnGet("Proxmox is down", "admin", path, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
	)
}

func clAutoHA() []Step {
	const path = clConn + "/ha/auto-ha"
	const load = "Go saves settings only for a connection the caller can reach. See docs/security-fixes.md."
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	guests := list{obj{"type": "node", "node": "pve1"}, obj{"type": "qemu", "vmid": 100}, obj{"type": "lxc", "vmid": 200}, obj{"type": "qemu", "vmid": 300, "template": 1}, obj{"type": "qemu", "vmid": 400, "template": 0}, obj{"type": "qemu", "vmid": 500}}
	return clSteps(clStage("nobody", "elsewhere", "acme", "viewer", "msp"),
		tnGet("settings nobody saved", "viewer", path, 200).tnBefore(tnSQL(tnAcmeVDC...)),
		tnGet("settings of an unknown connection", "admin", clUnknown+"/ha/auto-ha", 404),
		tnGet("settings of a connection of another tenant", "msp", path, 404),
		clRefused("settings", "GET", path, nil, 404),
		tnSend("add guests while it is off", "admin", "POST", path+"/sync", nil, 400),
		put("save", "admin", obj{"enabled": true, "state": "stopped", "group": "g1", "max_restart": 20, "max_relocate": -1, "comment": ""}, 200),
		put("save a part", "admin", obj{"enabled": "no", "state": "odd", "group": nil, "max_restart": 2.5, "max_relocate": "3", "extra": 1}, 200),
		tnRaw("save no JSON", "admin", "PUT", path, "{", 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tnSend("save for an unknown connection", "admin", "PUT", clUnknown+"/ha/auto-ha", obj{"enabled": true}, 200).tnBut("status", load, "body", load, "database", load),
		tnSend("save for a connection of another tenant", "msp", "PUT", path, obj{"enabled": false}, 200).tnBut("status", load, "body", load, "database", load),
		put("save as someone who may only look", "viewer", obj{"enabled": true}, 403),
		clRefused("save", "PUT", path, obj{"enabled": true}, 404),
		tnGet("settings with more than is known", "admin", path, 200).tnBefore(tnSQL(`UPDATE settings SET value = '{"enabled": true, "state": "started", "max_restart": 3, "extra": "kept"}' WHERE key = 'auto_ha:{{conn}}'`)),
		tnSend("add guests", "admin", "POST", path+"/sync", nil, 200).tnBefore(clAnswers("GET /cluster/resources", guests, "GET /cluster/ha/resources", list{obj{"sid": "vm:100"}}, "POST /cluster/ha/resources", nil)),
		tnSend("Proxmox refuses the guests", "admin", "POST", path+"/sync", nil, 200).tnBefore(clAll(clRefuse("POST /cluster/ha/resources", 500, "not now"), clRefuse("GET /cluster/ha/resources", 500, "not now"))),
		tnSend("add guests with every setting", "admin", "POST", path+"/sync", nil, 200).tnBefore(clAll(clRefuse("POST /cluster/ha/resources", 0, ""), clAnswers("GET /cluster/resources", guests[:2]),
			tnSQL(`UPDATE settings SET value = '{"enabled": 1, "state": "", "group": "g1", "max_relocate": null, "comment": "Auto"}' WHERE key = 'auto_ha:{{conn}}'`))),
		tnSend("add guests as someone who may only look", "viewer", "POST", path+"/sync", nil, 403),
		clRefused("add guests", "POST", path+"/sync", nil, 404),
		tnSend("Proxmox is down", "admin", "POST", path+"/sync", nil, 500).tnBefore(breakPVE(Down)).tnBut("proxmox", tnRepeated),
		tnLost("the database is lost", "admin", path).tnBut("status", "Node takes a lost database for a missing connection.", "body.error", tnHidden),
	)
}

// clHATokens is what API tokens may do with high availability and VM ids.
func clHATokens() []Step {
	const path = clConn + "/ha"
	get := func(name, token, path string, status int) Step { return tnGet(name, "", path, status).tnWith(token) }
	send := func(name, token, method, path string, body any, status int) Step {
		return tnSend(name, "", method, path, body, status).tnWith(token)
	}
	return clSteps(clStage(),
		get("a service", "reads", path+"/vm:100", 200).tnBefore(clAll(tnTokens("reads: nodes:read", "writes: ha:write", "narrow: ha:write", "guests: vms:read"),
			clAnswers("GET /cluster/ha/resources/vm:100", obj{"sid": "vm:100"}, "PUT /cluster/ha/resources/vm:100", nil, "DELETE /cluster/ha/resources/vm:100", nil, "GET /cluster/ha/rules", nil, "GET /cluster/ha/rules/r1", obj{"rule": "r1"},
				"POST /cluster/ha/rules", nil, "PUT /cluster/ha/rules/r1", nil, "DELETE /cluster/ha/rules/r1", nil, "GET /cluster/nextid", "101"))),
		get("everything has no token entry", "reads", path, 401),
		send("change a service", "narrow", "POST", path+"/vm:100", obj{"state": "stopped"}, 200),
		send("change a service without the scope", "reads", "POST", path+"/vm:100", obj{"state": "stopped"}, 403),
		send("release a guest", "writes", "DELETE", path+"/vm:100", nil, 200),
		get("rules", "writes", path+"/affinity-rules", 200),
		get("a rule", "reads", path+"/affinity-rules/r1", 200),
		send("add a rule", "writes", "POST", path+"/affinity-rules", obj{"type": "node-affinity", "rule": "r1"}, 200),
		send("add a rule without the scope", "reads", "POST", path+"/affinity-rules", obj{"type": "node-affinity", "rule": "r1"}, 403),
		send("change a rule", "narrow", "PUT", path+"/affinity-rules/r1", obj{"type": "node-affinity"}, 200),
		send("delete a rule", "writes", "DELETE", path+"/affinity-rules/r1", nil, 200),
		get("the settings", "reads", path+"/auto-ha", 200),
		send("save the settings", "writes", "PUT", path+"/auto-ha", obj{"enabled": true}, 200),
		send("save the settings without the scope", "reads", "PUT", path+"/auto-ha", obj{"enabled": true}, 403),
		send("add guests", "narrow", "POST", path+"/auto-ha/sync", nil, 200),
		get("the next id", "guests", clConn+"/cluster/nextid", 200),
		get("the next id without the scope", "reads", clConn+"/cluster/nextid", 403),
		get("the next id for a tenant", "guests", clConn+"/cluster/nextid?targetVdcId=v-acme", 403),
		get("a service without the scope", "guests", path+"/vm:100", 403),
		send("another connection than the token has", "narrow", "POST", clUnknown+"/ha/vm:100", obj{"state": "stopped"}, 403),
	)
}
