package harness

import "strings"

func init() {
	scenarios["dashboards"] = ivDashboards()
	scenarios["host-records"] = ivHosts()
	scenarios["tags"] = ivTags()
	scenarios["shared-tasks"] = ivSharedTasks()
	scenarios["sla-windows"], licensed["sla-windows"] = ivWindows(), true
	scenarios["sla-policies"], licensed["sla-policies"] = ivPolicies(), true
}

const (
	ivUnread = "Node shows the text of its JSON library. Go says less."
	ivTheirs = "Node shows every migration to someone who may see the tasks of any one object. Go shows those to where the caller may see tasks."
	ivHalf   = "Node hides the layout that was shown, and then fails to store the new one. Go does both or nothing."
)

func ivDashboards() []Step {
	const path = "/api/v1/dashboard/layout"
	widget := list{obj{"id": "w1", "type": "kpi-vms", "x": 0, "y": 0, "w": 1, "h": 2}}
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	post := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	patch := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", path, body, status)
	}
	drop := func(name, as, query string, status int) Step {
		return tnSend(name, as, "DELETE", path+query, nil, status)
	}
	return cnJoin(cnStage("nobody", "acme", "mia"),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read before there is one", "admin", path, 200),
		tnGet("read before there is one, as an MSP tenant", "mia", path, 200),
		tnGet("read before there is one, as an IaaS tenant", "acme", path, 200),
		tnGet("list none", "admin", path+"?list=true", 200),
		tnGet("read one that is not there", "admin", path+"?name=Mine", 404),
		put("save", "admin", obj{"widgets": widget}, 200),
		tnGet("read", "admin", path, 200),
		tnGet("read the one of someone else", "nobody", path+"?name=Default", 404),
		put("save again", "admin", obj{"name": "Default", "widgets": list{}}, 200),
		put("save another", "admin", obj{"name": "Mine", "widgets": widget}, 200),
		put("save without widgets", "admin", obj{"name": "Mine"}, 400),
		put("save widgets that are no list", "admin", obj{"widgets": obj{"a": 1}}, 400),
		put("save with a number as name", "admin", obj{"name": 5, "widgets": widget}, 500).tnBut("body.error", ivUnread, "database", ivHalf),
		put("save with null as name", "admin", obj{"name": nil, "widgets": widget}, 500).tnBut("body.error", ivUnread, "database", ivHalf),
		tnRaw("save broken JSON", "admin", "PUT", path, `{`, 500).tnBut("body.error", ivUnread),
		tnRaw("save null", "admin", "PUT", path, `null`, 500).tnBut("body.error", ivUnread),
		put("save as a visitor", "", obj{"widgets": widget}, 401),
		tnGet("list", "admin", path+"?list=true", 200).tnBefore(tnSQL(`UPDATE "DashboardLayout" SET "isActive" = name = 'Mine'`)),
		tnGet("read by name", "admin", path+"?name=Mine", 200),
		tnGet("read an old name", "admin", path, 200).tnBefore(tnSQL(`UPDATE "DashboardLayout" SET name = 'custom' WHERE name = 'Mine'`)),
		post("add", "admin", obj{"name": " Wide ", "widgets": widget}, 200),
		post("add with the usual widgets", "admin", obj{"name": "Usual"}, 200),
		post("add with a number as widgets", "admin", obj{"name": "Odd", "widgets": 5}, 200),
		post("add one that is there", "admin", obj{"name": "Wide"}, 409),
		post("add without a name", "admin", obj{}, 400),
		post("add with an empty name", "admin", obj{"name": "  "}, 400),
		post("add with a number as name", "admin", obj{"name": 5}, 400),
		tnRaw("add broken JSON", "admin", "POST", path, `[`, 500).tnBut("body.error", ivUnread),
		post("add as a visitor", "", obj{"name": "x"}, 401),
		post("add one too many", "admin", obj{"name": "More"}, 400).tnBefore(tnSQL(`INSERT INTO "DashboardLayout" (id, "userId", name, widgets, "isActive", sort_order, "updatedAt")
			SELECT 'many-' || n, '{{admin id}}', 'Many ' || n, '[]', false, 50 + n, now() - interval '1 day' FROM generate_series(1, 16) n`)),
		patch("sort", "admin", obj{"order": list{"Wide", "Usual", "Nope", "Default"}}, 200),
		patch("sort nothing", "admin", obj{}, 400),
		patch("sort text", "admin", obj{"order": "Wide"}, 400),
		patch("sort an empty list", "admin", obj{"order": list{}}, 200),
		tnRaw("sort broken JSON", "admin", "PATCH", path, `x`, 500).tnBut("body.error", ivUnread),
		patch("sort as a visitor", "", obj{"order": list{}}, 401),
		drop("delete the first", "admin", "?name=Default", 400),
		drop("delete one that is not there", "admin", "?name=Nope", 404),
		drop("delete one that is not shown", "admin", "?name=Wide", 200),
		drop("delete the one that is shown", "admin", "?name=Odd", 200),
		drop("delete as a visitor", "", "?name=Usual", 401),
		tnGet("list what is left", "admin", path+"?list=true", 200),
		drop("delete all", "admin", "", 200),
		drop("delete all again", "nobody", "", 200),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

func ivHosts() []Step {
	const path, tags = "/api/v1/hosts/mh-pve1", "/api/v1/hosts/tags"
	edit := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", path, body, status)
	}
	tag := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "PATCH", tags, body, status)
	}
	mine := obj{"connectionId": "{{conn}}", "node": "pve1", "tags": "a;b"}
	return cnJoin(cnStage("nobody", "elsewhere", "scoped", "acme", "mia"),
		edit("change all", "admin", obj{"displayName": " First ", "enabled": 0, "notes": "a note", "sshAddress": " 10.1.1.1 ", "sshPort": "2222", "tags": "x;y"}, 200).tnBefore(tnSQL(append(append([]string{}, `DELETE FROM "ManagedHost"`, ndAddresses,
			`UPDATE tenants SET operating_model = 'msp' WHERE id = 'globex'`,
			`INSERT INTO "ManagedHost" (id, tenant_id, node, "updatedAt") VALUES ('mh-loose', 'default', 'gone', now()), ('mh-mia', 'mia', 'their', now())`), tnAcmeVDC...)...)),
		edit("change nothing", "admin", obj{}, 200),
		edit("clear all", "admin", obj{"displayName": "", "enabled": true, "notes": nil, "sshAddress": nil, "sshPort": nil, "tags": ""}, 200),
		edit("change to numbers", "admin", obj{"displayName": 5, "notes": 6, "tags": true, "sshPort": 22.0}, 200),
		edit("change to an empty port", "admin", obj{"sshPort": "", "sshAddress": ""}, 200),
		edit("change to a bad address", "admin", obj{"sshAddress": "ssh://host"}, 400),
		edit("change to a number as address", "admin", obj{"sshAddress": 5}, 200),
		edit("change to a bad port", "admin", obj{"sshPort": 70000}, 400),
		edit("change to a port that is no number", "admin", obj{"sshPort": "ssh"}, 400),
		tnRaw("change with broken JSON", "admin", "PATCH", path, `{`, 400),
		tnRaw("change with null", "admin", "PATCH", path, `null`, 400),
		tnSend("change one that is not there", "admin", "PATCH", "/api/v1/hosts/nope", obj{"notes": "x"}, 404),
		tnSend("change one without a connection", "admin", "PATCH", "/api/v1/hosts/mh-loose", obj{"notes": "x"}, 200),
		tnSend("change one of another tenant", "admin", "PATCH", "/api/v1/hosts/mh-mia", obj{"notes": "x"}, 404),
		edit("change as a visitor", "", obj{"notes": "x"}, 401),
		edit("change without the permission", "nobody", obj{"notes": "x"}, 403),
		edit("change with a grant on another connection", "elsewhere", obj{"notes": "x"}, 403),
		edit("change with a grant on the connection", "scoped", obj{"notes": "x"}, 403),
		edit("change as an IaaS tenant", "acme", obj{"notes": "x"}, 404),
		edit("change as another tenant", "mia", obj{"notes": "x"}, 404),
		tnSend("change their own", "mia", "PATCH", "/api/v1/hosts/mh-mia", obj{"notes": "x"}, 200),
		tag("tag", "admin", mine, 200),
		tag("tag one that has no row", "admin", obj{"connectionId": "{{conn}}", "node": "pve9", "tags": "new"}, 200),
		tag("clear the tags", "admin", obj{"connectionId": "{{conn}}", "node": "pve9"}, 200),
		tag("tag with a number", "admin", obj{"connectionId": "{{conn}}", "node": "pve1", "tags": 5}, 200),
		tag("tag without a node", "admin", obj{"connectionId": "{{conn}}"}, 400),
		tag("tag without a connection", "admin", obj{"node": "pve1"}, 400),
		tag("tag a node that is a number", "admin", obj{"connectionId": "{{conn}}", "node": 5, "tags": "x"}, 500).tnBut("body.error", tnHidden, "database.audit_logs.added.0.error_message", tnHidden),
		tag("tag on an unknown connection", "admin", obj{"connectionId": "nope", "node": "pve1"}, 404),
		tnRaw("tag with broken JSON", "admin", "PATCH", tags, `{`, 400),
		tag("tag as a visitor", "", mine, 401),
		tag("tag without the permission", "nobody", mine, 403),
		tag("tag with a grant on another connection", "elsewhere", mine, 403),
		tag("tag with a grant on the connection", "scoped", mine, 403),
		tag("tag as an IaaS tenant", "acme", mine, 404),
		tag("tag as another tenant", "mia", mine, 404),
		tnSend("delete as a visitor", "", "DELETE", path, nil, 401),
		tnSend("delete without the permission", "nobody", "DELETE", path, nil, 403),
		tnSend("delete with a grant on another connection", "elsewhere", "DELETE", path, nil, 403),
		tnSend("delete as another tenant", "mia", "DELETE", path, nil, 404),
		tnSend("delete", "admin", "DELETE", path, nil, 200),
		tnSend("delete again", "admin", "DELETE", path, nil, 404),
		Step{Name: "the database is lost", As: "admin", Method: "DELETE", Path: path, NoDatabase: true}.tnBut("body.error", tnHidden),
	)
}

func ivTags() []Step {
	const path, entities = "/api/v1/tags", "/api/v1/tags/entities"
	both := func(name, as string, status int) []Step {
		return []Step{tnGet("tags "+name, as, path, status), tnGet("tagged things "+name, as, entities, status)}
	}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "member", "acme", "mia"),
		tnGet("no tags", "admin", path, 200),
		tnGet("nothing tagged", "admin", entities, 200),
		tnGet("tags", "admin", path, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), tnSecondConnection, `DELETE FROM "ManagedHost"`, ndAddresses,
			`UPDATE "Connection" SET tags = 'zeta; Alpha;;beta' WHERE id = '{{conn}}'`, `UPDATE "Connection" SET tags = 'other;beta', "createdAt" = now() + interval '1 day' WHERE id = 'c-two'`,
			`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", tags, "apiTokenEnc", "updatedAt") VALUES ('c-mia', 'mia', 'theirs', 'pve', 'https://x', 'miatag', 'x', now()), ('c-none', 'mia', 'none', 'pve', 'https://x', '', 'x', now())`,
			`UPDATE "ManagedHost" SET tags = 'node-tag;éa;eb' WHERE id = 'mh-pve1'`, `UPDATE "ManagedHost" SET tags = '' WHERE id = 'mh-pve2'`,
			`INSERT INTO "ManagedHost" (id, tenant_id, node, tags, "updatedAt") VALUES ('mh-loose', 'default', 'gone', 'loose', now())`)...)),
		tnGet("tagged things", "admin", entities, 200),
		both("as a visitor", "", 401),
		both("without the permission", "nobody", 403),
		both("with a grant on another connection", "elsewhere", 200),
		both("as a viewer", "viewer", 200),
		both("with a grant on the connection", "scoped", 200),
		both("with a grant on a node", "scoped", 200)[0].tnBefore(tnSQL(`UPDATE rbac_user_roles SET scope_type = 'node', scope_target = '{{conn}}:pve1' WHERE id = 'h2'`)),
		tnGet("tagged things with a grant on a node", "scoped", entities, 200),
		both("with a grant on a pool", "member", 200),
		both("as an IaaS tenant", "acme", 200),
		both("as an MSP tenant", "mia", 200),
		tnLost("tags without a database", "admin", path).tnBut("body.error", tnHidden),
		tnLost("tagged things without a database", "admin", entities).tnBut("body.error", tnHidden),
	)
}

func ivSharedTasks() []Step {
	const path = "/api/v1/tasks/shared"
	jobs := []string{
		`INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, source_vm_name, target_connection_id, target_node, target_storage, target_vmid, config, status, current_step, progress,
			total_disks, current_disk, bytes_transferred, total_bytes, transfer_speed, projected_downtime_sec, error, logs, started_at, completed_at, created_at, updated_at, created_by, batch_id) VALUES
			('j-run', 'default', 'src', 'vm-1', 'web', '{{conn}}', 'pve1', 'local', 120, '{"sourceType": "vcenter", "cutoverMode": "manual", "migrationType": "warm", "convertGuest": false}', 'transferring', 'disk 1', 42,
				2, 1, 10, 1000000000000, '50 MB/s', 60, NULL, '[{"t": 1, "m": "hi"}]', now() AT TIME ZONE 'UTC', NULL, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '1 hour', '{{admin id}}', NULL),
			('j-new', 'acme', 'src', 'vm-2', NULL, '{{conn}}', 'pve1', 'local', NULL, NULL, 'completed', NULL, 100, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '10 minutes', 'acme', NULL),
			('j-old', 'default', 'src', '', NULL, '{{conn}}', 'pve1', 'local', 7, '{"sourceType": "weird", "convertGuest": "yes"}', 'failed', NULL, 3, NULL, NULL, NULL, NULL, NULL, NULL, 'no room', '[]', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '2 hours', 'gone', NULL),
			('j-mia', 'mia', 'src', '', NULL, 'c-mia', 'their', 'local', NULL, '{"sourceType": "xcpng"}', 'pending', NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC' - interval '20 minutes', NULL, NULL)`,
		`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('c-mia', 'mia', 'theirs', 'pve', 'https://x', 'x', now() AT TIME ZONE 'UTC')`,
	}
	one := func(name, as, id string, status int) Step { return tnGet(name, as, path+"/"+id, status) }
	return cnJoin(cnStage("nobody", "elsewhere", "acme", "other", "mia"),
		tnGet("list none", "admin", path, 200),
		tnGet("list", "admin", path, 200).tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...), jobs...)...)),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).tnBut("body.data", ivTheirs),
		tnGet("list as an IaaS tenant", "acme", path, 200),
		tnGet("list as a tenant without a vDC", "other", path, 200),
		tnGet("list as an MSP tenant", "mia", path, 200),
		one("read", "admin", "j-run", 200),
		one("read one that has finished", "admin", "j-new", 200),
		one("read an old one", "admin", "j-old", 404),
		one("read an old one from the history", "admin", "j-old?history=1", 200),
		one("read an unknown one", "admin", "nope", 404),
		one("read as a visitor", "", "j-run", 401),
		one("read without the permission", "nobody", "j-run", 403),
		one("read with a grant on another connection", "elsewhere", "j-run", 200).tnBut("status", ivTheirs, "body", ivTheirs),
		one("read the one of the provider as an IaaS tenant", "acme", "j-run", 404),
		one("read its own as an IaaS tenant", "acme", "j-new", 200),
		one("read as another tenant", "other", "j-run", 404),
		one("read its own as an MSP tenant", "mia", "j-mia", 200),
		tnGet("list one of a batch that waits", "admin", path, 200).tnBefore(tnSQL(
			`INSERT INTO migration_batches (id, source_connection_id, target_connection_id, updated_at) VALUES ('b-1', 'src', '{{conn}}', now() AT TIME ZONE 'UTC')`,
			`UPDATE migration_jobs SET batch_id = 'b-1', started_at = NULL WHERE id = 'j-run'`)),
		one("read one of a batch that waits", "admin", "j-run", 404),
		tnLost("the database is lost", "admin", path).tnBut("body.error", tnHidden),
	)
}

const (
	ivSLA     = "/api/v1/sla"
	ivHeld    = "The orchestrator knows which connections are measured. Without one, Node answers as when it cannot be reached."
	ivFrom    = "2027-01-01T10:00:00Z"
	ivEvery   = "A policy may cover every connection, but Node lets in someone with a grant on any one. See docs/security-fixes.md."
	ivForbids = "Node takes a lost database for a missing right. Go says that the server failed."
	ivTooLong = 501
)

// ivAll gives one reason for everything that differs in an answer.
func ivAll(reason string) []string {
	return []string{"status", reason, "body", reason, "database", reason}
}

func ivWindow(scope string, more ...any) obj {
	o := obj{"scope": scope, "startsAt": ivFrom, "endsAt": "2027-01-01T12:00:00Z", "reason": " Update "}
	for i := 0; i < len(more); i += 2 {
		o[more[i].(string)] = more[i+1]
	}
	return o
}

func ivWindows() []Step {
	const path = ivSLA + "/maintenance-windows"
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	put := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+id, body, status)
	}
	whole, node := ivWindow("connection", "connectionId", "{{conn}}"), ivWindow("node", "connectionId", "{{conn}}", "node", "pve1", "startsAt", "2027-01-01T10:03:00Z")
	nodeGrant := `UPDATE rbac_user_roles SET scope_type = 'node', scope_target = '{{conn}}:pve1' WHERE id = 'h2'`
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		tnGet("list none", "admin", path, 200),
		add("add for a connection", "admin", whole, 201).tnSave("whole", "window.id").tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...),
			`INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") SELECT 'c-mia', 'mia', 'theirs', type, "baseUrl", "insecureTLS", "apiTokenEnc", now() FROM "Connection" WHERE id = '{{conn}}'`,
			`INSERT INTO sla_policies (id, name, target, created_by, updated_at) VALUES ('p-1', 'Gold', 99.9, 'x', now())`,
			`INSERT INTO sla_policies (id, tenant_id, name, target, created_by, updated_at) VALUES ('p-mia', 'mia', 'Gold', 99.9, 'x', now())`)...)),
		add("add for less than a millisecond", "admin", ivWindow("node", "connectionId", "{{conn}}", "node", "pve1", "startsAt", "2027-01-02T10:00Z", "endsAt", "2027-01-02T10:00:00.000900000+00:00"), 400),
		add("add for a node, precisely", "admin", ivWindow("node", "connectionId", "{{conn}}", "node", "pve1", "startsAt", "2027-01-02T10:00-01:30", "endsAt", "2027-01-02T12:00:00.123456789Z", "vmid", 5), 201),
		add("add for a guest", "admin", ivWindow("guest", "connectionId", "{{conn}}", "vmid", 100, "node", "x", "startsAt", "2027-01-01T10:01:00Z"), 201),
		add("add for a policy", "admin", ivWindow("policy", "policyId", "p-1", "startsAt", "2027-01-01T10:02:00Z"), 201),
		add("add for an unknown policy", "admin", ivWindow("policy", "policyId", "p-mia"), 400),
		add("add for a policy with a bad id", "admin", ivWindow("policy", "policyId", "a/b"), 400),
		add("add for an unknown connection", "admin", ivWindow("connection", "connectionId", "nope"), 400),
		add("add for a guest of an unknown connection", "admin", ivWindow("guest", "connectionId", "nope", "vmid", 1), 400),
		add("add for a guest without a number", "admin", ivWindow("guest", "connectionId", "{{conn}}", "vmid", "100"), 400),
		add("add for a node with a bad name", "admin", ivWindow("node", "connectionId", "{{conn}}", "node", "../x"), 400),
		add("add with a bad scope", "admin", ivWindow("all"), 400),
		add("add with an end before its start", "admin", ivWindow("connection", "connectionId", "{{conn}}", "endsAt", ivFrom), 400),
		add("add with a long time", "admin", ivWindow("connection", "connectionId", "{{conn}}", "endsAt", "2027-02-01T10:00:01Z"), 400),
		add("add with a time without a zone", "admin", ivWindow("connection", "connectionId", "{{conn}}", "endsAt", "2027-01-01T12:00:00"), 400),
		add("add with a day that does not exist", "admin", ivWindow("connection", "connectionId", "{{conn}}", "endsAt", "2027-01-32T12:00:00Z"), 400),
		add("add without a reason", "admin", ivWindow("connection", "connectionId", "{{conn}}", "reason", " "), 400),
		add("add with a long reason", "admin", ivWindow("connection", "connectionId", "{{conn}}", "reason", strings.Repeat("é", ivTooLong)), 400),
		add("add a list", "admin", list{}, 400),
		tnRaw("add broken JSON", "admin", "POST", path, `{`, 400),
		add("add as a visitor", "", whole, 401),
		add("add without the permission", "nobody", whole, 403),
		add("add with a grant on another connection", "elsewhere", whole, 400),
		add("add as a viewer", "viewer", whole, 403),
		add("add with a grant on the connection", "scoped", node, 201),
		add("add as an IaaS tenant", "acme", whole, 404),
		add("add for a connection of the provider, as an MSP tenant", "mia", whole, 400),
		add("add as an MSP tenant", "mia", ivWindow("connection", "connectionId", "c-mia"), 201).tnSave("theirs", "window.id"),
		put("change", "admin", "{{whole}}", ivWindow("node", "connectionId", "{{conn}}", "node", "pve1", "startsAt", "2027-01-01T10:04:00Z"), 200),
		put("change to bad times", "admin", "{{whole}}", ivWindow("connection", "connectionId", "{{conn}}", "endsAt", 5), 400),
		put("change to another connection", "admin", "{{whole}}", ivWindow("connection", "connectionId", "nope"), 400),
		put("change an unknown one", "admin", "nope", node, 404),
		put("change a bad id", "admin", "a.b", node, 404),
		put("change one of another tenant", "admin", "{{theirs}}", node, 404),
		put("change as a visitor", "", "{{whole}}", node, 401),
		put("change as a viewer", "viewer", "{{whole}}", node, 403),
		put("change with a grant on another connection", "elsewhere", "{{whole}}", node, 404),
		tnGet("list", "admin", path, 200),
		tnGet("list a page with nothing", "admin", path+"?page=2", 200),
		tnGet("list a bad page", "admin", path+"?page=0", 400),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200),
		tnGet("list with a grant on a node", "scoped", path, 200).tnBefore(tnSQL(nodeGrant)),
		tnGet("list as an IaaS tenant", "acme", path, 404),
		tnGet("list as an MSP tenant", "mia", path, 200),
		tnSend("delete with a grant on a node", "scoped", "DELETE", path+"/{{theirs}}", nil, 404),
		tnSend("delete as a viewer", "viewer", "DELETE", path+"/{{whole}}", nil, 403),
		tnSend("delete", "admin", "DELETE", path+"/{{whole}}", nil, 200),
		tnSend("delete again", "admin", "DELETE", path+"/{{whole}}", nil, 404),
		tnLost("the database is lost", "admin", path).tnBut("status", ivForbids, "body.error", ivForbids),
	)
}

func ivPolicies() []Step {
	const path = ivSLA + "/policies"
	policy := func(name string, more ...any) obj {
		o := obj{"name": name, "target": 99.5}
		for i := 0; i < len(more); i += 2 {
			o[more[i].(string)] = more[i+1]
		}
		return o
	}
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	put := func(name, as, id string, body any, status int) Step {
		return tnSend(name, as, "PUT", path+"/"+id, body, status)
	}
	guest := list{obj{"connectionId": "{{conn}}", "vmid": 100}}
	const why = "Go measures the availability itself, so it takes a guest without the closed service."
	measured := []string{"status", why, "body", why, "database.sla_policies", why, "database.audit_logs.added", why}
	return cnJoin(cnStage("nobody", "elsewhere", "viewer", "scoped", "acme", "mia"),
		add("add", "admin", policy(" Gold ", "tags", list{" a ", "b", "a"}, "pools", list{"apps"}, "guests", list{}), 201).tnSave("gold", "policy.id").tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...),
			`INSERT INTO sla_policies (id, name, target, guests, created_by, updated_at) VALUES ('p-old', 'Old', 99.9, '[{"connectionId": "c-gone", "vmid": 5}, {"vmid": 3}, 7]', 'x', now())`,
			`INSERT INTO sla_policies (id, tenant_id, name, target, created_by, updated_at) VALUES ('p-mia', 'mia', 'Theirs', 99.9, 'x', now())`,
			`INSERT INTO sla_maintenance_windows (id, scope, policy_id, starts_at, ends_at, reason, created_by) VALUES ('w-1', 'policy', 'p-old', now(), now(), 'x', 'x'), ('w-2', 'node', 'p-old', now(), now(), 'x', 'x')`)...)),
		add("add one that is off", "admin", policy("Off", "enabled", false, "target", 90), 201),
		add("add one that is there", "admin", policy("Gold"), 409),
		add("add with a guest", "admin", policy("Guest", "guests", guest), 503).tnBut(measured...),
		add("add with a guest of an unknown connection", "admin", policy("Guest", "guests", list{obj{"connectionId": "nope", "vmid": 1}}), 400),
		add("add without a name", "admin", policy(" "), 400),
		add("add with a long name", "admin", policy(strings.Repeat("n", 121)), 400),
		add("add with a low target", "admin", policy("x", "target", 89.9), 400),
		add("add with text as target", "admin", policy("x", "target", "99"), 400),
		add("add with bad guests", "admin", policy("x", "guests", list{obj{"connectionId": "{{conn}}", "vmid": 1.5}}), 400),
		add("add with bad tags", "admin", policy("x", "tags", list{""}), 400),
		add("add with bad pools", "admin", policy("x", "pools", "apps"), 400),
		add("add with text as state", "admin", policy("x", "enabled", "no"), 400),
		add("add null", "admin", list{}, 400),
		tnRaw("add broken JSON", "admin", "POST", path, `{`, 400),
		add("add as a visitor", "", policy("x"), 401),
		add("add without the permission", "nobody", policy("x"), 403),
		add("add as a viewer", "viewer", policy("x"), 403),
		add("add with a grant on another connection", "elsewhere", policy("Elsewhere"), 201).tnBut(ivAll(ivEvery)...),
		add("add a pool with a grant on another connection", "elsewhere", policy("Pool", "pools", list{"apps"}), 400),
		add("add a pool with a grant on the connection", "scoped", policy("Pool", "pools", list{"apps"}), 201).tnBut(ivAll(ivEvery)...),
		add("add as an IaaS tenant", "acme", policy("x"), 404),
		add("add as an MSP tenant", "mia", policy("Gold"), 201),
		put("change", "admin", "{{gold}}", policy("Golden", "target", 99.999, "enabled", false), 200),
		put("change to a name in use", "admin", "{{gold}}", policy("Off"), 409),
		put("change to nothing", "admin", "{{gold}}", obj{}, 400),
		put("change and add a guest", "admin", "{{gold}}", policy("Golden", "guests", guest), 503).tnBut(measured...),
		put("change one with an old guest", "admin", "p-old", policy("Old", "guests", list{obj{"connectionId": "c-gone", "vmid": 5}}), 400),
		put("change an unknown one", "admin", "nope", policy("x"), 404),
		put("change a bad id", "admin", "a.b", policy("x"), 404),
		put("change one of another tenant", "admin", "p-mia", policy("x"), 404),
		put("change as a visitor", "", "{{gold}}", policy("x"), 401),
		put("change as a viewer", "viewer", "{{gold}}", policy("x"), 403),
		put("change as an IaaS tenant", "acme", "{{gold}}", policy("x"), 404),
		tnSend("delete as a viewer", "viewer", "DELETE", path+"/p-old", nil, 403),
		tnSend("delete one of another tenant", "admin", "DELETE", path+"/p-mia", nil, 404),
		tnSend("delete with its window", "admin", "DELETE", path+"/p-old", nil, 200),
		tnSend("delete again", "admin", "DELETE", path+"/p-old", nil, 404),
		tnGet("the names stay with Node", "admin", path+"?fields=names", 200).tnBefore(tnSQL(`DELETE FROM sla_policies WHERE name IN ('Elsewhere', 'Pool', 'Guest')`)).tnBut("body.items.0.enabled", "Go took the change before this."),
		Step{Name: "the database is lost", As: "admin", Method: "DELETE", Path: path + "/{{gold}}", NoDatabase: true}.tnBut("status", ivForbids, "body.error", ivForbids),
	)
}
