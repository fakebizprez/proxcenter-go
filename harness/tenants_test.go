package harness

import "strings"

func init() {
	scenarios["tenants"], licensed["tenants"] = tenants(), true
	scenarios["tenant-members"], licensed["tenant-members"] = tenantMembers(), true
	scenarios["vdc-moves"], licensed["vdc-moves"] = vdcMoves(), true
}

// tnDesk is a role of the service desk that reaches every customer tenant, and
// two users who hold it. The second one's assignment has ended.
var tnDesk = []string{
	`INSERT INTO users (id, tenant_id, email, name, role, auth_provider, enabled, created_at, updated_at) VALUES
		('desk', 'default', 'desk@example.test', 'Desk', 'viewer', 'credentials', true, now(), now()), ('former', 'default', 'former@example.test', 'Former', 'viewer', 'credentials', true, now(), now())`,
	`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('desk', 'default', true, now()), ('former', 'default', true, now())`,
	`INSERT INTO rbac_roles (id, name, is_system, tenant_id, audience, publish_all, created_at, updated_at) VALUES ('r_desk', 'Desk', false, 'default', 'service_desk', true, now(), now())`,
	`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_desk', id FROM rbac_permissions WHERE name = 'vm.view'`,
	`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, all_tenants, granted_by, granted_at, expires_at) VALUES
		('sda1', 'desk', 'r_desk', true, '{{admin id}}', now(), NULL), ('sda2', 'former', 'r_desk', true, NULL, now(), now() - interval '1 day')`,
}

func tenants() []Step {
	const path = "/api/v1/tenants"
	const one = path + "/{{one}}"
	const deskRow = "The id holds the random id of the tenant."
	unread := []string{"body", "Next.js answers with an empty body or a page when a route throws. Go answers with an error.", "headers", "Follows from the body.",
		"database.audit_logs.added.0.error_message", tnHidden}
	steps := tnStage("nobody", "elsewhere", "acme")
	return append(steps,
		tnGet("list", "admin", path, 200).tnBefore(tnBoth(tnSQL(tnDesk...), tnTokens("reader: tenants:read", "writer: tenants:write", "stranger: vms:read"))),
		tnSend("enabling brings in the service desk", "admin", "PUT", path+"/acme", obj{"enabled": true}, 200).tnBut("database.user_tenants", "Both are joined at the same time, so either can become where the user starts. Go takes the first by id."),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 403),
		tnGet("list as another tenant", "acme", path, 403),
		tnGet("list with a token", "", path, 200).tnWith("reader"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnSend("create", "admin", "POST", path, obj{"name": "One", "slug": "one", "description": "first", "operatingModel": "msp", "vmidRangeStart": 1000, "vmidRangeEnd": 1999, "apiSelfService": true, "builtInCatalog": false}, 201).tnSave("one", "data.id").tnBut("database.rbac_user_roles.added.0.id", deskRow),
		tnSend("create with a name and slug", "admin", "POST", path, obj{"name": "Two", "slug": "two", "description": "", "apiSelfService": "yes", "builtInCatalog": nil, "vmidRangeStart": nil, "vmidRangeEnd": nil}, 201).tnSave("two", "data.id").tnBut("database.rbac_user_roles.added.0.id", deskRow),
		tnSend("create with a token", "", "POST", path, obj{"name": "Three", "slug": "three"}, 201).tnWith("writer").tnSave("three", "data.id").tnBut("database.rbac_user_roles.added.0.id", deskRow),
		tnSend("create with a token that only reads", "", "POST", path, obj{"name": "Four", "slug": "four"}, 403).tnWith("reader"),
		tnSend("create without a slug", "admin", "POST", path, obj{"name": "x"}, 400),
		tnSend("create with a bad slug", "admin", "POST", path, obj{"name": "x", "slug": "Bad Slug"}, 400),
		tnSend("create with a number as slug", "admin", "POST", path, obj{"name": "x", "slug": 5}, 500),
		tnSend("create with another model", "admin", "POST", path, obj{"name": "x", "slug": "x", "operatingModel": "other"}, 400),
		tnSend("create with half a range", "admin", "POST", path, obj{"name": "x", "slug": "x", "vmidRangeStart": 100}, 400),
		tnSend("create with a low range", "admin", "POST", path, obj{"name": "x", "slug": "x", "vmidRangeStart": 1, "vmidRangeEnd": 200}, 400),
		tnSend("create with a range the wrong way round", "admin", "POST", path, obj{"name": "x", "slug": "x", "vmidRangeStart": 300, "vmidRangeEnd": 200}, 400),
		tnSend("create with a range in use", "admin", "POST", path, obj{"name": "x", "slug": "x", "vmidRangeStart": 1999, "vmidRangeEnd": 3000}, 409),
		tnSend("create with a slug in use", "admin", "POST", path, obj{"name": "x", "slug": "one"}, 409),
		tnRaw("create with broken JSON", "admin", "POST", path, `{`, 500).tnBut(unread...),
		tnRaw("create with a null body", "admin", "POST", path, `null`, 500).tnBut(unread...),
		tnSend("create without the permission", "nobody", "POST", path, obj{"name": "x", "slug": "x"}, 403),
		tnSend("create as another tenant", "acme", "POST", path, obj{"name": "x", "slug": "x"}, 403),
		tnGet("read", "admin", one, 200),
		tnGet("read with a token", "", one, 200).tnWith("reader"),
		tnGet("read an unknown one", "admin", path+"/nope", 404),
		tnGet("read without the permission", "nobody", one, 403),
		tnGet("read as another tenant", "acme", path+"/acme", 403),
		tnSend("change all", "admin", "PUT", one, obj{"name": "One!", "slug": "one-1", "description": "", "vmidRangeStart": 2000, "vmidRangeEnd": 2100, "apiSelfService": false, "builtInCatalog": true, "operatingModel": "iaas"}, 200),
		tnSend("change nothing", "admin", "PUT", one, obj{}, 200),
		tnSend("remove the range", "admin", "PUT", one, obj{"vmidRangeStart": nil, "vmidRangeEnd": nil, "name": nil}, 200),
		tnSend("give the provider a range", "admin", "PUT", path+"/default", obj{"vmidRangeStart": 100, "vmidRangeEnd": 200}, 400),
		tnSend("give an unknown one a range", "admin", "PUT", path+"/nope", obj{"vmidRangeStart": 100, "vmidRangeEnd": 200}, 404),
		tnSend("give a range in use", "admin", "PUT", one, obj{"vmidRangeStart": 5000, "vmidRangeEnd": 5100}, 409).tnBefore(tnSQL(`UPDATE tenants SET vmid_range_start = 5050, vmid_range_end = 5060 WHERE id = 'acme'`)),
		tnSend("change to a slug in use", "admin", "PUT", one, obj{"slug": "two"}, 409),
		tnSend("change to a bad slug", "admin", "PUT", one, obj{"slug": "No!"}, 400),
		tnSend("change enabled to text", "admin", "PUT", one, obj{"enabled": "no"}, 500),
		tnSend("change an unknown one", "admin", "PUT", path+"/nope", obj{"name": "x"}, 404),
		tnSend("change without the permission", "nobody", "PUT", one, obj{"name": "x"}, 403),
		tnSend("change as another tenant", "acme", "PUT", path+"/acme", obj{"name": "x"}, 403),
		tnSend("change with a token", "", "PUT", one, obj{"name": "One"}, 200).tnWith("writer"),
		tnSend("disable the provider", "admin", "PUT", path+"/default", obj{"enabled": false}, 400),
		tnSend("disable", "admin", "PUT", path+"/acme", obj{"enabled": false}, 200),
		tnSend("enable again", "admin", "PUT", path+"/acme", obj{"enabled": true}, 200),
		tnSend("delete the provider", "admin", "DELETE", path+"/default", nil, 400),
		tnSend("delete one with a vDC", "admin", "DELETE", path+"/acme", nil, 409).tnBefore(tnSQL(tnAcmeVDC...)),
		tnSend("delete without the permission", "nobody", "DELETE", one, nil, 403),
		tnSend("delete", "admin", "DELETE", one, nil, 200).tnBut("database.rbac_user_roles.removed.0.id", deskRow),
		tnSend("delete again", "admin", "DELETE", one, nil, 404),
		tnSend("delete with a token", "", "DELETE", path+"/{{three}}", nil, 200).tnWith("writer").tnBut("database.rbac_user_roles.removed.0.id", deskRow),
		tnLost("the database is lost", "admin", path).tnBut("body", tnHidden, "headers", "The answer of Node is empty."),
	)
}

func tenantMembers() []Step {
	const path = "/api/v1/tenants/acme/users"
	steps := tnStage("nobody", "elsewhere", "acme")
	// Two letters make the id of a role assignment as long as one the harness masks.
	add := func(name, as string, body any, status int) Step { return tnSend(name, as, "POST", path, body, status) }
	remove := func(name, as, user string, status int) Step {
		return tnSend(name, as, "DELETE", path+"?userId="+user, nil, status)
	}
	return append(steps,
		tnGet("list", "admin", path, 200).tnBefore(tnBoth(tnTokens("reader: tenants:read", "writer: tenants:members"), tnSQL(append([]string{
			`INSERT INTO users (id, tenant_id, email, name, role, auth_provider, enabled, service_account, created_at, updated_at) SELECT id, 'default', id || '@example.test', upper(id), 'viewer', 'credentials', true, id = 'bt', now(), now()
				FROM unnest(ARRAY['an', 'bo', 'bt', 'ki', 'pm', 'su', 'ti']) id`,
			`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('an', 'default', true, now()), ('ki', 'globex', true, now()), ('bt', 'acme', true, now()), ('pm', 'default', true, now())`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('g-su', 'su', 'role_super_admin', 'global', 'default', now()), ('g-pm', 'pm', 'role_provider_admin', 'global', 'default', now()),
				('g-ti', 'ti', 'r_little', 'global', 'acme', now())`,
			`INSERT INTO rbac_roles (id, name, is_system, tenant_id, audience, publish_all, created_at, updated_at) VALUES ('r_other', 'Theirs', false, 'globex', NULL, false, now(), now()),
				('r_own', 'Own', false, 'acme', NULL, false, now(), now()), ('r_pub', 'Published', false, 'default', 'tenant', true, now(), now()), ('r_unpub', 'Kept', false, 'default', 'tenant', false, now(), now())`,
			`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'r_own', id FROM rbac_permissions WHERE name = 'vm.config.nic.mac'`,
		}, tnDesk...)...))),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 403),
		tnGet("list as another tenant", "acme", path, 403),
		tnGet("list of an unknown tenant", "admin", strings.Replace(path, "acme", "nope", 1), 200),
		tnGet("list with a token", "", path, 200).tnWith("reader"),
		add("add", "admin", obj{"userId": "bo"}, 200),
		add("add again", "admin", obj{"userId": "bo", "roleId": "r_pub", "isDefault": true}, 200),
		add("add with a role", "admin", obj{"userId": "an", "roleId": "r_pub"}, 200),
		add("add as the default", "admin", obj{"userId": "ki", "isDefault": true, "roleId": 5}, 200),
		add("add a super admin", "admin", obj{"userId": "su"}, 200),
		add("add someone with a role there", "admin", obj{"userId": "ti"}, 200),
		add("add nobody", "admin", obj{}, 400),
		add("add a number", "admin", obj{"userId": 5}, 400),
		add("add an unknown user", "admin", obj{"userId": "nope"}, 404),
		add("add a service account", "admin", obj{"userId": "bt"}, 404),
		add("add with a role of the provider", "admin", obj{"userId": "pm", "roleId": "role_viewer"}, 400),
		add("add with a role that is unknown", "admin", obj{"userId": "pm", "roleId": "nope"}, 404),
		add("add with a role of another tenant", "admin", obj{"userId": "pm", "roleId": "r_other"}, 404),
		add("add with a role that is not published", "admin", obj{"userId": "pm", "roleId": "r_unpub"}, 404),
		add("add with a role of the service desk", "admin", obj{"userId": "pm", "roleId": "r_desk"}, 400),
		add("add without the permission", "nobody", obj{"userId": "pm"}, 403),
		add("add as another tenant", "acme", obj{"userId": "pm"}, 403),
		tnSend("add to an unknown tenant", "admin", "POST", strings.Replace(path, "acme", "nope", 1), obj{"userId": "pm"}, 500).tnBut("body", "Node answers with a page. Go answers with an error.", "headers", "Follows from the body.",
			"database", "Node's row has the text of its database library."),
		tnSend("add to the provider", "admin", "POST", "/api/v1/tenants/default/users", obj{"userId": "ti"}, 200).tnBut("database.rbac_user_roles.added.0.id", "The id ends in the time."),
		add("add with a token", "", obj{"userId": "acme-else"}, 200).tnWith("writer"),
		add("add its creator with a token", "", obj{"userId": "{{admin id}}"}, 403).tnWith("writer"),
		add("add an operator with a token", "", obj{"userId": "pm"}, 404).tnWith("writer"),
		add("add with a token and a role for the network", "", obj{"userId": "nobody", "roleId": "r_own"}, 403).tnWith("writer"),
		add("add with a token and a protected role", "", obj{"userId": "nobody", "roleId": "role_super_admin"}, 400).tnWith("writer"),
		add("add with a token and a role of the service desk", "", obj{"userId": "nobody", "roleId": "r_desk"}, 404).tnWith("writer"),
		add("add with a token that only reads", "", obj{"userId": "nobody"}, 403).tnWith("reader"),
		add("add with a role for the network", "admin", obj{"userId": "nobody", "roleId": "r_own"}, 200).tnBut("database.rbac_user_roles.added.0.id", "The id ends in the time."),
		tnGet("list the new ones", "admin", path, 200),
		remove("remove", "admin", "bo", 409),
		remove("remove one with another tenant", "admin", "an", 200),
		tnSend("remove in the body", "admin", "DELETE", path, obj{"userId": "ki"}, 200),
		tnRaw("remove nobody", "admin", "DELETE", path, `{`, 400),
		remove("remove a super admin", "admin", "su", 403),
		remove("remove a stranger", "admin", "elsewhere", 404),
		remove("remove without the permission", "elsewhere", "acme", 403),
		remove("remove as another tenant", "acme", "nobody", 403),
		remove("remove its creator with a token", "", "{{admin id}}", 403).tnWith("writer"),
		remove("remove an operator with a token", "", "su", 404).tnWith("writer"),
		remove("remove with a token", "", "nobody", 200).tnWith("writer").tnBut("database.rbac_user_roles.removed.0.id", "The id ends in the time."),
	)
}

func vdcMoves() []Step {
	const path = "/api/v1/vdc/moves"
	steps := tnStage("nobody", "elsewhere", "acme", "acme-else", "other")
	return append(steps,
		tnGet("list none", "admin", path, 200).tnBefore(tnTokens("reader: vdcs:read", "stranger: tenants:read", "narrow: vdcs:read")),
		tnGet("list as the provider", "admin", path, 200).tnBefore(tnSQL(append(tnAcmeVDC, tnSecondConnection,
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v-two', 'acme', 'c-two', 'Second', 'second', 'two')`,
			`INSERT INTO vdc_moves (id, tenant_id, guest_name, vmid, target_vmid, source_connection_id, source_node, source_vdc_id, target_connection_id, target_node, target_vdc_id, storage_map, bridge_map, status, error, warnings, created_at, updated_at, finished_at) VALUES
				('m1', 'acme', 'web', 100, 101, '{{conn}}', 'pve1', 'v-acme', 'c-two', 'pve9', 'v-two', '{}', '{}', 'failed', 'The copy stopped: pve9 said no (595)', '[{"code": "slow", "context": {"gb": 3}}]', now() - interval '3 hours', now(), now()),
				('m2', 'acme', NULL, 200, 200, 'c-two', 'pve2', 'v-two', 'c-two', 'pve9', 'v-gone', '{}', '{}', 'copying', ': pve9', '{"odd": 1}', now() - interval '2 hours', now(), NULL),
				('m3', 'globex', 'db', 300, 300, '{{conn}}', 'pve1', 'v-x', '{{conn}}', 'pve2', 'v-y', '{}', '{}', 'done', NULL, NULL, now() - interval '1 hour', now(), now())`,
			`UPDATE vdc_moves SET heartbeat_at = now() + interval '1 day' WHERE id = 'm2'`)...)), // or Node's sweeper gives it up
		tnGet("list what still runs", "admin", path+"?active=1", 200),
		tnGet("list as a visitor", "", path, 401),
		tnGet("list without the permission", "nobody", path, 403),
		tnGet("list with a grant on another connection", "elsewhere", path, 200).tnBut("body", tnRule1),
		tnGet("list as a tenant", "acme", path, 200),
		tnGet("list as a tenant with a grant on another connection", "acme-else", path, 200).tnBut("body", tnRule1),
		tnGet("list as a tenant with a grant on both connections", "acme-else", path, 200).tnBefore(tnSQL(
			`UPDATE rbac_user_roles SET scope_target = '{{conn}}' WHERE id = 'g4'`,
			`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('g4b', 'acme-else', 'r_all', 'connection', 'c-two', 'acme', now())`)),
		tnGet("list as another tenant", "other", path, 200),
		tnGet("list with a token", "", path, 200).tnWith("reader"),
		tnGet("list with a token for one connection", "", path, 200).tnWith("narrow"),
		tnGet("list with a token for something else", "", path, 403).tnWith("stranger"),
		tnGet("read", "admin", path+"/m1", 200),
		tnGet("read as a tenant", "acme", path+"/m1", 200),
		tnGet("read without a sentence", "acme", path+"/m2", 200),
		tnGet("read as another tenant", "other", path+"/m1", 404),
		tnGet("read an unknown one", "admin", path+"/nope", 404),
		tnGet("read with a bad id", "admin", path+"/a.b", 400),
		tnGet("read as a visitor", "", path+"/m1", 401),
		tnGet("read without the permission", "nobody", path+"/m1", 403),
		tnGet("read with a grant on another connection", "elsewhere", path+"/m1", 200).tnBut("status", tnRule1, "body", "Follows from the status."),
		tnGet("read with a token", "", path+"/m1", 200).tnWith("reader"),
		tnGet("read with a token for one connection", "", path+"/m1", 404).tnWith("narrow"),
		tnLost("the database is lost", "admin", path).tnBut("body", tnHidden, "headers", "The answer of Node is empty."),
	)
}
