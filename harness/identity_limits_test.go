package harness

func init() {
	scenarios["identity-limits"] = identityLimits()
	nodeOnly["identity-limits"] = append(nodeOnly["identity-limits"], licensed)
}

// unheldScope is a read scope that Node lets anyone put on a token.
const unheldScope = "Node checks only the scopes that write or show administration data. In Go nobody grants a scope they do not hold."

// identityLimits has the less obvious ways to give more than one holds, or to
// learn of a protected user.
func identityLimits() []Step {
	const (
		desk   = "/api/v1/rbac/service-desk-assignments/"
		tokens = "/api/v1/settings/api-tokens"
	)
	boss := person{id: "boss", grants: []string{"role_provider_admin"}}
	dora, dirk, dina := person{id: "dora"}, person{id: "dirk"}, person{id: "dina"}
	// anna manages tokens and holds nothing to put on them. cody can put
	// reading machines on one connection.
	anna := person{id: "anna", grants: []string{"admin.apitokens"}}
	cody := person{id: "cody", grants: []string{"admin.apitokens", "vm.view@connection:c1"}}
	old := apiToken{name: "oldone", tenant: "default", creator: "admin", scopes: []string{"vms:read"}}
	halone := apiToken{name: "halone", tenant: "default", creator: "admin", scopes: []string{"vms:read"}, account: "hal"}
	refused := []string{"status", unheldScope, "body", "Follows from the refusal.", "database", "Follows from the refusal."}
	reading := obj{"name": "New", "scopes": []any{"vms:read"}}
	steps := start([]person{ralf, rita, anna, cody, helen}, boss.add, dora.add, dirk.add, dina.add, vera.add, vdc, roles, robots, old.add, halone.add,
		assignment("as-boss", "boss", "role_viewer", "global", "", "default"),
		sql(`INSERT INTO rbac_roles (id, name, is_system, tenant_id, audience, publish_all, created_at, updated_at) VALUES
			('r-dnic', 'Desk nic', false, 'default', 'service_desk', true, now(), now()), ('r-dstart', 'Desk start', false, 'default', 'service_desk', true, now(), now())`),
		sql(`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('r-dnic', 'vm.config.nic.mac'), ('r-dstart', 'vm.start')`),
		sql(`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, all_tenants, tenant_ids, granted_at, expires_at) VALUES
			('sda1', 'dora', 'r-dstart', false, '{acme}', now(), '2098-01-01'), ('sda2', 'dirk', 'r-dstart', false, '{acme}', now(), '2020-01-01'), ('sda3', 'dina', 'r-dnic', false, '{acme}', now(), '2020-01-01')`),
		member("dora", "acme"), assignment("sd_sda1_acme", "dora", "r-dstart", "inherit", "", "acme"), sql(`UPDATE rbac_user_roles SET expires_at = '2098-01-01' WHERE id = 'sd_sda1_acme'`))
	steps = append(steps,
		send("shorten a role one does not hold", "ralf", "PATCH", desk+"sda1", obj{"expires_at": "2097-01-01"}, 200),
		send("prolong it", "ralf", "PATCH", desk+"sda1", obj{"expires_at": nil}, 200).except(escalation...),
		send("revive a role one does not hold", "ralf", "PATCH", desk+"sda2", obj{"expires_at": "2099-01-01"}, 200).except(escalation...),
		send("widen a network identity role that has ended", "ralf", "PATCH", desk+"sda3", obj{"all_tenants": true}, 403),
		get("read a role that a protected user has", "rita", "/api/v1/rbac/roles/role_viewer", 200).except(
			"body.data.users", "Node names protected users among the holders, though the list of assignments hides them. Go hides them in both."),
		get("read it as super admin", "admin", "/api/v1/rbac/roles/role_viewer", 200),

		send("add a token that reads what one cannot", "anna", "POST", tokens, reading, 201).except(refused...),
		send("add one for a service account", "anna", "POST", "/api/v1/service-accounts/hal/tokens", reading, 201).except(refused...),
		send("take over a token that reads what one cannot", "anna", "POST", tokens+"/token%20oldone/rotate", nil, 200).except(refused...),
		send("take over one of a service account", "anna", "POST", "/api/v1/service-accounts/hal/tokens/token%20halone/rotate", nil, 200).except(refused...),
		send("add a token for the connection one reads", "cody", "POST", tokens, obj{"name": "New", "scopes": []any{"vms:read"}, "connectionIds": []any{"c1"}}, 201),
		send("add a token for every connection", "cody", "POST", tokens, reading, 201).except(refused...),

		send("add a user", "helen", "POST", "/api/v1/users", obj{"email": "new@example.test", "password": password, "name": "New"}, 200),
	)
	// Node must be able to read the password that Go stored.
	return append(steps, signIn("new", "new@example.test")...)
}
