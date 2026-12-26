package harness

import "testing"

func init() {
	accounts := oursNames(serviceAccounts(), []string{"change to a name in use", "change enabled to text", "change", "change nothing", "change a protected account as super admin", "delete", "delete in the own tenant"})
	oursRow(accounts, "add", "resource_id", "resource_name") // Node writes it with the spaces around it
	oursRow(accounts, "the provider adds one in a tenant", "resource_id")
	oursRow(accounts, "add in the own tenant", "resource_id")
	for name, steps := range map[string][]Step{
		"service-accounts": accounts, "service-account-tokens": serviceAccountTokens(), "api-tokens": apiTokens(),
	} {
		scenarios[name] = steps
		licensed[name] = true
	}
}

var (
	// alma manages API tokens, with a few rights to put on them.
	alma = idPerson{id: "alma", grants: []string{"admin.apitokens", "admin.apitokens.view", "admin.settings.view", "admin.settings.identity", "vm.view", "connection.view", "vm.snapshot@connection:c1"}}
	// otto only reads them, and pier has the permission on one connection.
	otto = idPerson{id: "otto", grants: []string{"admin.apitokens.view"}}
	pier = idPerson{id: "pier", grants: []string{"admin.apitokens@connection:c1", "admin.apitokens.view@connection:c1"}}
	// vic is in a tenant whose provider lets it manage its own tokens.
	vic = idPerson{id: "vic", tenant: "vapor", grants: []string{"role_tenant_admin"}}
)

// robots adds service accounts: hal and sys in the provider's tenant, eve in
// vapor. Only a super admin may touch sys.
func robots(t testing.TB, s *Side) {
	idBefore(
		sql(`UPDATE tenants SET api_self_service = true WHERE id = 'vapor'`),
		robot("hal", "default"), robot("sys", "default"), robot("eve", "vapor"), robot("off", "default"),
		sql(`UPDATE users SET enabled = false WHERE id = 'off'`),
		sql(`UPDATE users SET description = 'Reports' WHERE id = 'hal'`),
		sql(`UPDATE users SET created_at = '2026-01-01' WHERE service_account`),
		assignment("as-hal", "hal", "role_viewer", "global", "", "default"), assignment("as-hal2", "hal", "role_vm_user", "connection", "c1", "default"),
		assignment("as-sys", "sys", "role_provider_admin", "global", "", "default"), assignment("as-eve", "eve", "role_tenant_viewer", "global", "", "vapor"),
	)(t, s)
	for _, p := range []string{"admin.apitokens", "admin.apitokens.view", "admin.settings.view", "admin.settings.identity"} {
		sql(`INSERT INTO rbac_user_permissions (id, user_id, permission_id, scope_type, tenant_id, granted_at) VALUES ('hal ' || $1::text, 'hal', $1, 'global', 'default', now())`, p)(t, s)
	}
}

const protectedAccount = "Node lets anyone who manages API tokens change a service account with a protected role. In Go only a super admin can, as for any protected user."

func serviceAccounts() []Step {
	const path = "/api/v1/service-accounts"
	writer := apiToken{name: "writer", tenant: "default", creator: "alma", scopes: []string{"identity:write"}}
	reader := apiToken{name: "reader", tenant: "default", creator: "alma", scopes: []string{"identity:read"}}
	robots1 := apiToken{name: "halone", tenant: "default", creator: "hal", scopes: []string{"identity:write"}, account: "hal"}
	other := apiToken{name: "othere", tenant: "default", creator: "alma", scopes: []string{"vms:read"}}
	add := func(name, as string, body obj, status int) Step { return idSend(name, as, "POST", path, body, status) }
	patch := func(name, as, id string, body any, status int) Step {
		s := idSend(name, as, "PATCH", path+"/"+id, nil, status)
		s.JSON = body
		return s
	}
	remove := func(name, as, id string, status int) Step {
		return idSend(name, as, "DELETE", path+"/"+id, nil, status)
	}
	long := ""
	for range 65 {
		long += "x"
	}
	steps := start([]idPerson{alma, otto, pier, vera, tom, vic}, robots, writer.add, reader.add, robots1.add, other.add,
		sql(`UPDATE api_tokens SET last_used_at = '2026-02-02' WHERE name = 'halone'`))
	saved := add("add", "alma", obj{"name": " Backup ", "description": " Nightly "}, 201)
	saved.Save = map[string]string{"new": "data.id"}
	protected := func(s Step) Step {
		return s.except("status", protectedAccount, "body", "Follows from the refusal.", "database", "Follows from the refusal.")
	}
	return append(steps,
		idGet("visitor lists", "", path, 401),
		idGet("viewer lists", "vera", path, 403),
		idGet("a grant on one connection lists", "pier", path, 403),
		idGet("a tenant that is closed lists", "tom", path, 403),
		idGet("list", "otto", path, 200),
		idGet("list as super admin", "admin", path, 200),
		idGet("list in a tenant", "vic", path, 200),
		idGet("list with a token", "", path, 200).token(reader.secret()),
		idGet("list with a token without the scope", "", path, 403).token(other.secret()),
		idGet("read", "otto", path+"/hal", 200),
		idGet("viewer reads", "vera", path+"/hal", 403),
		idGet("read an ordinary user", "otto", path+"/vera", 404),
		idGet("read one of another tenant", "vic", path+"/hal", 404),
		idGet("the provider reads one of a tenant", "otto", path+"/eve", 200),
		idGet("read with a token", "", path+"/hal", 200).token(reader.secret()),
		idGet("list without a database", "otto", path, 500).lostSilently(),

		add("visitor adds", "", obj{"name": "New"}, 401),
		add("reader adds", "otto", obj{"name": "New"}, 403),
		add("a grant on one connection adds", "pier", obj{"name": "New"}, 403),
		add("add without a name", "alma", obj{"name": "  "}, 400),
		add("add with a long name", "alma", obj{"name": long}, 400),
		add("add with a description that is no text", "alma", obj{"name": "New", "description": 5}, 400),
		add("add in an unknown tenant", "alma", obj{"name": "New", "tenantId": "nope"}, 404),
		add("add a name in use", "alma", obj{"name": "HAL"}, 409),
		add("add in another tenant", "vic", obj{"name": "New", "tenantId": "default"}, 404),
		saved,
		add("the provider adds one in a tenant", "alma", obj{"name": "Hal", "tenantId": "vapor", "description": " "}, 201),
		add("add in the own tenant", "vic", obj{"name": "New"}, 201),
		add("add with a token", "", obj{"name": "Third"}, 201).token(writer.secret()),
		add("add with a token that only reads", "", obj{"name": "Fourth"}, 403).token(reader.secret()),
		add("add with no JSON", "alma", nil, 400).with(func(s *Step) { s.Raw = "{" }),

		patch("visitor changes", "", "hal", obj{"name": "X"}, 401),
		patch("reader changes", "otto", "hal", obj{"name": "X"}, 403),
		patch("change one of another tenant", "vic", "hal", obj{"name": "X"}, 404),
		patch("change an ordinary user", "alma", "vera", obj{"name": "X"}, 404),
		patch("change to a name in use", "alma", "hal", obj{"name": "sys"}, 409),
		patch("change enabled to text", "alma", "hal", obj{"enabled": "no"}, 400),
		patch("change", "alma", "{{new}}", obj{"name": "Nightly", "description": nil, "enabled": false}, 200),
		patch("change nothing", "alma", "{{new}}", obj{}, 200),
		patch("change with a token", "", "{{new}}", obj{"enabled": true}, 200).token(writer.secret()),
		patch("the account changes itself", "", "hal", obj{"name": "X"}, 403).token(robots1.secret()),
		patch("change a protected account", "alma", "sys", obj{"name": "Sys 2"}, 200).with(func(s *Step) { *s = protected(*s) }),
		patch("change a protected account as super admin", "admin", "sys", obj{"name": "Sys 3"}, 200).except(
			"database.users.removed", "The change before was refused, so the old name is another one."),

		remove("visitor deletes", "", "hal", 401),
		remove("reader deletes", "otto", "hal", 403),
		remove("delete one of another tenant", "vic", "hal", 404),
		remove("the account deletes itself", "", "hal", 403).token(robots1.secret()),
		remove("delete with a token", "", "{{new}}", 200).token(writer.secret()),
		remove("delete", "alma", "hal", 200),
		remove("delete again", "alma", "hal", 404),
		remove("delete in the own tenant", "vic", "eve", 200),
	)
}

func serviceAccountTokens() []Step {
	const path = "/api/v1/service-accounts"
	writer := apiToken{name: "writer", tenant: "default", creator: "alma", scopes: []string{"identity:write", "vms:read"}}
	reader := apiToken{name: "reader", tenant: "default", creator: "alma", scopes: []string{"identity:read"}}
	halone := apiToken{name: "halone", tenant: "default", creator: "hal", scopes: []string{"identity:write", "vms:read"}, account: "hal"}
	haltwo := apiToken{name: "haltwo", tenant: "default", creator: "alma", scopes: []string{"nodes:read"}, account: "hal"}
	evenew := apiToken{name: "evenew", tenant: "vapor", creator: "vic", scopes: []string{"vms:read"}, account: "eve"}
	offold := apiToken{name: "offold", tenant: "default", creator: "alma", scopes: []string{"vms:read"}, account: "off"}
	sysone := apiToken{name: "sysone", tenant: "default", creator: "alma", scopes: []string{"vms:read"}, account: "sys"}
	halbig := apiToken{name: "halbig", tenant: "default", creator: "alma", scopes: []string{"vms:power"}, account: "hal"}
	mint := func(name, as, account string, body obj, status int) Step {
		return idSend(name, as, "POST", path+"/"+account+"/tokens", body, status)
	}
	rotate := func(name, as, account, token string, status int) Step {
		return idSend(name, as, "POST", path+"/"+account+"/tokens/token%20"+token+"/rotate", nil, status)
	}
	remove := func(name, as, account, token string, status int) Step {
		return idSend(name, as, "DELETE", path+"/"+account+"/tokens/token%20"+token, nil, status)
	}
	steps := start([]idPerson{alma, otto, pier, vera, tom, vic}, vdc, robots, writer.add, reader.add, halone.add, haltwo.add, evenew.add, offold.add, sysone.add, halbig.add)
	saved := mint("add", "alma", "hal", obj{"name": " First ", "scopes": []any{"vms:read"}, "expiresInDays": 30, "description": "For reports", "rateLimitPerMin": 10}, 201)
	saved.Save = map[string]string{"secret": "data.secret"}
	return append(steps,
		idGet("visitor lists", "", path+"/hal/tokens", 401),
		idGet("viewer lists", "vera", path+"/hal/tokens", 403),
		idGet("a tenant that is closed lists", "tom", path+"/hal/tokens", 403),
		idGet("list", "otto", path+"/hal/tokens", 200),
		idGet("list of one of another tenant", "vic", path+"/hal/tokens", 404),
		idGet("list with a token", "", path+"/hal/tokens", 200).token(reader.secret()),

		mint("visitor adds", "", "hal", obj{"name": "New", "scopes": []any{"vms:read"}}, 401),
		mint("reader adds", "otto", "hal", obj{"name": "New", "scopes": []any{"vms:read"}}, 403),
		mint("a grant on one connection adds", "pier", "hal", obj{"name": "New", "scopes": []any{"vms:read"}}, 403),
		mint("add for one of another tenant", "vic", "hal", obj{"name": "New", "scopes": []any{"vms:read"}}, 404),
		mint("add for a disabled account", "alma", "off", obj{"name": "New", "scopes": []any{"vms:read"}}, 409),
		mint("add without scopes", "alma", "hal", obj{"name": "New"}, 400),
		mint("add for a tenant one is not in", "alma", "eve", obj{"name": "New", "scopes": []any{"vms:read"}}, 403),
		mint("add a scope of the provider in a tenant", "vic", "eve", obj{"name": "New", "scopes": []any{"tenants:read"}}, 400),
		mint("add for a connection of another tenant", "vic", "eve", obj{"name": "New", "scopes": []any{"vms:read"}, "connectionIds": []any{"c1"}}, 400),
		mint("add a scope one does not hold", "alma", "hal", obj{"name": "New", "scopes": []any{"vms:read", "vms:power"}}, 403),
		mint("add a scope the account does not hold", "alma", "hal", obj{"name": "New", "scopes": []any{"backups:read", "alerts:read", "reports:read"}}, 0).except("body.scope", unheldScope),
		mint("add a scope the account holds nowhere", "admin", "hal", obj{"name": "New", "scopes": []any{"rbac:write"}}, 400),
		saved,
		idGet("use it", "", path+"/hal", 0).token("{{secret}}"),
		mint("add as super admin in a tenant", "admin", "eve", obj{"name": "Second", "scopes": []any{"vms:read"}}, 201),
		mint("add in the own tenant", "vic", "eve", obj{"name": "Third", "scopes": []any{"vms:read"}}, 201),
		mint("add with a token", "", "hal", obj{"name": "Fourth", "scopes": []any{"vms:read"}}, 201).token(writer.secret()),
		mint("add with a token a scope it lacks", "", "hal", obj{"name": "Fifth", "scopes": []any{"nodes:read"}}, 403).token(writer.secret()),
		mint("the account adds one for itself", "", "hal", obj{"name": "Sixth", "scopes": []any{"vms:read"}}, 201).token(halone.secret()),
		mint("add with no JSON", "alma", "hal", nil, 400).with(func(s *Step) { s.Raw = "{" }),

		rotate("visitor rotates", "", "hal", "haltwo", 401),
		rotate("reader rotates", "otto", "hal", "haltwo", 403),
		rotate("rotate one of another account", "alma", "hal", "offold", 404),
		rotate("rotate one of another tenant", "vic", "hal", "haltwo", 404),
		rotate("rotate one of a disabled account", "alma", "off", "offold", 409),
		rotate("rotate a scope one does not hold", "alma", "hal", "halbig", 403),
		rotate("rotate in a tenant one is not in", "alma", "eve", "evenew", 403),
		rotate("rotate", "admin", "hal", "haltwo", 200),
		rotate("the token rotates itself", "", "hal", "halone", 200).token(halone.secret()),
		idGet("the old secret is dead", "", path, 401).token(halone.secret()),

		remove("visitor deletes", "", "hal", "haltwo", 401),
		remove("reader deletes", "otto", "hal", "haltwo", 403),
		remove("delete one of another tenant", "vic", "hal", "haltwo", 404),
		remove("delete one of another account", "alma", "hal", "offold", 404),
		remove("delete one of a protected account", "alma", "sys", "sysone", 200).except("status", protectedAccount, "body", "Follows from the refusal.", "database", "Follows from the refusal."),
		remove("delete", "alma", "hal", "haltwo", 200),
		remove("delete with a token", "", "off", "offold", 200).token(writer.secret()),
		remove("delete in the own tenant", "vic", "eve", "evenew", 200),
	)
}

func apiTokens() []Step {
	const path = "/api/v1/settings/api-tokens"
	first := apiToken{name: "firsta", tenant: "default", creator: "admin", scopes: []string{"vms:read"}}
	power := apiToken{name: "powera", tenant: "default", creator: "admin", scopes: []string{"vms:read", "vms:power"}}
	vapor := apiToken{name: "vapora", tenant: "vapor", creator: "vic", scopes: []string{"vms:read"}}
	dead := apiToken{name: "deadaa", tenant: "default", creator: "alma", scopes: []string{"vms:read"}}
	robotic := apiToken{name: "halone", tenant: "default", creator: "alma", scopes: []string{"vms:read"}, account: "hal"}
	mint := func(name, as string, body obj, status int) Step { return idSend(name, as, "POST", path, body, status) }
	rotate := func(name, as, token string, status int) Step {
		return idSend(name, as, "POST", path+"/token%20"+token+"/rotate", nil, status)
	}
	remove := func(name, as, token string, status int) Step {
		return idSend(name, as, "DELETE", path+"/token%20"+token, nil, status)
	}
	may := func(name, as, query string, status int) Step {
		return idGet(name, as, path+"/grantable-scopes"+query, status)
	}
	steps := start([]idPerson{alma, otto, pier, vera, tom, vic}, vdc, robots, first.add, power.add, vapor.add, dead.add, robotic.add,
		sql(`UPDATE api_tokens SET revoked_at = '2026-02-02' WHERE name = 'deadaa'`),
		sql(`INSERT INTO tenants (id, slug, name, operating_model, enabled, created_at, updated_at) VALUES ('off', 'off', 'Off', 'msp', false, now(), now())`))
	saved := mint("add", "alma", obj{"name": " First ", "scopes": []any{"vms:read", "vms:snapshot"}, "connectionIds": []any{"c1"}, "expiresInDays": 1, "writeRateLimitPerMin": 5}, 201)
	saved.Save = map[string]string{"secret": "data.secret"}
	return append(steps,
		idGet("visitor lists", "", path, 401),
		idGet("reader lists", "otto", path, 403),
		idGet("a grant on one connection lists", "pier", path, 403),
		idGet("a tenant that is closed lists", "tom", path, 403),
		idGet("list", "alma", path, 200).except("body.data", secProtected),
		idGet("list in a tenant", "vic", path, 200),
		idGet("list with a token", "", path, 401).token(first.secret()),
		idGet("list without a database", "alma", path, 500).lostSilently(),

		mint("visitor adds", "", obj{"name": "New", "scopes": []any{"vms:read"}}, 401),
		mint("reader adds", "otto", obj{"name": "New", "scopes": []any{"vms:read"}}, 403),
		mint("a tenant that is closed adds", "tom", obj{"name": "New", "scopes": []any{"vms:read"}}, 403),
		mint("add without a name", "alma", obj{"scopes": []any{"vms:read"}}, 400),
		mint("add an unknown scope", "alma", obj{"name": "New", "scopes": []any{"vms:read", "nope"}}, 400),
		mint("add for a disabled tenant", "admin", obj{"name": "New", "scopes": []any{"vms:read"}, "tenantId": "off"}, 400),
		mint("add for a tenant one is not in", "alma", obj{"name": "New", "scopes": []any{"vms:read"}, "tenantId": "vapor"}, 403),
		mint("a tenant adds for the provider", "vic", obj{"name": "New", "scopes": []any{"vms:read"}, "tenantId": "default"}, 403),
		mint("add a scope of the provider in a tenant", "vic", obj{"name": "New", "scopes": []any{"tenants:read"}}, 400),
		mint("add for a connection of another tenant", "vic", obj{"name": "New", "scopes": []any{"vms:read"}, "connectionIds": []any{"c1"}}, 400),
		mint("add a scope one does not hold", "alma", obj{"name": "New", "scopes": []any{"vms:power"}}, 403),
		mint("add a scope one holds elsewhere", "alma", obj{"name": "New", "scopes": []any{"vms:snapshot"}}, 403),
		mint("add with no JSON", "alma", nil, 400).with(func(s *Step) { s.Raw = "{" }),
		saved,
		idGet("use it", "", "/api/v1/settings/api-tokens", 401).token("{{secret}}"),
		mint("super admin adds in a tenant", "admin", obj{"name": "Second", "scopes": []any{"vms:power"}, "tenantId": "vapor"}, 201),
		mint("add in the own tenant", "vic", obj{"name": "Third", "scopes": []any{"vms:read"}, "expiresInDays": nil, "connectionIds": nil}, 201),

		may("visitor asks what may be granted", "", "", 401),
		may("reader asks what may be granted", "otto", "", 403),
		may("what may be granted", "alma", "", 200).except("body.data.grantable", unheldScope),
		may("what may be granted on a connection", "alma", "?connectionIds=c1,%20", 200).except("body.data.grantable", unheldScope),
		may("what may be granted to an account", "alma", "?serviceAccountId=hal", 200).except("body.data.grantable", unheldScope),
		may("what may be granted to an unknown account", "alma", "?serviceAccountId=vera", 404),
		may("what may be granted in a tenant one is not in", "alma", "?tenantId=vapor", 403),
		may("what super admin may grant", "admin", "", 200).ours(ourScopes, "body.data.grantable"),
		may("what super admin may grant in a tenant", "admin", "?tenantId=vapor", 200).ours(ourScopes, "body.data.grantable"),
		may("what may be granted in the own tenant", "vic", "", 200).except("body.data.grantable", unheldScope).ours(ourScopes, "body.data.grantable"),
		may("what may be granted to an account of another tenant", "vic", "?serviceAccountId=hal", 404),

		rotate("visitor rotates", "", "firsta", 401),
		rotate("reader rotates", "otto", "firsta", 403),
		rotate("rotate an unknown one", "alma", "nope", 404),
		rotate("rotate one of another tenant", "vic", "firsta", 404),
		rotate("rotate a revoked one", "alma", "deadaa", 409),
		rotate("rotate in a tenant one is not in", "alma", "vapora", 403),
		rotate("rotate a scope one does not hold", "alma", "powera", 403).except("status", secProtected, "body", secFollows, "database", secFollows),
		secRefused(rotate("rotate", "alma", "firsta", 200), secProtected),
		rotate("rotate in the own tenant", "vic", "vapora", 200),

		remove("visitor deletes", "", "firsta", 401),
		remove("reader deletes", "otto", "firsta", 403),
		remove("delete one of another tenant", "vic", "firsta", 404),
		secRefused(remove("delete", "alma", "firsta", 200), secProtected),
		remove("delete again", "alma", "firsta", 404),
		remove("the provider deletes one of a tenant", "alma", "vapora", 200),
	)
}
