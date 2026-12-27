package harness

import (
	"strings"
	"testing"
)

// These scenarios are about the gaps under "Found while porting" in
// docs/security-fixes.md. Each step where Go refuses stands beside one that
// both allow.
func init() {
	for name, steps := range map[string][]Step{
		"security-accounts": secAccounts(), "security-roles": secRoles(), "security-secrets": secSecrets(),
		"security-networks": oursNames(secNetworks(), []string{"delete a network when every guest can be read"}, "a VNI when every cluster answers"), "security-drawing": secDrawing(),
	} {
		scenarios[name] = steps
	}
	for name, steps := range map[string][]Step{"security-tokens": secTokens(), "security-assistant": secAssistant()} {
		scenarios[name], licensed[name] = steps, true
	}
}

const (
	secTakeover  = "Node lets an administrator of users set the password of someone with more rights, and so take over the account."
	secMember    = "Node lets an administrator of tenants give a role with permissions they do not hold."
	secProtected = "Node lets an ordinary administrator act on a protected user. In Go only a super admin can."
	secLeftOpen  = "Node leaves the kubectl access of someone whose session another person ends. Go takes it away."
	secGrants    = "Node saves settings of single sign-on that give a role the administrator could not give by hand."
	secProvider  = "Whoever chooses the identity provider can sign in as anyone, so Go wants a super admin."
	secNoSecret  = "Node keeps a stored secret for a new address, and sends it there. Go wants it again."
	secNoAnswer  = "Node takes what a cluster does not tell for free or unused. Go refuses until every cluster and node answers."
	secFollows   = "Follows from the refusal."
	secBefore    = "The change before was refused, so the old row is another one."
)

// secRefused marks a step that Node allows and Go refuses.
func secRefused(s Step, reason string, also ...string) Step {
	s = s.except("status", reason, "body", secFollows, "database", secFollows)
	return s.except(also...)
}

// secMay gives a user permissions. One on a single object is written
// "vm.view@connection:c1".
func secMay(user, tenant string, permissions ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, p := range permissions {
			name, on, _ := strings.Cut(p, "@")
			scope, target, _ := strings.Cut(on, ":")
			if on == "" {
				scope = "global"
			}
			execute(t, s, `INSERT INTO rbac_user_permissions (id, user_id, permission_id, scope_type, scope_target, tenant_id, granted_at) VALUES ($1, $2, $3, $4, nullif($5, ''), $6, `+utc+`)`,
				user+" "+p, user, name, scope, target, tenant)
		}
	}
}

// secLittle is a role that gives next to nothing.
var secLittle = addRole("role_little", "", "", false, nil, []string{"events.view"})

func secAccounts() []Step {
	of := func(user string) string { return "/api/v1/users/" + user }
	set := func(name, as, user string) Step {
		return idSend(name, as, "PATCH", of(user), obj{"password": "another-password"}, 200)
	}
	const members = "/api/v1/tenants/acme/users"
	member := func(name, user, role string) Step {
		return post(name, "mae", members, obj{"userId": user, "roleId": role}, 200)
	}
	return []Step{
		secRefused(after(set("the password of someone with more rights", "helen", "boss"), siTenants("acme", "msp"), secLittle, addRole("role_own", "acme", "", false, nil, []string{"events.view"}),
			siPeople(siPerson{id: "root", role: "role_super_admin"}, siPerson{id: "pam", role: "role_provider_admin"}, siPerson{id: "boss", role: "role_operator"},
				siPerson{id: "helen", role: "role_little"}, siPerson{id: "few", role: "role_little"}, siPerson{id: "same", role: "role_little"}, siPerson{id: "wide", role: "role_little"}, siPerson{id: "mae", role: "role_little"},
				siPerson{id: "tina", tenant: "acme", role: "role_little"}, siPerson{id: "tom", tenant: "acme", role: "role_tenant_admin"}, siPerson{id: "mia", tenant: "acme", role: "role_little"}, siPerson{id: "max", tenant: "acme", role: "role_little"}),
			secMay("helen", "default", "admin.users", "vm.view@connection:c1"), secMay("same", "default", "vm.view@connection:c1"), secMay("wide", "default", "vm.view@connection:c2"),
			secMay("tina", "acme", "admin.users"), secMay("mae", "default", "admin.tenants"), secMay("max", "acme", "vm.view"),
			signedIn("root", "helen", "few", "mae", "tina", "mia")), secTakeover),
		secRefused(set("the password of someone with the same right elsewhere", "helen", "wide"), secTakeover),
		secRefused(set("the password of someone with more rights in a tenant", "helen", "tom"), secTakeover),
		set("the password of someone with the same rights", "helen", "same").prepared(idKubectl("same")),
		set("the password of someone with fewer rights", "helen", "few"),
		idSend("the name of someone with more rights", "helen", "PATCH", of("boss"), obj{"name": "Boss"}, 200),
		secRefused(set("a tenant administrator and someone with more rights", "tina", "tom"), secTakeover),
		secRefused(set("a tenant administrator and someone with one more permission", "tina", "max"), secTakeover),
		set("a tenant administrator and someone with fewer rights", "tina", "mia"),
		set("a super admin sets any password", "root", "boss"),
		set("the own password", "helen", "helen").except(
			"database.audit_logs.added.0.user_id", "Node ends the session before it writes the row, and then no longer knows who it was.", "database.audit_logs.added.0.user_email", "The same."),

		secRefused(member("add a member with a role beyond the own rights", "few", "role_tenant_admin"), secMember),
		member("add a member with a role one holds", "same", "role_own").except("database.rbac_user_roles.added.0.id", "The id ends in the time."),
		secRefused(member("add a protected user", "pam", "role_own"), secProtected),

		after(del("end the session of someone with access to a cluster", "root", "/api/v1/admin/sessions/session-mia", 200), idKubectl("mia"), signedInAgain("mia")).
			except("database.k8s_relay_tokens", secLeftOpen, "database.k8s_user_accesses", secLeftOpen),
		after(put("disable the tenant of someone with access to a cluster", "root", "/api/v1/tenants/acme", obj{"enabled": false}, 200), query(`DELETE FROM k8s_user_accesses`), query(`DELETE FROM k8s_relay_tokens`), idKubectl("mia")).
			except("database.k8s_relay_tokens", secLeftOpen, "database.k8s_user_accesses", secLeftOpen),
	}
}

// signedInAgain revives the session of a user that a new password ended.
func signedInAgain(user string) func(testing.TB, *Side) {
	return query(`UPDATE sessions SET revoked_at = NULL WHERE user_id = $1`, user)
}

func secTokens() []Step {
	const path = "/api/v1/settings/api-tokens"
	token := func(name, creator, account string) func(testing.TB, *Side) {
		return apiToken{name: name, tenant: "default", creator: creator, scopes: []string{"vms:read"}, account: account}.add
	}
	one := func(name string) string { return path + "/token%20" + name }
	return []Step{
		after(siGet("a super admin lists all", "root", path, 200), secLittle,
			siPeople(siPerson{id: "root", role: "role_super_admin"}, siPerson{id: "pam", role: "role_provider_admin"}, siPerson{id: "alma", role: "role_little"}),
			secMay("alma", "default", "admin.apitokens", "admin.apitokens.view", "vm.view"), robot("sys", "default"), robot("hal", "default"),
			assignment("as-sys", "sys", "role_provider_admin", "global", "", "default"), assignment("as-hal", "hal", "role_little", "global", "", "default"),
			token("rooted", "root", ""), token("pamela", "pam", ""), token("almaen", "alma", ""), token("sysone", "alma", "sys"), token("halone", "root", "hal"),
			apiToken{name: "powers", tenant: "default", creator: "alma", scopes: []string{"vms:read", "vms:power"}}.add, signedIn("root", "pam", "alma")),
		siGet("an administrator lists", "alma", path, 200).except("body.data", secProtected),
		siGet("a protected user sees the own ones", "pam", path, 200).except("body.data", secProtected),
		siGet("the tokens of a protected account", "alma", "/api/v1/service-accounts/sys/tokens", 200).except("status", secProtected, "body", secFollows),
		siGet("the tokens of a protected account for a super admin", "root", "/api/v1/service-accounts/sys/tokens", 200),
		post("a protected user rotates the own one", "pam", one("pamela")+"/rotate", nil, 200),
		secRefused(post("rotate one of a super admin", "alma", one("rooted")+"/rotate", nil, 200), secProtected),
		post("rotate a scope one does not hold", "alma", one("powers")+"/rotate", nil, 403),
		secRefused(del("delete one of a super admin", "alma", one("rooted"), 200), secProtected),
		secRefused(del("delete one of a protected user", "alma", one("pamela"), 200), secProtected),
		del("delete one a super admin made for an ordinary account", "alma", one("halone"), 200),
		del("delete the own one", "alma", one("almaen"), 200),
	}
}

func secRoles() []Step {
	const sso, ldap, acme, own = "/api/v1/auth/oidc", "/api/v1/auth/ldap", "/api/v1/auth/oidc/connections/acme", "/api/v1/tenant/identity"
	refused := func(name, as, path string, body obj) Step {
		return secRefused(put(name, as, path, body, 200), secGrants)
	}
	mapped := func(tenant, role string) obj {
		return obj{"default_role": "role_little", "group_role_mapping": list{obj{"group": "g", "tenant": tenant, "role": role}}}
	}
	return []Step{
		refused("a default role with network rights", "admin", sso, obj{"default_role": "role_nic"}).prepared(staff, secLittle,
			addRole("role_nic", "default", "", false, nil, []string{"vm.config.nic.vlan"}), addRole("role_acme", "acme", "", false, nil, nil),
			siPeople(siPerson{id: "sam", role: "role_little"}, siPerson{id: "tia", tenant: "acme", role: "role_little"}),
			secMay("sam", "default", "admin.settings", "admin.settings.view", "admin.settings.identity"), secMay("tia", "acme", "admin.identity"), signedIn("sam", "tia")),
		refused("a default role of a tenant", "admin", sso, obj{"default_role": "role_acme"}),
		put("a default role with network rights, as a super admin", "root", sso, obj{"default_role": "role_nic"}, 200).except("database.oidc_config.removed", secBefore),
		refused("a default role beyond the own rights", "sam", sso, obj{"default_role": "operator"}),
		refused("a mapped role beyond the own rights", "sam", sso, mapped("default", "operator")),
		refused("a mapped role nobody knows, which stands for a viewer", "sam", sso, mapped("default", "unknown")),
		secRefused(put("roles one holds", "sam", sso, mapped("default", "role_little"), 200), secProvider),
		secRefused(put("roles a provider administrator holds", "admin", sso, obj{"default_role": "operator"}, 200), secProvider),

		refused("a directory: a default role with network rights", "admin", ldap, obj{"default_role": "role_nic"}),
		refused("a directory: a mapped role with network rights", "admin", ldap, mapped("", "role_nic")),
		refused("a directory: a default role beyond the own rights", "sam", ldap, obj{"default_role": "operator"}),
		secRefused(put("a directory: roles one holds", "sam", ldap, mapped("", "role_little"), 200), secProvider),

		refused("a tenant: a default role beyond the own rights", "sam", acme, obj{"default_role": "role_tenant_admin"}),
		refused("a tenant: a mapped role beyond the own rights", "sam", acme, mapped("acme", "role_tenant_admin")),
		put("a tenant: roles one holds", "sam", acme, mapped("acme", "role_little"), 200).except("database.oidc_config", secBefore),

		refused("the own tenant: a default role beyond the own rights", "tia", own, obj{"default_role": "role_tenant_admin"}).prepared(
			query(`UPDATE tenants SET oidc_self_service = true WHERE id = 'acme'`), query(`UPDATE oidc_config SET allowed_domains = '["acme.test"]' WHERE id = 'acme'`)),
		refused("the own tenant: a mapped role beyond the own rights", "tia", own, mapped("acme", "role_tenant_admin")),
		put("the own tenant: roles one holds", "tia", own, mapped("acme", "role_little"), 200).except("database.oidc_config.removed", secBefore),
	}
}

func secSecrets() []Step {
	const sso, ldap, acme, own = "/api/v1/auth/oidc", "/api/v1/auth/ldap", "/api/v1/auth/oidc/connections/acme", "/api/v1/tenant/identity"
	const old = "https://93.184.215.14/idp"
	body := obj{"enabled": true, "issuer_url": old, "client_id": "cid", "token_url": old + "/token", "proxy_url": "http://proxy.example:3128", "proxy_username": "u"}
	secrets := with2(body, "client_secret", "s3cret", "proxy_password", "pw")
	tenant := with2(body, "trusted_endpoints", true)
	mine := with2(body, "proxy_url", nil, "proxy_username", nil)
	directory := obj{"enabled": true, "url": "ldaps://ldap.example", "base_dn": "dc=example"}
	kept := func(name, as, path string, body obj, fields ...any) Step {
		return secRefused(put(name, as, path, with2(body, fields...), 200), secNoSecret)
	}
	again := func(name, as, path, table string, body obj, fields ...any) Step {
		return put(name, as, path, with2(body, fields...), 200).except("database."+table+".removed", secBefore)
	}
	return []Step{
		put("save the secrets", "root", sso, secrets, 200).prepared(staff),
		put("the same addresses without the secrets", "root", sso, body, 200),
		kept("another issuer without the secret", "root", sso, body, "issuer_url", "https://evil.example"),
		kept("another token address without the secret", "root", sso, body, "token_url", "https://evil.example/token"),
		kept("another proxy without its password", "root", sso, body, "proxy_url", "http://evil.example:3128"),
		again("no token address", "root", sso, "oidc_config", body, "token_url", nil),
		kept("a token address again, without the secret", "root", sso, body),
		again("other addresses with the secrets", "root", sso, "oidc_config", secrets, "issuer_url", "https://new.example", "token_url", "https://new.example/token", "proxy_url", "http://new.example:3128"),

		put("a directory: save the password", "root", ldap, with2(directory, "bind_password", "pw"), 200),
		put("a directory: the same address without the password", "root", ldap, directory, 200),
		kept("a directory: another address without the password", "root", ldap, directory, "url", "ldap://evil.example"),
		again("a directory: another address with the password", "root", ldap, "ldap_config", directory, "url", "ldaps://new.example", "bind_password", "pw"),

		put("a tenant: save the secrets", "admin", acme, with2(tenant, "client_secret", "s3cret", "proxy_password", "pw"), 200),
		put("a tenant: the same addresses without the secrets", "admin", acme, tenant, 200),
		kept("a tenant: another issuer without the secret", "admin", acme, tenant, "issuer_url", "https://93.184.215.14/evil"),
		kept("a tenant: another proxy without its password", "admin", acme, tenant, "proxy_url", "http://evil.example:3128"),
		again("a tenant: another issuer with the secret", "admin", acme, "oidc_config", tenant, "issuer_url", "https://93.184.215.14/new", "client_secret", "s3cret", "proxy_password", "pw"),

		put("the own tenant: save the secret", "customer", own, with2(mine, "client_secret", "s3cret"), 200).prepared(
			query(`UPDATE tenants SET oidc_self_service = true WHERE id = 'acme'`),
			query(`UPDATE oidc_config SET allowed_domains = '["acme.test"]', proxy_url = 'http://proxy.example:3128', proxy_bypass = '93.184.215.14:443', proxy_username = NULL, proxy_password_enc = NULL WHERE id = 'acme'`)),
		put("the own tenant: the same addresses without the secret", "customer", own, mine, 200),
		kept("the own tenant: another issuer without the secret", "customer", own, mine, "issuer_url", "https://93.184.215.14/evil"),
		kept("the own tenant: another token address without the secret", "customer", own, mine, "token_url", "https://93.184.215.14/evil"),
		again("the own tenant: another issuer with the secret", "customer", own, "oidc_config", mine, "issuer_url", "https://93.184.215.14/new", "client_secret", "s3cret"),
	}
}

func secAssistant() []Step {
	const path = settingsPath + "ai"
	const mask = "••••••••"
	save := func(name, key, address string) Step {
		return put(name, "admin", path, obj{"provider": "openai", "openaiKey": key, "openaiBaseUrl": address}, 200)
	}
	return []Step{
		save("save a key", "sk-secret", "https://ai.example/v1").prepared(staff),
		save("keep it for the same address", mask, "https://ai.example/v1"),
		secRefused(save("keep it for another address", mask, "https://evil.example/v1"), secNoSecret),
		save("another address with a key", "sk-other", "https://new.example/v1").except("database.settings.removed", secBefore),
		save("the address of OpenAI", mask, ""),
	}
}

func secNetworks() []Step {
	const path, admin = "/api/v1/vdcs/v-acme/vnets", "/api/v1/admin/tenant-networks"
	add := func(name string, body obj) Step { return post(name, "acme", path, body, 201) }
	silent := func(s Step) Step { return secRefused(s, secNoAnswer, "proxmox", secFollows) }
	names := func(t testing.TB, s *Side) {
		for _, n := range []string{"one", "two", "tag-one", "tag-two"} {
			tnFirewall(tnNetworkName("v-acme:"+n))(t, s)
		}
		tnFirewall("aa000001", "aa000002")(t, s)
	}
	wide := func(name string, vni int) obj {
		return obj{"tenantId": "acme", "name": name, "vni": vni, "subnet": obj{"cidr": "10.7.0.0/24", "gateway": "10.7.0.1"}}
	}
	config := func(call string) func(testing.TB, *Side) { return tnAnswer(call, obj{"net0": "virtio,bridge=vmbr0"}) }
	return append(tnStage("acme"),
		silent(add("a VNI while a cluster does not list its networks", obj{"displayName": "one", "vni": 5002})).prepared(tnNetVDC, tnSilent("GET /cluster/sdn/vnets", "GET /cluster/sdn/zones", "GET /nodes/pve2/lxc/200/config"), names, tnSQL(
			`UPDATE vdcs SET vni_range_start = 5000, vni_range_end = 5002 WHERE id = 'v-acme'`,
			`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, zone_name) VALUES ('n1', 'v-acme', 'aa000001', 'front', 6001, 'vxlan', 'zacme'), ('n2', 'v-acme', 'aa000002', 'back', 6002, 'vxlan', 'zacme')`,
			`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('sn1', 'n1', '10.0.0.0/24', '10.0.0.1')`)),
		silent(add("a VLAN tag while a cluster does not list its networks", obj{"displayName": "tag-one", "type": "vlan", "bridge": "vmbr0", "vlanTag": 100})),
		secRefused(post("a stretched network while a cluster does not list its networks", "admin", admin, wide("wide-one", 20000), 201), secNoAnswer),
		looked(add("a VNI when every cluster answers", obj{"displayName": "two", "vni": 5001}).prepared(tnAnswer("GET /cluster/sdn/vnets", list{}), tnAnswer("GET /cluster/sdn/zones", list{}))),
		add("a VLAN tag when the cluster answers", obj{"displayName": "tag-two", "type": "vlan", "bridge": "vmbr0", "vlanTag": 101}).
			except("proxmox", "The zone of the bridge is made with its first network, which was refused.", "database", "The same, and it has a row."),
		post("a stretched network when every cluster answers", "admin", admin, wide("wide-two", 20001), 201),

		tnGet("a free address while a guest cannot be read", "acme", path+"/front/ipam/next-free", 200).except("status", secNoAnswer, "body", secFollows).prepared(
			tnAnswer("GET /pools/apps", obj{"members": list{obj{"type": "qemu", "vmid": 100, "node": "pve1"}, obj{"type": "qemu", "vmid": 101, "node": "pve2"}}})),
		silent(del("delete a network while a guest cannot be read", "acme", path+"/front", 200)),
		looked(del("delete a network when every guest can be read", "acme", path+"/back", 200).prepared(config("GET /nodes/pve2/lxc/200/config"))),
	)
}

func secDrawing() []Step {
	const logo, uploads = settingsPath + "branding/logo", settingsPath + "branding/uploads/"
	return []Step{
		dated(upload("upload a drawing", "root", logo, "l.svg", "image/svg+xml", drawing, "logo", 200)).means("database.uploaded_assets", "Go cannot draw SVG, so there is no copy for emails.").prepared(staff),
		siGet("read the drawing", "", uploads+"logo.svg", 200).except("headers.Content-Security-Policy", "Node serves the drawing without a policy, so a script in it runs when its address is opened."),
		dated(upload("upload a picture", "root", logo, "l.png", "image/png", picture(4, 4), "logo", 200)).means("database.uploaded_assets", "Follows from the missing copy."),
		siGet("read the picture", "", uploads+"logo.png", 200),
	}
}
