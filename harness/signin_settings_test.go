package harness

import (
	"testing"
)

func init() {
	scenarios["signin_sso_settings"] = signinSSOSettings()
	scenarios["signin_sso_mapping"] = signinSSOMapping()
	scenarios["signin_ldap_settings"] = signinLDAPSettings()
	scenarios["signin_sso_connections"] = signinSSOConnections()
	scenarios["signin_sso_connections_save"] = signinSSOConnectionsSave()
	scenarios["signin_sessions"] = signinSessions()
	scenarios["signin_account"] = signinAccount()
	scenarios["signin_setup"] = signinSetup()
	scenarios["signin_health"] = signinHealth()
}

// staff are the users the settings are tried with.
func staff(t testing.TB, s *Side) {
	siTenants("acme", "iaas", "beta", "iaas")(t, s)
	addPeople(t, s, siPerson{id: "root", role: "role_super_admin"}, siPerson{id: "admin", role: "role_provider_admin"}, siPerson{id: "viewer", role: "role_viewer"},
		siPerson{id: "limited", role: "role_provider_admin", on: "c1"}, siPerson{id: "customer", tenant: "acme", role: "role_tenant_admin"})
	open(t, s, nil, "root", "admin", "viewer", "limited", "customer")
}

const brokenProxy = "The proxy library of Node does not work with the version of fetch it runs on, so no call through a proxy succeeds. Go calls the proxy and says why that failed."

const license = "Node needs a paid license for API tokens. Go does not."

// accepted is what a request shows when its token was accepted.
var accepted = []string{"headers.Proxcenter-Version", "headers.Ratelimit-Limit", "headers.Ratelimit-Remaining", "headers.Ratelimit-Reset"}

// unlicensed is a step with an API token that Node always refuses.
func unlicensed(s Step, places ...string) Step {
	s.Status, s.Intended = 403, map[string]string{}
	for _, place := range places {
		s.Intended[place] = license
	}
	return s
}

func signinSSOSettings() []Step {
	const path = "/api/v1/auth/oidc"
	full := obj{"enabled": true, "provider_name": "Corp", "issuer_url": "{{idp}}/", "client_id": "cid", "client_secret": "s3cret", "scopes": "openid email", "authorization_url": "https://idp.example/a",
		"token_url": "https://idp.example/t", "userinfo_url": "https://idp.example/u", "claim_email": "mail", "claim_name": "cn", "claim_groups": "teams", "auto_provision": true, "default_role": "operator",
		"show_local_login": false, "force_sso_redirect": true, "require_verified_email": false, "idp_verifies_email": true, "require_group": false, "group_role_mapping": `[{"group":" ops ","role":"operator"}]`,
		"group_mapping_strategy": "cumulative", "proxy_url": " http://proxy.example:3128/x ", "proxy_username": " u ", "proxy_password": "p%w", "proxy_bypass": " .corp "}
	return []Step{
		after(siGet("nothing is saved yet", "admin", path, 200), func(t testing.TB, s *Side) { startIdP(t, s) }, staff, addVDC("vdc1", "beta")),
		siGet("visitor", "", path, 401),
		siGet("viewer", "viewer", path, 403),
		siGet("limited to a connection", "limited", path, 403),
		siGet("administrator of a tenant", "customer", path, 403),
		put("save as a visitor", "", path, full, 401),
		put("save as a viewer", "viewer", path, full, 403),
		put("save as the administrator of a tenant", "customer", path, full, 403),
		header(put("save from another site", "root", path, full, 403), "Origin", "https://evil.example"),
		intended(siRaw(put("save broken JSON", "root", path, nil, 500), `{`), brokenJSON),
		intended(siRaw(put("save null", "root", path, nil, 500), `null`), brokenJSON),
		put("no issuer", "root", path, obj{"enabled": true}, 400),
		put("no client", "root", path, obj{"enabled": true, "issuer_url": "https://x"}, 400),
		put("a proxy that is no address", "root", path, obj{"proxy_url": "proxy"}, 400),
		put("a proxy of another kind", "root", path, obj{"proxy_url": "socks5://proxy"}, 400),
		put("a proxy with a password in it", "root", path, obj{"proxy_url": "http://u:p@proxy"}, 400).tnBut("database.audit_logs.added.0.details.request.proxy_url", "Node writes the password to the audit log."),
		put("save nothing", "root", path, obj{}, 200),
		siGet("the defaults", "admin", path, 200),
		put("save everything", "root", path, full, 200),
		siGet("everything", "admin", path, 200),
		put("save without the secrets", "root", path, with2(full, "client_secret", "", "proxy_password", "", "require_group", nil, "require_verified_email", nil, "idp_verifies_email", nil), 200),
		put("save without the proxy user", "root", path, with2(full, "client_secret", nil, "proxy_username", ""), 200),
		put("turn it off", "root", path, with2(full, "enabled", false, "client_secret", nil, "proxy_url", ""), 200),
		siGet("turned off", "admin", path, 200),
		post("a method it does not have", "admin", path, obj{}, 405),
		superOnly(put("save as an administrator", "admin", path, full, 200)),
		with(intended(siGet("the database is lost", "admin", path, 0), map[string]string{"body": saysLess}), func(s *Step) { s.NoDatabase = true }),
		post("test as a visitor", "", path+"/test", obj{"issuer_url": "{{idp}}"}, 401),
		post("test as a viewer", "viewer", path+"/test", obj{"issuer_url": "{{idp}}"}, 403),
		post("test as the administrator of a tenant", "customer", path+"/test", obj{"issuer_url": "{{idp}}"}, 403),
		post("test limited to a connection", "limited", path+"/test", obj{}, 403),
		post("test", "admin", path+"/test", obj{"issuer_url": "{{idp}}//"}, 200),
		post("test without an issuer", "admin", path+"/test", obj{}, 400),
		post("test another kind of address", "admin", path+"/test", obj{"issuer_url": "ftp://x"}, 400),
		intended(post("test something that is no address", "admin", path+"/test", obj{"issuer_url": "nonsense"}, 500), map[string]string{"body.error": saysLess, "database.audit_logs.added.0.details.error": saysLess, "database.audit_logs.added.0.error_message": saysLess}),
		post("test an address with nothing", "admin", path+"/test", obj{"issuer_url": "{{idp}}/none"}, 200),
		post("test a document without addresses", "admin", path+"/test", obj{"issuer_url": "{{idp}}/bare"}, 200),
		post("test an address nobody listens on", "admin", path+"/test", obj{"issuer_url": "http://127.0.0.1:4"}, 500),
		post("test a name that does not exist", "admin", path+"/test", obj{"issuer_url": "http://nothing.invalid"}, 500),
		intended(post("test through a proxy", "admin", path+"/test", obj{"issuer_url": "{{idp}}", "proxy_url": "http://127.0.0.1:4"}, 500), map[string]string{
			"body.error": brokenProxy, "body.error_code": brokenProxy, "body.error_host": brokenProxy, "database.audit_logs.added.0.details.error": brokenProxy, "database.audit_logs.added.0.error_message": brokenProxy,
		}),
		post("test past a proxy", "admin", path+"/test", obj{"issuer_url": "{{idp}}", "proxy_url": "http://127.0.0.1:4", "proxy_bypass": "127.0.0.1"}, 200),
		post("test with a broken proxy", "admin", path+"/test", obj{"issuer_url": "{{idp}}", "proxy_url": "x"}, 400),
		intended(siRaw(post("test with broken JSON", "admin", path+"/test", nil, 500), `{`), map[string]string{"body.error": saysLess, "database.audit_logs.added.0.details.error": saysLess, "database.audit_logs.added.0.error_message": saysLess}),
	}
}

// superOnly is a step of an administrator who is no super admin. Go refuses all
// of these.
func superOnly(s Step) Step {
	const why = "Whoever chooses the identity provider can sign in as anyone, so Go wants a super admin."
	s.Intended = map[string]string{"body": why, "database": why}
	if s.Status != 403 {
		s.Intended["status"] = why
	}
	return s
}

// brokenJSON is for a route that answers 500 with the text of the parser.
var brokenJSON = map[string]string{"body.error": saysLess, "database.audit_logs.added.0.error_message": saysLess}

// with2 changes fields of a body. A nil value removes the field.
func with2(body obj, pairs ...any) obj {
	out := obj{}
	for k, v := range body {
		out[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		if pairs[i+1] == nil {
			delete(out, pairs[i].(string))
		} else {
			out[pairs[i].(string)] = pairs[i+1]
		}
	}
	return out
}

func signinSSOMapping() []Step {
	const path = "/api/v1/auth/oidc"
	save := func(name, as string, status int, fields ...any) Step {
		return put(name, as, path, with2(obj{"enabled": false, "issuer_url": "https://idp.example"}, fields...), status)
	}
	rows := func(rows ...obj) list {
		out := list{}
		for _, r := range rows {
			out = append(out, r)
		}
		return out
	}
	row := func(tenant, vdc, role string) list {
		return rows(obj{"group": "g", "tenant": tenant, "vdc": vdc, "role": role})
	}
	return []Step{
		after(save("a role for the provider", "root", 200, "group_role_mapping", row("", "", "operator")), staff, addVDC("vdc1", "beta"),
			addRole("role_desk", "default", "service_desk", true, nil, nil), addRole("role_pub", "default", "tenant", false, []string{"beta"}, nil), addRole("role_staff", "default", "provider", false, nil, nil), addRole("role_acme", "acme", "", false, nil, nil),
			addRole("role_nic", "default", "", false, nil, []string{"vm.config.nic.vlan"}), addRole("role_old", "default", "", false, []string{"beta"}, nil)),
		superOnly(save("a super admin by group, as a provider admin", "admin", 403, "group_role_mapping", row("", "", "super_admin"))),
		superOnly(save("a super admin by default, as a provider admin", "admin", 403, "default_role", "role_super_admin", "group_role_mapping", row("", "", "provider_admin"))),
		save("a super admin by group", "root", 200, "group_role_mapping", row("", "", "super_admin")),
		save("a group is needed but there is none", "root", 400, "require_group", true),
		save("an unknown tenant", "root", 400, "group_role_mapping", row("nope", "", "viewer")),
		save("an unknown datacenter", "root", 400, "group_role_mapping", row("beta", "nope", "role_tenant_viewer")),
		save("a datacenter of another tenant", "root", 400, "group_role_mapping", row("acme", "vdc1", "role_tenant_viewer")),
		save("a datacenter", "root", 200, "group_role_mapping", row("beta", "vdc1", "role_tenant_viewer")),
		save("a role of the provider in a tenant", "root", 400, "group_role_mapping", row("acme", "", "viewer")),
		save("a role for every tenant", "root", 200, "group_role_mapping", row("*", "", "role_desk")),
		save("a role for every tenant in a datacenter", "root", 400, "group_role_mapping", row("*", "vdc1", "role_desk")),
		save("a role that is not published for every tenant", "root", 400, "group_role_mapping", row("*", "", "role_staff")),
		save("a published role", "root", 200, "group_role_mapping", row("beta", "", "pub")),
		save("a role that is not published there", "root", 400, "group_role_mapping", row("acme", "", "role_pub")),
		save("a published role for the provider", "root", 400, "group_role_mapping", row("default", "", "role_pub")),
		save("a role of the staff in a tenant", "root", 400, "group_role_mapping", row("acme", "", "role_staff")),
		save("a role of the staff", "root", 200, "group_role_mapping", row("default", "", "role_staff")),
		save("a role of a tenant elsewhere", "root", 400, "group_role_mapping", row("beta", "", "role_acme")),
		save("an old published role", "root", 200, "group_role_mapping", row("beta", "", "role_old")),
		superOnly(save("a role with network rights", "admin", 403, "group_role_mapping", row("default", "", "role_nic"))),
		save("a role with network rights, as a super admin", "root", 200, "group_role_mapping", row("default", "", "role_nic")),
		save("a role nobody knows", "root", 200, "group_role_mapping", row("default", "", "unknown")),
		save("rows that say too little", "root", 200, "group_role_mapping", list{obj{"group": "g"}, obj{"role": "viewer"}, "x", nil, list{}, obj{"group": 5, "role": "viewer", "tenantId": "default", "vdcId": nil}, obj{"group": "__proto__", "role": "viewer"}}),
		save("a mapping as text", "root", 200, "group_role_mapping", `{"b": "viewer", "a": "role_operator", " ": "viewer", "10": "viewer", "9": "", "2": "viewer"}`),
		siGet("a mapping as text, read", "admin", path, 200),
		save("a mapping that is broken", "root", 200, "group_role_mapping", `[{`),
		save("a mapping that is a number", "root", 200, "group_role_mapping", 5, "group_mapping_strategy", " cumulative "),
		after(siGet("an old mapping", "admin", path, 200), query(`UPDATE oidc_config SET group_role_mapping = '{"zz": "viewer", "b": "role_operator"}', group_mapping_strategy = 'other'`)),
	}
}

const needsGroup = "The list of allowed groups is no list, so it is empty, and a group is required. Node saves that and then lets everybody in. Go refuses it, and the settings stay as they were."

func signinLDAPSettings() []Step {
	const path = "/api/v1/auth/ldap"
	const pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
	full := obj{"enabled": true, "url": "ldaps://ldap.example", "bind_dn": "cn=bind", "bind_password": "s3cret", "base_dn": "dc=example", "user_filter": "(cn={{username}})", "email_attribute": "email", "name_attribute": "displayName",
		"tls_insecure": true, "ca_cert": " " + pem + "\n", "group_attribute": "groups", "group_role_mapping": `[{"group":" cn=ops ","role":" role_operator "},{"group":"x"},{"group":"a","role":"role_viewer"}]`, "default_role": "role_operator", "require_group": true, "allowed_groups": list{" a ", 5, "", nil}}
	return []Step{
		after(siGet("nothing is saved yet", "admin", path, 200), staff),
		siGet("visitor", "", path, 401),
		siGet("viewer", "viewer", path, 403),
		siGet("limited to a connection", "limited", path, 403),
		siGet("administrator of a tenant", "customer", path, 403),
		put("save as a visitor", "", path, full, 401),
		put("save as a viewer", "viewer", path, full, 403),
		put("save as the administrator of a tenant", "customer", path, full, 403),
		intended(siRaw(put("save broken JSON", "root", path, nil, 500), `{`), brokenJSON),
		put("no address", "root", path, obj{"enabled": true}, 400),
		put("no base", "root", path, obj{"enabled": true, "url": "ldap://x"}, 400),
		put("a certificate that is none", "root", path, obj{"ca_cert": "nonsense"}, 400),
		superOnly(put("a super admin by default, as a provider admin", "admin", path, obj{"default_role": "super_admin"}, 403)),
		superOnly(put("a super admin by group, as a provider admin", "admin", path, obj{"group_role_mapping": list{obj{"group": "g", "role": "role_provider_admin"}}}, 403)),
		put("a super admin by default", "root", path, obj{"default_role": "super_admin"}, 200),
		put("save nothing", "root", path, obj{}, 200),
		siGet("the defaults", "admin", path, 200),
		put("save everything", "root", path, full, 200),
		siGet("everything", "admin", path, 200),
		intended(put("save without the password", "root", path, with2(full, "bind_password", "", "group_role_mapping", obj{"b": "role_viewer", "a": "role_operator"}, "allowed_groups", "a"), 200),
			map[string]string{"status": needsGroup, "body": needsGroup, "database": needsGroup}),
		intended(siGet("without the password", "admin", path, 200), map[string]string{"body.data.allowed_groups": needsGroup, "body.data.group_role_mapping": needsGroup}),
		after(siGet("an old mapping", "admin", path, 200), query(`UPDATE ldap_config SET group_role_mapping = '{"zz": "viewer", "b": "role_operator"}', allowed_groups = '{}', default_role = NULL, group_attribute = NULL`)),
		post("a method it does not have", "admin", path, obj{}, 405),
		superOnly(put("save as an administrator", "admin", path, full, 200)),
		with(intended(siGet("the database is lost", "admin", path, 0), map[string]string{"body": saysLess}), func(s *Step) { s.NoDatabase = true }),
	}
}

func signinSSOConnections() []Step {
	const path = "/api/v1/auth/oidc/connections"
	const one = path + "/acme"
	bearer := func(s Step, name string) Step {
		s.As = ""
		return header(s, "Authorization", "Bearer {{token "+name+"}}")
	}
	body := obj{"enabled": true, "issuer_url": "https://93.184.215.14/idp", "client_id": "cid", "client_secret": "s3cret"}
	saved := with2(body, "provider_name", "Acme", "group_role_mapping", list{obj{"group": "g", "tenant": "acme", "vdc": "vdc1", "role": "mine"}}, "client_secret", nil)
	return []Step{
		after(siGet("the list", "admin", path, 200), func(t testing.TB, s *Side) { startIdP(t, s) }, staff, addVDC("vdc1", "acme"),
			addToken("read", "default", "admin", "identity:read"), addToken("write", "default", "admin", "identity:write"), addToken("vms", "default", "admin", "vm:read"), addToken("theirs", "acme", "customer", "identity:read", "identity:write"),
			addRole("role_pub", "default", "tenant", true, nil, nil), addRole("role_mine", "acme", "", false, nil, nil), addRole("role_theirs", "beta", "", false, nil, nil), addRole("role_nic", "acme", "", false, nil, []string{"vm.config.nic.mac"})),
		siGet("the list for a visitor", "", path, 401),
		siGet("the list for a viewer", "viewer", path, 403),
		siGet("the list limited to a connection", "limited", path, 403),
		siGet("the list for a tenant", "customer", path, 403),
		bearer(siGet("the list with a token", "", path, 0), "read"),
		siGet("a connection that is not there", "admin", one, 200),
		siGet("a connection for a visitor", "", one, 401),
		siGet("a connection for a viewer", "viewer", one, 403),
		siGet("a connection limited to a connection", "limited", one, 403),
		siGet("a connection for its own tenant", "customer", one, 403),
		siGet("the connection of the provider", "admin", path+"/default", 400),
		siGet("the connection of nobody", "admin", path+"/nope", 404),
		unlicensed(bearer(siGet("a connection with a token", "", one, 0), "read"), append(accepted, "status", "body", "database")...),
		unlicensed(bearer(siGet("a connection with a token for something else", "", one, 0), "vms"), "body", "database"),
		unlicensed(bearer(siGet("a connection with a token of the tenant", "", one, 0), "theirs"), append(accepted, "body", "database")...),
		header(siGet("a connection with a made-up token", "", one, 401), "Authorization", "Bearer pxc_nonsense"),
		put("save for a visitor", "", one, body, 401),
		put("save for a viewer", "viewer", one, body, 403),
		put("save for its own tenant", "customer", one, body, 403),
		put("save for the provider", "admin", path+"/default", body, 400),
		put("save for nobody", "admin", path+"/nope", body, 404),
		unlicensed(bearer(put("save with a token that only reads", "", one, body, 0), "read"), "body", "database"),
		unlicensed(bearer(put("a token cannot trust addresses", "", one, with2(body, "trusted_endpoints", true), 0), "write"), append(accepted, "body", "database")...),
		put("save", "admin", one, saved, 200),
		unlicensed(bearer(put("save with a token", "", one, saved, 0), "write"), append(accepted, "status", "body", "database")...),
		siGet("the connection", "admin", one, 200),
		siGet("the list with a connection", "admin", path, 200),
		del("delete for a visitor", "", one, 401),
		del("delete for a viewer", "viewer", one, 403),
		del("delete for its own tenant", "customer", one, 403),
		del("delete for the provider", "admin", path+"/default", 400),
		del("delete for nobody", "admin", path+"/nope", 404),
		unlicensed(bearer(del("delete with a token that only reads", "", one, 0), "read"), "body", "database"),
		del("delete", "admin", one, 200),
		unlicensed(bearer(del("delete with a token", "", one, 0), "write"), append(accepted, "status", "body", "database")...),
		del("delete what is gone", "admin", one, 200),
		post("a method it does not have", "admin", one, obj{}, 405),
		with(siGet("the list with the database lost", "admin", path, 0), func(s *Step) { s.NoDatabase = true }),
		with(siGet("a connection with the database lost", "admin", one, 0), func(s *Step) { s.NoDatabase = true }),
		with(intended(bearer(siGet("a token with the database lost", "", one, 0), "read"), crashed), func(s *Step) { s.NoDatabase = true }),
	}
}

func signinSSOConnectionsSave() []Step {
	const one = "/api/v1/auth/oidc/connections/acme"
	body := obj{"enabled": true, "issuer_url": " https://93.184.215.14/idp ", "client_id": " cid ", "client_secret": " s3cret ", "trusted_endpoints": true}
	save := func(name string, status int, fields ...any) Step {
		return put(name, "admin", one, with2(body, fields...), status)
	}
	row := func(tenant, vdc, role string) list {
		return list{obj{"group": "g", "tenant": tenant, "vdc": vdc, "role": role}}
	}
	return []Step{
		after(siRaw(put("broken JSON", "admin", one, nil, 400), `{`), staff, addVDC("vdc1", "acme"), addVDC("vdc2", "beta"),
			addRole("role_pub", "default", "tenant", true, nil, nil), addRole("role_desk", "default", "service_desk", true, nil, nil), addRole("role_mine", "acme", "", false, nil, nil), addRole("role_theirs", "beta", "", false, nil, nil), addRole("role_nic", "acme", "", false, nil, []string{"vm.config.nic.mac"})),
		siRaw(put("a body that is a number", "admin", one, nil, 400), `5`),
		siRaw(put("a body that is a list", "admin", one, nil, 200), `[]`),
		save("no issuer", 400, "issuer_url", " "),
		save("no client", 400, "client_id", 5),
		save("an address that is none", 400, "token_url", "nonsense"),
		save("an address of another kind", 400, "userinfo_url", "ftp://x"),
		save("a checked address without TLS", 400, "issuer_url", "http://93.184.215.14", "trusted_endpoints", false),
		save("a checked address in the network", 400, "issuer_url", "https://10.0.0.1", "trusted_endpoints", nil),
		save("a checked address that does not exist", 400, "issuer_url", "https://nothing.invalid", "trusted_endpoints", nil),
		save("a trusted address in the network", 200, "issuer_url", "http://10.0.0.1"),
		siGet("a trusted address, read", "admin", one, 200),
		save("trust is kept", 200, "issuer_url", "http://10.0.0.1", "trusted_endpoints", nil),
		save("self service needs a domain", 400, "self_service", true),
		save("self service ends trust", 400, "self_service", true, "allowed_domains", "acme.test", "issuer_url", "http://10.0.0.1"),
		save("self service", 200, "self_service", true, "allowed_domains", " @Acme.test, b.example;x acme.test -bad.example"),
		siGet("self service, read", "admin", one, 200),
		save("the end of self service", 200, "self_service", false, "trusted_endpoints", nil, "allowed_domains", list{"@@a.example", 5, "x"}),
		save("a checked address through a proxy", 400, "trusted_endpoints", false, "proxy_url", "http://proxy.example"),
		save("a checked address past a proxy", 200, "trusted_endpoints", false, "proxy_url", "http://proxy.example:80", "proxy_bypass", " 93.184.215.14 ", "proxy_username", "u", "proxy_password", "p"),
		save("the proxy password is kept", 200, "proxy_url", "http://proxy.example:80", "proxy_username", "u"),
		save("a broken proxy", 400, "proxy_url", "x"),
		save("a mapping for another tenant", 400, "group_role_mapping", row("beta", "", "role_tenant_viewer")),
		save("a mapping for the provider", 400, "group_role_mapping", row("", "", "role_tenant_viewer")),
		save("a datacenter of another tenant", 400, "group_role_mapping", row("acme", "vdc2", "role_tenant_viewer")),
		save("a default role of the provider", 400, "default_role", "viewer"),
		save("a role of another tenant", 400, "group_role_mapping", row("acme", "", "role_theirs")),
		save("a role of the service desk", 400, "group_role_mapping", row("acme", "", "role_desk")),
		save("a role with network rights", 400, "group_role_mapping", row("acme", "", "role_nic")),
		save("a published role", 200, "group_role_mapping", row("acme", "vdc1", "pub"), "default_role", "mine", "require_group", true),
		save("a group is needed but there is none", 400, "require_group", true),
		save("off", 200, "enabled", false, "show_local_login", false, "force_sso_redirect", true, "auto_provision", false, "provider_name", " X ", "scopes", " openid ", "claim_email", " a ", "claim_name", " b ", "claim_groups", " c ", "group_mapping_strategy", "cumulative", "issuer_url", nil),
		save("on without the local form", 200, "show_local_login", false, "force_sso_redirect", true),
		siGet("the end", "admin", one, 200),
	}
}

const keepsUser = "Node looks for the user after it has ended the session, and finds nobody. Go keeps who did it."

func signinSessions() []Step {
	const path = "/api/v1/auth/sessions"
	more := query(`INSERT INTO sessions (id, user_id, created_at, last_seen_at, ip_address, user_agent, revoked_at) VALUES
		('phone', 'ann', ` + utc + ` - interval '2 hours', ` + utc + ` - interval '1 hour', NULL, 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) CriOS/140.0 Mobile Safari/604.1', NULL),
		('edge', 'ann', ` + utc + ` - interval '3 hours', ` + utc + ` - interval '2 hours', '198.51.100.7', 'Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0', NULL),
		('odd', 'ann', ` + utc + ` - interval '4 hours', ` + utc + ` - interval '3 hours', '::1', 'curl/8', NULL),
		('none', 'ann', ` + utc + ` - interval '5 hours', ` + utc + ` - interval '4 hours', '::1', NULL, NULL),
		('ended', 'ann', ` + utc + ` - interval '5 hours', ` + utc + ` - interval '4 hours', '::1', NULL, ` + utc + `),
		('idle', 'ann', ` + utc + ` - interval '6 days', ` + utc + ` - interval '5 days', '::1', NULL, NULL),
		('old', 'ann', ` + utc + ` - interval '9 days', ` + utc + ` - interval '1 minute', '::1', NULL, NULL)
		ON CONFLICT (id) DO UPDATE SET revoked_at = NULL`)
	oneLess := "Node leaves the user's access to clusters when one session ends. Go takes it away, as it does when all end. See docs/security-fixes.md."
	return []Step{
		after(siGet("the sessions", "ann", path, 200), siPeople(siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"}, siPerson{id: "stray", tenant: "-"}), signedIn("ann", "bob", "stray"), more),
		siGet("the sessions of a visitor", "", path, 401),
		siGet("the sessions of a user without a tenant", "stray", path, 200),
		header(siGet("a token has no sessions", "ann", path, 0), "Authorization", "Bearer pxc_nonsense"),
		del("end one", "ann", path+"/phone", 200),
		del("end it again", "ann", path+"/phone", 404),
		del("end one of someone else", "bob", path+"/edge", 404),
		del("end one of nobody", "ann", path+"/nope", 404),
		del("end one as a visitor", "", path+"/edge", 401),
		header(del("end one from another site", "ann", path+"/edge", 403), "Origin", "https://evil.example"),
		siGet("a method one does not have", "ann", path+"/edge", 405),
		intended(after(del("end one with access to a cluster", "ann", path+"/edge", 200), siKubectl("ann")), map[string]string{"database.k8s_relay_tokens": oneLess, "database.k8s_user_accesses": oneLess, "database.audit_logs.added.1": oneLess}),
		siGet("the sessions that are left", "ann", path, 200),
		del("end all others as a visitor", "", path, 401),
		header(del("end all others from another site", "ann", path, 403), "Sec-Fetch-Site", "cross-site"),
		after(del("end all others", "ann", path, 200), query(`DELETE FROM k8s_relay_tokens`), query(`DELETE FROM k8s_user_accesses`)),
		del("end all others again", "ann", path, 200),
		intended(after(del("end all others with access to a cluster", "ann", path, 200), more, siKubectl("ann")), kubectlLater),
		with(intended(siGet("the sessions with the database lost", "ann", path, 500), crashed), func(s *Step) { s.NoDatabase = true }),
		with(intended(del("end one with the database lost", "ann", path+"/edge", 500), crashed), func(s *Step) { s.NoDatabase = true }),
		intended(del("end the one in use", "ann", path+"/session-ann", 200), map[string]string{"database.audit_logs.added.0.user_id": keepsUser, "database.audit_logs.added.0.user_email": keepsUser,
			"database.audit_logs.added.1": siRetried, "database.k8s_user_accesses": siRetried}),
		siGet("the sessions after that", "ann", path, 401),
		del("end all others after that", "ann", path, 401),
		del("end one after that", "ann", path+"/edge", 401),
	}
}

const ownCache = "Node keeps the discovery document twice: by address for signing out, and by connection for signing in. Go keeps it once, by connection."

func signinAccount() []Step {
	const mine, change, logout = "/api/v1/auth/me/tenants", "/api/v1/auth/switch-tenant", "/api/v1/auth/oidc/logout-url"
	to := func(name, as, id string, status int) Step { return post(name, as, change, obj{"tenantId": id}, status) }
	return []Step{
		after(siGet("the tenants of a user", "ann", mine, 200), func(t testing.TB, s *Side) { startIdP(t, s) }, siTenants("acme", "msp", "Beta", "iaas", "gone", "msp"), query(`UPDATE tenants SET enabled = false WHERE id = 'gone'`),
			siPeople(siPerson{id: "root", role: "role_super_admin"}, siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", tenant: "acme", role: "role_tenant_admin"}, siPerson{id: "stray", tenant: "-"}),
			query(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'acme', false, `+utc+`), ('ann', 'gone', false, `+utc+`)`), signedIn("root", "ann", "bob", "stray"),
			func(t testing.TB, s *Side) {
				addPeople(t, s, siPerson{id: "sso", role: "role_viewer"}, siPerson{id: "sso2", tenant: "acme", role: "role_tenant_viewer", set: `oidc_connection_id = 'acme'`})
				open(t, s, func(claims map[string]any) { claims["authProvider"] = "oidc" }, "sso", "sso2")
			}),
		siGet("the tenants of a super admin", "root", mine, 200),
		siGet("the tenants of a customer", "bob", mine, 200),
		siGet("the tenants of a user without one", "stray", mine, 200),
		siGet("the tenants of a visitor", "", mine, 401),
		with(intended(siGet("the tenants with the database lost", "ann", mine, 500), crashed), func(s *Step) { s.NoDatabase = true }),
		to("switch as a visitor", "", "acme", 401),
		header(to("switch from another site", "ann", "acme", 403), "Origin", "https://evil.example"),
		post("switch to nothing", "ann", change, obj{}, 400),
		intended(siRaw(post("switch with broken JSON", "ann", change, nil, 500), `{`), crashedAudited),
		to("switch to a tenant of others", "bob", "default", 403),
		to("switch to a disabled tenant", "ann", "gone", 404),
		to("switch to an unknown tenant", "root", "nope", 404),
		to("switch", "ann", "acme", 200),
		siGet("the tenants after it", "ann", mine, 200),
		siGet("the session after it", "ann", "/api/auth/session", 200),
		to("a super admin switches", "root", "Beta", 200),
		siGet("a method switching does not have", "ann", change, 405),
		siGet("sign out elsewhere without single sign-on", "ann", logout, 200),
		siGet("sign out elsewhere as a visitor", "", logout, 401),
		siGet("sign out elsewhere without a connection", "sso", logout, 200),
		after(siGet("sign out elsewhere", "sso", logout, 200), connectSSO("default", "")),
		after(siGet("sign out elsewhere with a token", "sso", logout, 200), func(t testing.TB, s *Side) {
			execute(t, s, `UPDATE sessions SET id_token = $1 WHERE user_id = 'sso'`, seal(t, s, "header.body.signature"))
		}),
		after(siGet("sign out elsewhere with a token in the clear", "sso", logout, 200), query(`UPDATE sessions SET id_token = 'plain.token.x' WHERE user_id = 'sso'`)),
		after(intended(siGet("sign out elsewhere from a tenant", "sso2", logout, 200), map[string]string{"idp": ownCache}), connectSSO("acme", "issuer_url = issuer_url || '/'")),
		after(siGet("sign out elsewhere without an address", "sso2", logout, 200), connectSSO("acme", "issuer_url = issuer_url || '/bare'")),
		after(siGet("sign out elsewhere when it is off", "sso", logout, 200), connectSSO("default", "enabled = false")),
		after(siGet("sign out elsewhere after the session has ended", "sso", logout, 200), connectSSO("default", "enabled = true"), query(`UPDATE sessions SET revoked_at = `+utc+` WHERE user_id = 'sso'`)),
		with(siGet("sign out elsewhere with the database lost", "sso", logout, 200), func(s *Step) { s.NoDatabase = true }),
		post("a method it does not have", "ann", logout, obj{}, 405),
		after(siGet("the tenants after the session has ended", "ann", mine, 401), query(`UPDATE sessions SET revoked_at = `+utc)),
		to("switch after the session has ended", "ann", "acme", 401),
	}
}

func signinSetup() []Step {
	const path = "/api/v1/auth/setup"
	try := func(name string, body any, status int) Step { return post(name, "", path, body, status) }
	admin := obj{"email": " Admin@Example.test ", "password": password}
	return []Step{
		siGet("setup is needed", "", path, 200),
		header(try("the wrong token", admin, 403), "X-Setup-Token", "nope"),
		header(try("no token", admin, 403), "X-Setup-Token", ""),
		header(try("from another site", admin, 403), "Origin", "https://evil.example"),
		try("no password", obj{"email": "a@b.test"}, 400),
		try("an address that is none", obj{"email": "a@b", "password": password}, 400),
		try("a short password", obj{"email": "a@b.test", "password": "1234567"}, 400),
		intended(siRaw(try("broken JSON", nil, 500), `{`), brokenJSON),
		try("an address that is a number", obj{"email": 5, "password": password}, 400),
		with(intended(siGet("setup with the database lost", "", path, 200), map[string]string{"body": "Node says that setup is needed while the database is lost. Go says that it cannot tell.", "status": "Follows from the body."}), func(s *Step) { s.NoDatabase = true }),
		try("the administrator", obj{"email": "Admin@Example.test", "password": password, "name": ""}, 200),
		siGet("setup is not needed", "", path, 200),
		try("a second administrator", admin, 0),
		put("a method it does not have", "", path, obj{}, 0),
	}
}

func signinHealth() []Step {
	const page = "/api/v1/auth/providers"
	return []Step{
		after(siGet("the sign-in page", "", page, 200), func(t testing.TB, s *Side) { startIdP(t, s) }, siTenants("acme", "msp")),
		after(siGet("the sign-in page with single sign-on", "", page, 200), connectSSO("default", `show_local_login = false, force_sso_redirect = true, provider_name = ''`), query(`INSERT INTO ldap_config (id, enabled, url, base_dn, created_at, updated_at) VALUES ('default', true, 'ldap://127.0.0.1:1', 'dc=example', `+utc+`, `+utc+`)`)),
		siGet("a tenant without a connection", "", page+"?tenant=acme-slug", 200),
		after(siGet("a tenant with a connection", "", page+"?tenant=acme-slug", 200), connectSSO("acme", "")),
		after(siGet("a tenant with half a connection", "", page+"?tenant=acme-slug", 200), connectSSO("acme", "client_id = ''")),
		siGet("an unknown tenant", "", page+"?tenant=nope", 200),
		siGet("the provider as a tenant", "", page+"?tenant=default", 200),
		with(siGet("the sign-in page with the database lost", "", page, 200), func(s *Step) { s.NoDatabase = true }),
		post("a method the sign-in page does not have", "", page, obj{}, 0),
		siGet("healthy", "", "/api/health", 200),
		siGet("alive", "", "/api/health?live=1", 200),
		siGet("alive by its own path", "", "/api/health/live", 200),
		with(siGet("the database is lost", "", "/api/health", 503), func(s *Step) { s.NoDatabase = true }),
		with(siGet("alive with the database lost", "", "/api/health/live", 200), func(s *Step) { s.NoDatabase = true }),
		{Name: "only the headers", Method: "HEAD", Path: "/api/health", Status: 200},
		post("a method health does not have", "", "/api/health", obj{}, 0),
		{Name: "options", Method: "OPTIONS", Path: "/api/health"},
	}
}
