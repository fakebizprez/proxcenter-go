package harness

func init() { scenarios["tenant-identity"] = tenantIdentity() }

func tenantIdentity() []Step {
	const path, check = "/api/v1/tenant/identity", "/api/v1/tenant/identity/test"
	put := func(name, as string, body any, status int) Step { return tnSend(name, as, "PUT", path, body, status) }
	try := func(name, as string, body any, status int) Step {
		return tnSend(name, as, "POST", check, body, status)
	}
	// The address belongs to nobody in particular, and nothing here calls it.
	const idp = "https://93.184.216.34/realms/acme"
	with := func(more obj) obj {
		out := obj{"enabled": true, "issuer_url": idp, "client_id": "proxcenter"}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	steps := tnStage("nobody", "acme", "acme-else", "other")
	return append(steps,
		tnGet("read while the provider manages it", "acme", path, 403),
		put("save while the provider manages it", "acme", with(nil), 403),
		try("check while the provider manages it", "acme", obj{"issuer_url": idp}, 403),
		tnGet("read the first time", "acme", path, 200).tnBefore(tnSQL(`UPDATE tenants SET oidc_self_service = true`)),
		put("save without a domain from the provider", "acme", with(nil), 400),
		put("save with a role that is not found", "acme", with(obj{"client_secret": " s3cret ", "provider_name": " Acme SSO ", "scopes": "openid", "authorization_url": idp + "/auth", "token_url": idp + "/token", "userinfo_url": idp + "/me",
			"claim_email": "mail", "claim_name": "cn", "claim_groups": "memberOf", "auto_provision": false, "default_role": "tenant_operator", "show_local_login": false, "force_sso_redirect": true, "require_group": true,
			"group_mapping_strategy": "cumulative", "allowed_domains": []string{"evil.example"}, "proxy_url": "http://evil.example", "trusted_endpoints": true, "self_service": false,
			"group_role_mapping": `[{"group": " ops ", "tenant": "acme", "vdc": "v-acme", "role": "tenant_admin"}, {"group": "ops", "tenantId": "acme", "role": "r_own"}, {"group": "", "role": "x"}, 5]`}), 400).
			tnBefore(tnSQL(append(append([]string{}, tnAcmeVDC...),
				`INSERT INTO oidc_config (id, tenant_id, allowed_domains, trusted_endpoints, created_at, updated_at) VALUES ('acme', 'acme', '["@Acme.example", "acme.example", "x"]', true, now(), now())`,
				`INSERT INTO rbac_roles (id, name, tenant_id, audience, publish_all, created_at, updated_at) VALUES ('r_own', 'Own', 'acme', NULL, false, now(), now()), ('role_own', 'Own too', 'acme', NULL, false, now(), now()), ('role_theirs', 'Theirs', 'globex', NULL, false, now(), now()),
					('role_nic', 'Networks', 'acme', NULL, false, now(), now()), ('role_desk', 'Desk', 'default', 'service_desk', true, now(), now()), ('role_offered', 'Offered', 'default', 'tenant', true, now(), now()), ('role_kept', 'Kept', 'default', 'tenant', false, now(), now())`,
				`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('role_nic', 'vm.config.nic.mac')`)...)),
		put("save with a role that is found", "acme", with(obj{"client_secret": " s3cret ", "provider_name": " Acme SSO ", "scopes": "openid", "authorization_url": idp + "/auth", "token_url": idp + "/token", "userinfo_url": idp + "/me",
			"claim_email": "mail", "claim_name": "cn", "claim_groups": "memberOf", "auto_provision": false, "default_role": "tenant_operator", "show_local_login": false, "force_sso_redirect": true, "require_group": true,
			"group_mapping_strategy": "cumulative", "allowed_domains": []string{"evil.example"}, "proxy_url": "http://evil.example", "trusted_endpoints": true, "self_service": false,
			"group_role_mapping": `[{"group": " ops ", "tenant": "acme", "vdc": "v-acme", "role": "tenant_admin"}, {"group": "ops", "tenantId": "acme", "role": "own"}, {"group": "", "role": "x"}, 5]`}), 200),
		tnGet("read what was saved", "acme", path, 200),
		put("save turned off", "acme", obj{"show_local_login": false, "force_sso_redirect": true, "group_mapping_strategy": "odd", "default_role": "offered"}, 200),
		tnGet("read what is off", "acme", path, 200),
		put("save without an issuer", "acme", obj{"enabled": true, "client_id": "x"}, 400),
		put("save without a client", "acme", obj{"enabled": true, "issuer_url": idp}, 400),
		put("save something else than an address", "acme", with(obj{"token_url": "ftp://x"}), 400),
		put("save an address without TLS", "acme", with(obj{"token_url": "http://93.184.216.34/token"}), 400),
		put("save a private address", "acme", with(obj{"token_url": "https://10.0.0.1/token"}), 400),
		put("save an address of this server", "acme", with(obj{"userinfo_url": "https://[::ffff:127.0.0.1]/me"}), 400),
		put("save a host nobody knows", "acme", with(obj{"issuer_url": "https://idp.invalid"}), 400),
		put("save a mapping to another tenant", "acme", with(obj{"group_role_mapping": list{obj{"group": "a", "tenant": "globex", "role": "tenant_viewer"}}}), 400),
		put("save an old mapping", "acme", with(obj{"group_role_mapping": obj{"a": "tenant_viewer"}}), 400),
		put("save a mapping to an unknown vDC", "acme", with(obj{"group_role_mapping": list{obj{"group": "a", "tenant": "acme", "vdc": "nope", "role": "tenant_viewer"}}}), 400),
		put("save a mapping to a role of the provider", "acme", with(obj{"group_role_mapping": list{obj{"group": "a", "tenant": "acme", "role": "super_admin"}}}), 400),
		put("save a mapping to a role of the service desk", "acme", with(obj{"group_role_mapping": list{obj{"group": "a", "tenant": "acme", "role": "desk"}}}), 400),
		put("save a mapping to a role that is not offered", "acme", with(obj{"group_role_mapping": list{obj{"group": "a", "tenant": "acme", "role": "kept"}}}), 400),
		put("save a default role of another tenant", "acme", with(obj{"default_role": "theirs"}), 400),
		put("save a default role that changes networks", "acme", with(obj{"default_role": "nic"}), 400),
		put("save a required group without a mapping", "acme", with(obj{"require_group": true}), 400),
		put("save a list", "acme", list{}, 200),
		tnRaw("save broken JSON", "acme", "PUT", path, `{`, 400),
		tnRaw("save null", "acme", "PUT", path, `null`, 400),
		tnRaw("save a text", "acme", "PUT", path, `"x"`, 400),
		tnGet("read as a visitor", "", path, 401),
		tnGet("read as the provider", "admin", path, 404),
		tnGet("read without the permission", "nobody", path, 403),
		tnGet("read with a grant on a connection", "acme-else", path, 403),
		tnGet("read as another tenant", "other", path, 200),
		put("save as a visitor", "", with(nil), 401),
		put("save as the provider", "admin", with(nil), 404),
		put("save with a grant on a connection", "acme-else", with(nil), 403),
		try("check nothing", "acme", obj{}, 400),
		try("check an address without TLS", "acme", obj{"issuer_url": "http://93.184.216.34"}, 400),
		try("check a private address", "acme", obj{"issuer_url": "https://192.168.1.1"}, 400),
		tnRaw("check broken JSON", "acme", "POST", check, `{`, 400),
		try("check as a visitor", "", obj{"issuer_url": idp}, 401),
		try("check as the provider", "admin", obj{"issuer_url": idp}, 404),
		try("check with a grant on a connection", "acme-else", obj{"issuer_url": idp}, 403),
		try("check through a proxy", "acme", obj{"issuer_url": idp}, 200).tnBefore(tnSQL(`UPDATE oidc_config SET proxy_url = 'http://proxy.example:3128', proxy_bypass = 'other.example' WHERE id = 'acme'`)),
		put("save behind a proxy", "acme", with(nil), 400),
		secRefused(put("save an address that needs no proxy", "acme", with(nil), 200).tnBefore(tnSQL(`UPDATE oidc_config SET proxy_bypass = 'other.example, 93.184.216.34:443' WHERE id = 'acme'`)), secNoSecret),
		tnLost("read without a database", "acme", path),
	)
}
