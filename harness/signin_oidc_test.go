package harness

import (
	"slices"
	"testing"
	"time"
)

func init() {
	scenarios["signin_oidc_accounts"] = signinOIDCAccounts()
	scenarios["signin_oidc_checks"] = signinOIDCChecks()
	scenarios["signin_oidc_groups"] = signinOIDCGroups()
	scenarios["signin_oidc_tenant"] = signinOIDCTenant()
}

func signinOIDCAccounts() []Step {
	const who = "guest"
	idp := func(t testing.TB, s *Side) { startIdP(t, s) }
	set := func(columns string) func(testing.TB, *Side) { return connectSSO("default", columns) }
	try := func(name, sub, email string, more obj) []Step {
		return sso(name, who, "oidc", says(sub, email, more), 302)
	}
	changed := func(steps []Step, f ...func(testing.TB, *Side)) []Step {
		steps[0].Before = siBefore(f...)
		return steps
	}
	return slices.Concat(
		[]Step{
			after(csrfStep(who), idp, siPeople(
				siPerson{id: "root", role: "role_super_admin"}, siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"}, siPerson{id: "carl", role: "role_viewer"},
				siPerson{id: "off", role: "role_viewer", set: `enabled = false`}, siPerson{id: "taken", role: "role_viewer", set: `auth_provider = 'oidc', oidc_sub = 'someone else', oidc_connection_id = 'default'`},
				siPerson{id: "admin", role: "role_provider_admin"}, siPerson{id: "keeps", role: "role_viewer", set: `local_login_allowed = true`},
				siPerson{id: "stray", tenant: "-", role: "role_viewer"}, siPerson{id: "boss", tenant: "-", role: "role_super_admin"},
				siPerson{id: "early", role: "role_viewer", set: `auth_provider = 'oidc', oidc_sub = 'early'`}, siPerson{id: "norole"},
			), siTenants("closed", "msp"), query(`UPDATE tenants SET enabled = false WHERE id = 'closed'`), siPeople(siPerson{id: "shut", tenant: "closed", role: "role_tenant_viewer", set: `oidc_sub = 'shut', oidc_connection_id = 'default'`}), set("")),
			siGet("the providers", "", "/api/auth/providers", 200),
			with(auth("to the identity provider with a page", who, "/signin/oidc", 302), func(s *Step) { delete(s.Form, "json") }),
			auth("more parameters", who, "/signin/oidc?login_hint=a%2Bb%20c&scope=openid&redirect_uri=https%3A%2F%2Fevil.example", 200),
			auth("no token", who, "/signin/oidc", 200, "csrfToken", ""),
		},
		try("a new user", "new", "New@Example.test ", nil),
		[]Step{siGet("the session of a new user", who, "/api/auth/session", 200)},
		try("the same user with a new name and address", "new", "other@example.test", obj{"name": "Changed"}),
		try("a new user without a name", "plain", "plain@example.test", obj{"name": nil}),
		try("an account with a vouched address", "ann", "ann@example.test", nil),
		try("an account with an address nobody vouches for", "bob", "bob@example.test", obj{"email_verified": false}),
		try("an account with an address nothing is said about", "bob", "bob@example.test", obj{"email_verified": nil}),
		changed(try("an account when the provider vouches for all", "bob", "bob@example.test", obj{"email_verified": nil}), set(`idp_verifies_email = true`)),
		changed(try("an account when nobody needs to vouch", "carl", "carl@example.test", obj{"email_verified": "false"}), set(`idp_verifies_email = false, require_verified_email = false`)),
		try("an administrator nobody vouches for", "admin", "admin@example.test", obj{"email_verified": "false"}),
		try("an account of someone else", "stranger", "taken@example.test", nil),
		try("an account that keeps its password", "keeps", "keeps@example.test", obj{"email_verified": "true"}),
		try("a super admin who is not the last", "root", "root@example.test", nil),
		try("the last super admin with a password", "boss", "boss@example.test", nil),
		try("a disabled account", "off", "off@example.test", nil),
		try("an account without a tenant", "stray", "stray@example.test", nil),
		try("an account in a disabled tenant", "shut", "shut@example.test", nil),
		try("an account from before connections had names", "early", "early@example.test", nil),
		try("an account without a role", "norole", "norole@example.test", nil),
	)
}

func signinOIDCChecks() []Step {
	const who = "guest"
	good := says("ann", "ann@example.test", nil)
	try := func(name string, change func(header, claims obj)) []Step {
		return sso(name, who, "oidc", Login{Claims: good.Claims, Change: change}, 302)
	}
	claim := func(name string, value any) func(header, claims obj) {
		return func(_, claims obj) {
			if value == nil {
				delete(claims, name)
			} else {
				claims[name] = value
			}
		}
	}
	second := func(steps []Step, change func(*Step)) []Step { change(&steps[1]); return steps }
	path := func(p string) func(*Step) { return func(s *Step) { s.Path = p } }
	at := func(name string, d time.Duration) func(header, claims obj) {
		return func(_, claims obj) { claims[name] = time.Now().Add(d).Unix() }
	}
	return slices.Concat(
		[]Step{after(csrfStep(who), func(t testing.TB, s *Side) { startIdP(t, s) }, siPeople(siPerson{id: "ann", role: "role_viewer", set: `oidc_sub = 'ann', oidc_connection_id = 'default', auth_provider = 'oidc', password = NULL`}), connectSSO("default", ""))},
		try("it works", nil),
		[]Step{{Name: "the way back twice", As: who, Method: "GET", Path: "/api/auth/callback/oidc?code={{code}}&state={{state}}", Status: 302}},
		second(try("another state", nil), path("/api/auth/callback/oidc?code={{code}}&state=other")),
		second(try("no state", nil), path("/api/auth/callback/oidc?code={{code}}")),
		second(try("no code", nil), path("/api/auth/callback/oidc?state={{state}}")),
		second(try("an unknown code", nil), path("/api/auth/callback/oidc?code=made-up&state={{state}}")),
		second(try("an error from the provider", nil), path("/api/auth/callback/oidc?error=access_denied&error_description=no&state={{state}}")),
		second(try("the right issuer in the address", nil), path("/api/auth/callback/oidc?code={{code}}&state={{state}}&iss={{idp}}")),
		second(try("the wrong issuer in the address", nil), path("/api/auth/callback/oidc?code={{code}}&state={{state}}&iss=https%3A%2F%2Fevil.example")),
		second(try("back with a form", nil), func(s *Step) {
			s.Method, s.Path, s.Form = "POST", "/api/auth/callback/oidc", map[string]string{"code": "{{code}}", "state": "{{state}}"}
		}),
		second(try("back in another browser", nil), func(s *Step) { s.As = "stranger" }),
		try("another issuer", claim("iss", "https://evil.example")),
		try("another audience", claim("aud", "someone")),
		try("two audiences without a party", claim("aud", list{IdPClient, "someone"})),
		try("two audiences and the party", func(_, claims obj) { claims["aud"], claims["azp"] = list{IdPClient, "someone"}, IdPClient }),
		try("another party", claim("azp", "someone")),
		try("no subject", claim("sub", nil)),
		try("ended long ago", at("exp", -time.Minute)),
		try("ended just now", at("exp", -5*time.Second)),
		try("not yet valid", at("nbf", time.Minute)),
		try("a nonce nobody asked for", claim("nonce", "n")),
		try("a wrong hash of the access token", claim("at_hash", "wrong")),
	)
}

func signinOIDCGroups() []Step {
	const who = "guest"
	set := func(columns string) func(testing.TB, *Side) { return connectSSO("default", columns) }
	try := func(name, sub string, more obj, f ...func(testing.TB, *Side)) []Step {
		steps := sso(name, who, "oidc", says(sub, sub+"@example.test", more), 302)
		steps[0].Before = siBefore(f...)
		return steps
	}
	groups := func(names ...any) obj { return obj{"groups": list(names)} }
	return slices.Concat(
		[]Step{after(csrfStep(who), func(t testing.TB, s *Side) { startIdP(t, s) }, siTenants("acme", "msp", "beta", "iaas", "gone", "msp"), query(`UPDATE tenants SET enabled = false WHERE id = 'gone'`),
			siPeople(siPerson{id: "manual", role: "role_operator", set: `oidc_sub = 'manual', oidc_connection_id = 'default'`}),
			addVDC("vdc1", "beta"),
			addRole("role_desk", "default", "service_desk", true, nil, []string{"vm.view"}),
			addRole("role_pub", "default", "tenant", false, []string{"beta"}, []string{"vm.view"}),
			addRole("role_own", "default", "", false, nil, []string{"vm.view"}),
			set(`group_role_mapping = '[{"group":"ops","role":"operator"},{"group":" view ","tenant":"","role":"role_viewer"},{"group":"acme","tenant":"acme","role":"role_tenant_admin"},{"group":"vdc","tenant":"beta","vdc":"vdc1","role":"role_tenant_operator"},{"group":"wrongvdc","tenant":"acme","vdc":"vdc1","role":"role_tenant_operator"},{"group":"desk","tenant":"*","role":"role_desk"},{"group":"pub","tenant":"*","role":"role_pub"},{"group":"unpublished","tenant":"acme","role":"role_pub"},{"group":"lost","tenant":"acme","role":"role_missing"},{"group":"lost","role":"missing"},{"group":"system","tenant":"acme","role":"role_viewer"},{"group":"half","role":""}]'`))},
		try("no groups claim", "ann", nil),
		try("groups that are no list", "ann", obj{"groups": "ops"}),
		try("two groups, the first row wins", "ann", groups("view", " ops ", nil, 5)),
		try("another group", "ann", groups("view")),
		try("no group is left", "ann", groups()),
		try("back in a group of a tenant", "ann", groups("acme")),
		try("one more tenant", "ann", groups("acme", "vdc")),
		try("from one tenant to the other", "ann", groups("vdc")),
		try("a datacenter of another tenant", "ann", groups("wrongvdc")),
		try("a role for every tenant", "ann", groups("desk")),
		try("a role for the tenants it is published to", "ann", groups("pub")),
		try("a new user in a tenant only", "bob", groups("acme")),
		try("a new user whose group says nothing", "carl", groups("nothing")),
		try("a role that is not published there", "dora", groups("unpublished")),
		try("a role that is gone", "emil", groups("lost")),
		try("a role of the provider in a tenant", "fred", groups("system")),
		try("all roles at once", "gina", groups("ops", "view", "acme", "desk"), set(`group_mapping_strategy = 'cumulative'`)),
		try("a role given by hand stays", "manual", groups("ops", "acme")),
		try("a group is needed", "hugo", groups("nothing"), set(`require_group = true, group_mapping_strategy = 'first_match'`)),
		try("a group is needed and there", "hugo", groups("ops")),
		try("no new users", "ivan", groups("ops"), set(`auto_provision = false`)),
		try("a service account address", "robot", obj{"groups": list{"ops"}, "email": "x@service-account.invalid"}, set(`auto_provision = true`)),
		try("no address", "nomail", obj{"groups": list{"ops"}, "email": nil}),
		try("claims with other names", "jane", obj{"mail": "Jane@Example.test", "full": "Jane Doe", "teams": list{"ops"}, "name": nil, "email": nil}, set(`claim_email = 'mail', claim_name = 'full', claim_groups = 'teams'`)),
		try("an old mapping", "kurt", obj{"mail": "kurt@example.test", "teams": list{"b", "a"}}, set(`group_role_mapping = '{"a": "operator", "b": "role_vm_user"}'`)),
		try("without a mapping, a default that is gone", "lena", obj{"mail": "lena@example.test"}, set(`group_role_mapping = '[]', default_role = 'missing', require_group = false`)),
	)
}

func signinOIDCTenant() []Step {
	const who = "guest"
	set := func(columns string) func(testing.TB, *Side) { return connectSSO("acme", columns) }
	try := func(name, sub string, more obj, f ...func(testing.TB, *Side)) []Step {
		steps := sso(name, who, "oidc-acme", says(sub, sub+"@acme.test", more), 302)
		if len(f) > 0 {
			steps[0].Before = siBefore(f...)
		}
		return steps
	}
	second := func(steps []Step, change func(*Step)) []Step { change(&steps[1]); return steps }
	groups := func(names ...any) obj { return obj{"groups": list(names)} }
	return slices.Concat(
		[]Step{
			after(csrfStep(who), func(t testing.TB, s *Side) { startIdP(t, s) }, siTenants("acme", "iaas", "beta", "msp", "a b", "msp"),
				siPeople(siPerson{id: "local", role: "role_viewer"}, siPerson{id: "off", tenant: "acme", role: "role_tenant_viewer", set: `enabled = false, oidc_sub = 'off', oidc_connection_id = 'acme'`},
					siPerson{id: "removed", tenant: "beta", role: "role_tenant_viewer", set: `oidc_sub = 'removed', oidc_connection_id = 'acme'`}),
				addVDC("vdc1", "acme"),
				addRole("role_nic", "acme", "", false, nil, []string{"vm.config.nic.mac"}), addRole("role_mine", "acme", "", false, nil, []string{"vm.view"}), addRole("role_theirs", "beta", "", false, nil, []string{"vm.view"}),
				connectSSO("default", ""), set(""), connectSSO("a b", "")),
			siGet("the providers do not name tenants", "", "/api/auth/providers", 200),
			siGet("the page of a tenant", "", "/api/v1/auth/providers?tenant=acme-slug", 200),
			auth("a tenant without a connection", who, "/signin/oidc-beta", 200),
			auth("a tenant with a space", who, "/signin/oidc-a%20b", 200),
		},
		try("a new user", "ann", nil),
		[]Step{siGet("the session of a new user", who, "/api/auth/session", 200), intended(siGet("where to sign out", who, "/api/v1/auth/oidc/logout-url", 200), map[string]string{"idp": ownCache})},
		try("the same user", "ann", obj{"name": "Changed", "email": "elsewhere@acme.test"}),
		try("an address of another account", "local", obj{"email": "local@example.test"}),
		try("a disabled account", "off", nil),
		try("an account that was removed from the tenant", "removed", nil),
		try("a service account address", "robot", obj{"email": "x@service-account.invalid"}),
		try("another domain", "bob", obj{"email": "bob@sub.acme.test"}, set(`allowed_domains = '["acme.test"]'`)),
		try("an allowed domain", "bob", nil),
		try("roles by group", "ann", groups("admins"), set(`group_role_mapping = '[{"group":"admins","tenant":"acme","role":"role_tenant_admin"},{"group":"up","tenant":"default","role":"role_super_admin"},{"group":"up2","tenant":"acme","role":"role_provider_admin"},{"group":"nic","tenant":"acme","role":"role_nic"},{"group":"mine","tenant":"acme","vdc":"vdc1","role":"mine"},{"group":"theirs","tenant":"acme","role":"role_theirs"}]'`)),
		try("a role of the provider", "ann", groups("up", "up2", "nic", "theirs")),
		try("a role of the tenant in a datacenter", "ann", groups("mine")),
		try("a removed account that has a role again", "removed", groups("mine")),
		try("a group is needed", "carl", groups("nic"), set(`require_group = true`)),
		try("a default role the tenant cannot give", "carl", nil, set(`require_group = false, group_role_mapping = '[]', default_role = 'role_super_admin'`)),
		try("no new users", "dora", nil, set(`auto_provision = false`)),
		second(try("back to the provider's address", "ann", nil), func(s *Step) { s.Path = "/api/auth/callback/oidc?code={{code}}&state={{state}}" }),
		[]Step{
			after(auth("checked addresses must be public", who, "/signin/oidc-acme", 200), set(`trusted_endpoints = false`)),
			after(auth("endpoints set by hand", who, "/signin/oidc-acme", 200), set(`trusted_endpoints = true, authorization_url = 'https://idp.example/auth?x=1', token_url = 'https://idp.example/token'`)),
			after(auth("a connection that is off", who, "/signin/oidc-acme", 200), set(`enabled = false, authorization_url = NULL`)),
			after(auth("a tenant that is off", who, "/signin/oidc-acme", 200), set(`enabled = true`), query(`UPDATE tenants SET enabled = false WHERE id = 'acme'`)),
			siGet("the page of a tenant that is off", "", "/api/v1/auth/providers?tenant=acme-slug", 200),
		},
	)
}

// The failures of the identity provider itself are in a scenario of their own.
func init() { scenarios["signin_oidc_down"] = signinOIDCDown() }

func signinOIDCDown() []Step {
	const who = "guest"
	good := says("ann", "ann@example.test", nil)
	broken := func(path string) func(testing.TB, *Side) {
		return func(t testing.TB, s *Side) { s.idp(t).Break(path) }
	}
	try := func(name string, login Login, path string) []Step {
		steps := sso(name, who, "oidc", login, 302)
		steps[0].Before = broken("")
		start := steps[1].Before
		steps[1].Before = siBefore(start, broken(path))
		return steps
	}
	change := func(f func(header, claims obj)) Login { return Login{Claims: good.Claims, Change: f} }
	return slices.Concat(
		[]Step{
			after(csrfStep(who), func(t testing.TB, s *Side) { startIdP(t, s) }, siPeople(siPerson{id: "ann", role: "role_viewer", set: `oidc_sub = 'ann', oidc_connection_id = 'default', auth_provider = 'oidc', password = NULL`}), connectSSO("default", ""), broken("/.well-known/openid-configuration")),
			auth("the provider is down", who, "/signin/oidc", 200),
		},
		try("the provider gives no token", good, "/token"),
		try("the provider gives no keys", good, "/keys"),
		try("a forged token", Login{Claims: good.Claims, Forge: true}, ""),
		try("a token without a signature", change(func(header, _ obj) { header["alg"] = "none"; delete(header, "kid") }), ""),
		try("a token signed with the secret", change(func(header, _ obj) { header["alg"] = "HS256"; delete(header, "kid") }), ""),
		try("a token with an unknown key", change(func(header, _ obj) { header["kid"] = "k9" }), ""),
		try("a token without the name of a key", change(func(header, _ obj) { delete(header, "kid") }), ""),
		try("it works again", good, ""),
		[]Step{
			after(auth("a document without addresses", who, "/signin/oidc", 200), connectSSO("default", `issuer_url = issuer_url || '/bare'`)),
			after(auth("no client secret", who, "/signin/oidc", 200), connectSSO("default", `issuer_url = replace(issuer_url, '/bare', '/'), client_secret_enc = NULL`)),
			after(auth("a connection without a client", who, "/signin/oidc", 200), connectSSO("default", `client_id = ''`)),
			after(auth("a connection that is off", who, "/signin/oidc", 200), connectSSO("default", `client_id = 'x', enabled = false`)),
			siGet("a way back that is off", who, "/api/auth/callback/oidc?code=x&state=y", 400),
		},
	)
}
