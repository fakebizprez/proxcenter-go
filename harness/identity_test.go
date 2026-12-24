package harness

import (
	"strings"
	"testing"
)

func init() {
	scenarios["admin-sessions"] = adminSessions()
	scenarios["admin-2fa"] = adminTOTP()
	scenarios["audit-log"] = auditLog()
}

// person is a user made with SQL: Node makes every user without a role a super
// admin, so each needs one before the first sign-in.
type idPerson struct {
	id     string // also the first part of the email address
	tenant string // default when empty
	// grants are roles, or permissions when they have a dot. One on a single
	// object is written "admin.users@connection:c1".
	grants []string
}

func (p idPerson) email() string { return p.id + "@example.test" }

func (p idPerson) add(t testing.TB, s *Side) {
	tenant := p.tenant
	if tenant == "" {
		tenant = "default"
	}
	sql(`INSERT INTO users (id, tenant_id, email, password, name, role, auth_provider, enabled, created_at, updated_at)
		SELECT $1::text, $2, $1::text || '@example.test', password, initcap($1::text), 'user', 'credentials', true, now(), now() FROM users WHERE email = 'admin@example.test'`, p.id, tenant)(t, s)
	sql(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, now())`, p.id, tenant)(t, s)
	for _, g := range p.grants {
		what, on, _ := strings.Cut(g, "@")
		scope, target, scoped := strings.Cut(on, ":")
		if on == "" {
			scope = "global"
		}
		to := &target
		if !scoped {
			to = nil
		}
		table, column := "rbac_user_roles", "role_id"
		if strings.Contains(what, ".") {
			table, column = "rbac_user_permissions", "permission_id"
		}
		sql(`INSERT INTO `+table+` (id, user_id, `+column+`, scope_type, scope_target, tenant_id, granted_at) VALUES ($1, $2, $3, $4, $5, $6, now())`,
			p.id+" "+g, p.id, what, scope, to, tenant)(t, s)
	}
}

// tenants adds customer tenants: acme with its own clusters, and vapor with
// virtual datacenters.
func idTenants(t testing.TB, s *Side) {
	sql(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at)
		VALUES ('acme', 'acme', 'Acme', 'msp', now(), now()), ('vapor', 'vapor', 'Vapor', 'iaas', now(), now())`)(t, s)
}

// vdc gives the provider a connection c1, and the tenant vapor a virtual
// datacenter on its node pve1.
func vdc(t testing.TB, s *Side) {
	sql(`WITH c AS (INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "apiTokenEnc", "updatedAt")
			VALUES ('c1', 'default', 'lab', 'pve', 'https://127.0.0.1:1', 'x', now()) RETURNING id)
		INSERT INTO provider_connections (connection_id) SELECT id FROM c`)(t, s)
	sql(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled, created_at, updated_at) VALUES ('v1', 'vapor', 'c1', 'v1', 'v1', 'v1', true, now(), now())`)(t, s)
	sql(`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v1', 'pve1')`)(t, s)
}

// before runs several steps of preparation.
func idBefore(all ...func(testing.TB, *Side)) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for _, f := range all {
			f(t, s)
		}
	}
}

// start makes the administrator, two customer tenants and the people, and
// signs them in.
func start(idPeople []idPerson, also ...func(testing.TB, *Side)) []Step {
	steps := []Step{{Name: "first administrator", Method: "POST", Path: "/api/v1/auth/setup", JSON: obj{"email": "admin@example.test", "password": password, "name": "Admin"}, Status: 200}}
	steps = append(steps, signIn("admin", "admin@example.test")...)
	prepare := []func(testing.TB, *Side){idTenants}
	for _, p := range idPeople {
		prepare = append(prepare, p.add)
	}
	steps[1].Before = idBefore(append(prepare, also...)...)
	for _, p := range idPeople {
		steps = append(steps, signIn(p.id, p.email())...)
	}
	return steps
}

// The people most scenarios need.
var (
	vera = idPerson{id: "vera", grants: []string{"role_viewer"}}
	tom  = idPerson{id: "tom", tenant: "acme", grants: []string{"role_tenant_admin"}}
	mia  = idPerson{id: "mia", tenant: "acme", grants: []string{"role_tenant_viewer"}}
)

func idGet(name, as, path string, status int) Step {
	return Step{Name: name, As: as, Method: "GET", Path: path, Status: status}
}

func idSend(name, as, method, path string, body any, status int) Step {
	return Step{Name: name, As: as, Method: method, Path: path, JSON: body, Status: status}
}

// with changes a step.
func (s Step) with(change func(*Step)) Step { change(&s); return s }

func (s Step) prepared(f ...func(testing.TB, *Side)) Step { s.Before = idBefore(f...); return s }

// lost runs a step without its database, for a route where Node tells the
// text of the error.
func (s Step) lost() Step {
	s.NoDatabase, s.Status = true, 500
	return s.except("body.error", "Node shows the text of its database library. Go says less.")
}

// lostSilently is lost for a route where Node answers nothing.
func (s Step) lostSilently() Step {
	s.NoDatabase, s.Status = true, 500
	return s.except("body", "Node answers nothing at all. Go says that the server failed.", "headers.Content-Type", "Go answers with JSON.")
}

func (s Step) token(secret string) Step {
	s.Header = map[string]string{"Authorization": "Bearer " + secret}
	return s
}

// except adds intended differences: a place and its reason, in turns.
func (s Step) except(placeAndReason ...string) Step {
	intended := map[string]string{}
	for place, reason := range s.Intended {
		intended[place] = reason
	}
	for i := 0; i < len(placeAndReason); i += 2 {
		intended[placeAndReason[i]] = placeAndReason[i+1]
	}
	s.Intended = intended
	return s
}

// kubectl gives users personal access to a cluster nobody can reach, so that
// Node leaves the access waiting to be revoked.
func idKubectl(users ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		sql(`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at)
			VALUES ('k1', 'default', 'k1', 'https://127.0.0.1:1', 'unreadable', 'token', now()) ON CONFLICT (id) DO UPDATE SET name = 'k1'`)(t, s)
		for _, u := range users {
			sql(`INSERT INTO k8s_user_accesses (id, tenant_id, cluster_id, user_id, user_email, service_account, grants, issued_at, expires_at, updated_at)
				SELECT 'access ' || id, 'default', 'k1', id, email, 'sa-' || id, '{}', now(), now() + interval '1 day', now() FROM users WHERE id = $1`, u)(t, s)
			sql(`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at)
				SELECT 'relay ' || id, 'default', 'k1', id, email, 'hash of ' || id, 'pxk_', now() + interval '1 day' FROM users WHERE id = $1`, u)(t, s)
		}
	}
}

const unauthorized = `Node answers "Unauthorized" to a session that ended. Go says the same for every route.`

func adminSessions() []Step {
	const all = "/api/v1/admin/sessions"
	of := func(user string) string { return "/api/v1/admin/users/" + user + "/sessions" }
	agents := func(t testing.TB, s *Side) {
		for user, agent := range map[string]string{
			"helen": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
			"vera":  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile Safari/604.1",
			"tom":   "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
		} {
			sql(`UPDATE sessions SET user_agent = $2 WHERE user_id = $1`, user, agent)(t, s)
		}
		sql(`INSERT INTO sessions (id, user_id, created_at, last_seen_at, revoked_at) VALUES
			('s-old', 'vera', now() - interval '8 days', now() - interval '1 minute', NULL),
			('s-idle', 'vera', now() - interval '1 day', now() - interval '13 hours', NULL),
			('s-revoked', 'vera', now() - interval '1 hour', now() - interval '1 minute', now()),
			('s-live', 'vera', now() - interval '1 hour', now() - interval '30 minutes', NULL)`)(t, s)
	}
	steps := start([]idPerson{helen, vera, tom, mia, pat})
	return append(steps,
		idGet("visitor lists sessions", "", all, 401),
		idGet("viewer lists sessions", "vera", all, 403),
		idGet("user administrator lists sessions", "helen", all, 403),
		idGet("tenant administrator lists sessions", "tom", all, 403),
		idGet("API token lists sessions", "", all, 401).token("pxc_nope"),
		idGet("list sessions", "admin", all, 200).prepared(agents),
		idGet("list sessions without a database", "admin", all, 500).lostSilently(),

		idSend("visitor revokes a session", "", "DELETE", all+"/s-live", nil, 401),
		idSend("viewer revokes a session", "vera", "DELETE", all+"/s-live", nil, 403),
		idSend("user administrator revokes a session", "helen", "DELETE", all+"/s-live", nil, 403),
		idSend("revoke an unknown session", "admin", "DELETE", all+"/nope", nil, 404),
		idSend("revoke a session", "admin", "DELETE", all+"/s-live", nil, 200),
		idSend("revoke it again", "admin", "DELETE", all+"/s-live", nil, 404),

		idSend("visitor revokes the sessions of a user", "", "DELETE", of("mia"), nil, 401),
		idSend("viewer revokes the sessions of a user", "vera", "DELETE", of("mia"), nil, 403),
		idSend("someone with a grant on one connection", "pat", "DELETE", of("mia"), nil, 403),
		idSend("tenant administrator reaches another tenant", "tom", "DELETE", of("vera"), nil, 404),
		idSend("user administrator reaches a super admin", "helen", "DELETE", of("{{admin}}"), nil, 404).prepared(adminID),
		idSend("sessions of nobody", "helen", "DELETE", of("nobody"), nil, 404),
		idSend("tenant administrator revokes in the tenant", "tom", "DELETE", of("mia"), nil, 200).prepared(idKubectl("mia")),
		idSend("provider revokes in a tenant", "helen", "DELETE", of("tom"), nil, 200),

		idSend("visitor revokes every session", "", "DELETE", all, nil, 401),
		idSend("viewer revokes every session", "vera", "DELETE", all, nil, 403),
		idSend("revoke every session", "admin", "DELETE", all, nil, 200).prepared(idKubectl("vera", "helen")),
		idGet("after that", "admin", all, 401).except("body.error", unauthorized),
	)
}

func adminTOTP() []Step {
	path := func(user, what string) string { return "/api/v1/admin/users/" + user + "/2fa/" + what }
	totp := func(user string) func(testing.TB, *Side) {
		return idBefore(
			sql(`UPDATE users SET totp_enabled = true, totp_secret_enc = 'x', totp_enrolled_at = now(), totp_last_used_step = 7 WHERE id = $1`, user),
			sql(`INSERT INTO user_totp_recovery_codes (id, user_id, code_hash, created_at) VALUES ('code ' || $1::text, $1, 'x', now())`, user))
	}
	steps := start([]idPerson{helen, vera, tom, mia})
	for _, what := range []string{"require", "clear-requirement", "disable"} {
		steps = append(steps,
			idSend("visitor: "+what, "", "POST", path("mia", what), nil, 401),
			idSend("user administrator: "+what, "helen", "POST", path("mia", what), nil, 403),
			idSend("tenant administrator: "+what, "tom", "POST", path("mia", what), nil, 403),
			idSend("nobody: "+what, "admin", "POST", path("nobody", what), nil, 0),
		)
	}
	self := func(what string) Step {
		return idSend("own account: "+what, "admin", "POST", path("{{admin}}", what), nil, 0).prepared(adminID)
	}
	return append(steps,
		idSend("require of a user without a second factor", "admin", "POST", path("mia", "require"), nil, 200).prepared(idKubectl("mia")),
		idSend("clear the requirement", "admin", "POST", path("mia", "clear-requirement"), nil, 200),
		idSend("require of a user with a second factor", "admin", "POST", path("vera", "require"), nil, 200).prepared(totp("vera")),
		idSend("disable", "admin", "POST", path("vera", "disable"), nil, 200).prepared(idKubectl("vera")),
		idSend("disable again", "admin", "POST", path("vera", "disable"), nil, 400),
		self("disable"),
		self("disable under the policy").with(func(s *Step) { s.Path = path("{{admin}}", "disable") }).prepared(
			sql(`UPDATE security_policies SET require_2fa_for_super_admin = true WHERE id = 'default'`), sql(`UPDATE users SET totp_enabled = true WHERE email = 'admin@example.test'`)),
		self("disable when it is required").with(func(s *Step) { s.Path = path("{{admin}}", "disable") }).prepared(
			sql(`UPDATE security_policies SET require_2fa_for_super_admin = false WHERE id = 'default'`), sql(`UPDATE users SET require_2fa_enrollment = true WHERE email = 'admin@example.test'`)),
		idSend("without a database", "admin", "POST", path("mia", "require"), nil, 500).lostSilently(),
	)
}

func auditLog() []Step {
	const path = "/api/v1/audit"
	olga := idPerson{id: "olga", grants: []string{"admin.audit"}}
	pat := idPerson{id: "pat", grants: []string{"admin.audit@connection:c1"}}
	ivan := idPerson{id: "ivan", tenant: "vapor", grants: []string{"role_tenant_admin"}}
	rows := func(t testing.TB, s *Side) {
		sql(`DELETE FROM audit_logs`)(t, s) // sign-ins, in an order that varies
		sql(`INSERT INTO audit_logs (id, tenant_id, timestamp, user_id, user_email, action, category, resource_type, resource_id, resource_name, details, status, error_message, source) VALUES
			('a1', 'default', '2026-01-01 10:00', 'vera', 'vera@example.test', 'start', 'vms', 'vm', 'c1:pve1:qemu:100', 'web', '{"n": 1.0, "b": {"z": 1, "a": null}}', 'success', NULL, 'app'),
			('a2', 'default', '2026-01-02 10:00', 'olga', 'olga@example.test', 'delete', 'users', 'user', 'mia', 'Mia', NULL, 'failure', 'no', 'app'),
			('a3', 'default', '2026-01-03 10:00', NULL, NULL, 'login_failed', 'auth', NULL, NULL, NULL, '{}', 'warning', NULL, 'app'),
			('a4', 'acme', '2026-01-03 11:00', 'tom', 'tom@example.test', 'start', 'vms', 'vm', 'c1:pve1:qemu:100', 'web', '{"node": "pve1"}', 'success', NULL, 'app'),
			('a5', 'vapor', '2026-01-03 12:00', 'ivan', 'ivan@example.test', 'start', 'vms', 'vm', 'c1:pve1:qemu:100', 'web', '{"node": "pve1", "other": "pve10"}', 'failure', 'pve1 is down', 'app')`)(t, s)
		vdc(t, s)
	}
	steps := start([]idPerson{olga, vera, tom, pat, ivan})
	return append(steps,
		idGet("visitor", "", path, 401).prepared(rows),
		idGet("viewer", "vera", path, 403),
		idGet("a grant on one connection", "pat", path, 403),
		idGet("auditor", "olga", path, 200),
		idGet("tenant with its own clusters", "tom", path, 200),
		idGet("tenant with a virtual datacenter", "ivan", path, 200),
		idGet("one row a page", "olga", path+"?limit=1&offset=1", 200),
		idGet("limits that are no numbers", "olga", path+"?limit=x&offset=-3", 200),
		idGet("limits with something behind the number", "olga", path+"?limit=2abc&offset=1.9", 200),
		idGet("limit too high", "olga", path+"?limit=5000", 200),
		idGet("by category", "olga", path+"?category=vms", 200),
		idGet("by action and status", "olga", path+"?action=delete&status=failure", 200),
		idGet("by user", "olga", path+"?userId=vera", 200),
		idGet("by resource", "olga", path+"?resourceType=vm&resourceId=c1:pve1:qemu:100", 200),
		idGet("by date", "olga", path+"?startDate=2026-01-02&endDate=2026-01-02T23:59:59.999Z", 200),
		idGet("by a date that is none", "olga", path+"?startDate=tomorrow", 500).except("body.error", "Node shows the text of its database library. Go says less."),
		idGet("by text", "olga", path+"?search=vera", 200),
		idGet("API token", "", path, 401).token("pxc_nope"),
		idGet("without a database", "olga", path, 500).lost(),

		idGet("visitor reads the retention", "", path+"/retention", 401),
		idGet("viewer reads the retention", "vera", path+"/retention", 403),
		idGet("a grant on one connection for the retention", "pat", path+"/retention", 403),
		idGet("retention", "olga", path+"/retention", 200),
		idGet("retention of a tenant", "tom", path+"/retention", 200),
		idGet("retention below the floor", "olga", path+"/retention", 200).prepared(sql(`UPDATE security_policies SET audit_retention_days = 3, audit_auto_cleanup = true`)),
		idGet("retention without a policy", "olga", path+"/retention", 200).prepared(sql(`DELETE FROM security_policies`)),
		idGet("retention without a database", "olga", path+"/retention", 500).lost(),
	)
}
