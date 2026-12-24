package harness

import "testing"

const password = "harness-password"

func signIn(actor, email string) []Step {
	return []Step{
		{Name: actor + " gets a form token", As: actor, Method: "GET", Path: "/api/auth/csrf", Save: map[string]string{"csrf " + actor: "csrfToken"}, Status: 200},
		{Name: actor + " signs in", As: actor, Method: "POST", Path: "/api/auth/callback/credentials", Status: 200,
			Form: map[string]string{"csrfToken": "{{csrf " + actor + "}}", "email": email, "password": password, "json": "true"}},
		{Name: actor + " reads the session", As: actor, Method: "GET", Path: "/api/auth/session", Status: 200},
	}
}

// noGift is what differs when an administrator adds a user.
var noGift = map[string]string{
	"database.rbac_user_roles":                              "Node makes a new user a super admin in the free edition. Go grants nothing, see docs/security-fixes.md.",
	"database.users.added.0.role":                           "Follows from the missing grant.",
	"database.audit_logs.added.0.details.superAdminGranted": "Follows from the missing grant.",
}

// giveSuperAdmin gives a user by hand what Node gave when it was recorded, for
// a scenario that is about something else.
func giveSuperAdmin(email string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		if _, err := s.DB.Exec(t.Context(), `WITH u AS (UPDATE users SET role = 'super_admin' WHERE email = $1 AND role <> 'super_admin' RETURNING id)
			INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) SELECT 'by hand', id, 'role_super_admin', 'global', 'default', now() FROM u`, email); err != nil {
			t.Error(err)
		}
	}
}

func breakPVE(f Fault) func(testing.TB, *Side) { return func(_ testing.TB, s *Side) { s.PVE.Break(f) } }

// core touches everything the harness compares.
func core() []Step {
	connection := obj{"name": "lab", "type": "pve", "baseUrl": "{{pve}}", "insecureTLS": true, "apiToken": PVEToken,
		"sshEnabled": true, "sshUser": "root", "sshAuthMethod": "password", "sshPassword": SSHPassword}
	const conn = "/api/v1/connections/{{conn}}"
	steps := []Step{
		{Name: "visitor is refused", Method: "GET", Path: "/api/v1/connections", Status: 401},
		{Name: "first administrator", Method: "POST", Path: "/api/v1/auth/setup", JSON: obj{"email": "admin@example.test", "password": password, "name": "Admin"}, Status: 200},
		{Name: "second setup is refused", Method: "POST", Path: "/api/v1/auth/setup", JSON: obj{"email": "x@example.test", "password": password}, Status: 400},
	}
	steps = append(steps, signIn("admin", "admin@example.test")...)
	steps = append(steps,
		Step{Name: "wrong password", Method: "GET", Path: "/api/auth/csrf", As: "intruder", Save: map[string]string{"csrf intruder": "csrfToken"}, Status: 200},
		Step{Name: "wrong password is refused", As: "intruder", Method: "POST", Path: "/api/auth/callback/credentials", Status: 401,
			Form: map[string]string{"csrfToken": "{{csrf intruder}}", "email": "admin@example.test", "password": "nope-nope", "json": "true"}},
		Step{Name: "bad connection is refused", As: "admin", Method: "POST", Path: "/api/v1/connections", JSON: obj{"name": ""}, Status: 400},
		Step{Name: "add a connection", As: "admin", Method: "POST", Path: "/api/v1/connections", JSON: connection, Save: map[string]string{"conn": "data.id"}, Status: 201},
		Step{Name: "set the SSH port", As: "admin", Method: "GET", Path: "/api/v1/connections", Status: 200, Before: func(t testing.TB, s *Side) {
			if _, err := s.DB.Exec(t.Context(), `UPDATE "Connection" SET "sshPort" = $1`, s.SSH.Port); err != nil {
				t.Error(err)
			}
		}},
		Step{Name: "read a connection", As: "admin", Method: "GET", Path: conn, Status: 200},
		Step{Name: "list nodes", As: "admin", Method: "GET", Path: conn + "/nodes", Status: 200},
		Step{Name: "list guests", As: "admin", Method: "GET", Path: "/api/v1/vms", Status: 200},
		Step{Name: "start a guest", As: "admin", Method: "POST", Path: conn + "/guests/qemu/pve1/100/start", Status: 200},
		Step{Name: "unlock a guest over SSH", As: "admin", Method: "POST", Path: conn + "/guests/qemu/pve1/100/unlock", Status: 200},
		Step{Name: "add a user", As: "admin", Method: "POST", Path: "/api/v1/users", JSON: obj{"email": "viewer@example.test", "password": password, "name": "Viewer"}, Save: map[string]string{"viewer": "data.id"}, Intended: noGift},
		Step{Name: "list users", As: "admin", Method: "GET", Path: "/api/v1/users", Status: 200, Intended: map[string]string{
			"body.data.0.is_super_admin": noGift["database.rbac_user_roles"], "body.data.0.role": noGift["database.rbac_user_roles"]}},
		Step{Name: "Proxmox is down", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Down)},
		Step{Name: "Proxmox is slow", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Slow)},
		Step{Name: "Proxmox refuses the token", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Unauthorized)},
		Step{Name: "Proxmox is back", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Healthy), Status: 200},
		Step{Name: "the database is lost", As: "admin", Method: "GET", Path: "/api/v1/connections", NoDatabase: true, Intended: map[string]string{"body.error": tnHidden}},
		Step{Name: "the database is back", As: "admin", Method: "GET", Path: "/api/v1/connections", Status: 200},
		Step{Name: "remove the connection", As: "admin", Method: "DELETE", Path: conn, Status: 200},
	)
	return steps
}

func sql(query string, args ...any) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		tag, err := s.DB.Exec(t.Context(), query, args...)
		if err != nil || tag.RowsAffected() == 0 {
			t.Errorf("%s: %d rows, %v", query, tag.RowsAffected(), err)
		}
	}
}

// favorites also holds the checks every signed-in route shares.
func favorites() []Step {
	const path = "/api/v1/favorites"
	web := obj{"connectionId": "c1", "node": "pve1", "vmType": "qemu", "vmid": 100, "vmName": "web"}
	idGet := func(name, as string) Step { return Step{Name: name, As: as, Method: "GET", Path: path} }
	post := func(name, as string, body any, status int) Step {
		return Step{Name: name, As: as, Method: "POST", Path: path, JSON: body, Status: status}
	}
	with := func(s Step, change func(*Step)) Step { change(&s); return s }
	refused := map[string]string{
		"status": "Node goes on as a shared user called anonymous. Go refuses, see docs/security-fixes.md.",
		"body":   "Follows from the status.",
	}
	hidden := map[string]string{"body.error": "Node shows the text of its own database or JSON library. Go says less."}

	steps := []Step{{Name: "first administrator", Method: "POST", Path: "/api/v1/auth/setup", JSON: obj{"email": "admin@example.test", "password": password, "name": "Admin"}, Status: 200}}
	steps = append(steps, signIn("admin", "admin@example.test")...)
	steps = append(steps, Step{Name: "add a user", As: "admin", Method: "POST", Path: "/api/v1/users", JSON: obj{"email": "viewer@example.test", "password": password, "name": "Viewer"}, Intended: noGift})
	viewer := signIn("viewer", "viewer@example.test")
	viewer[0].Before = giveSuperAdmin("viewer@example.test")
	steps = append(steps, viewer...)
	return append(steps,
		with(idGet("visitor", ""), func(s *Step) { s.Status = 401 }),
		post("visitor adds", "", web, 401),
		with(idGet("made-up session", ""), func(s *Step) {
			s.Header, s.Status = map[string]string{"Cookie": "next-auth.session-token=eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA"}, 401
		}),
		with(idGet("none yet", "admin"), func(s *Step) { s.Status = 200 }),
		post("add without a node", "admin", obj{"connectionId": "c1", "vmType": "qemu", "vmid": 1}, 400),
		post("add with vmid 0", "admin", obj{"connectionId": "c1", "node": "pve1", "vmType": "qemu", "vmid": 0}, 400),
		with(post("add with broken JSON", "admin", nil, 500), func(s *Step) { s.Raw, s.Intended = `{"node":`, hidden }),
		with(post("add with a null body", "admin", nil, 500), func(s *Step) { s.Raw, s.Intended = `null`, hidden }),
		with(post("add with a number as node", "admin", obj{"connectionId": "c1", "node": 5, "vmType": "qemu", "vmid": 1}, 500), func(s *Step) { s.Intended = hidden }),
		post("add", "admin", web, 200),
		post("add twice", "admin", web, 409),
		post("add without a name", "admin", obj{"connectionId": "c1", "node": "pve2", "vmType": "lxc", "vmid": "200"}, 200),
		with(idGet("newest first", "admin"), func(s *Step) { s.Status = 200 }),
		Step{Name: "only the headers", As: "admin", Method: "HEAD", Path: path, Status: 200},
		with(post("from another origin", "admin", web, 403), func(s *Step) { s.Header = map[string]string{"Origin": "https://evil.example"} }),
		with(post("from another site", "admin", web, 403), func(s *Step) { s.Header = map[string]string{"Sec-Fetch-Site": "cross-site"} }),
		with(idGet("with an API token", "admin"), func(s *Step) { s.Header = map[string]string{"Authorization": "Bearer pxc_nope"} }),
		with(idGet("another user sees none", "viewer"), func(s *Step) { s.Status = 200 }),
		Step{Name: "another user cannot remove", As: "viewer", Method: "DELETE", Path: path + "?vmKey=c1:pve1:qemu:100", Status: 404},
		Step{Name: "remove without a key", As: "admin", Method: "DELETE", Path: path, Status: 400},
		Step{Name: "remove", As: "admin", Method: "DELETE", Path: path + "?vmKey=c1%3Apve1%3Aqemu%3A100", Status: 200},
		Step{Name: "remove again", As: "admin", Method: "DELETE", Path: path + "?vmKey=c1:pve1:qemu:100", Status: 404},
		Step{Name: "a method it does not have", As: "admin", Method: "PUT", Path: path, Status: 405},
		Step{Name: "a method it does not have, as a visitor", Method: "PUT", Path: path, Status: 401},
		Step{Name: "options", As: "admin", Method: "OPTIONS", Path: path},
		with(idGet("session last used two minutes ago", "admin"), func(s *Step) {
			s.Before, s.Status = sql(`UPDATE sessions SET last_seen_at = now() AT TIME ZONE 'UTC' - interval '2 minutes'`), 200
		}),
		with(idGet("the database is lost", "admin"), func(s *Step) { s.NoDatabase, s.Status, s.Intended = true, 500, hidden }),
		with(idGet("user without a tenant", "viewer"), func(s *Step) {
			s.Before = sql(`DELETE FROM user_tenants WHERE user_id = (SELECT id FROM users WHERE email = 'viewer@example.test')`)
		}),
		with(idGet("user without a tenant or a role", "viewer"), func(s *Step) {
			s.Before, s.Status = sql(`DELETE FROM rbac_user_roles WHERE user_id = (SELECT id FROM users WHERE email = 'viewer@example.test')`), 500
		}),
		with(idGet("user of another tenant", "viewer"), func(s *Step) {
			s.Status = 200
			s.Before = func(t testing.TB, side *Side) {
				sql(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`)(t, side)
				sql(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) SELECT id, 'acme', true, now() FROM users WHERE email = 'viewer@example.test'`)(t, side)
				sql(`INSERT INTO favorites (id, tenant_id, user_id, vm_key, connection_id, node, vm_type, vmid, created_at) VALUES ('f1', 'default', 'viewer@example.test', 'c1:pve1:qemu:100', 'c1', 'pve1', 'qemu', '100', now())`)(t, side)
			}
		}),
		Step{Name: "cannot remove from another tenant", As: "viewer", Method: "DELETE", Path: path + "?vmKey=c1:pve1:qemu:100", Status: 404},
		post("same guest in another tenant", "viewer", web, 200),
		with(idGet("disabled user", "viewer"), func(s *Step) {
			s.Before, s.Intended = sql(`UPDATE users SET enabled = false WHERE email = 'viewer@example.test'`), refused
		}),
		with(idGet("user who must set up a second factor", "viewer"), func(s *Step) {
			s.Before, s.Intended = sql(`UPDATE users SET enabled = true, require_2fa_enrollment = true WHERE email = 'viewer@example.test'`), refused
		}),
		with(idGet("unused session", "admin"), func(s *Step) {
			s.Before, s.Intended = sql(`UPDATE sessions SET last_seen_at = now() AT TIME ZONE 'UTC' - interval '13 hours'`), refused
		}),
		with(idGet("old session", "admin"), func(s *Step) {
			s.Before, s.Intended = sql(`UPDATE sessions SET last_seen_at = now() AT TIME ZONE 'UTC', created_at = now() AT TIME ZONE 'UTC' - interval '8 days'`), refused
		}),
		with(idGet("revoked session", "admin"), func(s *Step) {
			s.Before, s.Intended = sql(`UPDATE sessions SET created_at = now() AT TIME ZONE 'UTC', revoked_at = now() AT TIME ZONE 'UTC'`), refused
		}),
		with(idGet("disabled tenant", "admin"), func(s *Step) {
			s.Before = func(t testing.TB, side *Side) {
				sql(`UPDATE sessions SET revoked_at = NULL`)(t, side)
				sql(`UPDATE tenants SET enabled = false`)(t, side)
			}
			s.Intended = refused
		}),
	)
}
