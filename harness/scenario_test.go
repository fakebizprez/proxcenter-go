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
		Step{Name: "add a user", As: "admin", Method: "POST", Path: "/api/v1/users", JSON: obj{"email": "viewer@example.test", "password": password, "name": "Viewer"}, Save: map[string]string{"viewer": "data.id"}},
		Step{Name: "read favorites", As: "admin", Method: "GET", Path: "/api/v1/favorites", Status: 200},
		Step{Name: "Proxmox is down", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Down)},
		Step{Name: "Proxmox is slow", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Slow)},
		Step{Name: "Proxmox refuses the token", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Unauthorized)},
		Step{Name: "Proxmox is back", As: "admin", Method: "GET", Path: conn + "/nodes", Before: breakPVE(Healthy), Status: 200},
		Step{Name: "the database is lost", As: "admin", Method: "GET", Path: "/api/v1/connections", NoDatabase: true},
		Step{Name: "the database is back", As: "admin", Method: "GET", Path: "/api/v1/connections", Status: 200},
		Step{Name: "remove the connection", As: "admin", Method: "DELETE", Path: conn, Status: 200},
	)
	return steps
}
