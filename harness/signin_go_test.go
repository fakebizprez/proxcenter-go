package harness

import (
	"strings"
	"testing"
)

// Some steps of the sign-in scenarios differ from Node on purpose in a whole
// body or table, which the comparison then does not look at. This checks what
// Go does there.
func TestSignInWhereNodeDiffers(t *testing.T) {
	s := NewLab(t).Start(t, "go", goServer)
	const one, two = "/api/v1/auth/oidc/connections/acme", "/api/v1/auth/2fa"
	do := func(step Step) obj {
		t.Helper()
		got := s.Run(t, step)
		if got["status"] != step.Status {
			t.Errorf("%s: status %v, want %d: %s", step.Name, got["status"], step.Status, encode(got["body"]))
		}
		return got
	}
	says := func(got obj, step, text string) {
		t.Helper()
		if body := encode(got["body"]); !strings.Contains(body, text) {
			t.Errorf("%s: the body lacks %s: %s", step, text, body)
		}
		if body := encode(got); strings.Contains(body, "s3cret") && !strings.Contains(body, "<sealed") {
			t.Errorf("%s: shows the secret: %s", step, body)
		}
	}
	// changed returns the rows of a table a step added.
	changed := func(got obj, table string) []obj {
		database, _ := got["database"].(obj)
		t, _ := database[table].(obj)
		added, _ := t["added"].(list)
		var out []obj
		for _, row := range added {
			out = append(out, row.(obj))
		}
		return out
	}
	rows := func(want int, sql string, args ...any) {
		t.Helper()
		var n int
		if err := s.DB.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d rows, want %d, %v", sql, n, want, err)
		}
	}
	logged := func(got obj, step string, actions ...string) []obj {
		t.Helper()
		found := changed(got, "audit_logs")
		var names []string
		for _, row := range found {
			names = append(names, row["action"].(string))
		}
		if strings.Join(names, " ") != strings.Join(actions, " ") {
			t.Errorf("%s: the log has %q, want %q", step, names, actions)
		}
		return found
	}
	bearer := func(step Step, token string) Step {
		return header(step, "Authorization", "Bearer {{token "+token+"}}")
	}

	// API tokens. Node refuses them all in the free edition.
	body := obj{"enabled": true, "issuer_url": "https://93.184.215.14/idp", "client_id": "cid", "client_secret": "s3cret"}
	staff(t, s)
	for _, f := range []func(testing.TB, *Side){
		addToken("read", "default", "admin", "identity:read"), addToken("write", "default", "admin", "identity:write"),
		addToken("vms", "default", "admin", "vm:read"), addToken("theirs", "acme", "customer", "identity:read", "identity:write"),
	} {
		f(t, s)
	}
	says(do(bearer(siGet("read", "", one, 200), "read")), "read", `"configured":false`)
	do(bearer(siGet("read with a token for guests", "", one, 403), "vms"))
	do(bearer(siGet("read with a token of the tenant", "", one, 403), "theirs"))
	do(bearer(put("save with a token of the tenant", "", one, body, 403), "theirs"))
	do(bearer(put("save with a token that reads", "", one, body, 403), "read"))
	says(do(bearer(put("trust with a token", "", one, with2(body, "trusted_endpoints", true), 403), "write")), "trust with a token", "cannot trust")
	rows(0, `SELECT count(*) FROM oidc_config`)
	saved := do(bearer(put("save with a token", "", one, body, 200), "write"))
	if log := logged(saved, "save with a token", "apitoken.write", "update"); len(log) == 2 && (log[1]["api_token_id"] != "write" || log[1]["resource_id"] != "acme") {
		t.Errorf("the log of a save: %s", encode(log[1]))
	}
	rows(1, `SELECT count(*) FROM oidc_config WHERE id = 'acme' AND NOT trusted_endpoints AND client_secret_enc LIKE 'v2:%'`)
	says(do(bearer(siGet("read what was saved", "", one, 200), "read")), "read what was saved", `"hasClientSecret":true`)
	do(bearer(del("delete with a token that reads", "", one, 403), "read"))
	do(bearer(del("delete with a token of the tenant", "", one, 403), "theirs"))
	rows(1, `SELECT count(*) FROM oidc_config`)
	logged(do(bearer(del("delete with a token", "", one, 200), "write")), "delete with a token", "apitoken.write", "delete")
	rows(0, `SELECT count(*) FROM oidc_config`)

	// A user without a role stays one.
	siPeople(siPerson{id: "norole"}, siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"})(t, s)
	do(csrfStep("guest"))
	logged(do(logIn("a user without a role signs in", "guest", "norole", password, 200)), "a user without a role signs in", "login")
	rows(0, `SELECT count(*) FROM rbac_user_roles WHERE user_id = 'norole'`)
	rows(1, `SELECT count(*) FROM users WHERE id = 'norole' AND role = 'viewer'`)

	// Access to clusters goes with the second factor and with a session.
	left := func(id string) {
		t.Helper()
		rows(1, `SELECT count(*) FROM k8s_user_accesses WHERE user_id = $1 AND state = 'revoke_pending'`, id)
		rows(1, `SELECT count(*) FROM k8s_relay_tokens WHERE user_id = $1 AND revoked_at IS NOT NULL AND id LIKE '%live'`, id)
		rows(1, `SELECT count(*) FROM k8s_relay_tokens WHERE user_id = $1 AND revoked_at IS NULL AND id LIKE '%old'`, id)
	}
	siBefore(signedIn("ann", "bob"), protect("ann"), siKubectl("ann"), showCode(firstSecret, 0))(t, s)
	logged(do(post("turn it off", "ann", two+"/disable", obj{"password": password, "totpCode": "{{code}}"}, 200)), "turn it off", "2fa_disabled", "delete")
	left("ann")
	rows(1, `SELECT count(*) FROM users WHERE id = 'ann' AND NOT totp_enabled AND totp_secret_enc IS NULL`)
	siKubectl("bob")(t, s)
	do(del("end one of someone else", "ann", "/api/v1/auth/sessions/session-bob", 404))
	rows(1, `SELECT count(*) FROM k8s_user_accesses WHERE user_id = 'bob' AND state = 'active'`)
	do(del("end one", "bob", "/api/v1/auth/sessions/session-bob", 200))
	left("bob")
}
