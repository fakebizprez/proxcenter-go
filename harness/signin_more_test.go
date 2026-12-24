package harness

import "testing"

func init() { scenarios["signin_more"] = signinMore() }

// signinMore has cases found in review.
func signinMore() []Step {
	const logout = "/api/v1/auth/oidc/logout-url"
	return []Step{
		after(csrfStep("guest"), func(t testing.TB, s *Side) { startIdP(t, s) }, siPeople(siPerson{id: "admin", role: "role_viewer"}, siPerson{id: "sso", role: "role_viewer"}), connectSSO("default", "")),
		logIn("another letter does not sign in as admin", "guest", "guest", password, 401, "email", "adm\u0130n@example.test"),
		logIn("admin", "guest", "admin", password, 200),
		after(siGet("sign out elsewhere with a token from an old cookie", "sso", logout, 200), func(t testing.TB, s *Side) {
			open(t, s, func(claims map[string]any) { claims["authProvider"], claims["idToken"] = "oidc", "old.cookie.token" }, "sso")
		}),
		after(siGet("the token of the session goes first", "sso", logout, 200), func(t testing.TB, s *Side) {
			execute(t, s, `UPDATE sessions SET id_token = $1 WHERE user_id = 'sso'`, seal(t, s, "kept.session.token"))
		}),
	}
}
