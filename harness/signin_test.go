package harness

import (
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"
)

func init() {
	scenarios["signin_nextauth"] = signinNextAuth()
	scenarios["signin_password"] = signinPassword()
	scenarios["signin_lockout"] = signinLockout()
	scenarios["signin_second_factor"] = signinSecondFactor()
	scenarios["signin_enroll"] = signinEnroll()
}

func siGet(name, as, path string, status int) Step {
	return Step{Name: name, As: as, Method: "GET", Path: path, Status: status}
}

func post(name, as, path string, body any, status int) Step {
	return Step{Name: name, As: as, Method: "POST", Path: path, JSON: body, Status: status}
}

func put(name, as, path string, body any, status int) Step {
	return Step{Name: name, As: as, Method: "PUT", Path: path, JSON: body, Status: status}
}

func del(name, as, path string, status int) Step {
	return Step{Name: name, As: as, Method: "DELETE", Path: path, Status: status}
}

func siRaw(s Step, body string) Step { s.JSON, s.Raw = nil, body; return s }

func header(s Step, pairs ...string) Step {
	h := map[string]string{}
	for k, v := range s.Header {
		h[k] = v
	}
	for i := 0; i < len(pairs); i += 2 {
		h[pairs[i]] = pairs[i+1]
	}
	s.Header = h
	return s
}

func after(s Step, f ...func(testing.TB, *Side)) Step { s.Before = siBefore(f...); return s }

func intended(s Step, places map[string]string) Step { s.Intended = places; return s }

func siPeople(p ...siPerson) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) { addPeople(t, s, p...) }
}

func signedIn(ids ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) { open(t, s, nil, ids...) }
}

func siTenants(models ...string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		for i := 0; i < len(models); i += 2 {
			addTenant(t, s, models[i], models[i+1])
		}
	}
}

func query(text string, args ...any) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) { execute(t, s, text, args...) }
}

// formToken gets the CSRF token of an actor, as {{csrf <actor>}}.
func csrfStep(as string) Step {
	return Step{Name: "form token of " + as, As: as, Method: "GET", Path: "/api/auth/csrf", Status: 200, Save: map[string]string{"csrf " + as: "csrfToken"}}
}

// auth posts a form to NextAuth, with the token of the actor.
func auth(name, as, path string, status int, fields ...string) Step {
	form := map[string]string{"csrfToken": "{{csrf " + as + "}}", "json": "true"}
	for i := 0; i < len(fields); i += 2 {
		form[fields[i]] = fields[i+1]
	}
	return Step{Name: name, As: as, Method: "POST", Path: "/api/auth" + path, Form: form, Status: status}
}

func logIn(name, as, id, pass string, status int, fields ...string) Step {
	return auth(name, as, "/callback/credentials", status, append([]string{"email", id + "@example.test", "password", pass}, fields...)...)
}

func signinNextAuth() []Step {
	noForm := func(s Step) Step { s.Form = nil; return s }
	without := func(s Step, field string) Step { delete(s.Form, field); return s }
	return []Step{
		after(csrfStep("ann"), siPeople(siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"}, siPerson{id: "norole"})),
		siGet("the token stays the same", "ann", "/api/auth/csrf", 200),
		header(siGet("a token with a wrong hash is replaced", "odd 1", "/api/auth/csrf", 200), "Cookie", "next-auth.csrf-token="+strings.Repeat("a", 64)+"%7C"+strings.Repeat("b", 64)),
		siGet("providers", "", "/api/auth/providers", 200),
		siGet("nobody has a session", "", "/api/auth/session", 200),
		header(siGet("a made-up session is cleared", "odd 2", "/api/auth/session", 200), "Cookie", "next-auth.session-token=nonsense"),
		header(siGet("a session in made-up pieces is cleared", "odd 3", "/api/auth/session", 200), "Cookie", "next-auth.session-token.0=a; next-auth.session-token.1=b"),
		siGet("the sign-in page", "", "/api/auth/signin", 302),
		siGet("the sign-in page with a target", "", "/api/auth/signin?callbackUrl=%2Finfrastructure%2Fvms%3Fa%3D1", 302),
		siGet("the sign-in page with a target elsewhere", "", "/api/auth/signin?callbackUrl=https%3A%2F%2Fevil.example%2Fx", 302),
		siGet("the sign-in page with an error", "", "/api/auth/signin?error=OAuthSignin%20%26x", 302),
		siGet("the sign-in page of a provider", "", "/api/auth/signin/credentials", 302),
		siGet("the sign-in page with a target that is no address", "", "/api/auth/signin?callbackUrl=javascript%3Aalert(1)", 302),
		siGet("a broken target", "", "/api/auth/csrf?callbackUrl=nonsense", 500),
		header(siGet("a broken target in the cookie", "odd 4", "/api/auth/csrf", 500), "Cookie", "next-auth.callback-url=nonsense"),
		header(siGet("a target elsewhere in the cookie", "odd 5", "/api/auth/csrf", 200), "Cookie", "next-auth.callback-url=https%3A%2F%2Fevil.example"),
		siGet("the sign-out page", "ann", "/api/auth/signout", 200),
		siGet("the page after an email", "", "/api/auth/verify-request", 200),
		siGet("an error of a provider", "", "/api/auth/error?error=OAuthCallback", 302),
		siGet("an error", "", "/api/auth/error?error=AccessDenied", 302),
		siGet("an error with a text", "", "/api/auth/error?error=Tenant%20disabled", 302),
		siGet("no error", "", "/api/auth/error", 302),
		siGet("an unknown action", "", "/api/auth/nope", 400),
		siGet("a callback of no provider", "", "/api/auth/callback/nope", 400),
		siGet("a callback of a form with GET", "", "/api/auth/callback/credentials", 500),
		noForm(auth("an unknown action with POST", "ann", "/nope", 400)),
		noForm(post("a log line", "ann", "/api/auth/_log", obj{"code": "CLIENT_FETCH_ERROR", "level": "error"}, 200)),
		without(auth("sign in without a token", "ann", "/callback/credentials", 0, "email", "ann@example.test", "password", password), "csrfToken"),
		auth("sign in with a wrong token", "ann", "/callback/credentials", 0, "csrfToken", "nope", "email", "ann@example.test", "password", password),
		without(auth("start a sign-in without a token", "ann", "/signin/credentials", 0), "csrfToken"),
		auth("start a sign-in with a password", "ann", "/signin/credentials", 0),
		auth("start a sign-in with no provider", "ann", "/signin/nope", 0),
		auth("sign out without a session", "ann", "/signout", 200, "callbackUrl", "/login"),
		without(auth("sign out without a token", "ann", "/signout", 0), "csrfToken"),
		logIn("ann signs in", "ann", "ann", password, 200, "callbackUrl", "/home"),
		siGet("the session of ann", "ann", "/api/auth/session", 200),
		auth("refresh the session", "ann", "/session", 200),
		without(auth("refresh the session without a token", "ann", "/session", 400), "csrfToken"),
		post("refresh the session with JSON", "ann", "/api/auth/session", obj{"csrfToken": "{{csrf ann}}", "data": obj{"role": "super_admin"}}, 200),
		header(siGet("behind a proxy with TLS", "ann", "/api/auth/session", 200), "X-Forwarded-Proto", "https"),
		header(siGet("form token behind a proxy with TLS", "odd 6", "/api/auth/csrf", 200), "X-Forwarded-Proto", "https, http"),
		header(siGet("form token behind an old proxy with TLS", "odd 7", "/api/auth/csrf", 200), "X-Forwarded-Ssl", "on"),
		header(auth("a request from another site", "ann", "/session", 200), "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"),
		with(intended(siGet("the database is lost", "ann", "/api/auth/session", 500), crashed), func(s *Step) { s.NoDatabase = true }),
		siGet("the database is back", "ann", "/api/auth/session", 200),
		auth("ann signs out", "ann", "/signout", 200),
		siGet("ann has no session", "ann", "/api/auth/session", 200),
		intended(logIn("a user without a role signs in", "ann", "norole", password, 200), noBackfillFirst),
		csrfStep("bob"),
		without(logIn("bob signs in with a page", "bob", "bob", password, 302, "callbackUrl", "{{self}}/x?y=1#z"), "json"),
		after(siGet("the role changes nothing in the cookie", "bob", "/api/auth/session", 200), query(`UPDATE users SET role = 'admin', name = 'Robert', avatar = 'https://example.test/bob.png' WHERE id = 'bob'`)),
		after(siGet("a disabled user", "bob", "/api/auth/session", 200), query(`UPDATE users SET enabled = false WHERE id = 'bob'`)),
		after(siGet("enabled again, the cookie is gone", "bob", "/api/auth/session", 200), query(`UPDATE users SET enabled = true WHERE id = 'bob'`)),
		after(siGet("cookies made by Go", "bob", "/api/auth/session", 200), signedIn("bob")),
		after(siGet("a session that was ended", "bob", "/api/auth/session", 200), query(`UPDATE sessions SET revoked_at = `+utc)),
		after(siGet("a session nobody used for long", "bob", "/api/auth/session", 200), query(`DELETE FROM sessions WHERE user_id = 'bob'`), signedIn("bob"), query(`UPDATE sessions SET last_seen_at = last_seen_at - interval '20 days', created_at = created_at - interval '1 day' WHERE user_id = 'bob'`)),
		after(siGet("a session that must set up a second factor", "bob", "/api/auth/session", 200), query(`DELETE FROM sessions WHERE user_id = 'bob'`), signedIn("bob"), query(`UPDATE users SET require_2fa_enrollment = true WHERE id = 'bob'`)),
		after(siGet("a cookie without an address", "bob", "/api/auth/session", 200), query(`DELETE FROM sessions WHERE user_id = 'bob'`), query(`UPDATE users SET require_2fa_enrollment = false WHERE id = 'bob'`), func(t testing.TB, s *Side) {
			open(t, s, func(claims map[string]any) {
				delete(claims, "email")
				delete(claims, "authAt")
				claims["extra"] = obj{"kept": 1.5}
			}, "bob")
		}),
	}
}

// oldHash is a password in the format before argon2.
func oldHash() string {
	salt := strings.Repeat("5a", 16)
	key, err := pbkdf2.Key(sha512.New, password, []byte(salt), 100000, 64)
	if err != nil {
		panic(err)
	}
	return salt + ":" + hex.EncodeToString(key)
}

const free = "The free edition makes a user without a role a super admin. Go never does, see docs/security-fixes.md."

var noBackfill = map[string]string{"database.rbac_user_roles": free, "database.audit_logs": free, "database.users.added.0.role": free}

// The ids of a step are counted, and Node makes more of them.
var noBackfillFirst = map[string]string{"database.rbac_user_roles": free, "database.audit_logs": free, "database.users.added.0.role": free, "database.sessions.added.0.id": free}

func signinPassword() []Step {
	const who = "guest"
	try := func(name, id, pass string, status int, fields ...string) Step {
		return logIn(name, who, id, pass, status, fields...)
	}
	return []Step{
		after(csrfStep(who), siTenants("acme", "msp", "closed", "msp"), query(`UPDATE tenants SET enabled = false WHERE id = 'closed'`), siPeople(
			siPerson{id: "root", role: "role_super_admin"},
			siPerson{id: "old", role: "role_viewer", set: `password = '` + oldHash() + `'`},
			siPerson{id: "weak", role: "role_viewer", set: `password = '` + hashWith(1) + `'`},
			siPerson{id: "broken", role: "role_viewer", set: `password = '$argon2id$nonsense'`},
			siPerson{id: "off", role: "role_viewer", set: `enabled = false`},
			siPerson{id: "offsso", role: "role_viewer", set: `enabled = false, password = NULL`},
			siPerson{id: "nopass", role: "role_viewer", set: `password = NULL`},
			siPerson{id: "sso", role: "role_viewer", set: `auth_provider = 'oidc'`},
			siPerson{id: "keeps", role: "role_viewer", set: `auth_provider = 'ldap', local_login_allowed = true`},
			siPerson{id: "closedout", tenant: "closed", role: "role_tenant_admin"},
			siPerson{id: "stray", tenant: "-", role: "role_viewer"},
			siPerson{id: "boss", tenant: "-", role: "role_super_admin"},
			siPerson{id: "norole"},
			siPerson{id: "both", tenant: "closed", role: "role_tenant_viewer"},
			siPerson{id: "service", role: "role_viewer", set: `service_account = true`},
		), query(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('both', 'acme', false, `+utc+`)`)),
		auth("nothing", who, "/callback/credentials", 401),
		auth("no password", who, "/callback/credentials", 401, "email", "root@example.test"),
		try("nobody has this address", "ghost", password, 401),
		try("a wrong password", "root", "wrong", 401),
		try("a disabled user", "off", password, 401),
		try("a disabled user without a password", "offsso", password, 401),
		try("a user without a password", "nopass", password, 401),
		try("a local password of a single sign-on user", "sso", password, 401),
		try("a local password that may be used", "keeps", password, 200),
		try("a hash that cannot be read", "broken", password, 401),
		try("an old hash and a wrong password", "old", "wrong", 401),
		try("an old hash is replaced", "old", password, 200),
		try("the new hash works", "old", password, 200),
		try("a weak hash is replaced", "weak", password, 200),
		try("only a disabled tenant", "closedout", password, 401),
		try("no tenant", "stray", password, 401),
		try("a super admin without a tenant", "boss", password, 200),
		try("a user without a role", "norole", password, 200),
		siGet("the session moves to the tenant that is left", who, "/api/auth/session", 200),
		try("one disabled tenant and one other", "both", password, 200),
		siGet("the session is in the other tenant", who, "/api/auth/session", 200),
		try("a service account", "service", password, 0),
		siGet("a service account has no session", who, "/api/auth/session", 200),
		auth("an address in capitals", who, "/callback/credentials", 200, "email", "  ROOT@Example.TEST ", "password", password),
		auth("the credentials as JSON", who, "/callback/credentials", 200, "email", "root@example.test", "password", password),
		post("the credentials in a JSON body", who, "/api/auth/callback/credentials", obj{"csrfToken": "{{csrf " + who + "}}", "json": "true", "email": "root@example.test", "password": password}, 200),
		intended(siRaw(post("a body that is not JSON", who, "/api/auth/callback/credentials", nil, 0), `{"email":`), crashed),
		after(try("the last super admin of single sign-on", "root", password, 200), query(`UPDATE users SET auth_provider = 'oidc' WHERE id = 'root'`), query(`UPDATE users SET enabled = false WHERE id = 'boss'`)),
		after(try("a super admin of single sign-on who is not the last", "root", password, 401), query(`UPDATE users SET local_login_allowed = false WHERE id = 'root'`), query(`UPDATE users SET enabled = true WHERE id = 'boss'`)),
		after(try("a super admin grant that has ended", "boss", password, 401), query(`UPDATE rbac_user_roles SET expires_at = `+utc+` - interval '1 hour' WHERE user_id = 'boss'`), query(`DELETE FROM user_tenants WHERE user_id = 'boss'`)),
		after(try("must set up a second factor", "keeps", password, 200), query(`UPDATE users SET require_2fa_enrollment = true WHERE id = 'keeps'`)),
		siGet("the session says so", who, "/api/auth/session", 200),
		siGet("the other routes are closed", who, "/api/v1/auth/2fa/status", 403),
		try("two addresses in front", "old", password, 200, "x", "y"),
		header(try("an address of the client", "old", password, 200), "X-Forwarded-For", "198.51.100.1, 203.0.113.9", "User-Agent", strings.Repeat("Agent ", 60)),
		header(try("from another site", "old", password, 200), "Origin", "https://evil.example"),
		auth("LDAP is not set up", who, "/callback/ldap", 401, "username", "ann", "password", "x"),
		auth("LDAP without a password", who, "/callback/ldap", 401, "username", "ann"),
		intended(after(auth("LDAP without the orchestrator", who, "/callback/ldap", 401, "username", "Ann", "password", "x"), query(`INSERT INTO ldap_config (id, enabled, url, base_dn, created_at, updated_at) VALUES ('default', true, 'ldap://127.0.0.1:1', 'dc=example', `+utc+`, `+utc+`)`)), map[string]string{"body.url": siDirectory, "database.audit_logs": siDirectory}),
		with(intended(try("the database is lost", "old", password, 500), crashed), func(s *Step) { s.NoDatabase = true }),
		with(intended(auth("LDAP with the database lost", who, "/callback/ldap", 500, "username", "ann", "password", "x"), crashed), func(s *Step) { s.NoDatabase = true }),
		try("the database is back", "old", password, 200),
	}
}

const siDirectory = "Go asks the directory itself. Here it does not answer: the user reads the usual words, and the audit log has the reason. See docs/ldap.md."

func signinLockout() []Step {
	const who = "guest"
	try := func(name, id, pass string, status int) Step { return logIn(name, who, id, pass, status) }
	from := func(s Step, address string) Step { return header(s, "X-Forwarded-For", address) }
	policy := func(set string) func(testing.TB, *Side) {
		return func(t testing.TB, s *Side) {
			execute(t, s, `INSERT INTO security_policies (id, updated_at) VALUES ('default', `+utc+`) ON CONFLICT DO NOTHING`)
			execute(t, s, `UPDATE security_policies SET `+set)
		}
	}
	return []Step{
		after(csrfStep(who), siPeople(siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"}, siPerson{id: "sso", role: "role_viewer", set: `password = NULL`}), policy(`login_max_failed_attempts = 2, login_ip_max_failed_attempts = 4`)),
		from(try("first failure", "ann", "wrong", 401), "192.0.2.1"),
		from(try("second failure locks the account", "ann", "wrong", 401), "192.0.2.1"),
		from(try("the right password does not help", "ann", password, 401), "192.0.2.1"),
		after(from(try("the lock has ended", "ann", "wrong", 401), "192.0.2.1"), query(`UPDATE login_throttles SET locked_until = `+utc+` - interval '1 minute' WHERE kind = 'account'`)),
		from(try("success clears the count", "ann", password, 200), "192.0.2.1"),
		from(try("an unknown address counts for the client", "ghost", "wrong", 401), "192.0.2.1"),
		from(try("the client is locked", "bob", password, 401), "192.0.2.1"),
		from(try("another client is not", "bob", password, 200), "192.0.2.2"),
		from(try("a user without a password counts for the client", "sso", "wrong", 401), "2001:db8:1:2:3:4:5:6"),
		from(try("a neighbor in the same network", "ghost", "wrong", 401), "2001:db8:1:2::9"),
		from(try("an old form of an address", "ghost", "wrong", 401), "::ffff:192.0.2.3"),
		from(try("a list of addresses", "ghost", "wrong", 401), "192.0.2.50, 192.0.2.4"),
		from(try("not an address", "ghost", "wrong", 401), "nonsense"),
		after(from(try("two proxies", "ghost", "wrong", 401), "192.0.2.60, 192.0.2.61, 192.0.2.62"), policy(`login_trusted_proxies = 2`)),
		after(from(try("no proxy is trusted", "ghost", "wrong", 401), "192.0.2.70"), policy(`login_trusted_proxies = 0`)),
		after(try("a failure long ago does not count", "bob", "wrong", 401), policy(`login_max_failed_attempts = 5`), query(`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at) VALUES ('account', 'bob@example.test', 4, `+utc+` - interval '1 hour', `+utc+` - interval '1 hour')`)),
		after(try("old counts are swept", "bob", "wrong", 401), query(`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at) VALUES ('account', 'old', 4, `+utc+` - interval '3 days', `+utc+` - interval '3 days')`)),
		after(auth("LDAP is locked too", who, "/callback/ldap", 401, "username", "Carl", "password", "x"), query(`INSERT INTO ldap_config (id, enabled, url, base_dn, created_at, updated_at) VALUES ('default', true, 'ldap://127.0.0.1:1', 'dc=example', `+utc+`, `+utc+`)`), query(`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at, locked_until) VALUES ('account', 'carl', 4, `+utc+`, `+utc+`, `+utc+` + interval '5 minutes')`)),
		after(try("without a policy nothing is counted", "ann", "wrong", 401), policy(`login_max_failed_attempts = 0, login_ip_max_failed_attempts = 0`), query(`DELETE FROM login_throttles`)),
	}
}

const (
	firstSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	nextSecret  = "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU"
	oneCode     = "ABCDE-FGHJK"
)

// recoveryHash is a recovery code as Node stores it.
func recoveryHash(code string) string {
	salt := strings.Repeat("0f", 16)
	key, err := pbkdf2.Key(sha512.New, code, []byte(salt), 10000, 64)
	if err != nil {
		panic(err)
	}
	return salt + ":" + hex.EncodeToString(key)
}

// protect gives a user a second factor and three recovery codes.
func protect(id string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		execute(t, s, `UPDATE users SET totp_enabled = true, totp_secret_enc = $2, totp_enrolled_at = '2026-01-02T03:04:05', totp_last_used_step = NULL WHERE id = $1`, id, seal(t, s, firstSecret))
		execute(t, s, `DELETE FROM user_totp_recovery_codes WHERE user_id = $1`, id)
		for i, code := range []string{oneCode, "MNPQR-STUVW", "XYZ23-45678"} {
			execute(t, s, `INSERT INTO user_totp_recovery_codes (id, user_id, code_hash, created_at) VALUES ($1, $2, $3, `+utc+`)`, id+"-code-"+string(rune('a'+i)), id, recoveryHash(code))
		}
	}
}

// unstep lets the current code be used again.
var unstep = query(`UPDATE users SET totp_last_used_step = NULL`)

// kubectl gives a user what a lock must take away: a token of the relay and a
// personal access to a cluster nobody can reach.
func siKubectl(id string) func(testing.TB, *Side) {
	return func(t testing.TB, s *Side) {
		execute(t, s, `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, user_access_enabled, updated_at)
			VALUES ('cluster', 'default', 'Cluster', 'https://127.0.0.1:4', $1, 'token', true, `+utc+`) ON CONFLICT DO NOTHING`, seal(t, s, "token"))
		execute(t, s, `DELETE FROM k8s_relay_tokens`)
		execute(t, s, `DELETE FROM k8s_user_accesses`)
		for _, state := range []string{"live", "old"} {
			execute(t, s, `INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, issued_at, expires_at)
				VALUES ('relay-' || $1::text || $2::text, 'default', 'cluster', $1, 'x', 'hash-' || $1::text || $2::text, 'p', `+utc+`, `+utc+` + CASE $2::text WHEN 'live' THEN 1 ELSE -1 END * interval '1 day')`, id, state)
		}
		execute(t, s, `INSERT INTO k8s_user_accesses (id, tenant_id, cluster_id, user_id, user_email, service_account, grants, issued_at, expires_at, updated_at)
			VALUES ('access-' || $1::text, 'default', 'cluster', $1, 'x', 'account', '{}', `+utc+`, `+utc+` + interval '1 day', `+utc+`)`, id)
	}
}

const later = "Node calls the cluster before it answers. Go does it right after the answer, so its row comes last and has no request. The row of the request says who asked."

// siRetried is why a later step has a row about a cluster that did not answer.
const siRetried = "After each change of a session, Go tries again to take an access out of a cluster that did not answer."

var kubectlLater = map[string]string{"database.audit_logs": later}

// kubectlRow is kubectlLater where Node writes the rows in the same order.
var kubectlRow = map[string]string{
	"database.audit_logs.added.1.details.reason": later, "database.audit_logs.added.1.ip_address": later, "database.audit_logs.added.1.user_agent": later,
	"database.audit_logs.added.1.user_email": later, "database.audit_logs.added.1.user_id": later,
}

func signinSecondFactor() []Step {
	const who = "guest"
	const base = "/api/v1/auth/2fa"
	try := func(name, id, code string, status int) Step {
		return logIn(name, who, id, password, status, "totpCode", code)
	}
	again := post("new recovery codes", "ann", base+"/recovery-codes/regenerate", obj{"password": password, "totpCode": "{{code}}"}, 200)
	return []Step{
		after(csrfStep(who), siPeople(siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"}, siPerson{id: "sso", role: "role_viewer", set: `password = NULL, auth_provider = 'oidc'`}, siPerson{id: "stray", tenant: "-"}), protect("ann"), protect("sso"), signedIn("ann", "bob", "sso", "stray")),
		logIn("a code is needed", who, "ann", password, 401),
		try("a code of the wrong form", "ann", "12", 401),
		after(try("a wrong code", "ann", "000000", 401), query(`DELETE FROM login_throttles`)),
		after(try("the code", "ann", "{{code}}", 200), showCode(firstSecret, 0)),
		try("the code works once", "ann", "{{code}}", 401),
		after(try("the code of the step before", "ann", "{{code}}", 200), unstep, showCode(firstSecret, -1)),
		after(try("the code of the step after", "ann", "{{code}}", 200), unstep, showCode(firstSecret, 1)),
		after(try("a code from two steps ago", "ann", "{{code}}", 401), unstep, showCode(firstSecret, -2)),
		try("a recovery code", "ann", oneCode, 200),
		try("a recovery code works once", "ann", oneCode, 401),
		try("a recovery code in small letters", "ann", "mnpqr-stuvw", 401),
		try("the recovery codes run out", "ann", "MNPQR-STUVW", 200),
		after(try("the fifth failure locks", "ann", "111111", 401), query(`INSERT INTO login_throttles (kind, key, failed_count, first_failed_at, last_failed_at) VALUES ('totp', 'ann', 4, `+utc+`, `+utc+`) ON CONFLICT (kind, key) DO UPDATE SET failed_count = 4`)),
		after(try("the right code does not help", "ann", "{{code}}", 401), unstep, showCode(firstSecret, 0)),
		siGet("status", "ann", base+"/status", 200),
		siGet("status without a second factor", "bob", base+"/status", 200),
		siGet("status of a single sign-on user", "sso", base+"/status", 200),
		siGet("status of a user without a tenant", "stray", base+"/status", 200),
		siGet("status of a visitor", "", base+"/status", 401),
		post("a method status does not have", "ann", base+"/status", obj{}, 405),
		post("new recovery codes while locked", "ann", base+"/recovery-codes/regenerate", obj{"password": password, "totpCode": "{{code}}"}, 401),
		after(post("new recovery codes with a wrong password", "ann", base+"/recovery-codes/regenerate", obj{"password": "wrong", "totpCode": "{{code}}"}, 401), query(`DELETE FROM login_throttles`), unstep, showCode(firstSecret, 0)),
		post("new recovery codes with a wrong code", "ann", base+"/recovery-codes/regenerate", obj{"password": password, "totpCode": "000000"}, 401),
		post("new recovery codes with values of the wrong type", "ann", base+"/recovery-codes/regenerate", obj{"password": 5, "totpCode": nil}, 401),
		intended(siRaw(post("new recovery codes with broken JSON", "ann", base+"/recovery-codes/regenerate", nil, 500), `{`), crashedAudited),
		intended(siRaw(post("new recovery codes with a null body", "ann", base+"/recovery-codes/regenerate", nil, 500), `null`), crashedAudited),
		post("new recovery codes without a second factor", "bob", base+"/recovery-codes/regenerate", obj{}, 400),
		post("new recovery codes for a visitor", "", base+"/recovery-codes/regenerate", obj{}, 401),
		after(again, unstep, showCode(firstSecret, 0)),
		siGet("status with new codes", "ann", base+"/status", 200),
		after(post("a single sign-on user needs only a code", "sso", base+"/recovery-codes/regenerate", obj{"totpCode": " {{code}} "}, 200), unstep, showCode(firstSecret, 0)),
		header(post("another site", "ann", base+"/disable", obj{}, 403), "Origin", "https://evil.example"),
		post("turn it off for a visitor", "", base+"/disable", obj{}, 401),
		post("turn it off when it is off", "bob", base+"/disable", obj{}, 400),
		post("turn it off without a code", "ann", base+"/disable", obj{"password": password}, 401),
		after(post("turn it off when it is required", "ann", base+"/disable", obj{"password": password}, 409), query(`UPDATE users SET require_2fa_enrollment = true WHERE id = 'ann'`)),
		after(post("turn it off when it is required of super admins", "ann", base+"/disable", obj{"password": password}, 409), query(`UPDATE users SET require_2fa_enrollment = false WHERE id = 'ann'`), query(`INSERT INTO security_policies (id, updated_at, require_2fa_for_super_admin) VALUES ('default', `+utc+`, true) ON CONFLICT (id) DO UPDATE SET require_2fa_for_super_admin = true`), query(`UPDATE rbac_user_roles SET role_id = 'role_super_admin' WHERE user_id = 'ann'`)),
		after(post("turn it off with a recovery code", "ann", base+"/disable", obj{"password": password, "totpCode": "abcde-fghjk"}, 200), query(`UPDATE rbac_user_roles SET role_id = 'role_viewer' WHERE user_id = 'ann'`), protect("ann")),
		after(post("turn it off with a code", "ann", base+"/disable", obj{"password": password, "totpCode": "{{code}}"}, 200), protect("ann"), showCode(firstSecret, 0)),
		intended(after(post("turn it off with access to a cluster", "ann", base+"/disable", obj{"password": password, "totpCode": "{{code}}"}, 200), protect("ann"), showCode(firstSecret, 0), siKubectl("ann")), kubectlRow),
		siGet("status when it is off", "ann", base+"/status", 200),
		with(intended(siGet("status with the database lost", "ann", base+"/status", 500), crashed), func(s *Step) { s.NoDatabase = true }),
		with(intended(post("turn it off with the database lost", "ann", base+"/disable", obj{}, 500), crashed), func(s *Step) { s.NoDatabase = true }),
		after(siGet("status of a session that has ended", "ann", base+"/status", 401), query(`UPDATE sessions SET revoked_at = `+utc+` WHERE user_id = 'ann'`)),
		post("turn it off in a session that has ended", "ann", base+"/disable", obj{}, 401),
	}
}

func signinEnroll() []Step {
	const base = "/api/v1/auth/2fa/enroll"
	token := func(user, secret string, minutes int) func(testing.TB, *Side) {
		return func(t testing.TB, s *Side) { s.variables["enroll"] = enrollToken(t, s, user, secret, minutes) }
	}
	verify := func(name, as string, body any, status int) Step { return post(name, as, base+"/verify", body, status) }
	full := obj{"enrollToken": "{{enroll}}", "code": "{{code}}"}
	return []Step{
		after(post("start as a visitor", "", base+"/start", nil, 401), siPeople(siPerson{id: "ann", role: "role_viewer"}, siPerson{id: "bob", role: "role_viewer"}, siPerson{id: "sso", role: "role_viewer", set: `password = NULL, auth_provider = 'oidc'`}, siPerson{id: "must", role: "role_viewer", set: `require_2fa_enrollment = true`}, siPerson{id: "stray", tenant: "-"}), protect("sso"), signedIn("ann", "bob", "sso", "stray"), func(t testing.TB, s *Side) {
			open(t, s, func(claims map[string]any) { claims["mustEnroll2fa"] = true }, "must")
		}),
		post("start", "ann", base+"/start", nil, 200),
		siRaw(post("start with a body that is not JSON", "ann", base+"/start", nil, 200), `{`),
		post("start as a user without a tenant", "stray", base+"/start", nil, 200),
		post("start as a user who must", "must", base+"/start", nil, 200),
		post("start again without a code", "sso", base+"/start", nil, 401),
		after(post("start again with a code", "sso", base+"/start", obj{"totpCode": "{{code}}"}, 200), showCode(firstSecret, 0)),
		siGet("a method start does not have", "ann", base+"/start", 405),
		verify("verify as a visitor", "", obj{}, 401),
		verify("verify without a token", "ann", obj{}, 400),
		verify("verify with a made-up token", "ann", obj{"enrollToken": "a.b.c", "code": "123456"}, 400),
		intended(siRaw(verify("verify with broken JSON", "ann", nil, 500), `{`), crashedAudited),
		after(verify("verify with an old token", "ann", full, 400), token("ann", nextSecret, -1), showCode(nextSecret, 0)),
		after(verify("verify with the token of another user", "ann", full, 400), token("bob", nextSecret, 10)),
		after(verify("verify with a wrong code", "ann", obj{"enrollToken": "{{enroll}}", "code": "000000"}, 400), token("ann", nextSecret, 10)),
		verify("verify with a number as code", "ann", obj{"enrollToken": "{{enroll}}", "code": 123456}, 400),
		verify("verify without a code", "ann", obj{"enrollToken": "{{enroll}}"}, 400),
		after(verify("verify", "ann", full, 200), showCode(nextSecret, 0)),
		siGet("the session goes on", "ann", "/api/auth/session", 200),
		after(verify("verify again without the old code", "ann", full, 401), token("ann", firstSecret, 10), showCode(firstSecret, 0)),
		after(verify("verify again with the password and the old code", "ann", obj{"enrollToken": "{{enroll}}", "code": "{{code}}", "password": password, "totpCode": "{{old}}"}, 200), query(`DELETE FROM user_totp_recovery_codes`), func(t testing.TB, s *Side) {
			showCode(nextSecret, 0)(t, s)
			s.variables["old"] = s.variables["code"]
			showCode(firstSecret, 0)(t, s)
		}),
		siGet("the tenants are open", "must", "/api/v1/auth/me/tenants", 200),
		siGet("the status is closed until then", "must", "/api/v1/auth/2fa/status", 403),
		siGet("the sessions are closed", "must", "/api/v1/auth/sessions", 403),
		after(verify("verify opens the other routes", "must", full, 200), token("must", nextSecret, 10), showCode(nextSecret, 0)),
		siGet("they are open", "must", "/api/v1/auth/2fa/status", 200),
		header(post("start from another site", "ann", base+"/start", nil, 403), "Sec-Fetch-Site", "cross-site"),
		with(intended(post("start with the database lost", "ann", base+"/start", nil, 500), crashed), func(s *Step) { s.NoDatabase = true }),
		after(post("start in a session that has ended", "ann", base+"/start", nil, 401), query(`UPDATE sessions SET revoked_at = `+utc+` WHERE user_id = 'ann'`)),
		verify("verify in a session that has ended", "ann", full, 401),
	}
}
