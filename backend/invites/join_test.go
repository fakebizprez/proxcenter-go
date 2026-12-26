package invites

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
	"github.com/fakebizprez/proxcenter-go/backend/users"
)

// join accepts with an account.
func join(t *testing.T, o *office, k *api.Kit, token string, cookie *http.Cookie) told {
	t.Helper()
	return stranger(t, k, o.accept, `{"token":"`+token+`"}`, cookie)
}

// chose gives a user a password that they set themselves.
func chose(t *testing.T, k *api.Kit, user string) {
	t.Helper()
	hash := signin.HashPassword(goodPassword)
	apitest.Exec(t, k, `UPDATE users SET password = '`+hash+`' WHERE id = '`+user+`'`, `INSERT INTO own_passwords (user_id, password_print, set_at) VALUES ('`+user+`', '`+signin.PasswordPrint(hash)+`', now()) ON CONFLICT (user_id) DO UPDATE SET password_print = excluded.password_print`)
}

func tenantsOf(t *testing.T, k *api.Kit, user string) string {
	t.Helper()
	return one[string](t, k, `SELECT coalesce(string_agg(tenant_id || CASE WHEN is_default THEN '*' ELSE '' END, ' ' ORDER BY tenant_id), '') FROM user_tenants WHERE user_id = $1`, user)
}

func TestAcceptSignedIn(t *testing.T) {
	o, k := stage(t)
	users.Register(k)
	chose(t, k, "carl")
	token, id := invited(t, o, k, "boss", "acme", `{"email":"carl@example.test","role":"role_tenant_operator"}`)
	carl, bea := apitest.SignIn(t, k, "carl"), apitest.SignIn(t, k, "bea")

	state := func() string {
		return one[string](t, k, `SELECT coalesce(outcome, 'open') || ' ' || problem FROM invites WHERE id = $1`, id)
	}
	if got := join(t, o, k, token, nil); got.status != 401 || got.Code != "SIGN_IN" {
		t.Errorf("nobody is signed in: %d %s", got.status, got.raw)
	}
	if got := join(t, o, k, token, bea); got.status != 403 || got.Code != "OTHER_ACCOUNT" {
		t.Errorf("another address: %d %s", got.status, got.raw)
	}
	// The address counts that the account has now, and not the one in the cookie.
	apitest.Exec(t, k, `UPDATE users SET email = 'renamed@example.test' WHERE id = 'carl'`)
	if got := join(t, o, k, token, carl); got.status != 403 || got.Code != "OTHER_ACCOUNT" {
		t.Errorf("an old cookie: %d %s", got.status, got.raw)
	}
	apitest.Exec(t, k, `UPDATE users SET email = 'carl@example.test' WHERE id = 'carl'`)
	if state() != "open " || tenantsOf(t, k, "carl") != "beta*" {
		t.Errorf("%s, %s", state(), tenantsOf(t, k, "carl"))
	}

	got := join(t, o, k, token, carl)
	if got.status != 200 || !strings.Contains(got.raw, `"new":false`) || tenantsOf(t, k, "carl") != "acme beta*" || !grants(t, k, "carl@example.test", "acme").CanGlobally("vm.start") {
		t.Errorf("%d %s, member of %s", got.status, got.raw, tenantsOf(t, k, "carl"))
	}
	if n := one[int](t, k, `SELECT count(*) FROM audit_logs WHERE tenant_id = 'acme' AND action = 'invite.accept' AND status = 'success' AND user_id = 'carl' AND resource_id = $1`, id); n != 1 {
		t.Errorf("%d rows in the audit log", n)
	}
	if got := join(t, o, k, token, carl); got.status != 404 {
		t.Errorf("a second time: %d %s", got.status, got.raw)
	}
	// The account is shared now, so the tenant it came from cannot set its password.
	r := httptest.NewRequest("PATCH", "/api/v1/users/carl", strings.NewReader(`{"password":"known to bea"}`))
	r.AddCookie(bea)
	w := httptest.NewRecorder()
	if k.Answer(w, r); w.Code != 403 || !strings.Contains(w.Body.String(), "SHARED_ACCOUNT") {
		t.Errorf("bea sets the password: %d %s", w.Code, w.Body)
	}

	// Somebody of the provider stays there too.
	token, _ = invited(t, o, k, "boss", "acme", `{"email":"prov@example.test","role":"role_tenant_viewer"}`)
	if got := join(t, o, k, token, apitest.SignIn(t, k, "prov")); got.status != 200 || tenantsOf(t, k, "prov") != "acme default*" {
		t.Errorf("somebody of the provider: %d %s, member of %s", got.status, got.raw, tenantsOf(t, k, "prov"))
	}
	// Who became a member meanwhile gets the role beside those they have.
	token, _ = invited(t, o, k, "bea", "beta", `{"email":"late@example.test","role":"role_tenant_operator"}`)
	person(t, k, "late", "beta", "role_tenant_viewer", "")
	if got := join(t, o, k, token, apitest.SignIn(t, k, "late")); got.status != 200 || one[int](t, k, `SELECT count(*) FROM rbac_user_roles WHERE user_id = 'late'`) != 2 {
		t.Errorf("a member by now: %d %s", got.status, got.raw)
	}
}

// These have shown who they are, so they learn why. The inviter does not.
func TestAccountsThatCannotJoin(t *testing.T) {
	o, k := stage(t)
	for name, tc := range map[string]struct {
		sql, code string
	}{
		"of the identity provider of another tenant": {`UPDATE users SET auth_provider = 'oidc', oidc_connection_id = 'beta' WHERE id = 'x'`, "OTHER_PROVIDER"},
		"of the service desk":                        {`INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, granted_at) VALUES ('x', 'x', 'role_tenant_viewer', now())`, "SERVICE_DESK_ACCOUNT"},
		"a super admin":                              {`UPDATE rbac_user_roles SET role_id = 'role_super_admin' WHERE user_id = 'x'`, "PROTECTED_ACCOUNT"},
		"a provider admin":                           {`UPDATE rbac_user_roles SET role_id = 'role_provider_admin' WHERE user_id = 'x'`, "PROTECTED_ACCOUNT"},
		"the inviter":                                {`UPDATE invites SET inviter_id = 'x', inviter_tenant = 'beta'; UPDATE rbac_user_roles SET role_id = 'role_tenant_admin' WHERE user_id = 'x'; UPDATE invites SET tenant_id = 'beta'`, "OWN_INVITE"},
		"whose password somebody else set":           {`UPDATE users SET password = 'x' WHERE id = 'x'`, "PASSWORD_NOT_OWN"},
		"whose password somebody else set since":     {`INSERT INTO own_passwords VALUES ('x', 'another', now()); UPDATE users SET password = 'x' WHERE id = 'x'`, "PASSWORD_NOT_OWN"},
		"of a directory, with a password":            {`UPDATE users SET auth_provider = 'ldap', password = 'x' WHERE id = 'x'`, "PASSWORD_NOT_OWN"},
		"that signs in another way than they must":   {`INSERT INTO oidc_config (id, tenant_id, client_id, enabled, issuer_url, show_local_login, created_at, updated_at) VALUES ('acme', 'acme', 'cid', true, 'https://idp', false, now(), now())`, "SIGN_IN_THERE"},
		"disabled": {`UPDATE users SET enabled = false WHERE id = 'x'`, "SIGN_IN"},
	} {
		apitest.Exec(t, k, `DELETE FROM invites`, `DELETE FROM oidc_config`, `DELETE FROM audit_logs`, `DELETE FROM users WHERE id = 'x'`)
		person(t, k, "x", "beta", "role_tenant_viewer", "")
		token, id := invited(t, o, k, "boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer"}`)
		cookie := apitest.SignIn(t, k, "x")
		apitest.Exec(t, k, tc.sql)
		got := join(t, o, k, token, cookie)
		if got.status < 400 || got.Code != tc.code || strings.Contains(tenantsOf(t, k, "x"), "acme") {
			t.Errorf("%s: %d %s", name, got.status, got.raw)
		}
		if state := one[string](t, k, `SELECT coalesce(outcome, 'open') || problem FROM invites WHERE id = $1`, id); state != "open" {
			t.Errorf("%s: the invitation is %s", name, state)
		}
		where := one[string](t, k, `SELECT coalesce(string_agg(tenant_id || ' ' || user_id, ','), '') FROM audit_logs WHERE action = 'invite.accept'`)
		if want := map[bool]string{true: "", false: "default x"}[tc.code == "SIGN_IN"]; where != want {
			t.Errorf("%s: the reason is in the log of %q", name, where)
		}
	}
	// Without a password there is none that somebody else set.
	apitest.Exec(t, k, `DELETE FROM invites`, `DELETE FROM oidc_config`, `DELETE FROM users WHERE id = 'x'`)
	person(t, k, "x", "beta", "role_tenant_viewer", "")
	apitest.Exec(t, k, `UPDATE users SET auth_provider = 'oidc', oidc_connection_id = 'default' WHERE id = 'x'`)
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"x@example.test","role":"role_tenant_viewer"}`)
	if got := join(t, o, k, token, apitest.SignIn(t, k, "x")); got.status != 200 {
		t.Errorf("of the provider's identity provider: %d %s", got.status, got.raw)
	}
	// Whoever signs in through the identity provider of this very tenant may.
	apitest.Exec(t, k, `INSERT INTO oidc_config (id, tenant_id, client_id, enabled, issuer_url, show_local_login, created_at, updated_at) VALUES ('acme', 'acme', 'cid', true, 'https://idp', false, now(), now())`)
	token, _ = invited(t, o, k, "boss", "acme", `{"email":"y@example.test","role":"role_tenant_operator"}`)
	person(t, k, "y", "acme", "role_tenant_viewer", "")
	apitest.Exec(t, k, `UPDATE users SET auth_provider = 'oidc', oidc_connection_id = 'acme' WHERE id = 'y'`)
	if got := join(t, o, k, token, apitest.SignIn(t, k, "y")); got.status != 200 || !grants(t, k, "y@example.test", "acme").CanGlobally("vm.start") {
		t.Errorf("through the identity provider: %d %s", got.status, got.raw)
	}
}

func TestPasswordNotOwn(t *testing.T) {
	o, k := stage(t)
	token, _ := invited(t, o, k, "boss", "acme", `{"email":"carl@example.test","role":"role_tenant_viewer"}`)
	carl := apitest.SignIn(t, k, "carl")
	apitest.Exec(t, k, `UPDATE users SET password = '`+signin.HashPassword("known to bea")+`' WHERE id = 'carl'`)
	if got := join(t, o, k, token, carl); got.status != 409 || got.Code != "PASSWORD_NOT_OWN" {
		t.Errorf("%d %s", got.status, got.raw)
	}
	chose(t, k, "carl")
	// An administrator who sets one at the same moment gets into no second tenant.
	var got told
	_ = apitest.Behind(t, k, []string{`UPDATE users SET password = '` + signin.HashPassword("known to bea") + `' WHERE id = 'carl'`}, func() error {
		got = join(t, o, k, token, carl)
		return nil
	})
	if got.Code != "PASSWORD_NOT_OWN" || tenantsOf(t, k, "carl") != "beta*" {
		t.Errorf("at the same moment: %d %s, member of %s", got.status, got.raw, tenantsOf(t, k, "carl"))
	}
	chose(t, k, "carl")
	if got := join(t, o, k, token, carl); got.status != 200 || tenantsOf(t, k, "carl") != "acme beta*" {
		t.Errorf("with their own: %d %s", got.status, got.raw)
	}
}

// Whoever is signed in from before may have done that with a password that is
// gone by now. They must not come along into the next tenant.
func TestJoinEndsSessions(t *testing.T) {
	o, k := stage(t)
	users.Register(k)
	signin.Register(k)
	o.register(k)
	bea := apitest.SignIn(t, k, "bea")
	if got := send(t, k, "POST", "/api/v1/users", `{"email":"victim@corp.test","password":"known to bea","name":"V","role":"viewer"}`, bea); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.raw)
	}
	victim := one[string](t, k, `SELECT id FROM users WHERE email = 'victim@corp.test'`)
	apitest.Exec(t, k,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('k1', 'beta', 'k1', 'https://k', '', 'token', now())`,
		`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at) VALUES ('r', 'beta', 'k1', '`+victim+`', '', 'x', 'x', now() + interval '1 day')`)
	for name, prepare := range map[string]func(){
		// As an older version left it, which ended no session then.
		"the provider's single sign-on took it over": func() {
			apitest.Exec(t, k, `UPDATE users SET auth_provider = 'oidc', oidc_connection_id = 'default', password = NULL WHERE id = '`+victim+`'`)
		},
		"with a password of their own": func() { chose(t, k, victim) },
	} {
		apitest.Exec(t, k, `DELETE FROM user_tenants WHERE tenant_id = 'acme' AND user_id = '`+victim+`'`, `UPDATE users SET auth_provider = 'credentials' WHERE id = '`+victim+`'`,
			`UPDATE k8s_relay_tokens SET revoked_at = NULL`)
		before := apitest.SignIn(t, k, victim)
		prepare()
		here := apitest.SignIn(t, k, victim)
		token, _ := invited(t, o, k, "boss", "acme", `{"email":"victim@corp.test","role":"role_tenant_admin"}`)
		if got := send(t, k, "POST", "/api/v1/invites/accept", `{"token":"`+token+`"}`, here); got.status != 200 {
			t.Fatalf("%s: %d %s", name, got.status, got.raw)
		}
		if got := send(t, k, "POST", "/api/v1/auth/switch-tenant", `{"tenantId":"acme"}`, before); got.status != 401 {
			t.Errorf("%s: the old session goes to acme: %d %s", name, got.status, got.raw)
		}
		if got := send(t, k, "GET", "/api/v1/users", "", before); got.status != 401 {
			t.Errorf("%s: the old session reads users: %d %s", name, got.status, got.raw)
		}
		if n := one[int](t, k, `SELECT count(*) FROM k8s_relay_tokens WHERE revoked_at IS NULL`); n != 0 {
			t.Errorf("%s: %d tokens for clusters are left", name, n)
		}
		if got := send(t, k, "POST", "/api/v1/auth/switch-tenant", `{"tenantId":"acme"}`, here); got.status != 200 {
			t.Errorf("%s: whoever joined cannot go there: %d %s", name, got.status, got.raw)
		}
		if got := send(t, k, "GET", "/api/v1/invites", "", bea); got.status != 200 {
			t.Errorf("%s: bea is signed out: %d %s", name, got.status, got.raw)
		}
	}
}
