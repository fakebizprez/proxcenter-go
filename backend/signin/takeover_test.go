package signin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/signin/ldaptest"
)

// Whoever chose the password of a local account can be signed in with it. When
// the identity provider or the directory takes the account over, the password
// goes, and so must they.
func TestTakeOverEndsSessions(t *testing.T) {
	k := withKeys(t)
	Register(k)
	s, ca := ldaptest.New(t, true)
	directoryCall(t, k, s, ca)
	apitest.Exec(t, k,
		`INSERT INTO oidc_config (id, tenant_id, enabled, issuer_url, client_id, idp_verifies_email, created_at, updated_at) VALUES ('default', 'default', true, 'https://idp', 'cid', true, now(), now())`,
		`INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('k1', 'default', 'k1', 'https://k', '', 'token', now())`)
	root := apitest.SignIn(t, k, "root")
	alive := func(cookie *http.Cookie) bool {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/auth/2fa/status", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		if k.Answer(w, r); w.Code != http.StatusOK && w.Code != http.StatusUnauthorized {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Code == http.StatusOK
	}
	for name, in := range map[string]func() error{
		"the identity provider": func() error {
			c := apitest.Call(t, k, "")
			o, err := readConnection(t.Context(), c, home)
			if err != nil {
				return err
			}
			_, err = withIdentity(c, o, map[string]any{"sub": "eve at the provider", "email": "eve@example.test"})
			return err
		},
		"the directory": func() error {
			_, err := withDirectory(apitest.Call(t, k, ""), "eve", "eve-secret", "")
			return err
		},
	} {
		for _, kept := range []bool{false, true} {
			apitest.Exec(t, k, `DELETE FROM users WHERE id = 'eve'`,
				`INSERT INTO users (id, email, role, auth_provider, password, created_at, updated_at) VALUES ('eve', 'eve@example.test', 'user', 'credentials', 'a hash', now(), now())`,
				`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('eve', 'default', true, now())`,
				`INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, expires_at) VALUES ('r', 'default', 'k1', 'eve', '', 'x', 'x', now() + interval '1 day')`)
			if kept { // for emergencies
				apitest.Exec(t, k, `UPDATE users SET local_login_allowed = true WHERE id = 'eve'`)
			}
			before := apitest.SignIn(t, k, "eve")
			if err := in(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var password, access bool
			if err := k.DB.QueryRow(t.Context(), `SELECT password IS NOT NULL, EXISTS (SELECT 1 FROM k8s_relay_tokens WHERE user_id = 'eve' AND revoked_at IS NULL) FROM users WHERE id = 'eve'`).Scan(&password, &access); err != nil {
				t.Fatal(err)
			}
			if password != kept || access != kept || alive(before) != kept || !alive(root) {
				t.Errorf("%s, password to be kept %v: it is there %v, the session before is alive %v, the access to clusters is there %v, root is signed in %v", name, kept, password, alive(before), access, alive(root))
			}
			// Later sign-ins end nothing.
			after := apitest.SignIn(t, k, "eve")
			if err := in(); err != nil || !alive(after) {
				t.Errorf("%s signs her in again: %v, the session is alive %v", name, err, alive(after))
			}
			apitest.Exec(t, k, `DELETE FROM k8s_relay_tokens`)
		}
	}
}
