package signin

import (
	"fmt"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestWayIn(t *testing.T) {
	k := apitest.New(t)
	getenv := k.Getenv
	k.Getenv = func(name string) string {
		if name == "NEXTAUTH_URL" {
			return "https://px.example/api/auth"
		}
		return getenv(name)
	}
	apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('off', 'off', 'Off', 'iaas', now(), now())`)
	const start = "https://px.example/portal/sign-in/with/"
	type want struct {
		password, nobody, closed bool
		provider                 string // where its sign-in starts
		// Which accounts may join: with a password, of the tenant's identity
		// provider, of the provider's, and of the provider's directory.
		accounts string
	}
	for name, tc := range map[string]struct {
		tenant, email string
		sso           string // enabled, issuer, show_local_login, auto_provision, allowed_domains
		want          want
	}{
		"no identity provider":     {"acme", "ann@acme.test", "", want{password: true, accounts: "local tenant provider directory"}},
		"switched off":             {"acme", "ann@acme.test", `false, 'https://idp', false, true, '[]'`, want{password: true, accounts: "local tenant provider directory"}},
		"never finished":           {"acme", "ann@acme.test", `true, '', false, true, '[]'`, want{password: true, accounts: "local tenant provider directory"}},
		"in its domains":           {"acme", "ann@acme.test", `true, 'https://idp', true, true, '["acme.test"]'`, want{provider: start + "oidc-acme", accounts: "local tenant provider directory"}},
		"every domain":             {"acme", "ann@any.test", `true, 'https://idp', true, true, '[]'`, want{provider: start + "oidc-acme", accounts: "local tenant provider directory"}},
		"in its domains, only it":  {"acme", "ann@acme.test", `true, 'https://idp', false, true, '["acme.test"]'`, want{provider: start + "oidc-acme", accounts: "tenant"}},
		"makes no accounts":        {"acme", "ann@acme.test", `true, 'https://idp', true, false, '["acme.test"]'`, want{provider: start + "oidc-acme", closed: true, accounts: "local tenant provider directory"}},
		"outside, with a password": {"acme", "ann@sub.acme.test", `true, 'https://idp', true, true, '["acme.test"]'`, want{password: true, accounts: "local tenant provider directory"}},
		"outside, without":         {"acme", "ann@any.test", `true, 'https://idp', false, true, '["acme.test"]'`, want{nobody: true}},
		"the provider, without":    {"default", "ann@any.test", "", want{password: true, accounts: "local tenant provider directory"}},
		"the provider, both":       {"default", "ann@any.test", `true, 'https://idp', true, true, '["acme.test"]'`, want{password: true, provider: start + "oidc", accounts: "local tenant provider directory"}},
		"the provider, only it":    {"default", "ann@any.test", `true, 'https://idp', false, true, '["acme.test"]'`, want{provider: start + "oidc", accounts: "provider"}},
	} {
		apitest.Exec(t, k, `DELETE FROM oidc_config`)
		if tc.sso != "" {
			apitest.Exec(t, k, fmt.Sprintf(`INSERT INTO oidc_config (id, tenant_id, provider_name, client_id, enabled, issuer_url, show_local_login, auto_provision, allowed_domains, created_at, updated_at)
				VALUES ('%s', '%[1]s', 'Their SSO', 'cid', %s, now(), now())`, tc.tenant, tc.sso))
		}
		w, err := WayInto(apitest.Call(t, k, ""), tc.tenant, tc.email)
		if err != nil {
			t.Fatal(err)
		}
		got := want{password: w.Password, nobody: w.Nobody(), closed: w.Closed()}
		if w.Provider != nil {
			got.provider = w.Provider.Address
			if w.Provider.Name != "Their SSO" {
				t.Errorf("%s: %+v", name, w.Provider)
			}
		}
		for _, a := range []struct{ name, via, connection string }{{"local", "credentials", ""}, {"tenant", "oidc", tc.tenant}, {"provider", "oidc", ""}, {"directory", "ldap", ""}} {
			if tc.tenant == home && a.name == "tenant" {
				a.connection = "acme"
			}
			if w.Admits(a.via, a.connection) {
				if got.accounts != "" {
					got.accounts += " "
				}
				got.accounts += a.name
			}
		}
		if got != tc.want {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, tc.want)
		}
	}
}

func TestPublicAddress(t *testing.T) {
	for set, want := range map[string]string{
		"https://px.example": "https://px.example", "https://px.example:443/api/auth?x": "https://px.example", "http://10.0.0.1:3000/": "http://10.0.0.1:3000", "": "", "px.example": "", "ftp://px": "",
	} {
		if got := PublicAddress(&api.Kit{Getenv: settings("NEXTAUTH_URL", set)}); got != want {
			t.Errorf("%q: %q, want %q", set, got, want)
		}
	}
}
