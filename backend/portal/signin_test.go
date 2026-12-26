package portal_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/signin/ldaptest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func TestSignIn(t *testing.T) {
	s := portaltest.New(t)
	try := func(p *portaltest.Page, who, password string, more ...string) *portaltest.Page {
		t.Helper()
		return p.Press("Sign in", append([]string{"email", portaltest.Mail(who), "password", password}, more...)...).Lacks(password)
	}
	const wrong = "This address and this password do not fit together."

	s.Run("back to the page", func(s *portaltest.Stage) {
		b := s.Nobody()
		page := b.Open("/portal/account?x=1").Is(200).At("/portal/sign-in?to=%2Fportal%2Faccount%3Fx%3D1").Lacks("Account:")
		page = try(page, portaltest.Admin, "wrong password").Is(401).Has(wrong, "locked for a while")
		if form := page.Form("Sign in"); form.Get("email") != portaltest.Mail(portaltest.Admin) || form.Get("password") != "" {
			s.Errorf("after a wrong password the form has %v", form)
		}
		try(page, portaltest.Admin, portaltest.Password).Is(200).At("/portal/account?x=1").Has(portaltest.Mail(portaltest.Admin))
		if n := s.Count(`SELECT count(*) FROM audit_logs WHERE action IN ('login', 'login_failed') AND ip_address = '192.0.2.7' AND user_email = 'admin@example.test'`); n != 2 {
			s.Errorf("%d rows of a wrong password and a sign-in with the address of the visitor", n)
		}
		if n := s.Count(`SELECT count(*) FROM sessions WHERE user_id = 'admin' AND ip_address = '192.0.2.7' AND user_agent LIKE '%Firefox%'`); n != 1 {
			s.Errorf("%d sessions of the browser", n)
		}
		// Who is inside gets no form.
		b.Open("/portal/sign-in?to=%2Fportal%2Faccount").At("/portal/account")
		b.Open("/portal/sign-in").At("/portal")
	})

	s.Run("a target on another site", func(s *portaltest.Stage) {
		for _, to := range []string{"https://evil.example/portal", "//evil.example", `/\evil.example`, "/api/auth/signout", "/portal/../login"} {
			try(s.Nobody().Open("/portal/sign-in?to="+url.QueryEscape(to)), portaltest.Viewer, portaltest.Password).At("/portal")
		}
	})

	s.Run("nothing tells who has an account", func(s *portaltest.Stage) {
		b := s.Nobody()
		one, two := try(b.Open("/portal/sign-in"), "nobody", "wrong password"), try(b.Open("/portal/sign-in"), portaltest.Viewer, "wrong password")
		if one.Status != two.Status || strings.ReplaceAll(one.Text, "nobody", "") != strings.ReplaceAll(two.Text, portaltest.Viewer, "") {
			s.Errorf("%s\n%s", one, two)
		}
		b.Open("/portal/sign-in").Press("Sign in").Is(401).Has("Type your address and your password.")
	})

	s.Run("locked", func(s *portaltest.Stage) {
		b := s.Nobody()
		b.From = "192.0.2.8"
		page := b.Open("/portal/sign-in")
		for range 5 {
			page = try(page, portaltest.Operator, "wrong password").Is(401).Has(wrong)
		}
		try(page, portaltest.Operator, portaltest.Password).Is(401).Has(wrong, "locked for a while")
		if n := s.Count(`SELECT count(*) FROM audit_logs WHERE action = 'login_locked' AND ip_address = '192.0.2.8'`); n != 1 {
			s.Errorf("%d locks", n)
		}
		// Somebody else at another place is not in the way of anybody.
		try(s.Nobody().Open("/portal/sign-in"), portaltest.Viewer, portaltest.Password).At("/portal")
	})

	s.Run("a second factor", func(s *portaltest.Stage) {
		sealed, err := s.Kit.Keys.Encrypt(secret)
		if err != nil {
			s.Fatal(err)
		}
		s.Person("careful", "acme", "role_tenant_viewer")
		s.Exec(`UPDATE users SET totp_enabled = true, totp_secret_enc = '` + sealed + `' WHERE id = 'careful'`)
		page := s.Nobody().Open("/portal/sign-in?to=%2Fportal%2Faccount")
		page = try(page, "careful", portaltest.Password).Is(401).Has("Type the code that your app shows, and your password once more.").Lacks(wrong)
		if form := page.Form("Sign in"); form.Get("email") != "careful@example.test" || form.Get("password") != "" {
			s.Errorf("the form that asks for the code has %v", form)
		}
		page = try(page, "careful", portaltest.Password, "code", "000000").Is(401).Has(wrong)
		try(page, "careful", portaltest.Password, "code", portaltest.Code(secret, 0)).Is(200).At("/portal/account")
	})

	s.Run("accounts that cannot sign in", func(s *portaltest.Stage) {
		s.Person("off", "acme", "role_tenant_viewer")
		s.Person("stray", "acme", "")
		s.Exec(`UPDATE users SET enabled = false WHERE id = 'off'`, `DELETE FROM user_tenants WHERE user_id = 'stray'`,
			`INSERT INTO tenants (id, slug, name, operating_model, enabled, created_at, updated_at) VALUES ('shut', 'shut', 'Shut', 'iaas', false, now(), now())`)
		s.Person("late", "shut", "role_tenant_viewer")
		s.Exec(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('sso', 'sso@example.test', 'user', now(), now())`)
		for who, says := range map[string]string{"off": "This account is switched off.", "late": "Your tenant is switched off.", "sso": "This account signs in another way."} {
			try(s.Nobody().Open("/portal/sign-in"), who, portaltest.Password).Is(401).Has(says)
		}
	})

	s.Run("a directory", func(s *portaltest.Stage) {
		directory, ca := ldaptest.New(s.T, true)
		sealed, err := s.Kit.Keys.Encrypt("read")
		if err != nil {
			s.Fatal(err)
		}
		if _, err := s.Kit.DB.Exec(s.Context(), `INSERT INTO ldap_config (id, enabled, url, bind_dn, bind_password_enc, base_dn, ca_cert, group_role_mapping, default_role, created_at, updated_at)
			VALUES ('default', true, $1, 'cn=reader,dc=example,dc=test', $2, 'dc=example,dc=test', $3, '[]', 'role_viewer', now(), now())`, directory.Address(), sealed, ca); err != nil {
			s.Fatal(err)
		}
		defer s.Exec(`DELETE FROM ldap_config`)
		page := s.Nobody().Open("/portal/sign-in").Has("Directory", "ProxCenter")
		page = page.Press("Sign in", "email", "eve", "password", "nope", "account", "ldap").Is(401).Has("This name and this password do not fit together.")
		if form := page.Form("Sign in"); form.Get("account") != "ldap" || form.Get("email") != "eve" {
			s.Errorf("the form forgot %v", form)
		}
		page.Press("Sign in", "password", "eve-secret").Is(200).At("/portal")
		try(s.Nobody().Open("/portal/sign-in"), portaltest.Viewer, portaltest.Password, "account", "credentials").At("/portal")
	})

	s.Run("signing out", func(s *portaltest.Stage) {
		b := s.Nobody()
		page := try(b.Open("/portal/sign-in"), portaltest.Viewer, portaltest.Password).At("/portal")
		page.Follow("Account: viewer@example.test").At("/portal/account").Press("Sign out").Is(200).At("/portal/sign-in").Has("You are signed out.")
		b.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
		if n := s.Count(`SELECT count(*) FROM audit_logs WHERE action = 'logout' AND user_email = 'viewer@example.test' AND ip_address = '192.0.2.7'`); n != 1 {
			s.Errorf("%d rows of a sign-out", n)
		}
		// A second time, or without a sign-in, it leads to the same place.
		b.Post("/portal/sign-out").Is(200).At("/portal/sign-in")
		b.Open("/portal/sign-out").At("/portal/sign-in")
	})
}

// connect makes an identity provider the one of a tenant.
func connect(s *portaltest.Stage, idp *harness.IdP, tenant, set string) {
	s.Helper()
	sealed, err := s.Kit.Keys.Encrypt(harness.IdPSecret)
	if err != nil {
		s.Fatal(err)
	}
	if _, err := s.Kit.DB.Exec(s.Context(), `INSERT INTO oidc_config (id, tenant_id, enabled, provider_name, issuer_url, client_id, client_secret_enc, default_role, trusted_endpoints, created_at, updated_at)
		VALUES ($1, $1, true, 'the login of ' || $1::text, $2, $3, $4, CASE $1::text WHEN 'default' THEN 'viewer' ELSE 'role_tenant_viewer' END, true, now(), now())`,
		tenant, idp.URL, harness.IdPClient, sealed); err != nil {
		s.Fatal(err)
	}
	if set != "" {
		s.Exec(`UPDATE oidc_config SET ` + set + ` WHERE id = '` + tenant + `'`)
	}
}

func TestSignOn(t *testing.T) {
	s := portaltest.New(t)
	idp := harness.NewIdP(t)
	// back is the way back from the identity provider, where somebody signed in.
	back := func(s *portaltest.Stage, b *portaltest.Browser, there *portaltest.Page, provider, email string) *portaltest.Page {
		t.Helper()
		if !strings.HasPrefix(there.Address, idp.URL+"/authorize?") {
			s.Fatalf("this is not the identity provider: %s", there)
		}
		code, state := idp.Authorize(s.T, there.Address, harness.Login{Claims: map[string]any{"sub": email, "email": email, "name": "Somebody", "email_verified": true}})
		return b.Open("/api/auth/callback/" + provider + "?" + url.Values{"code": {code}, "state": {state}}.Encode())
	}

	s.Run("the provider's own", func(s *portaltest.Stage) {
		connect(s, idp, "default", "")
		b := s.Nobody()
		page := b.Open("/portal/account").Has("Sign in with the login of default")
		if !strings.Contains(page.HTML, `href="`+s.URL+`/portal/sign-in/with/oidc?to=%2Fportal%2Faccount"`) {
			s.Errorf("the link does not use the public address: %s", page.HTML)
		}
		there := page.Follow("Sign in with the login of default")
		back(s, b, there, "oidc", "new@example.test").Is(200).At("/portal/account").Has("new@example.test")
	})

	s.Run("errors", func(s *portaltest.Stage) {
		s.Exec(`UPDATE oidc_config SET auto_provision = false, force_sso_redirect = true`)
		b := s.Nobody()
		there := b.Open("/portal/sign-in")
		if back(s, b, there, "oidc", "stranger@example.test").Is(200).Has("Your account may not use this portal.").Title() != "Sign in" {
			s.Error("a stranger got in")
		}
		b.Open("/api/auth/callback/oidc?error=access_denied").Is(200).Has("The sign-in there did not work.", "Sign in with the login of default")
		s.Exec(`UPDATE oidc_config SET issuer_url = issuer_url || '/nowhere'`)
		if page := s.Nobody().Open("/portal/sign-in"); page.Status != 200 || !strings.Contains(page.Text, "cannot be reached") || strings.Contains(page.Text, idp.URL) {
			s.Errorf("without an identity provider: %s", page)
		}
		s.Nobody().Open("/portal/sign-in?error=%3Cscript%3E").Is(200).Has("The sign-in did not work.").Lacks("<script>")
		s.Nobody().Open("/portal/sign-in/with/nonsense").Is(200).Follow("Go on").Is(200).At("/portal/sign-in?error=OAuthSignin")
	})

	s.Run("of a tenant", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM oidc_config`)
		connect(s, idp, "acme", "")
		b := s.Nobody()
		// Nothing but the address of the tenant names its provider.
		b.Open("/portal/sign-in").Lacks("the login of acme")
		b.Open("/portal/sign-in?at=beta").Lacks("the login of acme")
		b.Open("/portal/sign-in?at=nobody").Lacks("the login of acme")
		if one, two := s.Nobody().Open("/portal/sign-in?at=beta"), s.Nobody().Open("/portal/sign-in?at=nobody"); one.Text != two.Text {
			s.Errorf("a tenant without its own provider shows: %s, %s", one, two)
		}
		page := b.Open("/portal/sign-in?at=acme").Has("Sign in with the login of acme", "Password")
		back(s, b, page.Follow("Sign in with the login of acme"), "oidc-acme", "worker@acme.example").Is(200).At("/portal").Has("worker@acme.example")

		// The browser remembers it for the next time.
		s.Exec(`UPDATE sessions SET revoked_at = now()`)
		b.Open("/portal").At("/portal/sign-in").Has("Sign in with the login of acme")
		s.Exec(`UPDATE oidc_config SET show_local_login = false`)
		b.Open("/portal").Has("Sign in with the login of acme").Lacks("Password")
	})

	s.Run("at once, but not after a sign-out", func(s *portaltest.Stage) {
		s.Exec(`UPDATE oidc_config SET force_sso_redirect = true`)
		b := s.Nobody()
		// An address can come from anybody, so the first time it takes a click.
		there := b.Open("/portal/sign-in?at=acme&to=%2Fportal%2Faccount").Is(200).Follow("Sign in with the login of acme")
		page := back(s, b, there, "oidc-acme", "worker@acme.example").Is(200).At("/portal/account")

		out := page.Press("Sign out").Is(200).Has("You are signed out here")
		to := out.Header.Get("Refresh")
		if !strings.HasPrefix(to, "0; url="+idp.URL+"/logout?") || !strings.Contains(out.HTML, `<a class="button main" href="`+idp.URL+`/logout?`) {
			s.Errorf("the identity provider does not hear of it: %q %s", to, out.HTML)
		}
		u, err := url.Parse(strings.TrimPrefix(to, "0; url="))
		if err != nil || u.Query().Get("post_logout_redirect_uri") != s.URL+"/login/acme" {
			s.Fatalf("the way back is %v %v", u, err)
		}
		// From there the browser comes to the old address, and stays.
		page = b.Open("/login/acme").Is(200).At("/portal/sign-in?at=acme").Has("Sign in with the login of acme")
		b.Open("/portal").Is(200).Has("Sign in with the login of acme")
		if n := s.Count(`SELECT count(*) FROM sessions WHERE revoked_at IS NULL`); n != 0 {
			s.Errorf("%d sessions go on", n)
		}
		// The link signs in again, and from then on it goes there at once.
		back(s, b, page.Follow("Sign in with the login of acme"), "oidc-acme", "worker@acme.example").At("/portal")
		s.Exec(`UPDATE sessions SET revoked_at = now()`)
		if at := b.Open("/portal").Address; !strings.HasPrefix(at, idp.URL) {
			s.Errorf("after a session that ended, the browser is at %s", at)
		}
		// Not after an error.
		if page := b.Open("/login?error=OidcGroupRequired").Is(200).Has("You are in none of the groups"); !slices.Contains(page.Trail, "/login?error=OidcGroupRequired") {
			s.Errorf("the way there: %q", page.Trail)
		}
	})

	s.Run("a form after the session has ended", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM oidc_config`)
		connect(s, idp, "default", "force_sso_redirect = true")
		b := s.As(portaltest.Operator)
		page, form := b.Open(web), b.Open(web+"/notes")
		s.Exec(`UPDATE sessions SET revoked_at = now() AT TIME ZONE 'UTC'`)
		// A browser stops a form that leads to another site, so this one has to end here.
		here := form.Press("Keep it", "content", "x").Is(200).Has("You were signed out. Nothing was changed.", "Sign in with the login of default")
		if !strings.Contains(here.HTML, `href="`+s.URL+`/portal/sign-in/with/oidc?to=`+url.QueryEscape(web+"/notes")+`"`) {
			s.Errorf("the way back is gone: %s", here.HTML)
		}
		// A script that reads a page again cannot go there either.
		if again := page.Refresh().Is(200).Has("Sign in with the login of default"); len(again.Trail) == 0 {
			s.Errorf("the script does not notice: %s", again)
		}
		// Who opens a page goes there at once, as before.
		if at := b.Open(web).Address; !strings.HasPrefix(at, idp.URL) {
			s.Errorf("the browser is at %s", at)
		}
	})

	s.Run("a link that somebody prepared", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM oidc_config`)
		connect(s, idp, "beta", "force_sso_redirect = true")
		const with = "/portal/sign-in/with/oidc-beta"
		underway := func(b *portaltest.Browser) bool { return b.Cookie("next-auth.state") != "" }

		// Whoever is signed in stays who they are, wherever the link was.
		b := s.As(portaltest.Admin)
		for _, open := range []func(string) *portaltest.Page{b.Lured, b.Open} {
			open(with).Is(200).At("/portal").Has("You are signed in as "+portaltest.Mail(portaltest.Admin)+".", "sign out first")
			if underway(b) {
				s.Error("a link starts a sign-in for somebody who is signed in")
			}
		}
		b.Lured("/portal/sign-in?at=beta").At("/portal")
		b.Lured("/portal/sign-in?at=beta&error=x").Is(200).Follow("Sign in with the login of beta").At("/portal").Has("You are signed in as")
		if underway(b) || b.Cookie("pc_portal_at") != "" {
			s.Error("the browser keeps something of the link")
		}

		// Nobody else goes to the identity provider without a click on a page of ours.
		for _, address := range []string{with, with + "?at=beta", with + "?at=acme", "/portal/sign-in?at=beta", "/login/beta"} {
			for name, open := range map[string]func(*portaltest.Browser) *portaltest.Page{
				"another site": func(b *portaltest.Browser) *portaltest.Page { return b.Lured(address) },
				"a letter":     func(b *portaltest.Browser) *portaltest.Page { return b.Open(address) },
			} {
				b := s.Nobody()
				if page := open(b).Is(200); !strings.HasPrefix(page.Address, "/portal/sign-in") || underway(b) {
					s.Errorf("%s from %s leads to %s", address, name, page.Address)
				}
				// The browser has not learned where it signs in.
				b.Open("/portal").Is(200).At("/portal/sign-in").Lacks("the login of beta")
			}
		}
		s.Nobody().Lured(with+"?at=beta").Has("the login of beta", "Go on only if")
		s.Nobody().Lured(with + "?at=acme").Lacks("the login of beta")

		// After the click it works, and the way back is still known.
		b = s.Nobody()
		there := b.Lured(with + "?at=beta&to=%2Fportal%2Faccount").Follow("Go on")
		if b.Cookie("pc_portal_at") != "" {
			s.Error("the browser remembers a tenant before anybody has signed in there")
		}
		back(s, b, there, "oidc-beta", "bo@beta.example").Is(200).At("/portal/account").Has("bo@beta.example")
		s.Exec(`UPDATE sessions SET revoked_at = now()`)
		if at := b.Open("/portal").Address; !strings.HasPrefix(at, idp.URL) {
			s.Errorf("after a sign-in there, the browser is at %s", at)
		}
	})

	s.Run("forgetting a tenant", func(s *portaltest.Stage) {
		s.Exec(`UPDATE oidc_config SET force_sso_redirect = false, show_local_login = false`)
		b := s.Nobody()
		back(s, b, b.Open("/portal/sign-in?at=beta").Follow("Sign in with the login of beta"), "oidc-beta", "bo@beta.example").At("/portal")
		s.Exec(`UPDATE sessions SET revoked_at = now()`)
		page := b.Open("/portal/account").Has("Sign in with the login of beta").Lacks("Password")
		page = page.Follow("Sign in another way").Is(200).Has("Password").Lacks("the login of beta")
		if to := page.Form("Sign in").Get("to"); to != "/portal/account" {
			s.Errorf("the way back is %q", to)
		}
		b.Open("/portal").Has("Password").Lacks("the login of beta")
	})

	s.Run("a sign-in that led elsewhere", func(s *portaltest.Stage) {
		// Somebody starts there, and then uses a password.
		b := s.Nobody()
		b.Open("/portal/sign-in?at=beta").Follow("Sign in with the login of beta")
		b.Open("/portal/sign-in").Press("Sign in", "email", portaltest.Mail(portaltest.Viewer), "password", portaltest.Password).At("/portal")
		if b.Cookie("pc_portal_at") != "" {
			s.Error("the browser remembers a tenant where nobody has signed in")
		}
		// Somebody signs in with the provider's own while the address names a tenant that
		// has none. Later that one gets its own.
		s.Exec(`DELETE FROM oidc_config`)
		connect(s, idp, "default", "")
		b = s.Nobody()
		back(s, b, b.Open("/portal/sign-in?at=beta").Follow("Sign in with the login of default"), "oidc", "cy@example.test").At("/portal")
		connect(s, idp, "beta", "force_sso_redirect = true")
		s.Exec(`UPDATE sessions SET revoked_at = now()`)
		b.Open("/portal").At("/portal/sign-in").Has("the login of default").Lacks("the login of beta")
	})
}
