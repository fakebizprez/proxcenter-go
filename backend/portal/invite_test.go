package portal_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
	"github.com/fakebizprez/proxcenter-go/harness"
)

const (
	invitePage = "/portal/invite"
	resetPage  = "/portal/password"
)

// invited has the admin of Acme invite an address, and returns the link.
func invited(s *portaltest.Stage, email, role string, more ...string) (link, token string) {
	s.Helper()
	return invitedBy(s, portaltest.Admin, email, role, more...)
}

// invitedBy is invited for the tenant of somebody else.
func invitedBy(s *portaltest.Stage, who, email, role string, more ...string) (link, token string) {
	s.Helper()
	page := s.As(who).Open(people+"/invites/new").Press("Invite", append([]string{"email", email, "role", role}, more...)...).Is(200)
	return linkIn(s, page.HTML, invitePage)
}

// goesOn is what the script does with the part behind #, and what somebody does by
// hand without one. The secret must be in no page and in no address after that.
func goesOn(s *portaltest.Stage, b *portaltest.Browser, link string) *portaltest.Page {
	s.Helper()
	path, secret, _ := strings.Cut(strings.TrimPrefix(link, s.URL), "#")
	page := b.Open(strings.TrimPrefix(path, secure))
	if page.Form("Go on") == nil { // it is about the link of before
		page = page.Follow("Use another link")
	}
	return hides(s, page.Press("Go on", "link", link), secret)
}

func hides(s *portaltest.Stage, p *portaltest.Page, secret string) *portaltest.Page {
	s.Helper()
	p.Lacks(secret)
	for _, address := range append(p.Trail, p.Address) {
		if strings.Contains(address, secret) || strings.Contains(address, "#") {
			s.Errorf("the secret of the link is in the address %s", address)
		}
	}
	return p
}

// runsOut is a link that a browser does not know any more, because its cookie lives
// only for a while.
func runsOut(b *portaltest.Browser, cookie string) {
	b.SetCookie(&http.Cookie{Name: cookie, Path: "/portal", MaxAge: -1})
}

// signsIn types an address and a password into the form where a page led.
func signsIn(p *portaltest.Page, email, password string) *portaltest.Page {
	return p.Press("Sign in", "email", email, "password", password)
}

func TestInvitePage(t *testing.T) {
	s := portaltest.New(t)
	const own = "a password of my own"
	roles := func(s *portaltest.Stage, email, tenant string) int {
		s.Helper()
		return s.Count(fmt.Sprintf(`SELECT count(*) FROM rbac_user_roles r JOIN users u ON u.id = r.user_id WHERE u.email = '%s' AND r.tenant_id = '%s'`, email, tenant))
	}

	s.Run("the script", func(s *portaltest.Stage) {
		// It runs in no test here. It must know the pages whose links have a secret.
		script := s.Nobody().Open(static.Address("portal.js")).HTML
		for _, text := range []string{`"` + invitePage + `"`, `"` + resetPage + `"`, "location.hash", "history.replaceState", `"link"`} {
			if !strings.Contains(script, text) {
				s.Errorf("the script does not have %s", text)
			}
		}
	})

	s.Run("without a link", func(s *portaltest.Stage) {
		b := s.Nobody()
		page := b.Open(invitePage).Is(200).Has("Your invitation", "paste")
		for _, link := range []string{"", "https://px.example/portal/invite", "https://px.example/portal/invite#tooshort", "AAAA"} {
			page = page.Press("Go on", "link", link).Is(422)
			fieldSays(s, page, "link", "This is not the whole link.")
			if got := page.Form("Go on").Get("link"); got != "" {
				s.Errorf("the page has a part of a link: %q", got)
			}
		}
		if b.Cookie("pc_portal_invite") != "" {
			s.Error("something was kept that is no link")
		}
		// Whoever sends one of the forms without a link gets to the page that asks for it.
		b.Post(invitePage+"/new", "name", "Ann", "password", own, "repeat", own).Is(200).Has("paste").Lacks(own)
		b.Post(invitePage + "/join").Is(200).Has("paste")
	})

	// The cookie has the link that was opened last, and any site can open one without a
	// click. A button must not join anything but what its own page showed.
	s.Run("two invitations in one browser", func(s *portaltest.Stage) {
		members := func(tenant, email string) int {
			s.Helper()
			return s.Count(fmt.Sprintf(`SELECT count(*) FROM users u JOIN user_tenants m ON m.user_id = u.id WHERE u.email = '%s' AND m.tenant_id = '%s'`, email, tenant))
		}
		acme, _ := invited(s, "yan@example.com", "role_tenant_viewer")
		beta, _ := invitedBy(s, portaltest.Neighbor, "other@example.com", "role_tenant_viewer")
		b := s.Nobody()
		first := goesOn(s, b, acme).Has("yan@example.com")
		goesOn(s, b, beta).Has("Join Beta AG", "other@example.com")
		page := first.Press("Join Acme GmbH", "name", "Yan", "password", own, "repeat", own).Is(200).At(invitePage).Lacks(own, "yan@example.com").
			Has("You have opened another invitation meanwhile. You did not join this time.", "Join Beta AG", "other@example.com")
		if n := s.Count(`SELECT count(*) FROM users WHERE email IN ('yan@example.com', 'other@example.com')`); n != 0 {
			s.Fatalf("%d accounts were made for an invitation that was not on the page", n)
		}
		page.Press("Join Beta AG", "name", "Other", "password", own, "repeat", own).At("/portal/sign-in").Has("You are in Beta AG now.")
		goesOn(s, b, acme).Press("Join Acme GmbH", "name", "Yan", "password", own, "repeat", own).Has("You are in Acme GmbH now.")
		if members("acme", "yan@example.com") != 1 || members("beta", "other@example.com") != 1 || members("beta", "yan@example.com")+members("acme", "other@example.com") != 0 {
			s.Error("somebody is in the wrong tenant")
		}

		s.Person("zoe", "racks", "role_tenant_viewer")
		s.Exec(`INSERT INTO own_passwords (user_id, password_print, set_at, mailed) SELECT id, encode(sha256(convert_to(password, 'UTF8')), 'hex'), now(), true FROM users WHERE id = 'zoe'`)
		mail := portaltest.Mail("zoe")
		acme, _ = invited(s, mail, "role_tenant_viewer")
		beta, _ = invitedBy(s, portaltest.Neighbor, mail, "role_tenant_viewer")
		b = s.As("zoe")
		first = goesOn(s, b, acme).Has("You are signed in as " + mail)
		goesOn(s, b, beta)
		page = first.Press("Join Acme GmbH").Is(200).At(invitePage).Has("You have opened another invitation meanwhile.", "Join Beta AG")
		if members("acme", mail)+members("beta", mail) != 0 {
			s.Error("zoe is in a tenant that she did not choose")
		}
		b.Post(invitePage + "/join").At(invitePage).Has("You have opened another invitation meanwhile.") // a form that says nothing
		// The last one runs out. That is not the end of the first one.
		s.Exec(`UPDATE invites SET expires_at = now() - interval '1 minute' WHERE tenant_id = 'beta' AND email = '` + mail + `'`)
		page.Press("Join Beta AG").Is(404)
		b.Open(invitePage).Is(404)
		goesOn(s, b, acme).Press("Join Acme GmbH").At("/portal/tenants").Has("You are a member of Acme GmbH now.")
		if members("acme", mail) != 1 || members("beta", mail) != 0 {
			s.Error("zoe is not where she wanted to be")
		}
	})

	s.Run("a page that was open for too long", func(s *portaltest.Stage) {
		link, _ := invited(s, "una@example.com", "role_tenant_viewer")
		b := s.Nobody()
		page := goesOn(s, b, link)
		runsOut(b, "pc_portal_invite")
		page.Press("Join Acme GmbH", "name", "Una", "password", own, "repeat", own).Is(200).At(invitePage).Lacks(own).
			Has("You did not join this time.", "This page was open for too long", "Open the link of your invitation once more", "paste")
		b = s.As(portaltest.Viewer)
		b.Post(invitePage+"/join").At(invitePage).Has("You did not join this time.", "paste")
		b.Open(invitePage).Lacks("You did not join this time.")
		goesOn(s, b, link).Is(200).Has("una@example.com")
	})

	s.Run("somebody new while another account is signed in", func(s *portaltest.Stage) {
		link, _ := invited(s, "newbie@example.com", "role_tenant_viewer")
		b := s.As(portaltest.Owner)
		page := goesOn(s, b, link).Press("Join Acme GmbH", "name", "Newbie", "password", own, "repeat", own).Is(200).At("/portal/account").
			Has("You are in Acme GmbH now.", "You are still signed in as owner@example.test. Sign out first. Then sign in as newbie@example.com with the password you just set.")
		signsIn(page.Press("Sign out").At("/portal/sign-in"), "newbie@example.com", own).At("/portal").Has("Acme GmbH")
	})

	s.Run("somebody new", func(s *portaltest.Stage) {
		link, token := invited(s, "ann@example.com", "role_tenant_operator", "where", portaltest.Production)
		b := s.Nobody()
		page := goesOn(s, b, link).Is(200).At(invitePage).Has("Join Acme GmbH", "Tenant Operator", portaltest.Mail(portaltest.Admin), "ann@example.com", "I am new here", "I have an account").Offers("Sign in")
		if kept := b.Cookie("pc_portal_invite"); kept == "" || strings.Contains(kept, token) {
			s.Errorf("the cookie is %q", kept)
		}
		// Looking at it changes nothing.
		b.Open(invitePage).Is(200)
		if s.Count(`SELECT count(*) FROM users WHERE email = 'ann@example.com'`) != 0 {
			s.Error("somebody joined without a click")
		}

		page = page.Press("Join Acme GmbH", "name", "Ann", "password", own, "repeat", "another one").Is(422).Lacks(own)
		fieldSays(s, page, "repeat", "These two are not the same.")
		if got := page.Form("Join Acme GmbH").Get("name"); got != "Ann" {
			s.Errorf("the name is gone: %q", got)
		}
		fieldSays(s, page.Press("Join Acme GmbH", "password", "short", "repeat", "short").Is(400), "password", "at least 8 characters")
		fieldSays(s, page.Press("Join Acme GmbH", "name", " ", "password", own, "repeat", own).Is(400), "name", "Enter a name")
		page = hides(s, page.Press("Join Acme GmbH", "password", own, "repeat", own), token).Is(200).At("/portal/sign-in").Has("You are in Acme GmbH now.", "ann@example.com", "the password you just set")
		if b.Cookie("pc_portal_invite") != "" {
			s.Error("the link is kept although it was used")
		}
		signsIn(page, "ann@example.com", own).At("/portal").Has("Acme GmbH", "Production").Lacks("Staging")
		if n := s.Count(`SELECT count(*) FROM users WHERE email = 'ann@example.com' AND name = 'Ann'`); n != 1 || roles(s, "ann@example.com", "acme") != 1 {
			s.Errorf("%d accounts", n)
		}

		// It works once.
		again := goesOn(s, s.Nobody(), link).Is(404).Has("This link cannot be used", "sign in", "ask whoever invited you for a new one").Lacks("Acme", "ann@")
		again.Follow("Sign in").At("/portal/sign-in?to=%2Fportal%2Finvite")
	})

	s.Run("an account, after a sign-in", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO own_passwords (user_id, password_print, set_at, mailed) SELECT id, encode(sha256(convert_to(password, 'UTF8')), 'hex'), now(), true FROM users WHERE id = 'neighbor'`)
		mail := portaltest.Mail(portaltest.Neighbor)
		link, token := invited(s, mail, "role_tenant_viewer")
		// Nobody hears that the address has an account: the page is the same as for
		// somebody new, and so is what becomes of a new account with it.
		b, elsewhere := s.Nobody(), s.As(portaltest.Neighbor)
		page := goesOn(s, b, link).Has("I am new here", "I have an account")
		page = page.Press("Join Acme GmbH", "name", "Nina", "password", own, "repeat", own).Is(404).Has("This link cannot be used")
		page = page.Follow("Sign in").At("/portal/sign-in?to=%2Fportal%2Finvite")
		page = hides(s, signsIn(page, mail, portaltest.Password), token).Is(200).At(invitePage).Has("Join Acme GmbH", "You are signed in as "+mail, "signed out everywhere else").Lacks("I am new here")
		page = hides(s, page.Press("Join Acme GmbH"), token).Is(200).At("/portal/tenants").Has("You are a member of Acme GmbH now.", "You work in Beta AG")
		elsewhere.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
		if roles(s, mail, "acme") != 1 || roles(s, mail, "beta") != 1 {
			s.Error("the roles are not as they should be")
		}
		page.Press("Enter of Acme GmbH").At("/portal").Has("You work in Acme GmbH now.", "Production")
	})

	s.Run("another account than the invited one", func(s *portaltest.Stage) {
		link, token := invited(s, portaltest.Mail(portaltest.Owner), "role_tenant_viewer")
		b := s.As(portaltest.Operator)
		page := goesOn(s, b, link).Is(200).Has("You are signed in as operator@example.test", "This invitation is for owner@example.test")
		// The page offers no way to join as the wrong person, and the route refuses.
		b.Post(invitePage+"/join", "was", page.Form("Join Acme GmbH").Get("was")).Is(403).Has("This invitation is for another address", "Nothing was changed.")
		page = hides(s, page.Press("Sign out first"), token).Is(200).At(invitePage).Has("You are signed out.", "I have an account").Lacks("You are signed in as")
		signsIn(page.Follow("Sign in"), portaltest.Mail(portaltest.Owner), portaltest.Password).At(invitePage).Has("You are signed in as owner@example.test")
	})

	s.Run("who guesses", func(s *portaltest.Stage) {
		link, _ := invited(s, "gus@example.com", "role_tenant_viewer")
		b := s.Nobody()
		b.From = "198.51.100.20"
		wrong := func(i int) string { return fmt.Sprintf("%043d", i) }
		for i := range 20 {
			b.Open(invitePage).Press("Go on", "link", wrong(i)).Is(404).Has("This link cannot be used")
		}
		b.Open(invitePage).Press("Go on", "link", wrong(20)).Is(429).Has("Too many links that do not work", "Wait ")
		b.Open(invitePage).Is(200).Has("paste") // it is forgotten, so a reload guesses no more
		// The route counts by the address of the visitor. Another one is not in the
		// way of anybody, and a right link always works.
		s.Nobody().Open(invitePage).Press("Go on", "link", wrong(21)).Is(404)
		goesOn(s, b, link).Is(200).Has("gus@example.com")
		if n := s.Count(`SELECT count(*) FROM audit_logs WHERE action = 'invite.accept' AND ip_address = '198.51.100.20'`); n == 0 {
			s.Error("the log does not have the address of the visitor")
		}
	})

	s.Run("no page tells more than its link", func(s *portaltest.Stage) {
		link, _ := invited(s, "hal@example.com", "role_tenant_viewer")
		b := s.Nobody()
		goesOn(s, b, link).Is(200)
		s.Exec(`UPDATE invites SET expires_at = now() - interval '1 minute' WHERE email = 'hal@example.com'`)
		b.Open(invitePage).Is(404).Has("This link cannot be used").Lacks("hal@example.com", "Acme")
		b.Open(invitePage).Is(200).Has("paste")
	})

	s.Run("through the identity provider of the tenant", func(s *portaltest.Stage) {
		idp := harness.NewIdP(s.T)
		connect(s, idp, "acme", `allowed_domains = '["acme.example"]'`)
		defer s.Exec(`DELETE FROM oidc_config`)
		fieldSays(s, s.As(portaltest.Admin).Open(people+"/invites/new").Press("Invite", "email", "ida@acme.example", "role", "role_tenant_admin", "days", "0").Is(400), "days", "between 1 and 30")
		link, token := invited(s, "ida@acme.example", "role_tenant_operator")
		b := s.Nobody()
		page := goesOn(s, b, link).Is(200).Has("Join Acme GmbH", "I have an account").Lacks("New password", `name="password"`).Offers("Sign in with the login of acme")
		there := page.Follow("Sign in with the login of acme")
		if !strings.HasPrefix(there.Address, idp.URL+"/authorize?") || strings.Contains(there.Address, token) {
			s.Fatalf("this is not the identity provider: %s", there)
		}
		code, state := idp.Authorize(s.T, there.Address, harness.Login{Claims: map[string]any{"sub": "ida", "email": "ida@acme.example", "name": "Ida", "email_verified": true}})
		page = b.Open("/api/auth/callback/oidc-acme?" + url.Values{"code": {code}, "state": {state}}.Encode()).Is(200).At(invitePage).Has("You are signed in as ida@acme.example")
		hides(s, page.Press("Join Acme GmbH"), token).At("/portal/tenants").Has("You are a member of Acme GmbH now.")
		if n := s.Count(`SELECT count(*) FROM rbac_user_roles r JOIN users u ON u.id = r.user_id WHERE u.email = 'ida@acme.example' AND r.role_id = 'role_tenant_operator'`); n != 1 {
			s.Error("the role of the invitation is not there")
		}
		// Nobody outside of its domains gets in while local sign-in is hidden.
		s.Exec(`UPDATE oidc_config SET show_local_login = false`)
		fieldSays(s, s.As(portaltest.Admin).Open(people+"/invites/new").Press("Invite", "email", "jo@example.com", "role", "role_tenant_viewer").Is(409), "email", "Your tenant only lets people in through its identity provider")
	})
}

// TestInviteAfterPassword has an account whose password an administrator chose. It
// joins another tenant only after the person set one of their own, and comes back to
// the invitation from there.
func TestInviteAfterPassword(t *testing.T) {
	const own = "a password of my own"
	mail := portaltest.Mail(portaltest.Neighbor)

	t.Run("with a letter", func(t *testing.T) {
		s := portaltest.New(t, "NEXTAUTH_URL", secure)
		letters := mailbox(s)
		s.As(portaltest.Admin).Open(people+"/invites/new").Press("Invite", "email", mail, "role", "role_tenant_viewer").At(people)
		_, text := nextLetter(s, letters)
		link, token := linkIn(s, text, invitePage)
		b := s.As(portaltest.Neighbor)
		page := goesOn(s, b, link).Press("Join Acme GmbH").Is(409).Has("Somebody else set the password of your account", "Your invitation stays open", "Nothing was changed.")
		page = page.Follow("Send me the link").At(resetPage)
		if got := page.Form("Send me a link").Get("email"); got != mail {
			s.Errorf("the address has to be typed again: %q", got)
		}
		page.Press("Send me a link").Is(200).Has("a letter is on its way")
		_, text = nextLetter(s, letters)
		link, reset := linkIn(s, text, resetPage)
		page = hides(s, goesOn(s, b, link).Is(200).Press("Set it", "password", own, "repeat", own), reset).Is(200).At("/portal/sign-in?to=%2Fportal%2Finvite").Has("Your password is changed.")
		page = hides(s, signsIn(page, mail, own), token).At(invitePage).Has("You are signed in as " + mail)
		page.Press("Join Acme GmbH").At("/portal/tenants").Has("You are a member of Acme GmbH now.")
	})

	t.Run("without a mail server", func(t *testing.T) {
		s := portaltest.New(t)
		link, token := invited(s, mail, "role_tenant_viewer")
		b := s.As(portaltest.Neighbor)
		page := goesOn(s, b, link).Press("Join Acme GmbH").Is(409).Has("Somebody else set the password of your account", "with the old one").Follow("Change my password").At("/portal/account/password")
		page = hides(s, page.Press("Change it", "password", portaltest.Password, "new", own, "repeat", own), token).Is(200).At(invitePage).Has("Your password is changed.", "Join Acme GmbH")
		page.Press("Join Acme GmbH").At("/portal/tenants").Has("You are a member of Acme GmbH now.")
		// Without an invitation the change leads back to the account, as always.
		b.Open("/portal/account/password").Press("Change it", "password", own, "new", own+"!", "repeat", own+"!").At("/portal/account")
	})
}
