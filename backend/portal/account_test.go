package portal_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

func TestAccount(t *testing.T) {
	s := portaltest.New(t)

	s.Run("the name", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer)
		page := b.Open("/portal/account").Is(200).Has("viewer").Follow("Change your name").At("/portal/account/name")
		page.Press("Change it", "name", "Vera <Viewer>").At("/portal/account").Has("Your name is “Vera <Viewer>” now.", "until you sign in again")
		if s.Count(`SELECT count(*) FROM users WHERE id = 'viewer' AND name = 'Vera <Viewer>'`) != 1 {
			s.Error("the name is not stored")
		}
		b.Open("/portal/account/name").Press("Change it", "name", "  ").Is(422).Has("Type a name.")

		// The page allows 100 characters. Whoever goes around that gets no name that is in the way of a sign-in.
		form := b.Open("/portal/account/name")
		form.Press("Change it", "name", strings.Repeat("ä", 201)).Is(400).Has("A name has 200 characters at most.")
		form.Press("Change it", "name", strings.Repeat("ä", 200)).Is(200).At("/portal/account")
		if s.Count(`SELECT length(name) FROM users WHERE id = 'viewer'`) != 200 {
			s.Error("a name of 200 characters is not stored")
		}
		// An identity provider, or a time before the limit, can have given a longer one.
		s.Exec(`UPDATE users SET name = repeat('x', 100000) WHERE id = 'viewer'`)
		fresh := s.Nobody()
		fresh.Open("/portal/sign-in").Press("Sign in", "email", portaltest.Mail(portaltest.Viewer), "password", portaltest.Password).At("/portal")
		if n := len(fresh.Cookie(s.Kit.Sessions.CookieName())); n == 0 || n > 4000 {
			s.Errorf("the session has %d bytes in its first cookie", n)
		}
	})

	s.Run("sessions", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO sessions (id, user_id, created_at, last_seen_at, user_agent, ip_address) VALUES
			('phone', 'operator', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) Version/26.0 Safari/604.1', '198.51.100.7'),
			('desk', 'operator', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', 'curl/8', NULL),
			('others', 'admin', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', 'curl/8', '198.51.100.9')`)
		ended := func(id string) bool {
			return s.Count(`SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL AND id = '`+id+`'`) == 1
		}
		b := s.As(portaltest.Operator)
		page := b.Open("/portal/account").Has("Safari on iOS", "198.51.100.7", "This one").Lacks("198.51.100.9")
		page = page.Press("Sign out of Safari on iOS").At("/portal/account").Has("Safari on iOS is signed out.").Lacks("198.51.100.7")
		if !ended("phone") || ended("desk") || ended("test-operator") {
			s.Error("other sessions than the one were ended")
		}
		b.Post("/portal/account/sessions/others/end", "tenant", "acme").Is(404)
		if ended("others") {
			s.Error("somebody ended the session of another person")
		}
		page.Press("Sign out everywhere else").At("/portal/account").Has("You are signed out everywhere else.").Lacks("Sign out everywhere else")
		if !ended("desk") || ended("test-operator") {
			s.Error("the other sessions go on, or this one ended")
		}
	})

	s.Run("a second factor", func(s *portaltest.Stage) {
		b := s.As(portaltest.Admin)
		page := b.Open("/portal/account").Has("Without it, your password alone lets anybody in.").Follow("Switch it on").At("/portal/account/second-factor")
		key := regexp.MustCompile(`[A-Z2-7]{32}`).FindString(page.HTML)
		if key == "" || !strings.Contains(page.HTML, `aria-label="The key as a picture"`) {
			s.Fatalf("no key and no picture: %s", page.HTML)
		}
		page = page.Press("Switch it on", "code", "000000").Is(400).Has("This code is wrong").Lacks(key)
		page = page.Press("Switch it on", "code", portaltest.Code(key, 0)).Is(200).Has("They do not come again")
		codes := regexp.MustCompile(`\b[A-Z0-9]{5}-[A-Z0-9]{5}\b`).FindAllString(page.Text, -1)
		if len(codes) != 10 {
			s.Fatalf("%d codes: %s", len(codes), page)
		}
		page = page.Follow("Go on").At("/portal/account").Has("10 codes for a lost phone").Lacks(codes[0])

		// New codes, with the password and one of the old ones.
		page = page.Follow("Make new codes").At("/portal/account/second-factor/codes")
		page = page.Press("Make new codes", "password", "wrong", "totpCode", codes[0]).Is(401).Has("The password or the code is wrong.").Lacks(codes[0])
		page = page.Press("Make new codes", "password", portaltest.Password, "totpCode", codes[0]).Is(200).Has("They do not come again").Lacks(codes[0], codes[1])
		fresh := regexp.MustCompile(`\b[A-Z0-9]{5}-[A-Z0-9]{5}\b`).FindString(page.Text)

		// Another phone: the old codes count until the new app has shown one.
		page = b.Open("/portal/account").Follow("Use another app").At("/portal/account/second-factor").Lacks("The key as a picture")
		page = page.Press("Go on", "password", portaltest.Password, "totpCode", fresh).Is(200)
		next := regexp.MustCompile(`[A-Z2-7]{32}`).FindString(page.HTML)
		if next == "" || next == key {
			s.Fatalf("no new key: %s", page)
		}
		page = page.Press("Switch it on", "password", portaltest.Password, "totpCode", portaltest.Code(key, 1), "code", portaltest.Code(next, 0)).Is(200).Has("They do not come again")
		last := regexp.MustCompile(`\b[A-Z0-9]{5}-[A-Z0-9]{5}\b`).FindString(page.Text)

		// And off again, unless it has to be there.
		s.Exec(`UPDATE users SET require_2fa_enrollment = true WHERE id = 'admin'`)
		b.Open("/portal/account").Follow("Switch it off").Press("Switch it off", "password", portaltest.Password, "totpCode", last).Is(409).Has("Your account needs a second factor", "Nothing was changed.")
		s.Exec(`UPDATE users SET require_2fa_enrollment = false WHERE id = 'admin'`)
		b.Open("/portal/account/second-factor/off").Press("Switch it off", "password", portaltest.Password, "totpCode", last).At("/portal/account").Has("The second factor is off.", "Switch it on")
		b.Open("/portal/account/second-factor/off").At("/portal/account")
		b.Open("/portal/account/second-factor/codes").At("/portal/account")
	})

	s.Run("who has it", func(s *portaltest.Stage) {
		for _, who := range []string{portaltest.OneVDC, portaltest.Owner, portaltest.Provider, portaltest.Root} {
			b := s.As(who)
			for _, path := range []string{"", "/name", "/second-factor", "/password"} {
				b.Open("/portal/account" + path).Is(200)
			}
		}
		s.Exec(`UPDATE users SET auth_provider = 'oidc', password = NULL WHERE id = 'neighbor'`)
		b := s.As(portaltest.Neighbor)
		b.Open("/portal/account").Has("The place where you sign in keeps your password.").Lacks("Change your password")
	})
}

// TestChangePassword changes one through the real route. What the page makes of its
// other answers is in TestPasswordAnswers.
func TestChangePassword(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Viewer)
	const next = "another horse battery"
	other := s.Nobody()
	other.Open("/portal/sign-in").Press("Sign in", "email", portaltest.Mail(portaltest.Viewer), "password", portaltest.Password).At("/portal")
	page := b.Open("/portal/account").Follow("Change your password").At("/portal/account/password")
	page = page.Press("Change it", "password", "wrong", "new", next, "repeat", next).Is(403).Has("The password or the code is wrong.").Lacks(next)
	page = page.Press("Change it", "password", portaltest.Password, "new", "short", "repeat", "short").Is(400).Has("at least 8 characters")
	page.Press("Change it", "password", portaltest.Password, "new", next, "repeat", next).At("/portal/account").Has("Your password is changed.", "This one")
	other.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
	s.Nobody().Open("/portal/sign-in").Press("Sign in", "email", portaltest.Mail(portaltest.Viewer), "password", next).At("/portal")
}
