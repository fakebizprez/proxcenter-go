package portal_test

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

func TestPasswordPage(t *testing.T) {
	s := portaltest.New(t, "NEXTAUTH_URL", secure)
	letters := mailbox(s)
	const own, sent = "a password of my own", "If this address has an account with a password here, a letter is on its way."

	s.Run("the whole way", func(s *portaltest.Stage) {
		b := s.Nobody()
		page := b.Open("/portal/sign-in?to=%2Fportal%2Faccount").Follow("Forgot your password?").Is(200).At(resetPage).Has("Forgot your password?")
		fieldSays(s, page.Press("Send me a link", "email", "nonsense").Is(400), "email", "Type an address such as ann@example.com, in plain letters.")
		page.Press("Send me a link", "email", portaltest.Mail(portaltest.Viewer)).Is(200).Has(sent)
		to, text := nextLetter(s, letters)
		link, token := linkIn(s, text, resetPage)
		if to != portaltest.Mail(portaltest.Viewer) {
			s.Errorf("the letter goes to %s", to)
		}

		elsewhere := s.As(portaltest.Viewer)
		page = goesOn(s, b, link).Is(200).At(resetPage).Has("Set a new password", "For "+portaltest.Mail(portaltest.Viewer), "signed out everywhere")
		page = page.Press("Set it", "password", own, "repeat", "another one").Is(422).Lacks(own, token)
		fieldSays(s, page, "repeat", "These two are not the same.")
		fieldSays(s, page.Press("Set it", "password", "short", "repeat", "short").Is(400), "password", "at least 8 characters")
		fieldSays(s, page.Press("Set it", "password", portaltest.Password, "repeat", portaltest.Password).Is(400), "password", "another password than the one you have")
		page = hides(s, page.Press("Set it", "password", own, "repeat", own), token).Is(200).At("/portal/sign-in").Has("Your password is changed.", "Sign in as "+portaltest.Mail(portaltest.Viewer)+" with the password you just set.")
		if b.Cookie("pc_portal_password") != "" {
			s.Error("the link is kept although it was used")
		}
		elsewhere.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
		signsIn(page, portaltest.Mail(portaltest.Viewer), own).At("/portal").Has("Acme GmbH")
		if to, _ := nextLetter(s, letters); to != portaltest.Mail(portaltest.Viewer) {
			s.Errorf("the second letter goes to %s", to)
		}

		// It works once, and nobody types a password for a link that does not work.
		b = s.Nobody()
		page = goesOn(s, b, link).Is(404).Has("This link cannot be used").Lacks(token).Withholds("Set it")
		page.Follow("Ask for a new link").Is(200).Has("Forgot your password?").Offers("Send me a link")
		b.Open(resetPage).Is(200).Offers("Send me a link").Withholds("Set it")
	})

	s.Run("nothing tells who has an account", func(s *portaltest.Stage) {
		b := s.Nobody()
		one := b.Open(resetPage).Press("Send me a link", "email", "nobody@example.com").Is(200).Has(sent)
		two := b.Open(resetPage).Press("Send me a link", "email", portaltest.Mail(portaltest.Neighbor)).Is(200).Has(sent)
		if one.Text != two.Text {
			s.Errorf("%s\n%s", one, two)
		}
		_, _ = nextLetter(s, letters)
	})

	// The route counts by the address of the visitor, and not by that of the portal.
	s.Run("who asks too often", func(s *portaltest.Stage) {
		b := s.Nobody()
		b.From = "198.51.100.30"
		for range 12 {
			b.Open(resetPage).Press("Send me a link", "email", "nobody@example.com").Is(200).Has(sent)
		}
		b.Open(resetPage).Press("Send me a link", "email", portaltest.Mail(portaltest.Owner)).Is(200).Has(sent)
		s.Nobody().Open(resetPage).Press("Send me a link", "email", portaltest.Mail(portaltest.OneVDC)).Has(sent)
		if to, _ := nextLetter(s, letters); to != portaltest.Mail(portaltest.OneVDC) {
			s.Errorf("the letter goes to %s", to)
		}
	})

	// The cookie has the link that was opened last. A form must not change the password
	// of anybody but the one whose link its page was for.
	s.Run("two links in one browser", func(s *portaltest.Stage) {
		s.Person("una", "acme", "role_tenant_viewer")
		s.Person("vic", "acme", "role_tenant_viewer")
		linkOf := func(who string) string {
			s.Helper()
			s.Nobody().Open(resetPage).Press("Send me a link", "email", portaltest.Mail(who)).Has(sent)
			_, text := nextLetter(s, letters)
			link, _ := linkIn(s, text, resetPage)
			return link
		}
		una, vic := linkOf("una"), linkOf("vic")
		b := s.Nobody()
		first := goesOn(s, b, una).Has("For " + portaltest.Mail("una"))
		goesOn(s, b, vic).Has("For " + portaltest.Mail("vic")).Lacks(portaltest.Mail("una"))
		page := first.Press("Set it", "password", own, "repeat", own).Is(200).At(resetPage).Lacks(own).
			Has("You have opened another link meanwhile. No password was changed this time.", "For "+portaltest.Mail("vic"))
		for _, who := range []string{"una", "vic"} {
			signsIn(s.Nobody().Open("/portal/sign-in"), portaltest.Mail(who), own).Is(401)
			signsIn(s.Nobody().Open("/portal/sign-in"), portaltest.Mail(who), portaltest.Password).At("/portal")
		}
		b.Post(resetPage+"/new", "password", own, "repeat", own).At(resetPage).Has("You have opened another link meanwhile.") // a form that says nothing

		page.Press("Set it", "password", own, "repeat", own).At("/portal/sign-in").Has("Sign in as " + portaltest.Mail("vic"))
		_, _ = nextLetter(s, letters)
		signsIn(s.Nobody().Open("/portal/sign-in"), portaltest.Mail("vic"), own).At("/portal")
		signsIn(s.Nobody().Open("/portal/sign-in"), portaltest.Mail("una"), own).Is(401)

		// Somebody else can be signed in there.
		b = s.As(portaltest.Operator)
		goesOn(s, b, una).Press("Set it", "password", own, "repeat", own).At("/portal/account").
			Has("Your password is changed.", "You are still signed in as "+portaltest.Mail(portaltest.Operator)+". Sign out first. Then sign in as "+portaltest.Mail("una")+" with the password you just set.")
		_, _ = nextLetter(s, letters)

		link := linkOf("una")
		b = s.Nobody()
		page = goesOn(s, b, link)
		runsOut(b, "pc_portal_password")
		page.Press("Set it", "password", own+"!", "repeat", own+"!").Is(200).At(resetPage).Lacks(own+"!", "For ").
			Has("No password was changed this time.", "This page was open for too long", "Open the link once more, or ask for a new one.").Offers("Send me a link")
		goesOn(s, b, link).Is(200).Offers("Set it")
	})

	s.Run("without a link", func(s *portaltest.Stage) {
		b := s.Nobody()
		fieldSays(s, b.Open(resetPage).Press("Go on", "link", "https://px.example/portal/password").Is(422), "link", "This is not the whole link.")
		b.Open(resetPage + "/new").At(resetPage)
		b.Post(resetPage+"/new", "password", own, "repeat", own).At(resetPage).Lacks(own)
	})

	s.Run("without a mail server", func(s *portaltest.Stage) {
		s.Exec(`DELETE FROM settings WHERE key = 'alert_messages'`)
		s.Nobody().Open(resetPage).Press("Send me a link", "email", portaltest.Mail(portaltest.Viewer)).Is(409).Has("This server sends no letters", "Ask an administrator")
	})
}
