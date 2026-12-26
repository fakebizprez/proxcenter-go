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
		page = goesOn(s, b, link).Is(200).At(resetPage).Has("Set a new password", "signed out everywhere")
		page = page.Press("Set it", "password", own, "repeat", "another one").Is(422).Lacks(own, token)
		fieldSays(s, page, "repeat", "These two are not the same.")
		fieldSays(s, page.Press("Set it", "password", "short", "repeat", "short").Is(400), "password", "at least 8 characters")
		fieldSays(s, page.Press("Set it", "password", portaltest.Password, "repeat", portaltest.Password).Is(400), "password", "another password than the one you have")
		page = hides(s, page.Press("Set it", "password", own, "repeat", own), token).Is(200).At("/portal/sign-in").Has("Your password is changed.")
		if b.Cookie("pc_portal_password") != "" {
			s.Error("the link is kept although it was used")
		}
		elsewhere.Open("/portal/account").At("/portal/sign-in?to=%2Fportal%2Faccount")
		signsIn(page, portaltest.Mail(portaltest.Viewer), own).At("/portal").Has("Acme GmbH")
		if to, _ := nextLetter(s, letters); to != portaltest.Mail(portaltest.Viewer) {
			s.Errorf("the second letter goes to %s", to)
		}

		// It works once.
		b = s.Nobody()
		page = goesOn(s, b, link).Press("Set it", "password", own+"!", "repeat", own+"!").Is(404).Has("This link cannot be used").Lacks(own, token)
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
