package portal_test

import (
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
)

// mailbox gives the server a mail server, and returns what arrives there. The
// server must have an address with https, or it mails no link.
func mailbox(s *portaltest.Stage, refused ...string) <-chan string {
	s.Helper()
	letters, port := apitest.MailServer(s.T, refused...)
	s.Exec(`DELETE FROM settings WHERE key = 'alert_messages'`, fmt.Sprintf(`INSERT INTO settings (key, tenant_id, value, updated_at)
		VALUES ('alert_messages', 'default', '{"email":{"enabled":false,"host":"127.0.0.1","port":%d,"security":"none","from":"px@example.test","to":[]}}', now())`, port))
	return letters
}

// secure is the address of a server that mails links.
const secure = "https://portal.example.test"

// nextLetter waits for one, and returns to whom it goes and what it says.
func nextLetter(s *portaltest.Stage, letters <-chan string) (to, text string) {
	s.Helper()
	select {
	case raw := <-letters:
		_, body, _ := strings.Cut(raw, "DATA\r\n")
		m, err := mail.ReadMessage(strings.NewReader(body))
		if err != nil {
			s.Fatal(err)
		}
		all, err := io.ReadAll(quotedprintable.NewReader(m.Body))
		if err != nil {
			s.Fatal(err)
		}
		return regexp.MustCompile(`RCPT TO:<(.*)>`).FindStringSubmatch(raw)[1], string(all)
	case <-time.After(10 * time.Second):
		s.Fatal("no letter came")
	}
	return "", ""
}

// linkIn returns the link of a page or a letter, and its secret.
func linkIn(s *portaltest.Stage, text, page string) (link, token string) {
	s.Helper()
	m := regexp.MustCompile(`https?://[^\s"<]+` + page + `#([\w-]{43})\b`).FindStringSubmatch(text)
	if m == nil {
		s.Fatalf("there is no link to %s in %s", page, text)
	}
	return m[0], m[1]
}

// opens asks the route what a link is for.
func opens(s *portaltest.Stage, token string) int {
	s.Helper()
	r, err := http.NewRequestWithContext(s.Context(), "GET", s.URL+"/api/v1/invites/accept", nil)
	if err != nil {
		s.Fatal(err)
	}
	r.Header.Set("X-Invite-Token", token)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		s.Fatal(err)
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func TestInvitationsPage(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	sent := func(s *portaltest.Stage) int { s.Helper(); return s.Count(`SELECT count(*) FROM invites`) }

	s.Run("what the form gets wrong", func(s *portaltest.Stage) {
		page := b.Open(people).Has("Nobody has an open invitation.").Follow("Invite somebody").Is(200).At(people+"/invites/new").Has("Into Acme GmbH", "Tenant Viewer", "Production", "Staging").Lacks("Super Admin", "Secret plans")
		page = page.Press("Invite", "email", "no address").Is(400)
		fieldSays(s, page, "email", "Type an address such as ann@example.com, in plain letters.")
		if got := page.Form("Invite").Get("email"); got != "no address" {
			s.Errorf("the form forgot what was typed: %q", got)
		}
		fieldSays(s, page.Press("Invite", "email", "ann@example.com").Is(400), "role", "Choose a role.")
		for _, days := range []string{"0", "31", "1.5", "soon"} {
			fieldSays(s, page.Press("Invite", "email", "ann@example.com", "role", "role_tenant_viewer", "days", days).Is(400), "days", "Type a whole number between 1 and 30.")
		}
		fieldSays(s, page.Press("Invite", "email", portaltest.Mail(portaltest.Admin), "role", "role_tenant_viewer").Is(400), "email", "This is your own address.")
		fieldSays(s, page.Press("Invite", "email", portaltest.Mail(portaltest.Viewer), "role", "role_tenant_viewer").Is(409), "email", "in your tenant already")
		fieldSays(s, b.Post(people+"/invites/new", "tenant", "acme", "email", "ann@example.com", "role", "role_super_admin").Is(400), "role", "No invitation gives this role.")
		fieldSays(s, b.Post(people+"/invites/new", "tenant", "acme", "email", "ann@example.com", "role", "role_tenant_viewer", "where", portaltest.Beta).Is(400), "where", "This virtual datacenter is not there any more")
		// Nobody learns here who has an account elsewhere.
		if sent(s) != 0 {
			s.Error("somebody was invited all the same")
		}
	})

	s.Run("by hand", func(s *portaltest.Stage) {
		page := b.Open(people+"/invites/new").Press("Invite", "email", "Ann@Example.com", "role", "role_tenant_operator", "where", portaltest.Production, "days", "3").Is(200).
			Has("Pass this link on", "This server sends no letters.", "For ann@example.com", "It does not come again")
		link, first := linkIn(s, page.HTML, "/portal/invite")
		if !strings.HasPrefix(link, s.URL+"/") || !strings.Contains(page.HTML, `data-copy="`+link+`"`) {
			s.Errorf("the link is %s, or nobody can copy it: %s", link, page.HTML)
		}
		if opens(s, first) != 200 {
			s.Error("the link does not work")
		}
		page = page.Follow("Done").At(people).Has("ann@example.com", "Tenant Operator in Production", "Open", "Passed on by hand.", portaltest.Mail(portaltest.Admin)).Lacks(first, "Pass this link on")

		// The same form once more makes no second one, and leads to the way on.
		again := b.Open(people+"/invites/new").Press("Invite", "email", "ann@example.com", "role", "role_tenant_viewer").Is(409).Has("This address has an open invitation already", "Nothing was changed.").Lacks("/portal/invite#")
		question := again.Follow("Send it again").Is(200).Has("Send the invitation of ann@example.com again?", "Tenant Operator in Production", "The link of before stops working.")
		fieldSays(s, question.Press("Send it again", "days", "99").Is(400), "days", "Type a whole number between 1 and 30.")
		_, second := linkIn(s, question.Press("Send it again").Is(200).Has("Pass this link on").HTML, "/portal/invite")
		if first == second || opens(s, first) != 404 || opens(s, second) != 200 {
			s.Error("the old link still works, or the new one does not")
		}

		page = page.Follow("Revoke of ann@example.com").Is(200).Has("Revoke the invitation of ann@example.com?").Press("Revoke").At(people).Has("The invitation of ann@example.com is revoked.", "Nobody has an open invitation.")
		if opens(s, second) != 404 {
			s.Error("a revoked link still works")
		}
		all := page.Follow("All of the last 30 days").At(people+"/invites").Has("ann@example.com", "Revoked").Withholds("Send again of ann@example.com", "Revoke of ann@example.com")
		all.Follow("People").At(people)
		question.Press("Send it again").Is(409).Has("This invitation has ended")
		b.Open(question.Address).Is(409).Follow("Invite somebody").At(people + "/invites/new")
		b.Open(people + "/invites/nothing/again").Is(404).Has("This invitation is not there any more")
		b.Post(people+"/invites/nothing/revoke", "tenant", "acme").Is(404).Has("This invitation is not there any more")
	})

	s.Run("one that does not work any more", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO invites (id, tenant_id, email, role_id, role_name, role_print, scope_type, inviter_id, inviter_email, inviter_tenant, token_hash, created_at, sent_at, expires_at, problem) VALUES
			('broken', 'acme', 'bea@example.com', 'role_tenant_viewer', 'Tenant Viewer', '', 'inherit', 'gone', 'gone@example.test', 'acme', 'a', now(), now(), now() + interval '1 day', 'The inviter has no account in their tenant any more'),
			('late', 'acme', 'cid@example.com', 'role_tenant_viewer', 'Tenant Viewer', '', 'inherit', 'admin', 'admin@example.test', 'acme', 'b', now(), now(), now() - interval '1 day', ''),
			('cut', 'acme', 'dee@example.com', 'role_tenant_viewer', 'Tenant Viewer', '', 'inherit', 'admin', 'admin@example.test', 'acme', 'c', now(), NULL, now() + interval '1 day', ''),
			('hidden', 'beta', 'secret@example.com', 'role_tenant_viewer', 'Tenant Viewer', '', 'inherit', 'neighbor', 'neighbor@example.test', 'beta', 'd', now(), now(), now() + interval '1 day', '')`)
		b.Open(people).Has("Does not work", "The inviter has no account in their tenant any more. Send it again.", "Expired", "No letter went out. Send it again.").Lacks("secret@example.com").
			Offers("Send again of bea@example.com", "Revoke of bea@example.com", "Send again of cid@example.com").Withholds("Revoke of cid@example.com")
		for _, path := range []string{"/again", "/revoke"} {
			b.Open(people + "/invites/hidden" + path).Is(404).Lacks("secret@example.com")
			b.Post(people+"/invites/hidden"+path, "tenant", "acme").Is(404).Lacks("secret@example.com")
		}
		if n := s.Count(`SELECT count(*) FROM invites WHERE id = 'hidden' AND ended_at IS NULL AND token_hash = 'd'`); n != 1 {
			s.Error("somebody changed the invitation of another tenant")
		}
	})

	// A new link mends nothing when the role or its place is gone.
	s.Run("one that cannot be mended", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO rbac_roles (id, name, is_system, tenant_id, created_at, updated_at) VALUES ('short', 'Short', false, 'acme', now(), now())`, `INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('short', 'vm.view')`)
		link, _ := invited(s, "pia@example.com", "short")
		s.Exec(`DELETE FROM rbac_roles WHERE id = 'short'`)
		goesOn(s, s.Nobody(), link).Is(404)
		page := b.Open(people).Has("pia@example.comShort. This role is not there any more, or it is not for your tenant. Revoke the invitation, and invite them anew. Does not work").Lacks("Role not found")
		page = page.Follow("Send again of pia@example.com").Press("Send it again").Is(404).Has("This role is not there any more, or it is not for your tenant", "Revoke the invitation, and invite them anew.", "Nothing was changed.").Lacks("Choose another one", "role:")
		s.Exec(`UPDATE invites SET expires_at = now() - interval '1 minute' WHERE email = 'pia@example.com'`)
		page = b.Open(people).Follow("Send again of pia@example.com").Press("Send it again").Is(404).Has("Invite them anew.").Lacks("Revoke")
		page.Follow("Invite somebody").At(people + "/invites/new")
		s.Exec(`UPDATE invites SET expires_at = now() + interval '1 day' WHERE email = 'pia@example.com'`)
		b.Open(people).Follow("Send again of pia@example.com").Press("Send it again").Follow("Revoke it").Is(200).Has("Revoke the invitation of pia@example.com?").Press("Revoke").Has("is revoked")

		link, _ = invited(s, "quin@example.com", "role_tenant_viewer", "where", portaltest.Staging)
		s.Exec(`UPDATE vdcs SET enabled = false WHERE id = 'staging'`)
		defer s.Exec(`UPDATE vdcs SET enabled = true WHERE id = 'staging'`)
		goesOn(s, s.Nobody(), link).Is(404)
		b.Open(people).Has("quin@example.comTenant Viewer in Staging (switched off). This virtual datacenter is not there any more, or it is switched off. Revoke the invitation").
			Follow("Send again of quin@example.com").Press("Send it again").Is(400).Has("This virtual datacenter is not there any more, or it is switched off").Lacks("Choose another one", "where:")
	})

	s.Run("who may", func(s *portaltest.Stage) {
		// Somebody who sees people, and somebody who also manages them, but not the
		// roles that an invitation gives.
		for _, who := range [][2]string{{"looks", "admin.users.view"}, {"manages", "admin.users"}} { // in this order: the second one revokes it
			id, right := who[0], who[1]
			s.Exec(`INSERT INTO rbac_permissions (id, name, category, description, is_dangerous) VALUES ('`+right+`', '`+right+`', 'admin', '', false) ON CONFLICT DO NOTHING`,
				`INSERT INTO rbac_roles (id, name, is_system, tenant_id, created_at, updated_at) VALUES ('`+id+`', '`+id+`', false, 'acme', now(), now())`,
				`INSERT INTO rbac_role_permissions (role_id, permission_id) VALUES ('`+id+`', '`+right+`')`)
			s.Person(id, "acme", id)
			b := s.As(id)
			page := b.Open(people).Is(200).Has("bea@example.com").Withholds("Invite somebody", "Send again of bea@example.com")
			b.Open(people + "/invites/new").Is(403).Has("Your role does not allow this")
			b.Open(people + "/invites/broken/again").Is(403)
			b.Post(people+"/invites/new", "tenant", "acme", "email", "zoe@example.com", "role", "role_tenant_viewer").Is(403)
			b.Post(people+"/invites/broken/again", "tenant", "acme", "days", "7").Is(403)
			one := b.Open(people+"/members/viewer").Is(200).Withholds("Give a role", "Take away of Tenant Viewer")
			b.Open(people + "/members/viewer/roles/new").Is(403)
			if id == "looks" {
				page.Withholds("Revoke of bea@example.com")
				one.Withholds("Switch it off", "Set a password", "Take out of the tenant")
				b.Open(people + "/invites/broken/revoke").Is(403)
				b.Post(people+"/invites/broken/revoke", "tenant", "acme").Is(403)
				b.Post(people+"/members/viewer/off", "tenant", "acme").Is(403)
				continue
			}
			one.Offers("Switch it off", "Set a password", "Take out of the tenant")
			page.Follow("Revoke of bea@example.com").Press("Revoke").Has("The invitation of bea@example.com is revoked.")
		}
		if n := s.Count(`SELECT count(*) FROM invites WHERE email = 'zoe@example.com'`); n != 0 {
			s.Error("somebody invited who may not")
		}
	})
}

// TestInvitationsByMail has a server that mails links. The page never has one then,
// so that the inviter cannot use it in place of the person.
func TestInvitationsByMail(t *testing.T) {
	s := portaltest.New(t, "NEXTAUTH_URL", secure)
	letters := mailbox(s, "nobody@example.com")
	b := s.As(portaltest.Admin)
	page := b.Open(people+"/invites/new").Press("Invite", "email", "ann@example.com", "role", "role_tenant_viewer").At(people).Has("An invitation is on its way to ann@example.com.", "Its link works once, until").Lacks("/portal/invite#")
	to, text := nextLetter(s, letters)
	_, token := linkIn(s, text, "/portal/invite")
	if to != "ann@example.com" || opens(s, token) != 200 {
		s.Errorf("the letter goes to %s, or its link does not work: %s", to, text)
	}
	page.Lacks(token, "by hand", "No letter")

	// One that the mail server does not take is passed on by hand.
	b.Open(people+"/invites/new").Press("Invite", "email", "nobody@example.com", "role", "role_tenant_viewer").Is(200).Has("The letter to nobody@example.com could not be sent.", "Pass this link on").Lacks("127.0.0.1", "550")

	again := b.Open(people).Follow("Send again of ann@example.com")
	for range 4 {
		again.Press("Send it again").At(people).Has("An invitation is on its way to ann@example.com.")
		_, _ = nextLetter(s, letters)
	}
	again.Press("Send it again").Is(429).Has("Too many letters went out in the last hour", "Wait ")
}
