package portal_test

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/portal"
	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
)

// menu checks what the menu has of the areas of this test, see areas_test.go.
func menu(s *portaltest.Stage, p *portaltest.Page, want ...string) {
	s.Helper()
	got := slices.DeleteFunc(p.Menu(), func(entry string) bool {
		return !slices.Contains([]string{"Overview", "Stars", "Wide", "Staff", "Keys"}, entry)
	})
	if !slices.Equal(got, want) {
		s.Errorf("the menu has %q, want %q", got, want)
	}
}

func TestVisitor(t *testing.T) {
	s := portaltest.New(t)

	s.Run("a tenant with virtual datacenters", func(s *portaltest.Stage) {
		admin := s.As(portaltest.Admin)
		portal.BreakAPart = true
		admin.Open("/portal").Is(200).Has("The part about stars in Production.", "This could not be shown. It belongs to “Wide”.")
		portal.BreakAPart = false
		page := admin.Open("/portal").Is(200).Has("Acme GmbH", "Production", "The part about stars in Production.").Lacks("could not be shown", "Beta", "Secret plans", "guest in")
		menu(s, page, "Overview", "Stars", "Wide", "Staff")
		menu(s, s.As(portaltest.Operator).Open("/portal"), "Overview", "Stars", "Wide")
		menu(s, s.As(portaltest.Viewer).Open("/portal"), "Overview", "Stars", "Wide")
		s.Exec(`UPDATE tenants SET api_self_service = true WHERE id = 'acme'`)
		page = admin.Open("/portal/test-stars").Has("Stars in Production")
		menu(s, page, "Overview", "Stars", "Wide", "Staff", "Keys")
		if !strings.Contains(page.HTML, `<a href="/portal/test-stars" aria-current="page">Stars</a>`) {
			s.Errorf("the menu does not say where this is: %s", page.HTML)
		}
		// An area below another one belongs to its entry, and leads there.
		if below := admin.Open("/portal/test-stars/new").Has("New star in Production"); !strings.Contains(below.HTML, `<a href="/portal/test-stars" aria-current="page">Stars</a>`) {
			s.Errorf("the menu does not say where this belongs: %s", below.HTML)
		}
		admin.Post("/portal/test-stars/new", "tenant", "acme").Is(409).Follow("Look under “Stars”").At("/portal/test-stars")

		// The other virtual datacenter stays open, on every page and for the routes.
		page = page.Press("Go", "vdc", portaltest.Staging).Is(200).At("/portal/test-stars").Has("Stars in Staging")
		admin.Open("/portal").Has("The part about stars in Staging.")
		if got := admin.Cookie("pc_vdc_context"); got != portaltest.Staging {
			s.Errorf("the routes hear of %q", got)
		}
		// The address of a page can name one, and then that one is open.
		admin.Open("/portal/test-stars/production/one").Is(200).Has("Stars in Production")
		admin.Open("/portal").Has("The part about stars in Production.")
		for _, other := range []string{portaltest.Beta, "nothing"} {
			admin.Open("/portal/test-stars/" + other + "/one").Is(404).Has("This is gone, or it is not yours")
			page.Is(200)
		}
		if admin.Post("/portal/vdc", "tenant", "acme", "vdc", portaltest.Beta).Is(200); admin.Cookie("pc_vdc_context") != portaltest.Production {
			s.Error("somebody chose a virtual datacenter of others")
		}
		admin.Open("/portal/test-machine").Has("Stars of web-01.", "Only who may see people sees this.")
		s.As(portaltest.Viewer).Open("/portal/test-machine").Has("Stars of web-01.").Lacks("Only who may see people sees this.")
	})

	s.Run("a role for one virtual datacenter", func(s *portaltest.Stage) {
		one := s.As(portaltest.OneVDC)
		page := one.Open("/portal").Is(200).Has("Production", "The part about stars in Production.").Lacks("Staging", "could not be shown")
		menu(s, page, "Overview", "Stars") // no networks, whose routes ask for the connection, and no people
		if page.Form("Go") != nil {
			s.Error("there is nothing to choose")
		}
		one.Open("/portal/test-stars/staging/one").Is(404)
	})

	s.Run("a tenant with a cluster of its own", func(s *portaltest.Stage) {
		owner := s.As(portaltest.Owner)
		page := owner.Open("/portal").Is(200).Has("Racks Ltd", "ProxCenter app", s.URL).Lacks("Stars", "Acme")
		menu(s, page, "Overview", "Staff")
		owner.Open("/portal/test-stars").At("/portal")
		owner.Open("/portal/test-people").Is(200).At("/portal/test-people")
	})

	s.Run("nothing to work with", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('empty', 'empty', 'Empty', 'iaas', now(), now())`)
		s.Person("early", "empty", "role_tenant_admin")
		page := s.As("early").Open("/portal").Is(200).Has("There is no virtual datacenter for you yet").Lacks("The part about stars")
		menu(s, page, "Overview", "Staff")
		s.Person("norole", "acme", "")
		menu(s, s.As("norole").Open("/portal").Is(200).Has("There is no virtual datacenter for you yet"), "Overview")
		s.Person("stray", "acme", "")
		s.Exec(`DELETE FROM user_tenants WHERE user_id = 'stray'`)
		s.As("stray").Open("/portal/test-stars").Is(403).Has("Your account belongs to no tenant").Press("Sign out").At("/portal/sign-in")
	})

	s.Run("the provider", func(s *portaltest.Stage) {
		page := s.As(portaltest.Provider).Open("/portal").Is(200).Has("ProxCenter app", s.URL).Lacks("Stars", "Acme", "Enter")
		menu(s, page, "Overview")
	})

	s.Run("a super admin in a tenant", func(s *portaltest.Stage) {
		root := s.As(portaltest.Root)
		page := root.Open("/portal").Is(200).Has("Acme GmbH", "Beta AG", "Racks Ltd", "everywhere you are signed in, also in the app").Lacks("guest in")
		page = page.Press("Enter of Acme GmbH").Is(200).At("/portal").Has("You are a guest in Acme GmbH", "You work in Acme GmbH now.", "The part about stars in Production.")
		root.Open("/portal/test-stars").Has("You are a guest in Acme GmbH")
		page = root.Open("/portal/account").Has("You are a guest in Acme GmbH").Follow("Leave it").At("/portal/tenants")
		if s.Count(`SELECT count(*) FROM audit_logs WHERE action = 'tenant.switch' AND tenant_id = 'acme' AND user_id = 'root'`) != 1 {
			s.Error("the way in is not in the audit log")
		}
		page.Press("Enter of Default").At("/portal").Lacks("guest in").Has("ProxCenter app")
	})

	s.Run("two tenants", func(s *portaltest.Stage) {
		s.Person("both", "acme", "role_tenant_viewer")
		s.Join("both", "beta")
		s.Give("both", "beta", "role_tenant_admin", "global", "")
		both := s.As("both")
		page := both.Open("/portal/account").Has("Acme GmbH").Follow("Work in another tenant").At("/portal/tenants").Has("Beta AG").Lacks("Racks Ltd")
		page = page.Press("Enter of Beta AG").At("/portal").Has("Beta AG", "Secret plans").Lacks("guest in")
		menu(s, page, "Overview", "Stars", "Wide", "Staff")
		// Nobody gets into a tenant that is not theirs.
		both.Post("/portal/tenants", "tenant", "beta", "enter", "racks").Is(403).Has("You may not do this")
		both.Open("/portal").Has("Beta AG")
	})

	s.Run("a second factor that is due", func(s *portaltest.Stage) {
		s.Person("fresh", "acme", "role_tenant_viewer")
		s.Exec(`UPDATE users SET require_2fa_enrollment = true WHERE id = 'fresh'`)
		b := s.Nobody()
		page := b.Open("/portal/test-stars").Press("Sign in", "email", portaltest.Mail("fresh"), "password", portaltest.Password).
			Is(200).At("/portal/second-factor?to=%2Fportal%2Ftest-stars").Has("Set up a second factor")
		key := regexp.MustCompile(`[A-Z2-7]{32}`).FindString(page.HTML)
		if key == "" || !regexp.MustCompile(`role="img" aria-label="The key as a picture" shape-rendering="crispEdges"><rect width="\d\d" height="\d\d" fill="#fff"></rect> <path d="M4 4h7v1h-7z[^"]{1000}`).MatchString(page.HTML) {
			s.Fatalf("no key and no picture: %s", page.HTML)
		}
		page = page.Press("Switch it on", "code", "000000").Is(400).Has("This code is wrong").Lacks(key, "The key as a picture")
		page = page.Press("Switch it on", "code", portaltest.Code(key, 0)).Is(200).Has("They do not come again")
		codes := regexp.MustCompile(`\b[A-Z0-9]{5}-[A-Z0-9]{5}\b`).FindAllString(page.Text, -1)
		if len(codes) != 10 {
			s.Errorf("%d recovery codes: %s", len(codes), page)
		}
		page.Follow("Go on").Is(200).At("/portal/test-stars").Lacks(codes[0])
		b.Open("/portal/second-factor").At("/portal/account")
		s.Nobody().Open("/portal/second-factor").At("/portal/sign-in?to=%2Fportal%2Fsecond-factor")
	})

	s.Run("how the provider presents it", func(s *portaltest.Stage) {
		s.Exec(`INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ('branding', 'default', '{"enabled":true,"appName":"Nordlicht","primaryColor":"#ffcc00","logoUrl":"/api/v1/settings/branding/uploads/logo.png","faviconUrl":"/api/v1/settings/branding/uploads/icon.png","loginTagline":"Servers from the north.","docsUrl":"https://docs.example.test","supportUrl":"javascript:alert(1)"}', now())`,
			`INSERT INTO broadcast_messages (id, message, bg_color, fg_color, dismissible, enabled, target_kind, target_ids, created_at, updated_at) VALUES ('b', 'Work on <Sunday>', '#000000', '#ffffff', true, true, 'all', '[]', now(), now())`)
		page := s.As(portaltest.Viewer).Open("/portal/account").Has("Work on <Sunday>").Lacks("javascript:")
		for _, text := range []string{"<title>Account · Nordlicht</title>", static.ColorAddress("#ffcc00"), `alt="Nordlicht"`, `<link rel="icon"`, `href="https://docs.example.test"`} {
			if !strings.Contains(page.HTML, text) {
				s.Errorf("%q is missing in %s", text, page.HTML)
			}
		}
		s.Nobody().Open("/portal/sign-in").Has("Servers from the north.").Lacks("Sunday")
		s.Exec(`DELETE FROM settings WHERE key = 'branding'`, `DELETE FROM broadcast_messages`)
	})

	s.Run("light or dark", func(s *portaltest.Stage) {
		b := s.As(portaltest.Viewer)
		page := b.Open("/portal/account")
		if strings.Contains(page.HTML, "data-look") {
			s.Errorf("without a choice the system decides: %s", page.HTML)
		}
		if page = page.Press("Use it", "look", "dark").At("/portal/account"); !strings.Contains(page.HTML, `data-look="dark"`) || page.Form("Use it").Get("look") != "dark" {
			s.Errorf("the choice is gone: %s", page.HTML)
		}
		if page = page.Press("Use it", "look", ""); strings.Contains(page.HTML, "data-look") {
			s.Errorf("the choice stays: %s", page.HTML)
		}
	})

	s.Run("without the stored secrets", func(s *portaltest.Stage) {
		viewer := s.As(portaltest.Viewer)
		s.Exec(`INSERT INTO encryption_keys (kid, purpose, wrapped, kek_ref, state, activated_at) VALUES ('0a1b2c3d', 'dek', 'nonsense', 'app-secret', 'active', now())`)
		if s.Kit.Keys.Refresh(s.Context()) == nil {
			s.Fatal("the keys could be read")
		}
		viewer.Open("/portal").Is(503).Has("The server cannot read its stored secrets.")
		s.Nobody().Open("/portal/sign-in").Is(200).Press("Sign in", "email", portaltest.Mail(portaltest.Viewer), "password", portaltest.Password).Is(503)
	})
}

// TestFormOfAnotherTenant has two tabs of one browser, where the second one enters
// another tenant while the first one shows a form.
func TestFormOfAnotherTenant(t *testing.T) {
	s := portaltest.New(t)
	s.Person("both", "acme", "role_tenant_admin")
	s.Join("both", "beta")
	s.Give("both", "beta", "role_tenant_admin", "global", "")
	b := s.As("both")
	form := b.Open("/portal/test-stars/production/one")
	b.Open("/portal/tenants").Press("Enter of Beta AG").Has("Beta AG")

	stars := func(want int) {
		t.Helper()
		if n := s.Count(`SELECT count(*) FROM favorites`); n != want {
			t.Errorf("%d stars, want %d", n, want)
		}
	}
	page := form.Press("Give it a star", "number", "100").Is(409).Has("This form was made for Acme GmbH.", "You work in Beta AG now", "Nothing was sent.").Lacks("Production")
	stars(0)
	// Also when the page has the other tenant's thing in its address, or says
	// nothing about a tenant.
	b.Post("/portal/test-stars", "number", "100").Is(409).Has("Nothing was sent.")
	b.Post("/portal/test-stars", "number", "100", "tenant", "racks").Is(409).Lacks("Racks")
	stars(0)
	page.Press("Go back to Acme GmbH").Is(200).At("/portal/test-stars/production/one").Has("Acme GmbH", "Stars in Production").Press("Give it a star", "number", "100").Has("It has a star.")
	stars(1)
	b.Open("/portal/tenants").Press("Enter of Beta AG")
	b.Post("/portal/test-stars", "number", "101", "tenant", "beta").Has("It has a star.")
	stars(2)
}

// TestFormOfAnotherPerson has two people at one computer. What the first one left open
// does nothing for the second one.
func TestFormOfAnotherPerson(t *testing.T) {
	s := portaltest.New(t)
	b, second := s.As(portaltest.Operator), s.As(portaltest.Admin)
	name, star := b.Open("/portal/account/name"), b.Open("/portal/test-stars/production/one")
	b.SetCookie(&http.Cookie{Name: s.Kit.Sessions.CookieName(), Value: second.Cookie(s.Kit.Sessions.CookieName()), Path: "/"})
	name.Press("Change it", "name", "typed by the operator").Is(409).Has("This form belongs to somebody else", "You are signed in as admin@example.test now", "Nothing was sent.").Lacks("operator@example.test")
	star.Press("Give it a star", "number", "100").Is(409).Has("Nothing was sent.")
	if n := s.Count(`SELECT (SELECT count(*) FROM users WHERE name LIKE 'typed%') + (SELECT count(*) FROM favorites)`); n != 0 {
		t.Errorf("%d things were done", n)
	}
	b.Open("/portal/account/name").Press("Change it", "name", "Ada").Is(200).Has("Your name is “Ada” now.")
}

// TestTwoTabs has tabs of one browser with different virtual datacenters. The browser
// remembers one for all of them, but each page stays with the one it was made for.
func TestTwoTabs(t *testing.T) {
	s := portaltest.New(t)
	b := s.As(portaltest.Admin)
	remembers := func(want string) {
		t.Helper()
		if got := b.Cookie("pc_vdc_context"); got != want {
			t.Errorf("the browser remembers %q, want %q", got, want)
		}
	}
	first, machine, list, form := b.Open("/portal").Has("Production", "3 machines"), b.Open(web), b.Open("/portal/machines").Has("3 in Production"), b.Open("/portal/test-stars").Has("Stars in Production")
	other := b.Open("/portal").Press("Go", "vdc", portaltest.Staging).Has("1 machine")
	remembers(portaltest.Staging)

	// What the script reads again is what the page is about, and opens nothing for
	// the others. The routes of that page hear of it all the same.
	machine.Refresh().Is(200).Has("web-01", "scsi0")
	list.Refresh().Is(200).Has("3 in Production", "web-01").Lacks("test-01")
	first.Refresh().Is(200).Has("3 machines")
	other.Refresh().Is(200).Has("1 machine")
	remembers(portaltest.Staging)
	b.Open("/portal/machines").Has("1 in Staging", "test-01").Lacks("web-01")

	// A form acts where it was made, also when its address names no place.
	form.Press("Give it a star", "number", "100").Has("It has a star.", "Stars in Production")
	if n := s.Count(`SELECT count(*) FROM favorites WHERE connection_id = 'lab'`); n != 1 {
		t.Errorf("%d stars in Production", n)
	}
	remembers(portaltest.Production)

	// What it was made for is not there any more, so nothing takes its place.
	b.Open("/portal").Press("Go", "vdc", portaltest.Staging)
	s.Exec(`UPDATE vdcs SET enabled = false WHERE id = 'production'`)
	form.Press("Give it a star", "number", "101").Is(404).Has("This is gone, or it is not yours")
	list.Refresh().Is(404)
	first.Refresh().Is(404)
	b.Post("/portal/test-stars", "tenant", "acme", "in", portaltest.Beta, "number", "101").Is(404)
	if n := s.Count(`SELECT count(*) FROM favorites`); n != 1 {
		t.Errorf("%d stars", n)
	}
	remembers(portaltest.Staging)
	// A form that is about no virtual datacenter does not need it.
	b.Post("/portal/account/look", "tenant", "acme", "in", portaltest.Production, "look", "dark").Is(200)
}
