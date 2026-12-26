package portal

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

type linkAnswer struct {
	page          string // where the form is that was sent
	status        int
	code, message string
	more          string // in the answer
	after         string // Retry-After
	has           []string
	hasNot        []string
}

// linkAnswers has every answer of the routes for a link, as docs/invites.md describes
// them, and what a person reads then: what stands in the way, and what to do.
var linkAnswers = []linkAnswer{
	{page: "/portal/invite/new", status: 404, code: "LINK_UNUSABLE", message: "This link cannot be used.", has: []string{"<h1>This link cannot be used</h1>", "sign in, and then open the link once more", "ask whoever invited you for a new one", `href="/portal/sign-in?to=%2Fportal%2Finvite"`}},
	{page: "/portal/invite/new", status: 429, code: "TOO_OFTEN", message: "Too many links that do not work. Try again later.", after: "500", has: []string{"Too many links that do not work", "Wait 9 minutes"}},
	{page: "/portal/invite/new", status: 400, code: "NAME", message: "Enter a name of up to 200 characters.", more: `"details":{"formErrors":[],"fieldErrors":{"name":["Enter a name of up to 200 characters."]}}`, has: []string{`id="name-e">Enter a name of up to 200 characters.`}},
	{page: "/portal/invite/new", status: 400, code: "PASSWORD_RULE", message: "x", more: `"details":{"formErrors":[],"fieldErrors":{"password":["The password needs at least 12 characters and a number."]}}`, has: []string{`id="password-e">The password needs at least 12 characters and a number.`, `name="name" value="Ann"`}},
	{page: "/portal/invite/new", status: 409, code: "SIGN_IN_THERE", message: "x", has: []string{"only through its identity provider", "sign in there", `href="/portal/invite"`}},
	{page: "/portal/invite/new", status: 400, message: "The request body is not what this route takes", has: []string{"What you typed is too long."}},
	{page: "/portal/invite/new", status: 500, message: "Server error", has: []string{"Nobody knows whether this was done", "Sign in. If you are a member then, it was done."}, hasNot: []string{"tasks", "Nothing was changed"}},

	{page: "/portal/invite/join", status: 403, code: "OTHER_ACCOUNT", message: "x", has: []string{"for another address than yours", "Sign out", `href="/portal/invite"`}},
	{page: "/portal/invite/join", status: 409, code: "OWN_INVITE", message: "x", has: []string{"You sent this invitation yourself", "Another administrator"}},
	{page: "/portal/invite/join", status: 409, code: "OTHER_PROVIDER", message: "x", has: []string{"the identity provider of another tenant", "The provider of this platform can add you"}},
	{page: "/portal/invite/join", status: 409, code: "SERVICE_DESK_ACCOUNT", message: "x", has: []string{"an account of the service desk", "The provider does that"}},
	{page: "/portal/invite/join", status: 409, code: "PROTECTED_ACCOUNT", message: "x", has: []string{"no link adds you to a tenant", "Another administrator of the provider can add you"}},
	{page: "/portal/invite/join", status: 409, code: "PASSWORD_NOT_OWN", message: "x", more: `"way":"letter"`, has: []string{"Somebody else set the password of your account", `href="/portal/password">Send me the link`}},
	{page: "/portal/invite/join", status: 409, code: "PASSWORD_NOT_OWN", message: "x", more: `"way":"account"`, has: []string{"with the old one", `href="/portal/account/password"`}},
	{page: "/portal/invite/join", status: 409, code: "PASSWORD_NOT_OWN", message: "x", more: `"way":"provider"`, has: []string{"The provider can add you instead"}},
	{page: "/portal/invite/join", status: 404, code: "LINK_UNUSABLE", message: "x", has: []string{"This link cannot be used"}},

	{page: "/portal/password/letter", status: 409, code: "NO_MAIL", message: "x", has: []string{"This server sends no letters", "Ask an administrator to set a new password for you"}},
	{page: "/portal/password/letter", status: 400, message: "email: an address such as ann@example.com, in plain letters", has: []string{`id="email-e">Type an address such as ann@example.com, in plain letters.`}},
	{page: "/portal/password/new", status: 404, code: "LINK_UNUSABLE", message: "x", has: []string{"This link cannot be used", "Ask for a new one", `href="/portal/password/letter"`}},
	{page: "/portal/password/new", status: 400, code: "PASSWORD_RULE", message: "x", more: `"details":{"formErrors":[],"fieldErrors":{"password":["The password needs a capital letter."]}}`, has: []string{`id="password-e">The password needs a capital letter.`}},
	{page: "/portal/password/new", status: 400, code: "SAME_PASSWORD", message: "x", more: `"details":{"formErrors":[],"fieldErrors":{"password":["Choose another password than the one you have."]}}`, has: []string{`id="password-e">Choose another password than the one you have.`}},
	{page: "/portal/password/new", status: 429, code: "TOO_OFTEN", message: "Too many tries. Try again later.", after: "300", has: []string{"Too many passwords were tried with this link.", "Wait 5 minutes", `name="repeat"`}},
	{page: "/portal/password/new", status: 429, code: "TOO_OFTEN", message: "Too many links that do not work. Try again later.", after: "300", has: []string{"Too many links that do not work", "Wait 5 minutes"}, hasNot: []string{`name="repeat"`}},
	{page: "/portal/password/new", status: 500, message: "Server error", has: []string{"Nobody knows whether this was done", "Try to sign in with the new password first."}},
}

func TestLinkAnswers(t *testing.T) {
	const token, own = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "typed-secret"
	s := newStage(t, real()...)
	s.says("GET", "/api/auth/session", 200, `{"user":{"id":"bob","email":"bob@example.com"}}`)
	look := func(c *api.Call) error {
		if c.R.Header.Get("X-Invite-Token") != token || c.R.URL.RawQuery != "" {
			t.Errorf("the token came as %v, %s", c.R.Header, c.R.URL)
		}
		return c.JSON(200, json.RawMessage(`{"data":{"tenant":"Acme","role":"Viewer","inviter":"","email":"ann@example.com","expires":"2027-01-01T00:00:00Z","password":true,"provider":null}}`))
	}
	at := 0
	answer := func(c *api.Call) error {
		tt := linkAnswers[at]
		if tt.after != "" {
			c.W.Header().Set("Retry-After", tt.after)
		}
		body := `{"error":"` + tt.message + `"`
		if tt.code != "" {
			body += `,"code":"` + tt.code + `"`
		}
		if tt.more != "" {
			body += "," + tt.more
		}
		c.W.WriteHeader(tt.status)
		_, _ = io.WriteString(c.W, body+"}")
		return nil
	}
	s.Path("/api/v1/invites/accept", map[string]api.Route{"GET": {Public: "a test", Do: look}, "POST": {Public: "a test", NoAudit: "a test", Do: answer}})
	s.route("POST", "/api/v1/auth/password/forgot", answer)
	whose := func(c *api.Call) error {
		if c.R.Header.Get("X-Reset-Token") != token || c.R.URL.RawQuery != "" {
			t.Errorf("the token came as %v, %s", c.R.Header, c.R.URL)
		}
		return c.JSON(200, json.RawMessage(`{"data":{"email":"ann@example.com"}}`))
	}
	s.Path("/api/v1/auth/password/reset", map[string]api.Route{"GET": {Public: "a test", Do: whose}, "POST": {Public: "a test", NoAudit: "a test", Do: answer}})
	kept := func(r *http.Request) {
		for _, name := range []string{inviteCookie, resetCookie} {
			sealed, err := s.Sessions.Seal(name, map[string]any{"token": token}, linkLife)
			if err != nil {
				t.Fatal(err)
			}
			r.AddCookie(&http.Cookie{Name: name, Value: sealed})
		}
	}
	for i, tt := range linkAnswers {
		at = i
		w := s.visits(tt.page, url.Values{"name": {"Ann"}, "email": {"ann@example.com"}, "password": {own}, "repeat": {own}, "was": {markOf(token)}}, kept)
		page := w.Body.String()
		if w.Code != tt.status {
			t.Errorf("%s %s: the page has the status %d", tt.page, tt.code, w.Code)
		}
		for _, text := range tt.has {
			if !strings.Contains(page, text) {
				t.Errorf("%s %s: %q is missing in %s", tt.page, tt.code, text, page)
			}
		}
		for _, text := range append(tt.hasNot, token, own, "&#34;error&#34;") {
			if strings.Contains(page, text) {
				t.Errorf("%s %s: %q is in %s", tt.page, tt.code, text, page)
			}
		}
	}

	// A cookie of the one is of no use for the other, and neither is one that somebody
	// made up.
	for _, change := range []func(*http.Request){
		func(r *http.Request) {
			sealed, _ := s.Sessions.Seal(resetCookie, map[string]any{"token": token}, linkLife)
			r.AddCookie(&http.Cookie{Name: inviteCookie, Value: sealed})
		},
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: inviteCookie, Value: token}) },
	} {
		if page := s.visits("/portal/invite", nil, change).Body.String(); !strings.Contains(page, `name="link"`) {
			t.Errorf("the page took another cookie: %s", page)
		}
	}
}

// TestLinkIsKept has a route that fails for a moment, which says nothing about the
// link, and one that turns the link down. It also says for how long a link is kept.
func TestLinkIsKept(t *testing.T) {
	token := strings.Repeat("A", 43)
	for _, tt := range []struct{ page, cookie, route, answer, shows string }{
		{"/portal/invite", inviteCookie, "/api/v1/invites/accept", `{"data":{"tenant":"Acme","role":"Viewer","email":"ann@example.com","expires":"2027-01-01T00:00:00Z","password":true}}`, "Join Acme"},
		{"/portal/password", resetCookie, "/api/v1/auth/password/reset", `{"data":{"email":"ann@example.com"}}`, "Set it"},
	} {
		s := newStage(t, real()...)
		s.says("GET", "/api/auth/session", 200, `{}`)
		status := 200
		s.route("GET", tt.route, func(c *api.Call) error { return c.JSON(status, json.RawMessage(tt.answer)) })
		cookie := func(w *httptest.ResponseRecorder) *http.Cookie {
			for _, c := range w.Result().Cookies() {
				if c.Name == tt.cookie {
					return c
				}
			}
			return nil
		}

		kept := cookie(s.visits(tt.page, url.Values{"link": {"https://px.example" + tt.page + "#" + token}}))
		if kept == nil || kept.MaxAge != 30*60 || !kept.HttpOnly || kept.Path != "/portal" || kept.SameSite != http.SameSiteLaxMode {
			t.Fatalf("%s: the cookie is %v", tt.page, kept)
		}
		claims, err := s.Sessions.Unseal(tt.cookie, kept.Value)
		if err != nil {
			t.Fatal(err)
		}
		end, err := claims["exp"].(json.Number).Int64()
		if left := time.Until(time.Unix(end, 0)); err != nil || left < 29*time.Minute || left > 30*time.Minute {
			t.Errorf("%s: what is in the cookie counts for %s, %v", tt.page, left, err)
		}

		with := func(r *http.Request) { r.AddCookie(kept) }
		for _, now := range []struct {
			status int
			shows  string
			gone   bool
		}{{503, "This could not be read", false}, {200, tt.shows, false}, {404, "This is gone", true}} {
			status = now.status
			w := s.visits(tt.page, nil, with)
			if gone := cookie(w); w.Code != now.status || !strings.Contains(w.Body.String(), now.shows) || (gone != nil && gone.MaxAge < 0) != now.gone {
				t.Errorf("%s when the route says %d: %d, the cookie is %v: %s", tt.page, now.status, w.Code, gone, w.Body)
			}
		}
	}
}

// TestInvitesAreWorded reads the codes in the program of the routes. Each of them needs
// words, in the area that asks the route or in the common ones, so that nobody gets a
// new one that says nothing.
func TestInvitesAreWorded(t *testing.T) {
	files, err := filepath.Glob("../invites/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("the routes are not there: %v", err)
	}
	// These come with a sentence for a field, or as the reason of a sign-in.
	known := []string{"NAME", "PASSWORD_RULE", "SAME_PASSWORD", "SIGN_IN"}
	code, found := regexp.MustCompile(`"([A-Z]+(?:_[A-Z]+)+|NAME)"`), 0
	for _, name := range files {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		for _, m := range code.FindAllStringSubmatch(string(text), -1) {
			found++
			if slices.Contains(known, m[1]) || slices.ContainsFunc(linkAnswers, func(a linkAnswer) bool { return a.code == m[1] }) {
				continue
			}
			if w, ok := inviteWords[m[1]]; !ok || w.say == "" || w.do == "" && w.field == "" && m[1] != "TOO_OFTEN" {
				t.Errorf("%s: %s has no words that say what to do", name, m[1])
			}
		}
	}
	if found < 15 {
		t.Errorf("only %d codes were found", found)
	}
}

// TestSentencesAreThere is for the words that stand for a sentence, because the route
// has no code. When somebody words the route in another way, the page would show that
// again without a word about what to do.
func TestSentencesAreThere(t *testing.T) {
	var program strings.Builder
	for _, folder := range []string{"invites", "rbac", "users"} {
		files, err := filepath.Glob("../" + folder + "/*.go")
		if err != nil || len(files) == 0 {
			t.Fatalf("the routes of %s are not there: %v", folder, err)
		}
		for _, name := range files {
			if text, err := os.ReadFile(name); err != nil {
				t.Fatal(err)
			} else if !strings.HasSuffix(name, "_test.go") {
				program.Write(text)
			}
		}
	}
	// These are put together there.
	pieces := map[string]string{"days: between 1 and 30": "days: between 1 and %d", "You cannot change your own roles": `"You cannot "+verb+" your own roles"`, "You cannot revoke your own roles": `"You cannot "+verb+" your own roles"`}
	for _, list := range []map[string]words{peopleWords, joinWords, forgottenWords} {
		for key := range list {
			text := key
			if whole := pieces[key]; whole != "" {
				text = whole
			}
			if !strings.Contains(program.String(), text) {
				t.Errorf("no route says %q", key)
			}
		}
	}
}
