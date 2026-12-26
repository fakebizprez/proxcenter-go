package portal

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func init() {
	add(area{path: "sign-in", title: "Sign in", open: true, words: signInWords, lost: "Try again.", pages: []page{
		{show: askSignIn, send: signIn, asks: []string{"GET /api/auth/session", "GET /api/v1/auth/providers", "GET /api/auth/csrf", "POST /api/auth/callback/{provider}", "POST /api/auth/signin/{provider}"}},
		{at: "with/{provider}", show: signOn, asks: []string{"GET /api/auth/session", "GET /api/v1/auth/providers", "GET /api/auth/csrf", "POST /api/auth/signin/{provider}"}},
	}})
	first := func(v *visit) templ.Component { return v.goTo(home) }
	add(area{path: "sign-out", title: "Sign out", open: true, lost: "Try again.", pages: []page{
		{show: first, send: signOut, asks: []string{"GET /api/v1/auth/oidc/logout-url", "GET /api/auth/csrf", "POST /api/auth/signout"}},
	}})
}

const (
	// slugCookie keeps the tenant through whose identity provider somebody has signed
	// in here. Any link can name a tenant, so until that has worked it is only in
	// triedCookie, see "Signing in" in docs/portal.md.
	slugCookie  = "pc_portal_at"
	slugLife    = 365 * 24 * time.Hour
	triedCookie = "pc_portal_tried"
	triedLife   = 15 * time.Minute // as long as the server waits for the way back
	// outCookie is there from a sign-out to the next sign-in. Meanwhile nobody is
	// sent to an identity provider at once, which would sign them in again.
	outCookie = "pc_portal_out"

	totp        = "TOTP_REQUIRED"
	locks       = "After several wrong tries an account is locked for a while."
	failedThere = "OAuthCallback"

	// shared is the identity provider of the installation. All others belong to a tenant.
	shared = "oidc"
)

// slugs is what the server takes as the short name of a tenant.
var slugs = regexp.MustCompile(`^[a-z0-9-]{1,100}$`)

// signInWords are for the reasons that the sign-in names, some with a code and
// some with a sentence.
var signInWords = map[string]words{
	"Invalid credentials":                               {say: "This address and this password do not fit together.", do: locks},
	"Invalid LDAP credentials":                          {say: "This name and this password do not fit together.", do: locks},
	"Email and password are required":                   {say: "Type your address and your password."},
	"Username and password are required":                {say: "Type your name and your password."},
	"Account disabled":                                  {say: "This account is switched off.", do: "Ask your administrator."},
	"Tenant disabled":                                   {say: "Your tenant is switched off.", do: "Ask your administrator."},
	"This account uses another authentication method":   {say: "This account signs in another way."},
	"Account has no tenant, contact your administrator": {say: "Your account belongs to no tenant.", do: "An administrator has to add you to one."},
	"LDAP authentication is not configured":             {say: "The directory is switched off.", do: "Sign in with an account of ProxCenter."},

	"Access denied: your LDAP account is not in an authorized group": {say: "You are in none of the groups that may use this portal.", do: "Ask your administrator."},

	"AccessDenied":      {say: "Your account may not use this portal.", do: "Ask your administrator."},
	"OidcLinkRefused":   {say: "Your account here is not linked to that sign-in.", do: "Sign in as before, or ask your administrator."},
	"OidcGroupRequired": {say: "You are in none of the groups that may use this portal.", do: "Ask your administrator."},
	"OAuthSignin":       {say: "The place where you sign in cannot be reached.", do: "Try again later, or ask your administrator."},
	failedThere:         {say: "The sign-in there did not work.", do: "Try again, or ask your administrator."},
	"Callback":          {say: "The sign-in there did not work.", do: "Try again, or ask your administrator."},
}

// ways are how somebody may sign in.
type ways struct {
	Local    bool   `json:"showLocalLogin"`
	LDAP     bool   `json:"ldapEnabled"`
	SSO      bool   `json:"oidcEnabled"`
	Provider string `json:"oidcProviderId"`
	Name     string `json:"oidcProviderName"`
	AtOnce   bool   `json:"forceSsoRedirect"`
}

// given is a value of the form, or of the address when nothing was sent.
func (v *visit) given(name string) string {
	if v.form != nil {
		return v.typed(name)
	}
	return v.query(name)
}

func askSignIn(v *visit) templ.Component {
	wanted, trouble := within(v.given("to")), v.query("error")
	if session, _ := ask[session](v, get("/api/auth/session")); session.User != nil && trouble == "" {
		return v.goTo(wanted)
	}
	known, slug := v.cookie(slugCookie), ""
	switch at := v.given("at"); {
	case slugs.MatchString(at):
		slug = at
	case v.r.URL.Query().Has("at"): // it is empty in the link of otherWay
		v.setCookie(slugCookie, "", home, 0)
		v.setCookie(triedCookie, "", home, 0)
	case trouble != "" && slugs.MatchString(v.cookie(triedCookie)):
		slug = v.cookie(triedCookie)
	default:
		slug = known
	}
	// While the server cannot read its stored secrets it does not say how to sign
	// in. A password works even then.
	how, no := ask[ways](v, get("/api/v1/auth/providers").where("tenant", slug))
	if no != nil {
		how = ways{Local: true}
	}
	// Neither a form that ends up here nor the script may go on to another site: a
	// browser stops both, and nobody would read that the session has ended.
	may := v.form == nil && v.query("stay") == "" && !v.live()
	// The identity provider of a tenant belongs to a customer, and the address can come
	// from anybody. So only one that has worked here is asked without a click.
	trusted := how.Provider == shared || slug != "" && slug == known
	if how.SSO && how.AtOnce && trusted && trouble == "" && may && v.cookie(outCookie) == "" {
		return v.leadOn(how.Provider, wanted, slug)
	}
	if trouble != "" && v.no == nil {
		w, known := signInWords[trouble]
		if !known {
			w = words{say: "The sign-in did not work.", do: "Try again, or ask your administrator."}
		}
		v.no = &problem{status: http.StatusOK, say: w.say, do: w.do}
	}
	return signInPage(v, how, wanted, slug)
}

// signOnAddress is where the sign-in at an identity provider starts. slug is the
// tenant that it belongs to, if the page knows it.
func (v *visit) signOnAddress(provider, wanted, slug string) string {
	with := url.Values{}
	if wanted != home {
		with.Set("to", wanted)
	}
	if slug != "" && provider != shared {
		with.Set("at", slug)
	}
	out := address("sign-in", "with", provider)
	if len(with) > 0 {
		out += "?" + with.Encode()
	}
	return out
}

// otherWay leads to the sign-in without the tenant that the browser remembers.
func otherWay(wanted string) string {
	out := address("sign-in") + "?at="
	if wanted != home {
		out += "&to=" + url.QueryEscape(wanted)
	}
	return out
}

// publicly puts the public address of the server before one of its paths. The
// cookies for the way back from an identity provider belong to that address, which
// need not be the one in the browser.
func (v *visit) publicly(path string) string {
	u, err := url.Parse(v.p.public)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return path
	}
	return u.Scheme + "://" + u.Host + path
}

// csrf returns what a form for the routes of the sign-in has to carry.
func (v *visit) csrf(pairs ...string) (url.Values, *problem) {
	token, no := ask[struct{ CsrfToken string }](v, get("/api/auth/csrf"))
	if no != nil {
		return nil, no
	}
	form := url.Values{"csrfToken": {token.CsrfToken}, "json": {"true"}}
	for i := 0; i+1 < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	return form, nil
}

func signIn(v *visit) templ.Component {
	how, name := "credentials", "email"
	if v.typed("account") == "ldap" {
		how, name = "ldap", "username"
	}
	form, no := v.csrf(name, v.typed("email"), "password", v.typed("password"), "totpCode", strings.ReplaceAll(v.typed("code"), " ", ""), "callbackUrl", home)
	if no != nil {
		return v.again(no)
	}
	q := post("/api/auth/callback/", how).typed(form)
	a, err := v.call(q)
	if err != nil {
		return v.again(v.refused(q, &api.Answered{Status: http.StatusInternalServerError}))
	}
	reason := v.reason(a)
	if a.Status == http.StatusOK && reason == "" {
		v.setCookie(outCookie, "", home, 0)
		v.setCookie(triedCookie, "", home, 0)
		return v.goTo(within(v.typed("to")))
	}
	if reason == "" {
		return v.again(v.refused(q, a))
	}
	v.status = http.StatusUnauthorized
	w, known := signInWords[reason]
	switch {
	case reason == totp:
		v.no = &problem{fields: map[string]string{"code": "Type the code that your app shows, and your password once more."}}
	case known:
		v.no = &problem{say: w.say, do: w.do}
	default:
		v.no = &problem{say: sentence(reason)}
	}
	return askSignIn(v)
}

// reason returns why the sign-in refused, or "". It says so in the address where a
// browser would go next.
func (v *visit) reason(a *api.Answered) string {
	next := v.next(a)
	if next == nil || !v.ours(next) {
		return ""
	}
	if next.Query().Has("csrf") {
		return "The form was too old. Send it once more"
	}
	return next.Query().Get("error")
}

func (v *visit) next(a *api.Answered) *url.URL {
	var said struct{ URL string }
	if json.Unmarshal(a.Body, &said) != nil || said.URL == "" {
		return nil
	}
	u, err := url.Parse(said.URL)
	if err != nil {
		return nil
	}
	return u
}

// ours reports whether an address is one of this server.
func (v *visit) ours(u *url.URL) bool {
	own, err := url.Parse(v.p.public)
	return u.Host == "" || u.Host == v.r.Host || err == nil && own.Host == u.Host
}

// signOn leads to an identity provider. It is a link and no form, because a
// browser stops a form that is sent on to another site.
//
// A customer can be behind the identity provider, and could answer at once with an
// account of their own. Whoever follows a prepared link would then work in the tenant of
// somebody else without knowing it. So nobody leaves who is signed in, and nobody else
// without a click on a page of the portal.
func signOn(v *visit) templ.Component {
	provider, wanted, slug := v.param("provider"), within(v.query("to")), v.query("at")
	signed, no := ask[session](v, get("/api/auth/session"))
	if no != nil {
		return v.noSignOn(wanted)
	}
	if signed.User != nil {
		v.note(ui.Note{Kind: ui.Care, Title: "You are signed in as " + signed.User.Email + ".", Text: "To use another account, sign out first."})
		return v.goTo(wanted)
	}
	// The tenant in the address counts only when the provider is its own.
	how := ways{}
	if slugs.MatchString(slug) {
		how, _ = ask[ways](v, get("/api/v1/auth/providers").where("tenant", slug))
	}
	if !how.SSO || how.Provider != provider {
		how.Name, slug = "", ""
	}
	if !web.FromOwnPage(v.r, v.p.public) {
		return signOnPage(v, how.Name, v.publicly(v.signOnAddress(provider, wanted, slug)), otherWay(wanted))
	}
	return v.leadOn(provider, wanted, slug)
}

// leadOn goes to an identity provider. slug is the tenant that it belongs to.
func (v *visit) leadOn(provider, wanted, slug string) templ.Component {
	form, no := v.csrf("callbackUrl", wanted)
	if no != nil {
		return v.noSignOn(wanted)
	}
	a, err := v.call(post("/api/auth/signin/", provider).typed(form))
	if err != nil || a.Status != http.StatusOK {
		return v.noSignOn(wanted)
	}
	next := v.next(a)
	if next == nil || next.Scheme != "https" && next.Scheme != "http" || v.ours(next) && (strings.HasSuffix(next.Path, "/error") || strings.HasSuffix(next.Path, "/signin")) {
		return v.noSignOn(wanted)
	}
	v.setCookie(outCookie, "", home, 0)
	if provider == shared {
		slug = ""
	}
	v.setCookie(triedCookie, slug, home, triedLife)
	v.to = next.String()
	return nil
}

func (v *visit) noSignOn(wanted string) templ.Component {
	to := address("sign-in") + "?error=OAuthSignin"
	if wanted != home {
		to += "&to=" + url.QueryEscape(wanted)
	}
	return v.goTo(to)
}

// cameBack remembers the tenant through whose identity provider somebody has just
// signed in.
func (v *visit) cameBack() {
	if slug := v.cookie(triedCookie); slugs.MatchString(slug) {
		v.setCookie(slugCookie, slug, home, slugLife)
		v.setCookie(triedCookie, "", home, 0)
	}
}

// signOut ends the session here, and leads to the identity provider so that it
// ends there too. The way there is no redirect, because it follows a form.
func signOut(v *visit) templ.Component {
	var there struct{ URL string }
	if a, err := v.call(get("/api/v1/auth/oidc/logout-url")); err == nil && a.Status == http.StatusOK {
		_ = json.Unmarshal(a.Body, &there)
	}
	form, no := v.csrf("callbackUrl", home)
	if no != nil {
		return v.failed(no)
	}
	q := post("/api/auth/signout").typed(form)
	if a, err := v.call(q); err != nil || a.Status != http.StatusOK || v.reason(a) != "" {
		return v.failed(&problem{status: http.StatusInternalServerError, say: "You are perhaps not signed out.", do: "Try again, or close the browser."})
	}
	v.setCookie(outCookie, "1", home, 0)
	if u, err := url.Parse(there.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
		v.title = "You are signed out here"
		v.w.Header().Set("Refresh", "0; url="+u.String())
		return signedOutPage(u.String())
	}
	v.note(ui.Note{Kind: ui.On, Title: "You are signed out."})
	if v.form.Has("to") { // an invitation that is for another account
		return v.goTo(v.typed("to"))
	}
	return v.goTo(address("sign-in"))
}
