package portal

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

func init() {
	const status = "GET /api/v1/auth/2fa/status"
	add(area{path: "account", title: "Account", in: everywhere, words: accountWords, pages: []page{
		{show: ownAccount, asks: []string{status, "GET /api/v1/auth/sessions"}},
		{at: "look", send: chooseLook},
		{at: "name", show: askName, send: changeName, asks: []string{"PATCH /api/v1/users/{id}"}},
		{at: "password", show: askPassword, send: changePassword, asks: []string{status, "POST /api/v1/auth/password"}},
		{at: "second-factor", show: askApp, send: useApp, asks: []string{status, "POST /api/v1/auth/2fa/enroll/start", "POST /api/v1/auth/2fa/enroll/verify"}},
		{at: "second-factor/codes", show: askCodes, send: makeCodes, asks: []string{status, "POST /api/v1/auth/2fa/recovery-codes/regenerate"}},
		{at: "second-factor/off", show: askFactorOff, send: factorOff, asks: []string{status, "POST /api/v1/auth/2fa/disable"}},
		{at: "sessions/others", send: endOthers, asks: []string{"DELETE /api/v1/auth/sessions"}},
		{at: "sessions/{session}/end", send: endSession, asks: []string{"DELETE /api/v1/auth/sessions/{sid}"}},
	}})
	add(area{path: "tenants", title: "Tenants", in: everywhere, pages: []page{
		{show: askTenant, send: enterTenant, asks: []string{"POST /api/v1/auth/switch-tenant"}},
	}})
}

var accountWords = map[string]words{
	"WRONG_PASSWORD":     {say: "The password or the code is wrong.", do: "Type all of it again.", sure: true},
	"PASSWORD_ELSEWHERE": {say: elsewhere, do: "Change it there.", sure: true, kind: asPage},
	"PASSWORD_CHANGED":   {say: "The password was changed at this moment, in another window or by an administrator.", do: "Sign in with the one that holds now.", sure: true, kind: asPage},
	"POLICY_LOCK":        {say: "Your account needs a second factor.", do: "Use another app instead, if you have a new phone.", sure: true, kind: asPage},
	"2FA is not enabled": {say: "The second factor is off already.", sure: true, kind: asPage},

	"enroll_token_expired": {say: "This took too long.", do: "Take a new key.", sure: true},
}

const elsewhere = "The place where you sign in keeps your password."

// factor is what an account has of a second factor.
type factor struct {
	Enabled  bool
	Left     int  `json:"recoveryCodesRemaining"`
	Password bool `json:"passwordRequired"` // the account has one here
}

type signedIn struct {
	ID       string
	Current  bool
	Browser  string
	OS       string
	Address  string    `json:"ipAddress"`
	Since    time.Time `json:"createdAt"`
	LastUsed time.Time `json:"lastSeenAt"`
}

func (s signedIn) name() string {
	switch {
	case s.Browser == "" && s.OS == "":
		return "another program"
	case s.Browser == "" || s.OS == "":
		return s.Browser + s.OS
	}
	return s.Browser + " on " + s.OS
}

func ownAccount(v *visit) templ.Component {
	var (
		second               data[factor]
		sessions             data[[]signedIn]
		noFactor, noSessions *problem
	)
	atOnce(
		func() { second, noFactor = ask[data[factor]](v, get("/api/v1/auth/2fa/status")) },
		func() { sessions, noSessions = ask[data[[]signedIn]](v, get("/api/v1/auth/sessions")) },
	)
	return accountPage(v, second.Data, noFactor, sessions.Data, noSessions)
}

// local reports whether the account signs in with a password that is kept here.
func (p person) local() bool { return p.AuthProvider == "" || p.AuthProvider == "credentials" }

// chooseLook keeps the choice in the browser. The server has no use for it.
func chooseLook(v *visit) templ.Component {
	look := ui.Look(v.typed("look"))
	if look != ui.Light && look != ui.Dark {
		look = ""
	}
	v.setCookie(lookCookie, string(look), home, 365*24*time.Hour)
	return v.goTo(address("account"))
}

func askName(v *visit) templ.Component {
	v.title = "Change your name"
	return namePage(v)
}

func changeName(v *visit) templ.Component {
	name := strings.TrimSpace(v.typed("name"))
	if name == "" {
		return v.again(wrongField("name", "Type a name."))
	}
	if _, no := ask[none](v, patch("/api/v1/users/", v.person.ID).with(map[string]string{"name": name})); no != nil {
		return v.again(no)
	}
	return v.done(address("account"), "Your name is “"+name+"” now.", "Where you are signed in, you see the old one until you sign in again.")
}

// wrongField is a mistake that a page finds itself.
func wrongField(name, say string) *problem {
	return &problem{status: http.StatusUnprocessableEntity, sure: true, fields: map[string]string{name: say}}
}

func askPassword(v *visit) templ.Component {
	v.title = "Change your password"
	second, no := ask[data[factor]](v, get("/api/v1/auth/2fa/status"))
	if no != nil {
		return v.failed(no)
	}
	return passwordPage(v, second.Data)
}

func changePassword(v *visit) templ.Component {
	if v.typed("new") != v.typed("repeat") {
		return v.again(wrongField("repeat", "These two are not the same."))
	}
	done, no := ask[data[struct{ SessionsEnded int }]](v, post("/api/v1/auth/password").with(map[string]string{"password": v.typed("password"), "totpCode": v.code("totpCode"), "new": v.typed("new")}))
	if no != nil {
		return v.again(no)
	}
	more := "You were signed in nowhere else."
	if n := done.Data.SessionsEnded; n > 0 {
		more = "You are signed out everywhere else."
	}
	return v.done(v.afterPassword(address("account")), "Your password is changed.", more)
}

// code is one of a second factor as the routes want it. People type it with a
// space, as many apps show it.
func (v *visit) code(name string) string { return strings.ReplaceAll(v.typed(name), " ", "") }

// proof is what shows who somebody is, for the routes of the second factor.
func (v *visit) proof(more ...string) map[string]string {
	out := map[string]string{"password": v.typed("password"), "totpCode": v.code("totpCode")}
	for i := 0; i+1 < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

// askApp begins with a new key at once when there is no second factor. The one
// that is there has to be shown first.
func askApp(v *visit) templ.Component {
	second, no := ask[data[factor]](v, get("/api/v1/auth/2fa/status"))
	if no != nil {
		return v.failed(no)
	}
	v.title = "Switch on a second factor"
	if second.Data.Enabled {
		v.title = "Use another app"
	}
	var made newFactor
	switch {
	case v.typed("token") != "": // after a wrong code. The key does not come again.
		made.Token = v.typed("token")
	case second.Data.Enabled:
		return provePage(v, second.Data, "Then you get a new key for the other app. The one you have works until then.", ui.Button{Word: "Go on"})
	default:
		first, no := ask[data[newFactor]](v, post("/api/v1/auth/2fa/enroll/start"))
		if no != nil {
			return v.failed(no)
		}
		made = first.Data
	}
	return appPage(v, second.Data, made)
}

func useApp(v *visit) templ.Component {
	if v.typed("token") == "" {
		second, no := ask[data[factor]](v, get("/api/v1/auth/2fa/status"))
		if no != nil {
			return v.failed(no)
		}
		made, no := ask[data[newFactor]](v, post("/api/v1/auth/2fa/enroll/start").with(v.proof()))
		if no != nil {
			return v.again(no)
		}
		v.title, v.form = "Use another app", nil
		return appPage(v, second.Data, made.Data)
	}
	done, no := ask[data[struct{ RecoveryCodes []string }]](v, post("/api/v1/auth/2fa/enroll/verify").with(v.proof("enrollToken", v.typed("token"), "code", v.code("code"))))
	if no != nil {
		return v.again(no)
	}
	return newCodes(v, done.Data.RecoveryCodes)
}

func newCodes(v *visit, codes []string) templ.Component {
	v.title = "Keep these codes"
	return keepCodesPage(v, codes)
}

// withFactor shows a page about the second factor that is on. Without one there
// is nothing to do, and it leads back.
func withFactor(v *visit, show func(factor) templ.Component) templ.Component {
	second, no := ask[data[factor]](v, get("/api/v1/auth/2fa/status"))
	switch {
	case no != nil:
		return v.failed(no)
	case !second.Data.Enabled:
		return v.goTo(address("account"))
	}
	return show(second.Data)
}

func askCodes(v *visit) templ.Component {
	v.title = "Make new codes"
	return withFactor(v, func(f factor) templ.Component {
		return provePage(v, f, "The codes you have now stop working. Each new one lets you in once, when your phone is lost.", ui.Button{Word: "Make new codes"})
	})
}

func makeCodes(v *visit) templ.Component {
	done, no := ask[data[struct{ RecoveryCodes []string }]](v, post("/api/v1/auth/2fa/recovery-codes/regenerate").with(v.proof()))
	if no != nil {
		return v.again(no)
	}
	return newCodes(v, done.Data.RecoveryCodes)
}

func askFactorOff(v *visit) templ.Component {
	v.title = "Switch off the second factor"
	return withFactor(v, func(f factor) templ.Component {
		return provePage(v, f, "Your password alone lets anybody in then, and your access to Kubernetes clusters ends.", ui.Button{Word: "Switch it off", Look: ui.Danger})
	})
}

func factorOff(v *visit) templ.Component {
	if _, no := ask[none](v, post("/api/v1/auth/2fa/disable").with(v.proof())); no != nil {
		return v.again(no)
	}
	return v.done(address("account"), "The second factor is off.", "Your codes for a lost phone are gone too.")
}

func endOthers(v *visit) templ.Component {
	if _, no := ask[none](v, del("/api/v1/auth/sessions")); no != nil {
		return v.again(no)
	}
	return v.done(address("account"), "You are signed out everywhere else.", "")
}

func endSession(v *visit) templ.Component {
	if _, no := ask[none](v, del("/api/v1/auth/sessions/", v.param("session"))); no != nil {
		return v.again(no)
	}
	return v.done(address("account"), upper(cmp.Or(v.typed("name"), "it"))+" is signed out.", "")
}

func askTenant(v *visit) templ.Component { return tenantsPage(v) }

// enterTenant changes the tenant where somebody works, on every device.
func enterTenant(v *visit) templ.Component {
	id := v.typed("enter")
	if _, no := ask[none](v, post("/api/v1/auth/switch-tenant").with(map[string]string{"tenantId": id})); no != nil {
		return v.again(no)
	}
	name := id
	if i := slices.IndexFunc(v.tenants, func(t tenant) bool { return t.ID == id }); i >= 0 {
		name = v.tenants[i].Name
	}
	return v.done(v.typed("to"), "You work in "+name+" now.", "")
}

// upper begins a text with a capital letter.
func upper(text string) string {
	runes := []rune(text)
	if len(runes) > 0 {
		runes[0] = unicode.ToUpper(runes[0])
	}
	return string(runes)
}

// count writes a number with its word: "1 snapshot", "2 snapshots". more is for several
// when an s is not enough.
func count[N int | float64](n N, one string, more ...string) string {
	switch {
	case n == 1:
		return "1 " + one
	case len(more) > 0:
		return figure(float64(n)) + " " + more[0]
	}
	return figure(float64(n)) + " " + one + "s"
}
