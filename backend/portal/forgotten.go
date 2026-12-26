package portal

import (
	"net/http"
	"net/url"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// init adds the pages for somebody who forgot their password: one asks for a letter,
// and the link in it leads to the other.
func init() {
	ask := []string{sessionRoute, "POST /api/v1/auth/password/forgot"}
	add(area{path: "password", title: "Forgot your password?", open: true, words: forgottenWords, lost: "Try to sign in with the new password first.", pages: []page{
		{show: showForgotten, send: func(v *visit) templ.Component { return v.keepLink(resetCookie, address("password")) }, asks: ask},
		{at: "letter", show: askLetter, send: sendLetter, asks: ask},
		{at: "new", show: askNewPassword, send: setNewPassword, asks: []string{"POST /api/v1/auth/password/reset"}},
	}})
}

var forgottenWords = map[string]words{
	"email: an address such as ann@example.com, in plain letters": noSuchAddress,

	"LINK_UNUSABLE": {say: "This link cannot be used.", do: "Each one works once, and only for a short time. Ask for a new one.", link: ui.Link{Word: "Ask for a new link", To: address("password", "letter")}, sure: true, kind: asPage},
	"Too many links that do not work. Try again later.": tooManyLinks,
	"Too many tries. Try again later.":                  {say: "Too many passwords were tried with this link.", sure: true},
	"The request body is not what this route takes":     tooLong,
}

func showForgotten(v *visit) templ.Component {
	if v.linked(resetCookie) != "" && !v.form.Has("link") {
		return askNewPassword(v)
	}
	return askLetter(v)
}

// askLetter fills in the address of somebody who is signed in, such as after a
// password that is not theirs kept them from joining a tenant.
func askLetter(v *visit) templ.Component {
	signed, _ := ask[session](v, get("/api/auth/session"))
	email := ""
	if signed.User != nil {
		email = signed.User.Email
	}
	return letterPage(v, email)
}

func sendLetter(v *visit) templ.Component {
	if _, no := ask[none](v, post("/api/v1/auth/password/forgot").with(map[string]string{"email": v.typed("email")})); no != nil {
		return v.again(no)
	}
	return v.done(address("password", "letter"), "If this address has an account with a password here, a letter is on its way.", "Open the link in it within an hour. If none comes, look among the unwanted mail, or ask an administrator.")
}

func askNewPassword(v *visit) templ.Component {
	if v.linked(resetCookie) == "" {
		return v.goTo(address("password"))
	}
	v.title = "Set a new password"
	return newPasswordPage(v)
}

func setNewPassword(v *visit) templ.Component {
	token := v.linked(resetCookie)
	if token == "" {
		return v.goTo(address("password"))
	}
	if v.typed("password") != v.typed("repeat") {
		return v.again(wrongField("repeat", "These two are not the same."))
	}
	if _, no := ask[none](v, post("/api/v1/auth/password/reset").with(map[string]string{"token": token, "password": v.typed("password")})); no != nil {
		if no.status == http.StatusNotFound {
			v.forget(resetCookie)
		}
		return v.again(no)
	}
	v.forget(resetCookie)
	to := address("sign-in")
	if next := v.afterPassword(""); next != "" {
		to += "?to=" + url.QueryEscape(next)
	}
	return v.done(to, "Your password is changed.", "Sign in with the new one.")
}
