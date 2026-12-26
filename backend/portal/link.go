package portal

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The link of an invitation, or for a new password, has its secret behind the #. A
// browser never sends that part, so it is in no log. The script takes it out of the
// address bar and sends it in a form, and without a script somebody pastes the link.
// From then on it is in a sealed cookie, so that it survives a sign-in.
//
// The cookie has the link that was opened last, in any tab, and any site can open one
// without a click. So the form of a page names the link that the page was about, and
// counts for no other.

const (
	inviteCookie = "pc_portal_invite"
	resetCookie  = "pc_portal_password"
	linkLife     = 30 * time.Minute
)

// secretOf finds the secret at the end of a link, or alone.
var secretOf = regexp.MustCompile(`^(?:[^#]*#)?([A-Za-z0-9_-]{43})$`)

// keepLink takes in a link and opens the page that uses it.
func (v *visit) keepLink(cookie, to string) templ.Component {
	found := secretOf.FindStringSubmatch(strings.Join(strings.Fields(v.typed("link")), "")) // a letter can break a long line
	if found == nil {
		return v.again(wrongField("link", "This is not the whole link. Copy it once more, from its beginning to its end."))
	}
	sealed, err := v.p.seal(cookie, map[string]any{"token": found[1]}, linkLife)
	if err != nil {
		v.p.log.Error("cannot keep a link", "error", err)
	}
	v.setCookie(cookie, sealed, home, linkLife)
	return v.goTo(to)
}

// linked returns the secret of the link that somebody opened, or "". It is for the
// routes, and never for a page.
func (v *visit) linked(cookie string) string {
	claims, err := v.p.unseal(cookie, v.cookie(cookie))
	if err != nil {
		return ""
	}
	token, _ := claims["token"].(string)
	return token
}

// mark names the link of this page in its form. It tells nothing of the secret.
func (v *visit) mark(cookie string) ui.Value {
	return ui.Value{Name: "was", Value: markOf(v.linked(cookie))}
}

func markOf(token string) string {
	sum := sha256.Sum256([]byte("a form of the portal " + token)) // the database has that of the token alone
	return hex.EncodeToString(sum[:8])
}

// meant returns the secret of the link that the form was made for. If the browser has
// another one by now, or none, it returns "", and a page at to says that nothing was
// done. nothing says it in words, and which is what the link is for.
func (v *visit) meant(cookie, to, which, nothing, more string) string {
	token := v.linked(cookie)
	switch {
	case token == "":
		v.note(ui.Note{Kind: ui.Care, Title: nothing, Text: "This page was open for too long, or its link was used already. " + more})
	case v.typed("was") != markOf(token):
		v.note(ui.Note{Kind: ui.Care, Title: "You have opened another " + which + " meanwhile.", Text: nothing + " This is the one that you opened last."})
	default:
		return token
	}
	v.goTo(to)
	return ""
}

func (v *visit) forget(cookie string) { v.setCookie(cookie, "", home, 0) }

// afterPassword is where somebody goes on after they set a password: to the
// invitation that needed it, if there is one.
func (v *visit) afterPassword(otherwise string) string {
	if v.linked(inviteCookie) != "" {
		return address("invite")
	}
	return otherwise
}

// forgetDead forgets a link that the route turned down, so that a page that is loaded
// again does not count as one more guess. A route that failed says nothing about it.
func (v *visit) forgetDead(cookie string, no *problem) {
	if no.status < http.StatusInternalServerError {
		v.forget(cookie)
	}
}

// toSignIn leads to the sign-in after somebody set a password for an address. When
// another account is signed in here, that page would only lead on to its first page.
func (v *visit) toSignIn(email, said, back string) templ.Component {
	signed, _ := ask[session](v, get("/api/auth/session"))
	if signed.User != nil {
		return v.done(address("account"), said, "You are still signed in as "+signed.User.Email+". Sign out first. Then sign in as "+email+" with the password you just set.")
	}
	to := address("sign-in")
	if back != "" {
		to += "?to=" + url.QueryEscape(back)
	}
	return v.done(to, said, "Sign in as "+email+" with the password you just set.")
}

// linkField never has what was typed, because that can be most of a secret.
func linkField(v *visit, label string) ui.Field {
	f := v.field(ui.Field{Name: "link", Label: label, Complete: "off", Hint: "All of it, from its beginning to its end."})
	f.Value = ""
	return f
}
