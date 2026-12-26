package portal

import (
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

func (v *visit) forget(cookie string) { v.setCookie(cookie, "", home, 0) }

// afterPassword is where somebody goes on after they set a password: to the
// invitation that needed it, if there is one.
func (v *visit) afterPassword(otherwise string) string {
	if v.linked(inviteCookie) != "" {
		return address("invite")
	}
	return otherwise
}

// linkField never has what was typed, because that can be most of a secret.
func linkField(v *visit, label string) ui.Field {
	f := v.field(ui.Field{Name: "link", Label: label, Complete: "off", Hint: "All of it, from its beginning to its end."})
	f.Value = ""
	return f
}
