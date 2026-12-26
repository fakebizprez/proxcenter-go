package portal

import (
	"net/url"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// What somebody sees who got an invitation, see docs/invites.md. How to send one is
// in invitations.go.

const (
	sessionRoute = "GET /api/auth/session"
	acceptRoute  = "POST /api/v1/invites/accept"
	tokenHeader  = "X-Invite-Token"
)

func init() {
	look := []string{sessionRoute, "GET /api/v1/invites/accept"}
	add(area{path: "invite", title: "Your invitation", open: true, words: joinWords, lost: "Sign in. If you are a member then, it was done.", pages: []page{
		{show: showOwnInvite, send: func(v *visit) templ.Component { return v.keepLink(inviteCookie, address("invite")) }, asks: look},
		{at: "other", show: func(v *visit) templ.Component { return pasteInvitePage(v) }},
		{at: "new", show: showOwnInvite, send: joinAnew, asks: append([]string{acceptRoute}, look...)},
		{at: "join", show: showOwnInvite, send: joinSigned, asks: append([]string{acceptRoute}, look...)},
	}})
}

var (
	toInvite      = ui.Link{Word: "Back to the invitation", To: address("invite")}
	tooManyLinks  = words{say: "Too many links that do not work came from where you are.", sure: true, kind: asPage}
	tooLong       = words{say: "What you typed is too long.", sure: true}
	signInAndBack = address("sign-in") + "?to=" + url.QueryEscape(address("invite"))
)

// joinWords are for what stands in the way of an invitation. The route gives one
// reason for every link that does not work, so the page has no other either.
var joinWords = map[string]words{
	"LINK_UNUSABLE": {say: "This link cannot be used.", do: "If you have an account with this address already, sign in, and then open the link once more. Otherwise ask whoever invited you for a new one.",
		link: ui.Link{Word: "Sign in", To: signInAndBack}, sure: true, kind: asPage},
	"Too many links that do not work. Try again later.": tooManyLinks,
	"The request body is not what this route takes":     tooLong,

	"OTHER_ACCOUNT":        {say: "This invitation is for another address than yours.", do: "Sign out, and sign in with the address of the invitation.", link: toInvite, sure: true, kind: asPage},
	"SIGN_IN_THERE":        {say: "This tenant lets people in only through its identity provider.", do: "Sign out, and sign in there with the address of the invitation. Then join.", link: toInvite, sure: true, kind: asPage},
	"OWN_INVITE":           {say: "You sent this invitation yourself.", do: "Another administrator of the tenant has to invite you.", sure: true, kind: asPage},
	"OTHER_PROVIDER":       {say: "You sign in through the identity provider of another tenant.", do: "Whoever runs that one could get in here too, so no link adds you. The provider of this platform can add you instead.", sure: true, kind: asPage},
	"SERVICE_DESK_ACCOUNT": {say: "This is an account of the service desk.", do: "No link adds it to a tenant. The provider does that.", sure: true, kind: asPage},
	"PROTECTED_ACCOUNT":    {say: "You look after this platform for the provider, so no link adds you to a tenant.", do: "Another administrator of the provider can add you.", sure: true, kind: asPage},
}

// ownInvite is what a link is for.
type ownInvite struct {
	Tenant, Role, Email string
	Inviter             string // empty when their address is no plain one
	Expires             time.Time
	Password            bool // somebody new may set one
	Provider            *struct{ ID, Name string }
}

// showOwnInvite changes nothing, because the scanner of a mail server opens links
// too.
func showOwnInvite(v *visit) templ.Component {
	token := v.linked(inviteCookie)
	if token == "" || v.form.Has("link") {
		return pasteInvitePage(v)
	}
	var (
		signed session
		of     data[ownInvite]
		no     *problem
	)
	atOnce(
		func() { signed, _ = ask[session](v, get("/api/auth/session")) },
		func() {
			of, no = ask[data[ownInvite]](v, get("/api/v1/invites/accept").header(tokenHeader, token))
		},
	)
	if no != nil {
		v.forgetDead(inviteCookie, no)
		return v.failed(no)
	}
	v.title = "Join " + of.Data.Tenant
	who := ""
	if signed.User != nil {
		who = signed.User.Email
	}
	return ownInvitePage(v, of.Data, who, strings.EqualFold(who, of.Data.Email))
}

// joinedNow is what the route says to somebody who joined.
type joinedNow struct {
	Tenant struct{ Name string }
	Email  string
}

func (v *visit) accept(body map[string]string) (joinedNow, *problem) {
	done, no := ask[data[joinedNow]](v, post("/api/v1/invites/accept").with(body))
	if no == nil {
		v.forget(inviteCookie)
	}
	return done.Data, no
}

func (v *visit) meantInvite() string {
	return v.meant(inviteCookie, address("invite"), "invitation", "You did not join this time.", "Open the link of your invitation once more.")
}

// joinAnew makes an account for somebody new. It signs nobody in.
func joinAnew(v *visit) templ.Component {
	token := v.meantInvite()
	if token == "" {
		return nil
	}
	if v.typed("password") != v.typed("repeat") {
		return v.again(wrongField("repeat", "These two are not the same."))
	}
	in, no := v.accept(map[string]string{"token": token, "name": v.typed("name"), "password": v.typed("password")})
	if no != nil {
		return v.again(no)
	}
	return v.toSignIn(in.Email, "You are in "+in.Tenant.Name+" now.", "")
}

// joinSigned adds the account that is signed in.
func joinSigned(v *visit) templ.Component {
	token := v.meantInvite()
	if token == "" {
		return nil
	}
	in, no := v.accept(map[string]string{"token": token})
	if no != nil {
		return v.again(no)
	}
	return v.done(address("tenants"), "You are a member of "+in.Tenant.Name+" now.", "You go on working where you were. Enter it here when you want to.")
}
