package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Invite is an invitation into a tenant.
type Invite struct {
	ID     string `json:"id"`
	Email  string `json:"email"`
	Tenant Named  `json:"tenant"`
	Role   Named  `json:"role"`
	Scope  struct {
		Type   string `json:"type"`
		Target string `json:"target"`
	} `json:"scope"`
	VDC     *Named     `json:"vdc"`     // that the role holds in, or nil
	State   string     `json:"state"`   // one of those below
	Inviter string     `json:"inviter"` // the address of who sent it
	ByHand  bool       `json:"byHand"`  // no letter went out
	Problem string     `json:"problem"` // why nobody could accept it
	Created time.Time  `json:"created"`
	Sent    *time.Time `json:"sent"`
	Expires time.Time  `json:"expires"`
	Ended   *time.Time `json:"ended"`
}

// The states of an invitation.
const (
	InviteOpen     = "open"
	InviteExpired  = "expired"
	InviteAccepted = "accepted"
	InviteRevoked  = "revoked"
)

// Again reports whether it can be sent again.
func (i Invite) Again() bool { return i.State == InviteOpen || i.State == InviteExpired }

// ByLink reports whether an invitation can give a role. None makes a super admin or a
// provider admin, and roles of the help desk are given elsewhere.
func (r Role) ByLink() bool {
	return r.ID != "role_super_admin" && r.ID != "role_provider_admin" && r.Audience != ForDesk
}

// Inviting is an invitation to send. The role holds where it says itself, unless
// Hold or VDC name a place.
type Inviting struct {
	Email, Role string
	Tenant      string // "" for the one that is open. Others are only for the provider.
	Hold        Hold
	VDC         string
	Days        int // how long the link works, or 0 for as long as usual
}

// What became of the letter of an invitation.
const (
	MailSent   = "sent"
	MailOff    = "off" // there is no mail server, or the server has no address with https
	MailFailed = "failed"
)

// Invited is an invitation that went out.
type Invited struct {
	Invite
	Mail string
	// Link is to pass on by hand, because no letter went out. Nobody can read it
	// again.
	Link string
	// Warning says why the link may not help.
	Warning string
}

const invites = "/api/v1/invites"

// Invites lists the invitations, the open ones first. more says that there are
// others, which the server leaves out.
func (c *Client) Invites(ctx context.Context) (all []Invite, more bool, err error) {
	a, err := Get[struct {
		Data      []Invite `json:"data"`
		Truncated bool     `json:"truncated"`
	}](ctx, c, invites)
	return a.Data, a.Truncated, err
}

func (c *Client) invite(ctx context.Context, path string, body any) (Invited, error) {
	a, err := Send[struct {
		Data                Invite
		Mail, Link, Warning string
	}](ctx, c, http.MethodPost, path, body)
	return Invited{a.Data, a.Mail, a.Link, a.Warning}, err
}

// Invite invites somebody. The server refuses a second invitation for an address
// that has an open one, so it is safe to ask again.
func (c *Client) Invite(ctx context.Context, i Inviting) (Invited, error) {
	body := map[string]any{"email": i.Email, "role": i.Role}
	if i.Tenant != "" {
		body["tenant"] = i.Tenant
	}
	switch {
	case i.VDC != "":
		body["vdc"] = i.VDC
	case i.Hold.Kind != "" && i.Hold.Kind != AsRole:
		scope := map[string]string{"type": i.Hold.Kind}
		if i.Hold.Target != "" {
			scope["target"] = i.Hold.Target
		}
		body["scope"] = scope
	}
	if i.Days > 0 {
		body["days"] = i.Days
	}
	return c.invite(ctx, invites, body)
}

// InviteAgain makes a new link for an invitation and ends the old one. The user
// becomes the one who invites.
func (c *Client) InviteAgain(ctx context.Context, id string) (Invited, error) {
	return c.invite(ctx, invites+"/"+url.PathEscape(id)+"/resend", nil)
}

// RevokeInvite ends an open invitation.
func (c *Client) RevokeInvite(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodDelete, invites+"/"+url.PathEscape(id), nil)
}

// ForgotPassword is the page where somebody asks for a letter with a link to a new
// password.
func (c *Client) ForgotPassword() string { return c.Server() + "/portal/password" }
