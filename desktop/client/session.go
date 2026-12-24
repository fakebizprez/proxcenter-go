package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	setupPath = "/api/v1/auth/setup"
	formKind  = "application/x-www-form-urlencoded"
)

// User is who is signed in.
type User struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	Tenant   string `json:"tenantId"`
	Provider string `json:"authProvider"`
	// Enroll says that the user must set up a second factor first.
	Enroll bool `json:"mustEnroll2fa"`
}

// ErrCode asks for the code of the second factor.
var ErrCode = errors.New("enter the code of your authenticator app")

// Options are the ways to sign in.
type Options struct {
	Local    bool   `json:"showLocalLogin"`
	LDAP     bool   `json:"ldapEnabled"`
	SSO      bool   `json:"oidcEnabled"`
	SSOID    string `json:"oidcProviderId"`
	SSOName  string `json:"oidcProviderName"`
	ForceSSO bool   `json:"forceSsoRedirect"`
}

// Options asks how a user may sign in.
func (c *Client) Options(ctx context.Context) (Options, error) {
	return Get[Options](ctx, c, "/api/v1/auth/providers")
}

// NeedsSetup reports whether the server has no user yet.
func (c *Client) NeedsSetup(ctx context.Context) (bool, error) {
	a, err := Get[struct {
		Needed bool `json:"setupRequired"`
	}](ctx, c, setupPath)
	return a.Needed, err
}

// Setup makes the first user of a server. token is in the log of the server.
func (c *Client) Setup(ctx context.Context, token, name, email, password string) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	raw, err := json.Marshal(map[string]string{"name": name, "email": email, "password": password})
	if err != nil {
		return err
	}
	_, err = answer[struct{}](ctx, c, request{method: http.MethodPost, path: setupPath, body: bytes.NewReader(raw), kind: "application/json", accept: "application/json", token: token})
	return err
}

// form sends a form with the token that proves it comes from here.
func (c *Client) form(ctx context.Context, path string, fields url.Values) error {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	form, err := Get[struct {
		Token string `json:"csrfToken"`
	}](ctx, c, "/api/auth/csrf")
	if err != nil {
		return err
	}
	fields.Set("csrfToken", form.Token)
	fields.Set("json", "true")
	_, err = answer[struct{}](ctx, c, request{method: http.MethodPost, path: path, body: strings.NewReader(fields.Encode()), kind: formKind, accept: "application/json"})
	return err
}

// SignIn signs in with an email address and a password. It returns ErrCode when
// the user has a second factor and code is empty.
func (c *Client) SignIn(ctx context.Context, email, password, code string) (*User, error) {
	fields := url.Values{"email": {email}, "password": {password}}
	if code != "" {
		fields.Set("totpCode", code)
	}
	err := c.form(ctx, "/api/auth/callback/credentials", fields)
	var no *Error
	if errors.As(err, &no) && no.Message == "TOTP_REQUIRED" {
		return nil, ErrCode
	}
	if err != nil {
		return nil, err
	}
	u, err := c.User(ctx)
	if err == nil && u == nil {
		err = errors.New("the server signed you in but keeps no session")
	}
	return u, err
}

// User returns who is signed in, or nil.
func (c *Client) User(ctx context.Context) (*User, error) {
	a, err := Get[struct {
		User *User `json:"user"`
	}](ctx, c, "/api/auth/session")
	return a.User, err
}

// SignOut ends the session.
func (c *Client) SignOut(ctx context.Context) error {
	return c.form(ctx, "/api/auth/signout", url.Values{})
}

// Cookie is a cookie of the sign-in.
type Cookie = http.Cookie

// Cookies returns the cookies of the sign-in, for a web view or to keep them.
// Whoever has them is signed in as the user.
func (c *Client) Cookies() []*http.Cookie { return c.jar.Cookies(c.base) }

// Restore signs in with cookies that were kept.
func (c *Client) Restore(kept []*http.Cookie) {
	for _, k := range kept {
		k.Path, k.Secure, k.HttpOnly = "/", c.base.Scheme == "https", true
		k.Expires = time.Now().Add(30 * 24 * time.Hour) // the server decides
	}
	c.jar.SetCookies(c.base, kept)
}
