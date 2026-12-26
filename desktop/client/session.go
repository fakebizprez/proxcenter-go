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

// form sends a form with the token that proves it comes from here. It returns
// where a browser would go next.
func (c *Client) form(ctx context.Context, path string, fields url.Values) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	form, err := Get[struct {
		Token string `json:"csrfToken"`
	}](ctx, c, "/api/auth/csrf")
	if err != nil {
		return "", err
	}
	fields.Set("csrfToken", form.Token)
	fields.Set("json", "true")
	a, err := answer[struct {
		URL string `json:"url"`
	}](ctx, c, request{method: http.MethodPost, path: path, body: strings.NewReader(fields.Encode()), kind: formKind, accept: "application/json"})
	return a.URL, err
}

// SignIn signs in with an email address and a password. It returns ErrCode when
// the user has a second factor and code is empty.
func (c *Client) SignIn(ctx context.Context, email, password, code string) (*User, error) {
	return c.signIn(ctx, "credentials", url.Values{"email": {email}, "password": {password}}, code)
}

// SignInDirectory is SignIn with an account of the LDAP directory.
func (c *Client) SignInDirectory(ctx context.Context, name, password, code string) (*User, error) {
	return c.signIn(ctx, "ldap", url.Values{"username": {name}, "password": {password}}, code)
}

func (c *Client) signIn(ctx context.Context, how string, fields url.Values, code string) (*User, error) {
	c.EndTurn()
	if code != "" {
		fields.Set("totpCode", code)
	}
	_, err := c.form(ctx, "/api/auth/callback/"+how, fields)
	var no *Error
	if errors.As(err, &no) && no.Message == "TOTP_REQUIRED" {
		return nil, ErrCode
	}
	if err != nil {
		return nil, err
	}
	return c.entered(ctx)
}

// entered returns who has just signed in.
func (c *Client) entered(ctx context.Context) (*User, error) {
	u, err := c.User(ctx)
	if err == nil && u == nil {
		err = errors.New("the server signed you in but keeps no session")
	}
	return u, err
}

// Journey is a sign-in at an identity provider. The user goes to Address in a
// web page and comes back to Back.
type Journey struct{ Address, Back string }

// Arrived reports whether an address is the way back.
func (j Journey) Arrived(address string) bool {
	at, err := url.Parse(address)
	if err != nil {
		return false
	}
	back, err := url.Parse(j.Back)
	return err == nil && at.Scheme == back.Scheme && strings.EqualFold(at.Host, back.Host) && at.Path == back.Path
}

// StartSSO begins a sign-in at an identity provider. The client keeps what
// proves later that the answer belongs to this sign-in.
func (c *Client) StartSSO(ctx context.Context, provider string) (Journey, error) {
	next, err := c.form(ctx, "/api/auth/signin/"+url.PathEscape(provider), url.Values{"callbackUrl": {"/"}})
	if err != nil {
		return Journey{}, denied(err)
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" {
		return Journey{}, errors.New("the server named no identity provider")
	}
	j := Journey{Address: next, Back: u.Query().Get("redirect_uri")}
	if j.Back == "" {
		return Journey{}, denied(&Error{Message: u.Query().Get("error")})
	}
	return j, nil
}

// FinishSSO signs in with the address the identity provider sent the user back
// to.
func (c *Client) FinishSSO(ctx context.Context, j Journey, address string) (*User, error) {
	at, err := url.Parse(address)
	if err != nil || !j.Arrived(address) {
		return nil, errors.New("the identity provider sent you somewhere else")
	}
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	// The server may be known here by another name than to the provider.
	path := at.EscapedPath()
	if at.RawQuery != "" {
		path += "?" + at.RawQuery
	}
	c.EndTurn()
	res, err := c.do(ctx, request{method: http.MethodGet, path: path, accept: "text/html"})
	var moved *Error
	switch {
	case err == nil:
		_ = res.Body.Close()
	case !errors.As(err, &moved) || moved.Status < 300 || moved.Status >= 400:
		return nil, err
	default:
		if to, err := url.Parse(moved.Location); err == nil && to.Query().Get("error") != "" {
			return nil, denied(&Error{Message: to.Query().Get("error")})
		}
	}
	return c.entered(ctx)
}

// denied puts the codes of a failed single sign-on into words.
func denied(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	switch e.Message {
	case "AccessDenied":
		return errors.New("your account may not use this server: ask your administrator")
	case "OAuthSignin":
		return errors.New("the server cannot reach the identity provider: the reason is in its log")
	case "Callback", "OAuthCallback":
		return errors.New("the identity provider did not sign you in: the reason is in the log of the server")
	}
	return err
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
	c.EndTurn()
	_, err := c.form(ctx, "/api/auth/signout", url.Values{})
	return err
}

// Cookie is a cookie of the sign-in.
type Cookie = http.Cookie

// Cookies returns the cookies of the sign-in, for a web view or to keep them.
// Whoever has them is signed in as the user.
func (c *Client) Cookies() []*http.Cookie { return c.jar.Cookies(c.base.Load()) }

// Restore signs in with cookies that were kept.
func (c *Client) Restore(kept []*http.Cookie) {
	c.EndTurn()
	c.restore(c.base.Load(), kept)
}

func (c *Client) restore(at *url.URL, kept []*http.Cookie) {
	for _, k := range kept {
		k.Path, k.Secure, k.HttpOnly = "/", at.Scheme == "https", true
		k.Expires = time.Now().Add(30 * 24 * time.Hour) // the server decides
	}
	c.jar.SetCookies(at, kept)
}
