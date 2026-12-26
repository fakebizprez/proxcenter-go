package client

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OwnFactor is the second factor of who is signed in.
type OwnFactor struct {
	On       bool       `json:"enabled"`
	Since    *time.Time `json:"enrolledAt"`
	Left     int        `json:"recoveryCodesRemaining"`
	Password bool       `json:"passwordRequired"` // the account has a password, which a change asks for
}

// OwnFactor reads the second factor of who is signed in.
func (c *Client) OwnFactor(ctx context.Context) (OwnFactor, error) {
	return read[OwnFactor](ctx, c, "/api/v1/auth/2fa/status")
}

// Proof shows again who someone is. A code is one of the authenticator app or a
// recovery code, and works once.
type Proof struct{ Password, Code string }

func (p Proof) body() map[string]any {
	return map[string]any{"password": p.Password, "totpCode": p.Code}
}

// NewFactor is a second factor that is not in use yet.
type NewFactor struct {
	Secret  string `json:"secret"`
	Address string `json:"otpauthUrl"`
	Token   string `json:"enrollToken"` // good for ten minutes
	Picture string `json:"qrDataUrl"`
}

// PNG is a picture of the address, for the camera of a phone.
func (f NewFactor) PNG() ([]byte, error) {
	_, text, _ := strings.Cut(f.Picture, ";base64,")
	return base64.StdEncoding.DecodeString(text)
}

// proved puts the answers about a proof into words. A wrong password is no end
// of the session, although the server answers 401.
func proved(err error) error {
	var no *Error
	if !errors.As(err, &no) {
		return err
	}
	switch no.Message {
	case "Re-authentication failed":
		return errPassword
	case "invalid_code":
		return errors.New("The code of the new app is wrong. Check that the clock of your phone is right.") //nolint:staticcheck // a sentence for the user
	case "enroll_token_expired":
		return errors.New("This took too long. Start again.") //nolint:staticcheck // a sentence for the user
	}
	return err
}

// StartFactor makes a second factor. Who has one must prove who they are.
func (c *Client) StartFactor(ctx context.Context, p Proof) (NewFactor, error) {
	a, err := Send[data[NewFactor]](ctx, c, http.MethodPost, "/api/v1/auth/2fa/enroll/start", p.body())
	return a.Data, proved(err)
}

type codes struct {
	Codes []string `json:"recoveryCodes"`
}

// FinishFactor puts a second factor to use, with a code that was made from it.
// It returns the recovery codes, which are never shown again.
func (c *Client) FinishFactor(ctx context.Context, f NewFactor, code string, p Proof) ([]string, error) {
	body := p.body()
	body["enrollToken"], body["code"] = f.Token, code
	a, err := Send[data[codes]](ctx, c, http.MethodPost, "/api/v1/auth/2fa/enroll/verify", body)
	return a.Data.Codes, proved(err)
}

// NewRecoveryCodes replaces the recovery codes.
func (c *Client) NewRecoveryCodes(ctx context.Context, p Proof) ([]string, error) {
	a, err := Send[data[codes]](ctx, c, http.MethodPost, "/api/v1/auth/2fa/recovery-codes/regenerate", p.body())
	return a.Data.Codes, proved(err)
}

// DropFactor removes the second factor.
func (c *Client) DropFactor(ctx context.Context, p Proof) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/auth/2fa/disable", p.body())
	return proved(err)
}

// Session is a place where someone is signed in.
type Session struct {
	ID      string    `json:"id"`
	Here    bool      `json:"current"`
	Browser string    `json:"browser"`
	System  string    `json:"os"`
	Program string    `json:"userAgent"`
	IP      string    `json:"ipAddress"`
	Since   time.Time `json:"createdAt"`
	Last    time.Time `json:"lastSeenAt"`
}

const ownSessions = "/api/v1/auth/sessions"

// Sessions lists where the user is signed in.
func (c *Client) Sessions(ctx context.Context) ([]Session, error) {
	return read[[]Session](ctx, c, ownSessions)
}

// EndSession signs the user out in one place.
func (c *Client) EndSession(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, ownSessions+"/"+url.PathEscape(id), nil)
	return err
}

// EndOtherSessions signs the user out everywhere but here.
func (c *Client) EndOtherSessions(ctx context.Context) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, ownSessions, nil)
	return err
}

// Rename gives a user another name. Everyone may do so for themselves.
func (c *Client) Rename(ctx context.Context, id, name string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, user(id), map[string]any{"name": name})
	return err
}

// OwnTenants lists the tenants the user can work in.
func (c *Client) OwnTenants(ctx context.Context) ([]Named, error) {
	return read[[]Named](ctx, c, "/api/v1/auth/me/tenants")
}

// WorkIn makes another tenant the one the user works in, here and wherever else
// they are signed in.
func (c *Client) WorkIn(ctx context.Context, tenant string) error {
	c.EndTurn()
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/auth/switch-tenant", map[string]string{"tenantId": tenant})
	return err
}

// Post is a message for everyone, or for some tenants or roles.
type Post struct {
	ID         string     `json:"id,omitempty"`
	Text       string     `json:"message"`
	Background string     `json:"bgColor"`
	Color      string     `json:"fgColor"`
	Closable   bool       `json:"dismissible"`
	On         bool       `json:"enabled"`
	From       *time.Time `json:"startsAt"`
	Until      *time.Time `json:"endsAt"`
	For        string     `json:"targetKind"` // "all", "tenants" or "roles"
	Targets    []string   `json:"targetIds"`
}

const posts = "/api/v1/settings/broadcast"

// Posts lists all messages, for who writes them.
func (c *Client) Posts(ctx context.Context) ([]Post, error) { return read[[]Post](ctx, c, posts) }

// SavePost writes or changes a message.
func (c *Client) SavePost(ctx context.Context, p Post) error {
	method, path := http.MethodPost, posts
	if p.ID != "" {
		method, path = http.MethodPut, path+"/"+url.PathEscape(p.ID)
	}
	p.ID, p.Targets = "", append([]string{}, p.Targets...)
	p.From, p.Until = inUTC(p.From), inUTC(p.Until)
	_, err := Send[struct{}](ctx, c, method, path, p)
	return err
}

// inUTC is a time as the server takes it: it refuses one whose day is another
// in UTC.
func inUTC(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	return new(t.UTC())
}

// DeletePost deletes a message.
func (c *Client) DeletePost(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, posts+"/"+url.PathEscape(id), nil)
	return err
}

// Notice is a message as its readers see it.
type Notice struct {
	ID         string    `json:"id"`
	Text       string    `json:"message"`
	Background string    `json:"bgColor"`
	Color      string    `json:"fgColor"`
	Closable   bool      `json:"dismissible"`
	Changed    time.Time `json:"updatedAt"`
}

// Notices lists the messages for who is signed in.
func (c *Client) Notices(ctx context.Context) ([]Notice, error) {
	return read[[]Notice](ctx, c, "/api/v1/broadcasts/active")
}
