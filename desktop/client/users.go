package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Account is someone who can sign in, as administrators see them.
type Account struct {
	ID       string     `json:"id"`
	Email    string     `json:"email"`
	Name     string     `json:"name"`
	Provider string     `json:"auth_provider"`
	Enabled  bool       `json:"enabled"`
	Factor   bool       `json:"totp_enabled"` // has a second factor
	Super    bool       `json:"is_super_admin"`
	Sessions int        `json:"active_session_count"`
	Last     *time.Time `json:"last_login_at"`
}

// Accounts lists the users.
func (c *Client) Accounts(ctx context.Context) ([]Account, error) {
	return read[[]Account](ctx, c, "/api/v1/users")
}

// AddAccount makes a user, who has no right yet.
func (c *Client) AddAccount(ctx context.Context, name, email, password string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/users", map[string]any{"name": name, "email": email, "password": password})
	return err
}

func user(id string) string { return "/api/v1/users/" + url.PathEscape(id) }

// EnableAccount lets a user in, or keeps them out and ends their sessions.
func (c *Client) EnableAccount(ctx context.Context, id string, on bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, user(id), map[string]any{"enabled": on})
	return err
}

// SetPassword gives a user another password.
func (c *Client) SetPassword(ctx context.Context, id, password string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPatch, user(id), map[string]any{"password": password})
	return err
}

// DeleteAccount deletes a user.
func (c *Client) DeleteAccount(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, user(id), nil)
	return err
}

// EndSessions signs a user out everywhere.
func (c *Client) EndSessions(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/admin/users/"+url.PathEscape(id)+"/sessions", nil)
	return err
}

// RemoveFactor removes the second factor of a user who lost it.
func (c *Client) RemoveFactor(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/admin/users/"+url.PathEscape(id)+"/2fa/disable", nil)
	return err
}

// Role is a set of rights.
type Role struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	System      bool    `json:"is_system"`
	Users       int     `json:"user_count"`
	Audience    string  `json:"audience"` // tenant or service_desk when tenants get it too
	Rights      []Right `json:"permissions"`
}

// Right is one thing a role allows.
type Right struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Dangerous   bool   `json:"is_dangerous"`
}

// Rights lists everything a role can allow.
func (c *Client) Rights(ctx context.Context) ([]Right, error) {
	return read[[]Right](ctx, c, "/api/v1/rbac/permissions")
}

// SaveRole makes a role, or changes the one with the id.
func (c *Client) SaveRole(ctx context.Context, id, name, description string, rights []string) error {
	method, path := http.MethodPost, "/api/v1/rbac/roles"
	if id != "" {
		method, path = http.MethodPatch, path+"/"+url.PathEscape(id)
	}
	_, err := Send[struct{}](ctx, c, method, path, map[string]any{"name": name, "description": description, "permissions": rights})
	return err
}

// DeleteRole deletes a role that nobody has.
func (c *Client) DeleteRole(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/rbac/roles/"+url.PathEscape(id), nil)
	return err
}

// Roles lists the roles.
func (c *Client) Roles(ctx context.Context) ([]Role, error) {
	return read[[]Role](ctx, c, "/api/v1/rbac/roles")
}

// Where a role holds. The other kinds are those of the web interface.
const (
	Everywhere = "global"
	AsRole     = "inherit"    // where the role itself says
	OneCluster = "connection" // named by its id
)

// Assignment is a role someone has.
type Assignment struct {
	ID     string     `json:"id"`
	Role   Role       `json:"role"`
	Tenant string     `json:"tenant_name"`
	Scope  string     `json:"scope_type"`
	Target string     `json:"scope_target"`
	Until  *time.Time `json:"expires_at"`
}

// Assignments lists the roles of a user.
func (c *Client) Assignments(ctx context.Context, id string) ([]Assignment, error) {
	return read[[]Assignment](ctx, c, "/api/v1/rbac/assignments?user_id="+url.QueryEscape(id))
}

// GiveRole gives a user a role.
func (c *Client) GiveRole(ctx context.Context, id, role, scope, target string) error {
	body := map[string]any{"user_id": id, "role_id": role, "scope_type": scope}
	if target != "" {
		body["scope_target"] = target
	}
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/rbac/assignments", body)
	return err
}

// TakeRole takes a role away again.
func (c *Client) TakeRole(ctx context.Context, assignment string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/rbac/assignments/"+url.PathEscape(assignment), nil)
	return err
}
