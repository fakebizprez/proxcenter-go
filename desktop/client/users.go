package client

import (
	"context"
	"encoding/json"
	"errors"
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
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	System      bool     `json:"is_system"`
	Users       int      `json:"user_count"`
	Audience    string   `json:"audience"` // one of those below, or "" for a role of one tenant
	Everyone    bool     `json:"publish_all"`
	Tenants     []string `json:"published_tenants"` // the customers it is for, unless it is for all
	Holds       []Hold   `json:"default_scopes"`    // where it holds unless who gives it says so; none for everywhere
	Rights      []Right  `json:"permissions"`
}

// Who a role of the provider is for.
const (
	ForProvider = "provider"     // its own people, for its own things
	ForDesk     = "service_desk" // its own people, in the tenants of customers
	ForTenants  = "tenant"       // customers, who give it to their people
)

// Hold is a place where a role holds.
type Hold struct {
	Kind   string `json:"scopeType"`
	Target string `json:"scopeTarget"`
}

// Lost says how many people lose a role in a tenant.
type Lost struct {
	Tenant string `json:"tenant_name"`
	Count  int    `json:"count"`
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
	return c.saveRole(ctx, id, map[string]any{"name": name, "description": description, "permissions": rights})
}

func (c *Client) saveRole(ctx context.Context, id string, body map[string]any) error {
	method, path := http.MethodPost, "/api/v1/rbac/roles"
	if id != "" {
		method, path = http.MethodPatch, path+"/"+url.PathEscape(id)
	}
	_, err := Send[struct{}](ctx, c, method, path, body)
	return err
}

// DefineRole makes or changes a role with who it is for. When customers lose
// it, the server first tells how many people that is, and changes nothing
// until sure is set.
func (c *Client) DefineRole(ctx context.Context, r Role, sure bool) (lost []Lost, err error) {
	rights := make([]string, len(r.Rights))
	for i, v := range r.Rights {
		rights[i] = v.ID
	}
	body := map[string]any{"name": r.Name, "description": r.Description, "permissions": rights, "default_scopes": append([]Hold{}, r.Holds...)}
	if r.Audience != "" {
		body["audience"] = r.Audience
		if r.Audience != ForProvider {
			body["publish_all"], body["published_tenants"] = r.Everyone, append([]string{}, r.Tenants...)
		}
	}
	if sure {
		body["confirm_revoke"] = true
	}
	err = c.saveRole(ctx, r.ID, body)
	var refused *Error
	if errors.As(err, &refused) && refused.Code == "REVOKE_CONFIRMATION_REQUIRED" {
		var by struct {
			Revoked []Lost `json:"revoked"`
		}
		if json.Unmarshal(refused.Body, &by) == nil && len(by.Revoked) > 0 {
			return by.Revoked, nil
		}
	}
	return nil, err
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
	OneNode    = "node"       // cluster:node
	OneGuest   = "vm"         // cluster:node:kind:id
	OneTag     = "tag"
	OnePool    = "pool"
	OneStorage = "storage" // cluster:storage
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

// Grant is a role that is given to a user.
type Grant struct {
	User   string     `json:"user_id"`
	Role   string     `json:"role_id"`
	Scope  string     `json:"scope_type"`
	Target string     `json:"scope_target,omitempty"`
	Tenant string     `json:"tenant_id,omitempty"` // "" for the one that is open
	Until  *time.Time `json:"expires_at,omitempty"`
}

// GiveRole gives a user a role.
func (c *Client) GiveRole(ctx context.Context, id, role, scope, target string) error {
	return c.Give(ctx, Grant{User: id, Role: role, Scope: scope, Target: target})
}

// Give gives a user a role.
func (c *Client) Give(ctx context.Context, g Grant) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/rbac/assignments", g)
	return err
}

// TakeRole takes a role away again.
func (c *Client) TakeRole(ctx context.Context, assignment string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/rbac/assignments/"+url.PathEscape(assignment), nil)
	return err
}

// Helper is someone of the provider who has one role in the tenants of many
// customers.
type Helper struct {
	ID   string `json:"id"`
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"user"`
	Role     Role       `json:"role"`
	Everyone bool       `json:"all_tenants"` // all customers the role is for, also later ones
	Tenants  []string   `json:"tenant_ids"`
	Reached  []Named    `json:"tenants"` // where it holds now
	Until    *time.Time `json:"expires_at"`
}

const helpers = "/api/v1/rbac/service-desk-assignments"

// Helpers lists the people of the help desk.
func (c *Client) Helpers(ctx context.Context) ([]Helper, error) {
	return read[[]Helper](ctx, c, helpers)
}

// SaveHelper gives a user a role of the help desk, or changes where and how long
// they have it.
func (c *Client) SaveHelper(ctx context.Context, h Helper) error {
	method, path, body := http.MethodPost, helpers, map[string]any{"all_tenants": h.Everyone, "tenant_ids": append([]string{}, h.Tenants...), "expires_at": h.Until}
	if h.ID != "" {
		method, path = http.MethodPatch, path+"/"+url.PathEscape(h.ID)
	} else {
		body["user_id"], body["role_id"] = h.User.ID, h.Role.ID
	}
	_, err := Send[struct{}](ctx, c, method, path, body)
	return err
}

// RemoveHelper takes a role of the help desk away.
func (c *Client) RemoveHelper(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, helpers+"/"+url.PathEscape(id), nil)
	return err
}

// DemandFactor makes a user set up a second factor at the next sign-in, or takes
// that back. Demanding it ends the sessions of someone who has none.
func (c *Client) DemandFactor(ctx context.Context, id string, demand bool) error {
	what := "clear-requirement"
	if demand {
		what = "require"
	}
	return c.tell(ctx, http.MethodPost, "/api/v1/admin/users/"+url.PathEscape(id)+"/2fa/"+what, nil)
}

// SignedIn is a session of anyone.
type SignedIn struct {
	Session
	Email  string `json:"userEmail"`
	Tenant string `json:"tenantName"`
}

const everySession = "/api/v1/admin/sessions"

// AllSessions lists who is signed in, on the whole server.
func (c *Client) AllSessions(ctx context.Context) ([]SignedIn, error) {
	return read[[]SignedIn](ctx, c, everySession)
}

// EndAny ends one session, and the kubectl access of its user.
func (c *Client) EndAny(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodDelete, everySession+"/"+url.PathEscape(id), nil)
}

// EndAll signs everyone out, the caller too.
func (c *Client) EndAll(ctx context.Context) error {
	return c.tell(ctx, http.MethodDelete, everySession, nil)
}
