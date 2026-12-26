package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// tell sends a change whose answer says nothing the caller needs.
func (c *Client) tell(ctx context.Context, method, path string, body any) error {
	a, err := Send[struct{ NotApplied bool }](ctx, c, method, path, body)
	if err == nil && a.NotApplied {
		return ErrNotApplied
	}
	return err
}

// Held is what the user may do in the tenant they work in. It is only for
// showing: the server checks every request.
type Held struct {
	Super  bool     `json:"is_super_admin"`
	Rights []string `json:"permissions"`
}

// Has reports whether the user has one of some rights.
func (h Held) Has(any ...string) bool {
	return h.Super || slices.ContainsFunc(any, func(r string) bool { return slices.Contains(h.Rights, r) })
}

// Held reads the rights of the user.
func (c *Client) Held(ctx context.Context) (Held, error) {
	return read[Held](ctx, c, "/api/v1/rbac/effective")
}

// Provider is the id of the tenant that runs the server. Every other tenant is
// a customer.
const Provider = "default"

// The kinds of customers.
const (
	Datacenters = "iaas" // gets virtual datacenters on the clusters of the provider
	OwnClusters = "msp"  // has clusters of its own, which the provider looks after
)

// Tenant is a customer, or the provider itself.
type Tenant struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	Kind        string    `json:"operatingModel"` // "" for the provider
	First       *int      `json:"vmidRangeStart"` // the ids its new guests get, or nil
	Last        *int      `json:"vmidRangeEnd"`
	Tokens      bool      `json:"apiSelfService"` // it may make API tokens
	Catalog     bool      `json:"builtInCatalog"` // it sees the built-in images
	Created     time.Time `json:"createdAt"`
}

func (t Tenant) path() string { return "/api/v1/tenants/" + url.PathEscape(t.ID) }

// Tenants lists the tenants by name, with the provider.
func (c *Client) Tenants(ctx context.Context) ([]Tenant, error) {
	return read[[]Tenant](ctx, c, "/api/v1/tenants")
}

// SaveTenant makes a tenant, or changes the one with the id. Its kind stays as
// it was made.
func (c *Client) SaveTenant(ctx context.Context, t Tenant) error {
	body := map[string]any{"name": t.Name, "slug": t.Slug, "description": t.Description, "apiSelfService": t.Tokens, "builtInCatalog": t.Catalog}
	if t.Kind != "" { // the provider has no ids of its own
		body["vmidRangeStart"], body["vmidRangeEnd"] = t.First, t.Last
	}
	if t.ID != "" {
		return c.tell(ctx, http.MethodPut, t.path(), body)
	}
	body["operatingModel"] = t.Kind
	return c.tell(ctx, http.MethodPost, "/api/v1/tenants", body)
}

// EnableTenant lets the members of a tenant in, or signs them out and keeps
// them out.
func (c *Client) EnableTenant(ctx context.Context, t Tenant, on bool) error {
	return c.tell(ctx, http.MethodPut, t.path(), map[string]any{"enabled": on})
}

// DeleteTenant deletes a tenant. The server refuses while it has virtual
// datacenters.
func (c *Client) DeleteTenant(ctx context.Context, t Tenant) error {
	return c.tell(ctx, http.MethodDelete, t.path(), nil)
}

// Member is a user of a tenant.
type Member struct {
	ID      string `json:"id"`
	Email   string `json:"email"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Home    bool   `json:"is_default"` // where they work after they sign in
	Super   bool   `json:"is_super_admin"`
	Roles   []struct {
		Name string `json:"name"`
	} `json:"rbac_roles"`
	Joined time.Time `json:"joined_at"`
}

// Members lists the users of a tenant.
func (c *Client) Members(ctx context.Context, t Tenant) ([]Member, error) {
	return read[[]Member](ctx, c, t.path()+"/users")
}

// AddMember lets a user into a tenant. home makes it the one they work in.
func (c *Client) AddMember(ctx context.Context, t Tenant, user, role string, home bool) error {
	body := map[string]any{"userId": user, "isDefault": home}
	if role != "" {
		body["roleId"] = role
	}
	return c.tell(ctx, http.MethodPost, t.path()+"/users", body)
}

// RemoveMember takes a user out of a tenant, with the roles they have there.
func (c *Client) RemoveMember(ctx context.Context, t Tenant, user string) error {
	return c.tell(ctx, http.MethodDelete, t.path()+"/users?userId="+url.QueryEscape(user), nil)
}

// GroupRole gives a role to the members of a group of an identity provider. In
// a virtual datacenter it holds only there.
type GroupRole struct {
	Group  string `json:"group"`
	Tenant string `json:"tenant"`
	VDC    string `json:"vdc"`
	Role   string `json:"role"`
}

// Named is something to choose by its name.
type Named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SSO is the sign-in of a tenant at an identity provider of its own.
type SSO struct {
	Configured    bool     `json:"configured"`
	Enabled       bool     `json:"enabled"`
	Name          string   `json:"provider_name"`
	Issuer        string   `json:"issuer_url"`
	ClientID      string   `json:"client_id"`
	HasSecret     bool     `json:"hasClientSecret"`
	Scopes        string   `json:"scopes"`
	Authorization string   `json:"authorization_url"`
	Token         string   `json:"token_url"`
	UserInfo      string   `json:"userinfo_url"`
	ClaimEmail    string   `json:"claim_email"`
	ClaimName     string   `json:"claim_name"`
	ClaimGroups   string   `json:"claim_groups"`
	Provision     bool     `json:"auto_provision"`
	DefaultRole   string   `json:"default_role"`
	Passwords     bool     `json:"show_local_login"`
	Redirect      bool     `json:"force_sso_redirect"`
	NeedGroup     bool     `json:"require_group"`
	Strategy      string   `json:"group_mapping_strategy"` // first_match or cumulative
	Domains       []string `json:"allowed_domains"`
	SelfService   bool     `json:"self_service"`      // the tenant sets it up itself
	Trusted       bool     `json:"trusted_endpoints"` // may be an address inside the provider's network
	ProxyURL      string   `json:"proxy_url"`
	ProxyUser     string   `json:"proxy_username"`
	ProxyBypass   string   `json:"proxy_bypass"`

	// What the identity provider must know.
	Callback string `json:"callback_url"`
	Login    string `json:"login_url"`

	Roles []Named `json:"roles"`
	VDCs  []Named `json:"vdcs"`

	Mapping []GroupRole `json:"-"`
	Raw     string      `json:"group_role_mapping"`
}

func ssoOf(t Tenant) string { return "/api/v1/auth/oidc/connections/" + url.PathEscape(t.ID) }

// SSO reads how the members of a tenant sign in at its identity provider.
func (c *Client) SSO(ctx context.Context, t Tenant) (SSO, error) {
	v, err := read[SSO](ctx, c, ssoOf(t))
	if err == nil && v.Raw != "" {
		err = json.Unmarshal([]byte(v.Raw), &v.Mapping)
	}
	return v, err
}

// SaveSSO saves it. An empty secret keeps the one the server has.
func (c *Client) SaveSSO(ctx context.Context, t Tenant, v SSO, secret string) error {
	rows := []GroupRole{}
	for _, m := range v.Mapping {
		m.Tenant = t.ID
		rows = append(rows, m)
	}
	body := map[string]any{
		"enabled": v.Enabled, "provider_name": v.Name, "issuer_url": v.Issuer, "client_id": v.ClientID, "scopes": v.Scopes,
		"authorization_url": v.Authorization, "token_url": v.Token, "userinfo_url": v.UserInfo, "claim_email": v.ClaimEmail, "claim_name": v.ClaimName, "claim_groups": v.ClaimGroups,
		"auto_provision": v.Provision, "default_role": v.DefaultRole, "show_local_login": v.Passwords, "force_sso_redirect": v.Redirect, "require_group": v.NeedGroup,
		"group_role_mapping": rows, "group_mapping_strategy": v.Strategy, "allowed_domains": append([]string{}, v.Domains...), "self_service": v.SelfService, "trusted_endpoints": v.Trusted,
		// The server forgets the proxy when these are not sent.
		"proxy_url": v.ProxyURL, "proxy_username": v.ProxyUser, "proxy_bypass": v.ProxyBypass,
	}
	if secret != "" {
		body["client_secret"] = secret
	}
	return c.tell(ctx, http.MethodPut, ssoOf(t), body)
}

// DeleteSSO forgets the identity provider of a tenant.
func (c *Client) DeleteSSO(ctx context.Context, t Tenant) error {
	return c.tell(ctx, http.MethodDelete, ssoOf(t), nil)
}

// TrySSO reads what an identity provider says about itself, without saving
// anything.
func (c *Client) TrySSO(ctx context.Context, issuer string) (problem string, err error) {
	a, err := Send[struct {
		OK    bool   `json:"success"`
		Error string `json:"error"`
	}](ctx, c, http.MethodPost, "/api/v1/auth/oidc/test", map[string]any{"issuer_url": issuer})
	if err == nil && !a.OK {
		problem = a.Error
	}
	return problem, err
}
