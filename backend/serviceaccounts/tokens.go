package serviceaccounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
)

// issued is a new secret. This answer is the only place that ever shows it.
type issued struct {
	Token  apitoken.Token `json:"token"`
	Secret string         `json:"secret"`
}

var (
	errNoToken      = api.Refuse(http.StatusNotFound, "API token not found")
	errDisabled     = api.Refuse(http.StatusConflict, "The service account is disabled")
	errNoAccess     = api.Refuse(http.StatusForbidden, "Tenant not accessible")
	errCannotVerify = api.Refuse(http.StatusServiceUnavailable, "Unable to verify the scopes you can grant")
)

func refuseScope(status int, message, scope string) error {
	return &api.Refusal{Status: status, Body: struct {
		Error string `json:"error"`
		Scope string `json:"scope"`
	}{message, scope}}
}

func listTokens(c *api.Call) error {
	if err := mayRead(c); err != nil {
		return err
	}
	a, err := changeable(c, c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	tokens, err := c.Tokens.ListOf(c.Context(), a.ID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": tokens})
}

// request reads what someone wants of a new token, and refuses what no token
// of the tenant can have.
func request(c *api.Call, body any, tenant string) (apitoken.Request, error) {
	req, refusal := c.Tokens.ParseRequest(body)
	if refusal != nil {
		return req, refusal
	}
	return req, mintable(c, tenant, req)
}

func mintable(c *api.Call, tenant string, req apitoken.Request) error {
	refusal, err := c.Tokens.Mintable(c.Context(), tenant, req)
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	return nil
}

// minter is the user who answers for a new secret: the caller, or the user
// whose rights bound the calling token.
func minter(c *api.Call) string {
	if c.Caller.Kind == principal.Token {
		return c.Caller.CreatorID
	}
	return c.Caller.UserID
}

// mayMint refuses a secret for an account that would open more than the caller
// has: a token hands out only scopes it carries, the person behind it is in the
// tenant of the account and holds the scopes there, and the account holds them
// too.
func mayMint(c *api.Call, a account, scopes []string, connections principal.Connections) error {
	if c.Caller.Kind == principal.Token {
		if i := slices.IndexFunc(scopes, func(s string) bool { return !apitoken.Carries(c.Caller.Scopes, s) }); i >= 0 {
			return refuseScope(http.StatusForbidden, "An API token cannot grant a scope it does not carry", scopes[i])
		}
	}
	user := minter(c)
	if user == "" {
		return api.Refuse(http.StatusForbidden, "Unable to verify the scopes you can grant")
	}
	failed := func(err error) error {
		c.Log.Error("cannot look up the rights behind a token", "error", err)
		return errCannotVerify
	}
	member, err := c.Tenants.HasAccess(c.Context(), user, a.Tenant)
	if err != nil {
		return failed(err)
	}
	if !member {
		return errNoAccess
	}
	missing, err := c.Tokens.NotHeld(c.Context(), user, a.Tenant, scopes, connections)
	if err != nil {
		return failed(err)
	}
	if len(missing) > 0 {
		return refuseScope(http.StatusForbidden, "You cannot grant a scope you do not hold", missing[0])
	}
	if missing, err = c.Tokens.NotHeld(c.Context(), a.ID, a.Tenant, scopes, connections); err != nil {
		return failed(err)
	}
	if len(missing) > 0 {
		return refuseScope(http.StatusBadRequest, "The service account does not hold this scope: grant it a role that does first", missing[0])
	}
	return nil
}

func addToken(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	a, err := changeable(c, c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	if !a.Enabled {
		return errDisabled
	}
	body, _ := decode(c)
	req, err := request(c, body, a.Tenant)
	if err != nil {
		return err
	}
	if err := mayMint(c, a, req.Scopes, req.Connections); err != nil {
		return err
	}
	token, secret, err := c.Tokens.Create(c.Context(), a.Tenant, req, minter(c), a.ID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": issued{token, secret}})
}

// tokenOf returns a token of a service account.
func tokenOf(c *api.Call, a account) (apitoken.Token, error) {
	token, err := c.Tokens.Get(c.Context(), c.Param("tokenId"))
	if errors.Is(err, apitoken.ErrNotFound) || err == nil && (token.ServiceAccountID == nil || *token.ServiceAccountID != a.ID) {
		return token, errNoToken
	}
	return token, err
}

func removeToken(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	a, err := changeable(c, c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	token, err := tokenOf(c, a)
	if err != nil {
		return err
	}
	return deleteToken(c, token.ID)
}

func deleteToken(c *api.Call, id string) error {
	if err := c.Tokens.Delete(c.Context(), id); errors.Is(err, apitoken.ErrNotFound) {
		return errNoToken
	} else if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": deleted{id, true}})
}

func scopesOf(token apitoken.Token) ([]string, error) {
	var scopes []string
	if err := json.Unmarshal(token.Scopes, &scopes); err != nil {
		return nil, fmt.Errorf("read the scopes of API token %s: %w", token.ID, err)
	}
	return scopes, nil
}

func rotate(c *api.Call, id string) error {
	token, secret, err := c.Tokens.Rotate(c.Context(), id, minter(c))
	if errors.Is(err, apitoken.ErrNotFound) {
		return errNoToken
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": issued{token, secret}})
}

func rotateToken(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	a, err := changeable(c, c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	token, err := tokenOf(c, a)
	if err != nil {
		return err
	}
	if !a.Enabled {
		return errDisabled
	}
	scopes, err := scopesOf(token)
	if err != nil {
		return err
	}
	if err := mayMint(c, a, scopes, token.Connections); err != nil {
		return err
	}
	return rotate(c, token.ID)
}

// registerSettings adds the routes for every token, those of people too. They
// take a session only.
func registerSettings(k *api.Kit) {
	const base = "/api/v1/settings/api-tokens"
	one := &audit.Route{Category: "api_tokens", ResourceType: "api_token", ResourceParam: "id"}
	k.Path(base, map[string]api.Route{
		"GET":  {Do: listAll},
		"POST": {Do: addOne, Audit: &audit.Route{Category: "api_tokens", ResourceType: "api_token"}},
	})
	k.Path(base+"/{id}", map[string]api.Route{"DELETE": {Do: removeOne, Audit: one}})
	k.Path(base+"/{id}/rotate", map[string]api.Route{"POST": {Do: rotateOne, Audit: one}})
	k.Path(base+"/grantable-scopes", map[string]api.Route{"GET": {Do: grantable}})
}

// seesAll reports whether the caller sees the tokens of every tenant.
func seesAll(c *api.Call) (bool, error) {
	super, err := rbac.Super(c)
	return super || c.Caller.Tenant == authz.DefaultTenant, err
}

func listAll(c *api.Call) error {
	if err := mayWrite(c); err != nil { // reading needs the same permission
		return err
	}
	all, err := seesAll(c)
	if err != nil {
		return err
	}
	tenant := c.Caller.Tenant
	if all {
		tenant = ""
	}
	tokens, err := c.Tokens.List(c.Context(), tenant)
	if err != nil {
		return err
	}
	hidden, err := hiddenTokens(c)
	if err != nil {
		return err
	}
	tokens = slices.DeleteFunc(tokens, hidden)
	return c.JSON(http.StatusOK, map[string]any{"data": tokens})
}

// mayGrant refuses scopes that the caller does not hold in the tenant.
func mayGrant(c *api.Call, tenant string, scopes []string, connections principal.Connections, message string) error {
	missing, err := c.Tokens.NotHeld(c.Context(), c.Caller.UserID, tenant, scopes, connections)
	if err != nil {
		c.Log.Error("cannot look up the rights behind a token", "error", err)
		return errCannotVerify
	}
	if len(missing) > 0 {
		return refuseScope(http.StatusForbidden, message, missing[0])
	}
	return nil
}

// inTenant refuses a tenant the caller is not in. A super admin is in all.
func inTenant(c *api.Call, tenant string) error {
	ok, err := c.Tenants.HasAccess(c.Context(), c.Caller.UserID, tenant)
	if err == nil && !ok {
		err = errNoAccess
	}
	return err
}

func addOne(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	body, ok := decode(c)
	if !ok {
		return bad("Invalid JSON body")
	}
	// The body is checked before the tenant, and what the tenant allows after.
	req, refusal := c.Tokens.ParseRequest(body)
	if refusal != nil {
		return refusal
	}
	fields, _ := body.(map[string]any)
	tenant, _ := fields["tenantId"].(string)
	if tenant == "" {
		tenant = c.Caller.Tenant
	}
	var enabled bool
	if err := c.DB.QueryRow(c.Context(), `SELECT enabled FROM tenants WHERE id = $1`, tenant).Scan(&enabled); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("look up a tenant: %w", err)
	}
	if !enabled {
		return bad("Target tenant is disabled or missing")
	}
	if err := inTenant(c, tenant); err != nil {
		return err
	}
	if err := mintable(c, tenant, req); err != nil {
		return err
	}
	if err := mayGrant(c, tenant, req.Scopes, req.Connections, "You cannot grant a scope you do not hold"); err != nil {
		return err
	}
	token, secret, err := c.Tokens.Create(c.Context(), tenant, req, c.Caller.UserID, "")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": issued{token, secret}})
}

// hiddenTokens returns what tells the tokens that only a super admin manages:
// those that act for a service account or a user with a protected role. People
// always see their own.
func hiddenTokens(c *api.Call) (func(apitoken.Token) bool, error) {
	super, err := rbac.Super(c)
	if err != nil || super {
		return func(apitoken.Token) bool { return false }, err
	}
	protected, err := rbac.ProtectedUsers(c.Context(), c.DB)
	return func(t apitoken.Token) bool {
		owner := t.ServiceAccountID
		if owner == nil {
			owner = t.CreatedByUserID
		}
		return owner != nil && *owner != c.Caller.UserID && slices.Contains(protected, *owner)
	}, err
}

// visible returns a token the caller may manage.
func visible(c *api.Call) (apitoken.Token, error) {
	token, err := c.Tokens.Get(c.Context(), c.Param("id"))
	if errors.Is(err, apitoken.ErrNotFound) {
		return token, errNoToken
	}
	if err != nil {
		return token, err
	}
	all, err := seesAll(c)
	if err != nil {
		return token, err
	}
	if !all && token.TenantID != c.Caller.Tenant {
		return token, errNoToken
	}
	hidden, err := hiddenTokens(c)
	if err != nil {
		return token, err
	}
	if hidden(token) {
		return token, errNoToken
	}
	return token, nil
}

// Managed returns the token in the path of a request, when the caller may manage
// it. Another package has a setting for each token.
func Managed(c *api.Call) (apitoken.Token, error) {
	if err := mayWrite(c); err != nil {
		return apitoken.Token{}, err
	}
	return visible(c)
}

// CouldMake refuses a caller who could not make a token such as this one: who is
// not in its tenant, or does not hold its scopes there.
func CouldMake(c *api.Call, token apitoken.Token) error {
	if err := inTenant(c, token.TenantID); err != nil {
		return err
	}
	scopes, err := scopesOf(token)
	if err != nil {
		return err
	}
	return mayGrant(c, token.TenantID, scopes, token.Connections, "You cannot open a token carrying a scope you do not hold")
}

func removeOne(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	token, err := visible(c)
	if err != nil {
		return err
	}
	return deleteToken(c, token.ID)
}

func rotateOne(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	token, err := visible(c)
	if err != nil {
		return err
	}
	if token.Revoked != nil {
		return api.Refuse(http.StatusConflict, "A revoked token cannot be rotated: delete it and create a new one")
	}
	if err := inTenant(c, token.TenantID); err != nil {
		return err
	}
	scopes, err := scopesOf(token)
	if err != nil {
		return err
	}
	if err := mayGrant(c, token.TenantID, scopes, token.Connections, "You cannot rotate a token carrying a scope you do not hold"); err != nil {
		return err
	}
	return rotate(c, token.ID)
}

// grantable lists the scopes the caller could put on a token.
func grantable(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	q := c.R.URL.Query()
	tenant := q.Get("tenantId")
	if tenant == "" {
		tenant = c.Caller.Tenant
	}
	id := q.Get("serviceAccountId")
	if id != "" {
		a, err := reachable(c, c.DB, id)
		if err != nil {
			return err
		}
		tenant = a.Tenant
	}
	connections := principal.Connections{}
	for _, v := range strings.Split(q.Get("connectionIds"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			connections.IDs = append(connections.IDs, v)
		}
	}
	connections.All = len(connections.IDs) == 0

	scopes := apitoken.Offered(tenant, connections)
	without := func(missing []string) {
		scopes = slices.DeleteFunc(scopes, func(s string) bool { return slices.Contains(missing, s) })
	}
	if id != "" {
		missing, err := c.Tokens.NotHeld(c.Context(), id, tenant, scopes, connections)
		if err != nil {
			return err
		}
		without(missing)
	}
	if err := inTenant(c, tenant); err != nil {
		return err
	}
	missing, err := c.Tokens.NotHeld(c.Context(), c.Caller.UserID, tenant, scopes, connections)
	if err != nil {
		return err
	}
	without(missing)
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"grantable": append([]string{}, scopes...)}})
}
