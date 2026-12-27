// Package serviceaccounts has the routes that manage service accounts and API
// tokens. A service account is a user that can only sign in with a token.
package serviceaccounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes. The license check of the API access option is left
// out: every install has it.
func Register(k *api.Kit) {
	account := &audit.Route{Category: "api_tokens", ResourceType: "service_account", ResourceParam: "id"}
	token := &audit.Route{Category: "api_tokens", ResourceType: "api_token", ResourceParam: "tokenId"}
	const base = "/api/v1/service-accounts"
	k.Path(base, map[string]api.Route{
		"GET":  {Do: list, Token: "service-accounts-list"},
		"POST": {Do: add, Token: "service-account-create", Audit: &audit.Route{Category: "api_tokens", ResourceType: "service_account", ResourceNameBodyField: "name"}},
	})
	k.Path(base+"/{id}", map[string]api.Route{
		"GET":    {Do: read, Token: "service-account-get"},
		"PATCH":  {Do: change, Token: "service-account-update", Audit: account},
		"DELETE": {Do: remove, Token: "service-account-delete", Audit: account},
	})
	k.Path(base+"/{id}/tokens", map[string]api.Route{
		"GET":  {Do: listTokens, Token: "service-account-tokens-list"},
		"POST": {Do: addToken, Token: "service-account-token-create", Audit: &audit.Route{Category: "api_tokens", ResourceType: "api_token", ResourceNameBodyField: "name"}},
	})
	k.Path(base+"/{id}/tokens/{tokenId}", map[string]api.Route{"DELETE": {Do: removeToken, Token: "service-account-token-delete", Audit: token}})
	k.Path(base+"/{id}/tokens/{tokenId}/rotate", map[string]api.Route{"POST": {Do: rotateToken, Token: "service-account-token-rotate", Audit: token}})
	registerSettings(k)
}

type assignment struct {
	ID       string  `json:"id"`
	Role     string  `json:"roleId"`
	RoleName string  `json:"roleName"`
	Color    *string `json:"color"`
	Scope    string  `json:"scopeType"`
	Target   *string `json:"scopeTarget"`
}

type account struct {
	ID          string       `json:"id"`
	Tenant      string       `json:"tenantId"`
	TenantName  string       `json:"tenantName"`
	Name        string       `json:"name"`
	Description *string      `json:"description"`
	Enabled     bool         `json:"enabled"`
	Created     web.Time     `json:"createdAt"`
	Roles       []assignment `json:"roles"`
	Tokens      int          `json:"tokenCount"`
	LastUsed    *web.Time    `json:"lastUsedAt"`
}

var errNoAccount = api.Refuse(http.StatusNotFound, "Service account not found")

func accounts(ctx context.Context, db rbac.DB, where string, args ...any) ([]account, error) {
	rows, err := db.Query(ctx, `SELECT u.id, u.tenant_id,
			coalesce((SELECT t.name FROM user_tenants m JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = u.id AND m.tenant_id = u.tenant_id), u.tenant_id),
			coalesce(u.name, u.id), u.description, u.enabled, u.created_at,
			(SELECT coalesce(jsonb_agg(jsonb_build_object('id', a.id, 'roleId', r.id, 'roleName', r.name, 'color', r.color, 'scopeType', a.scope_type, 'scopeTarget', a.scope_target)
				ORDER BY a.granted_at), '[]') FROM rbac_user_roles a JOIN rbac_roles r ON r.id = a.role_id WHERE a.user_id = u.id),
			(SELECT count(*) FROM api_tokens WHERE service_account_id = u.id), (SELECT max(last_used_at) FROM api_tokens WHERE service_account_id = u.id)
		FROM users u WHERE u.service_account AND `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list the service accounts: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[account])
	if err != nil {
		return nil, fmt.Errorf("list the service accounts: %w", err)
	}
	return found, nil
}

// may refuses a caller without the permission, and one whose tenant the
// provider manages.
func may(c *api.Call, permission string) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	refusal, err := c.Tokens.SelfService(c.Context(), c.Caller.Tenant)
	if err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	return nil
}

func mayRead(c *api.Call) error  { return may(c, "admin.apitokens.view") }
func mayWrite(c *api.Call) error { return may(c, "admin.apitokens") }

// reachable returns a service account of the caller's tenant, or of any tenant
// for the provider.
func reachable(c *api.Call, db rbac.DB, id string) (account, error) {
	found, err := accounts(c.Context(), db, `u.id = $1 AND ($2 = 'default' OR u.tenant_id = $2)`, id, c.Caller.Tenant)
	if err != nil {
		return account{}, err
	}
	if len(found) == 0 {
		return account{}, errNoAccount
	}
	return found[0], nil
}

// changeable is reachable for a change. Only a super admin changes an account
// with a protected role; for anyone else it does not exist. An account may
// still manage its own tokens.
func changeable(c *api.Call, db rbac.DB, id string) (account, error) {
	a, err := reachable(c, db, id)
	if err != nil || c.Caller.ServiceAccountID == id {
		return a, err
	}
	super, err := rbac.Super(c)
	if err != nil || super {
		return a, err
	}
	is, err := rbac.Protected(c.Context(), db, id)
	if err == nil && is {
		err = errNoAccount
	}
	return a, err
}

func list(c *api.Call) error {
	if err := mayRead(c); err != nil {
		return err
	}
	found, err := accounts(c.Context(), c.DB, `($1 = 'default' OR u.tenant_id = $1) ORDER BY u.tenant_id, u.name`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": found})
}

func read(c *api.Call) error {
	if err := mayRead(c); err != nil {
		return err
	}
	a, err := reachable(c, c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": a})
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// readBody reads a JSON object. A list has no field that these routes know.
func readBody(c *api.Call) (map[string]any, error) {
	body, _ := decode(c)
	switch v := body.(type) {
	case map[string]any:
		return v, nil
	case []any:
		return map[string]any{}, nil
	}
	return nil, bad("Invalid JSON body")
}

// decode reads the body with plain numbers, as apitoken.ParseRequest wants
// them.
func decode(c *api.Call) (any, bool) {
	var raw json.RawMessage
	var v any
	if err := c.Decode(&raw); err != nil {
		return nil, false
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, false
	}
	return v, true
}

// length counts as JavaScript does.
func length(s string) int { return len(utf16.Encode([]rune(s))) }

func parseName(v any) (string, error) {
	name, _ := v.(string)
	if name = strings.TrimSpace(name); name == "" {
		return "", bad("name is required")
	}
	if length(name) > 64 {
		return "", bad("name is limited to 64 characters")
	}
	return name, nil
}

func parseDescription(v any) (*string, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, bad("description must be a string")
	}
	if s = strings.TrimSpace(s); length(s) > 500 {
		return nil, bad("description is limited to 500 characters")
	}
	if s == "" {
		return nil, nil
	}
	return &s, nil
}

// checkName refuses a name that another account of the tenant has. The lock
// makes two requests for one name take turns.
func checkName(ctx context.Context, tx pgx.Tx, tenant, name, except string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('service account names of ' || $1::text))`, tenant); err != nil {
		return fmt.Errorf("lock the names of service accounts: %w", err)
	}
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE service_account AND tenant_id = $1 AND lower(name) = lower($2) AND id <> $3)`, tenant, name, except).Scan(&taken); err != nil {
		return fmt.Errorf("look for the name of a service account: %w", err)
	}
	if taken {
		return api.Refuse(http.StatusConflict, `A service account named "`+name+`" already exists in this tenant`)
	}
	return nil
}

func add(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	body, err := readBody(c)
	if err != nil {
		return err
	}
	errNoTenant := api.Refuse(http.StatusNotFound, "Tenant not found")
	tenant := c.Caller.Tenant
	if named, _ := body["tenantId"].(string); named != "" && named != tenant {
		if tenant != authz.DefaultTenant {
			return errNoTenant
		}
		tenant = named
	}
	name, err := parseName(body["name"])
	if err != nil {
		return err
	}
	description, err := parseDescription(body["description"])
	if err != nil {
		return err
	}
	id, now := ids.Nano(21), time.Now().UTC().Truncate(time.Millisecond)
	var added account
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		var enabled bool
		err := tx.QueryRow(ctx, `SELECT enabled FROM tenants WHERE id = $1 FOR SHARE`, tenant).Scan(&enabled)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !enabled {
			return errNoTenant
		}
		if err != nil {
			return fmt.Errorf("look up a tenant: %w", err)
		}
		if err := checkName(ctx, tx, tenant, name, ""); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, name, description, role, auth_provider, service_account, enabled, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, 'viewer', 'service_account', true, true, $6, $6)`,
			id, tenant, strings.ToLower(id)+"@service-account.invalid", name, description, now); err != nil {
			return fmt.Errorf("add a service account: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, $3)`, id, tenant, now); err != nil {
			return fmt.Errorf("add a service account to its tenant: %w", err)
		}
		added, err = reachable(c, tx, id)
		return err
	})
	if err != nil {
		return err
	}
	audit.Made(c.Context(), "service_account", added.ID, added.Name)
	return c.JSON(http.StatusCreated, map[string]any{"data": added})
}

// notItself refuses a token that wants to change the account it acts as.
func notItself(c *api.Call) error {
	if c.Caller.Kind == principal.Token && c.Caller.ServiceAccountID == c.Param("id") {
		return api.Refuse(http.StatusForbidden, "An API token cannot change or delete its own service account")
	}
	return nil
}

func change(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	var changed account
	err := c.Tx(func(tx pgx.Tx) error {
		// Locked before it is read, because every field is written back.
		if _, err := tx.Exec(c.Context(), `SELECT 1 FROM users WHERE id = $1 AND service_account FOR UPDATE`, c.Param("id")); err != nil {
			return fmt.Errorf("lock a service account: %w", err)
		}
		a, err := changeable(c, tx, c.Param("id"))
		if err != nil {
			return err
		}
		audit.Called(c.Context(), a.Name)
		if err := notItself(c); err != nil {
			return err
		}
		body, err := readBody(c)
		if err != nil {
			return err
		}
		if v, sent := body["name"]; sent {
			if a.Name, err = parseName(v); err != nil {
				return err
			}
			if err := checkName(c.Context(), tx, a.Tenant, a.Name, a.ID); err != nil {
				return err
			}
		}
		if v, sent := body["description"]; sent {
			if a.Description, err = parseDescription(v); err != nil {
				return err
			}
		}
		if v, sent := body["enabled"]; sent {
			var ok bool
			if a.Enabled, ok = v.(bool); !ok {
				return bad("enabled must be a boolean")
			}
		}
		if _, err := tx.Exec(c.Context(), `UPDATE users SET name = $2, description = $3, enabled = $4, updated_at = $5 WHERE id = $1`,
			a.ID, a.Name, a.Description, a.Enabled, time.Now().UTC().Truncate(time.Millisecond)); err != nil {
			return fmt.Errorf("change a service account: %w", err)
		}
		changed, err = reachable(c, tx, a.ID)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": changed})
}

// remove deletes an account. The database deletes its tokens, roles and
// membership with it.
func remove(c *api.Call) error {
	if err := mayWrite(c); err != nil {
		return err
	}
	id := c.Param("id")
	err := c.Tx(func(tx pgx.Tx) error {
		a, err := changeable(c, tx, id)
		if err != nil {
			return err
		}
		audit.Called(c.Context(), a.Name)
		if err := notItself(c); err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM users WHERE id = $1 AND service_account`, id); err != nil {
			return fmt.Errorf("delete a service account: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": deleted{id, true}})
}

type deleted struct {
	ID      string `json:"id"`
	Deleted bool   `json:"deleted"`
}
