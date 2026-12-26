package users

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/password"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const minPassword = 8

type membership struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default bool   `json:"isDefault"`
}

type listed struct {
	ID         string       `json:"id"`
	Email      string       `json:"email"`
	Name       *string      `json:"name"`
	Role       string       `json:"role"`
	Provider   string       `json:"auth_provider"`
	LocalLogin bool         `json:"local_login_allowed"`
	Enabled    bool         `json:"enabled"`
	TOTP       bool         `json:"totp_enabled"`
	MustEnroll bool         `json:"require_2fa_enrollment"`
	LastLogin  *web.Time    `json:"last_login_at"`
	Created    web.Time     `json:"created_at"`
	Updated    web.Time     `json:"updated_at"`
	SuperAdmin bool         `json:"is_super_admin"`
	Sessions   int          `json:"active_session_count"`
	Tenants    []membership `json:"tenants"`
}

// list answers with the users of the tenant, or with all of them for the
// provider. Protected users are left out for everyone but a super admin, and a
// customer tenant does not learn of the other tenants of its users. Service
// accounts have their own page.
func list(c *api.Call) error {
	if err := c.CanGlobally("admin.users.view"); err != nil {
		return err
	}
	super, err := rbac.Super(c)
	if err != nil {
		return err
	}
	lastUse, signIn := c.Sessions.Alive()
	rows, err := c.DB.Query(c.Context(), `
		SELECT u.id, u.email, u.name, u.role, u.auth_provider, u.local_login_allowed, u.enabled, u.totp_enabled, u.require_2fa_enrollment,
			u.last_login_at, u.created_at, u.updated_at,
			EXISTS (SELECT 1 FROM rbac_user_roles a WHERE a.user_id = u.id AND a.role_id = $3 AND (a.expires_at IS NULL OR a.expires_at > now() AT TIME ZONE 'UTC')),
			(SELECT count(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.last_seen_at >= $5 AND s.created_at >= $6),
			(SELECT coalesce(jsonb_agg(jsonb_build_object('id', t.id, 'name', t.name, 'isDefault', m.is_default)), '[]')
			 FROM user_tenants m JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = u.id AND ($1 = 'default' OR m.tenant_id = $1))
		FROM users u
		WHERE NOT u.service_account AND ($1 = 'default' OR EXISTS (SELECT 1 FROM user_tenants m WHERE m.user_id = u.id AND m.tenant_id = $1))
			AND ($2 OR NOT EXISTS (SELECT 1 FROM rbac_user_roles a WHERE a.user_id = u.id AND a.role_id = ANY($4) AND (a.expires_at IS NULL OR a.expires_at > now() AT TIME ZONE 'UTC')))
		ORDER BY u.created_at DESC`, c.Caller.Tenant, super, authz.SuperAdminRole, authz.ProtectedRoles, lastUse, signIn)
	if err != nil {
		return fmt.Errorf("list the users: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[listed])
	if err != nil {
		return fmt.Errorf("list the users: %w", err)
	}
	var answer struct {
		Data []listed `json:"data"`
		Meta struct {
			Total  int `json:"total"`
			Admins int `json:"adminCount"`
		} `json:"meta"`
	}
	for _, u := range found {
		slices.SortFunc(u.Tenants, func(a, b membership) int {
			if a.Default != b.Default {
				if a.Default {
					return -1
				}
				return 1
			}
			return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Name, b.Name))
		})
		if u.Role == "admin" {
			answer.Meta.Admins++
		}
	}
	answer.Data, answer.Meta.Total = found, len(found)
	return c.JSON(http.StatusOK, answer)
}

// account is a stored user, as one route shows it.
type account struct {
	ID         string    `json:"id"`
	Email      string    `json:"email"`
	Name       *string   `json:"name"`
	Role       string    `json:"role"`
	Provider   string    `json:"auth_provider"`
	LocalLogin bool      `json:"local_login_allowed"`
	Enabled    bool      `json:"enabled"`
	LastLogin  *web.Time `json:"last_login_at"`
	Created    web.Time  `json:"created_at"`
	Updated    web.Time  `json:"updated_at"`

	hasPassword bool
}

// external reports whether an identity provider signs the user in.
func (a account) external() bool { return a.Provider == "oidc" || a.Provider == "ldap" }

// load returns a user the caller may act on. In a transaction, nobody else
// changes the user until it ends.
func load(c *api.Call, db rbac.DB, id string) (account, error) {
	var a account
	if _, err := rbac.Reachable(c, db, id); err != nil {
		return a, err
	}
	lock := ""
	if _, ok := db.(pgx.Tx); ok {
		lock = " FOR UPDATE"
	}
	err := db.QueryRow(c.Context(), `SELECT id, email, name, role, auth_provider, local_login_allowed, enabled, last_login_at, created_at, updated_at, password IS NOT NULL
		FROM users WHERE id = $1 AND NOT service_account`+lock, id).
		Scan(&a.ID, &a.Email, &a.Name, &a.Role, &a.Provider, &a.LocalLogin, &a.Enabled, &a.LastLogin, &a.Created, &a.Updated, &a.hasPassword)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, errNoUser
	}
	if err != nil {
		return a, fmt.Errorf("look up a user: %w", err)
	}
	return a, nil
}

func read(c *api.Call) error {
	if err := c.CanGlobally("admin.users.view"); err != nil {
		return err
	}
	a, err := load(c, c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": a})
}

// tokens answers with the tokens a user made that still work, for whoever is
// about to disable or delete the account.
func tokens(c *api.Call) error {
	if err := c.CanGlobally("admin.users"); err != nil {
		return err
	}
	if _, err := rbac.Reachable(c, c.DB, c.Param("id")); err != nil {
		return err
	}
	found, err := c.Tokens.ListMadeBy(c.Context(), c.Param("id"), tokenTenant(c))
	if err != nil {
		return err
	}
	type token struct {
		ID         string          `json:"id"`
		Name       string          `json:"name"`
		Prefix     string          `json:"token_prefix"`
		Tenant     string          `json:"tenant_id"`
		TenantName *string         `json:"tenant_name"`
		Scopes     json.RawMessage `json:"scopes"`
		LastUsed   *web.Time       `json:"last_used_at"`
		Expires    *web.Time       `json:"expires_at"`
		Created    web.Time        `json:"created_at"`
	}
	data := make([]token, len(found))
	for i, t := range found {
		data[i] = token{t.ID, t.Name, t.Prefix, t.TenantID, t.Tenant.Name, t.Scopes, t.LastUsed, t.Expires, t.Created}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": data})
}

// tokenTenant limits a customer tenant to the tokens it has.
func tokenTenant(c *api.Call) string {
	if c.Caller.Tenant == authz.DefaultTenant {
		return ""
	}
	return c.Caller.Tenant
}

var address = regexp.MustCompile(`^[^\s\pZ\x{feff}@]+@[^\s\pZ\x{feff}@][^\s\pZ\x{feff}@.]*\.[^\s\pZ\x{feff}@]+$`)

func badRequest(message string) error { return api.Refuse(http.StatusBadRequest, message) }

var errLongName = badRequest("A name has 200 characters at most.")

// create adds a user without any right. Node makes the user a super admin in
// the free edition with one tenant. Go never does: an administrator grants a
// role afterwards.
func create(c *api.Call) error {
	if err := c.CanGlobally("admin.users"); err != nil {
		return err
	}
	var body *struct {
		Email    any `json:"email"`
		Password any `json:"password"`
		Name     any `json:"name"`
		Tenants  any `json:"tenantIds"`
	}
	if err := c.Decode(&body); err != nil {
		return err
	}
	if body == nil {
		return api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	if !truthy(body.Email) || !truthy(body.Password) {
		return badRequest("Email and password are required")
	}
	email, _ := body.Email.(string)
	if length(email) > 254 || !address.MatchString(email) {
		return badRequest("Invalid email format")
	}
	secret, ok := body.Password.(string)
	if !ok {
		return api.Refuse(http.StatusInternalServerError, "The password must be text")
	}
	if length(secret) < minPassword {
		return badRequest("Password must be at least 8 characters")
	}
	email = strings.ToLower(email)
	if strings.HasSuffix(email, "@service-account.invalid") {
		return badRequest("This address is reserved for service accounts")
	}
	var name *string
	if truthy(body.Name) {
		s, ok := body.Name.(string)
		if !ok {
			return api.Refuse(http.StatusInternalServerError, "The name must be text")
		}
		if session.LongName(s) {
			return errLongName
		}
		name = &s
	}
	var taken bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, email).Scan(&taken); err != nil {
		return fmt.Errorf("look for the email address: %w", err)
	}
	if taken {
		return badRequest("This email is already in use")
	}
	tenants := []string{c.Caller.Tenant}
	if asked, ok := body.Tenants.([]any); ok && c.Caller.Tenant == authz.DefaultTenant {
		if tenants = texts(asked); len(tenants) == 0 {
			return badRequest("At least one tenant must be selected")
		}
		var known int
		if err := c.DB.QueryRow(c.Context(), `SELECT count(*) FROM tenants WHERE id = ANY($1)`, tenants).Scan(&known); err != nil {
			return fmt.Errorf("look up the tenants: %w", err)
		}
		if known != len(tenants) {
			return badRequest("One or more tenants were not found")
		}
	}

	id, hash, at := ids.Nano(21), password.Hash(secret), time.Now().UTC().Truncate(time.Millisecond)
	err := c.Tx(func(tx pgx.Tx) error {
		_, err := tx.Exec(c.Context(), `INSERT INTO users (id, email, password, name, role, auth_provider, enabled, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 'user', 'credentials', true, $5, $5)`, id, email, hash, name, at)
		if err != nil {
			return err
		}
		for i, t := range tenants {
			if _, err := tx.Exec(c.Context(), `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, $3, $4)`, id, t, i == 0, at); err != nil {
				return err
			}
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "create", Category: "users", ResourceType: "user", ResourceID: id, ResourceName: email,
			Details: map[string]any{"name": name, "superAdminGranted": false},
		})
		return err
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.ConstraintName == "users_email_key" {
		return badRequest("This email is already in use")
	}
	if err != nil {
		return fmt.Errorf("add a user: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": struct {
		ID       string   `json:"id"`
		Email    string   `json:"email"`
		Name     *string  `json:"name"`
		Provider string   `json:"auth_provider"`
		Enabled  int      `json:"enabled"`
		Created  web.Time `json:"created_at"`
	}{id, email, name, "credentials", 1, web.Time{Time: at}}})
}

// truthy tells whether JavaScript treats a decoded value as true.
func truthy(v any) bool {
	if n, ok := v.(json.Number); ok {
		f, _ := n.Float64()
		return f != 0
	}
	return v != nil && v != "" && v != false
}

// length counts as JavaScript does.
func length(s string) int { return len(utf16.Encode([]rune(s))) }

// texts keeps the texts of a list that are not empty.
func texts(list []any) []string {
	out := []string{}
	for _, v := range list {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func tenantsOf(ctx context.Context, db rbac.DB, user string) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT tenant_id FROM user_tenants WHERE user_id = $1 ORDER BY joined_at, tenant_id`, user)
	if err != nil {
		return nil, fmt.Errorf("list the tenants of a user: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the tenants of a user: %w", err)
	}
	return found, nil
}
