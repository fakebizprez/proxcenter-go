package users

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/password"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const tokenOnCreator = "An API token cannot change or delete the account of its creator"

func forbidden(message string) error { return api.Refuse(http.StatusForbidden, message) }

func withCode(status int, message, code string) error {
	return &api.Refusal{Status: status, Body: struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{message, code}}
}

// change updates an account, its tenants and its roles. Unlike Node, it makes
// all changes or none.
func change(c *api.Call) error {
	id := c.Param("id")
	var body map[string]any
	if err := c.Decode(&body); err != nil {
		return err
	}
	if body == nil {
		return api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	self := c.Caller.Kind == principal.Session && c.Caller.UserID == id
	if c.Caller.Kind == principal.Token {
		// A leaked token must not turn into a way to sign in.
		if c.Caller.CreatorID == id {
			return forbidden(tokenOnCreator)
		}
		if has(body, "password") || has(body, "localLoginAllowed") {
			return forbidden("An API token cannot set the password or the emergency access of an existing account")
		}
	}
	// Everyone may change their own name and password.
	own := self
	for field := range body {
		own = own && (field == "name" || field == "password")
	}
	if !own {
		if err := c.CanGlobally("admin.users"); err != nil {
			return err
		}
	}
	if self && body["enabled"] == false {
		return badRequest("You cannot disable your own account")
	}

	var answer struct {
		account
		Tokens int `json:"api_tokens_deleted"`
	}
	err := c.Tx(func(tx pgx.Tx) error {
		u, err := load(c, tx, id)
		if err != nil {
			return err
		}
		e, err := edit(c, tx, u, self, body)
		if err != nil {
			return err
		}
		if answer.account, err = e.save(c, tx, u); err != nil {
			return err
		}
		answer.Tokens = len(e.tokens)
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "update", Category: "users", ResourceType: "user", ResourceID: id, ResourceName: answer.Email, Details: e.details(),
		})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true, "data": answer})
}

func has(body map[string]any, field string) bool { _, ok := body[field]; return ok }

// edits is what a request changes. A field sent with its current value is not
// a change: writing it would undo what someone else changed meanwhile.
type edits struct {
	setName        bool
	name           *string
	enabled        *bool
	localLogin     *bool
	password       string // the new hash
	removePassword bool

	added, removed []string // tenants, nil when they were not asked for
	setTenants     bool

	setRole     bool
	role        string // "" to take the roles away
	roleTenants int

	deleteTokens bool
	tokens       []apitoken.Removed
}

// edit checks a request and applies the parts about tenants and roles.
func edit(c *api.Call, tx pgx.Tx, u account, self bool, body map[string]any) (*edits, error) {
	ctx, e := c.Context(), &edits{deleteTokens: body["deleteApiTokens"] == true}
	provider := c.Caller.Tenant == authz.DefaultTenant
	if !provider && !self {
		if desk, err := rbac.DeskAccount(ctx, tx, u.ID); err != nil {
			return nil, err
		} else if desk {
			return nil, rbac.ErrDeskAccount
		}
	}

	localLogin := u.LocalLogin
	if v, sent := body["localLoginAllowed"]; sent {
		var ok bool
		if localLogin, ok = v.(bool); !ok {
			return nil, badRequest("localLoginAllowed must be a boolean")
		}
		if localLogin != u.LocalLogin {
			e.localLogin = &localLogin
		}
	}
	if v, sent := body["name"]; sent {
		name, ok := v.(string)
		if !ok && v != nil {
			return nil, api.Refuse(http.StatusInternalServerError, "The name must be text")
		}
		if e.setName = (v == nil) != (u.Name == nil) || v != nil && name != *u.Name; e.setName && v != nil {
			if session.LongName(name) {
				return nil, errLongName
			}
			e.name = &name
		}
	}
	if v, sent := body["enabled"]; sent && truthy(v) != u.Enabled {
		enabled := truthy(v)
		e.enabled = &enabled
	}
	newPassword := truthy(body["password"])

	if !provider && !self && (newPassword || e.enabled != nil || e.setName || e.localLogin != nil) {
		// The account is one for all its tenants, so one of them cannot change it.
		var shared bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id <> $2)`, u.ID, c.Caller.Tenant).Scan(&shared); err != nil {
			return nil, fmt.Errorf("look for other tenants: %w", err)
		}
		if shared {
			return nil, withCode(http.StatusForbidden, "This user also belongs to other tenants; their account is managed by the provider", "SHARED_ACCOUNT")
		}
	}
	if e.localLogin != nil {
		if super, err := rbac.Super(c); err != nil {
			return nil, err
		} else if !super {
			return nil, forbidden("Only a super admin may change emergency access")
		}
		e.removePassword = !localLogin && u.external() && u.hasPassword
	}
	if newPassword {
		if u.external() && !localLogin {
			return nil, forbidden("The password is managed by the identity provider (OIDC/LDAP) and cannot be set here.")
		}
		secret, ok := body["password"].(string)
		if !ok {
			return nil, api.Refuse(http.StatusInternalServerError, "The password must be text")
		}
		if length(secret) < minPassword {
			return nil, badRequest("Password must be at least 8 characters")
		}
		if !self {
			// Whoever sets a password can sign in with it.
			if err := rbac.HoldsAllOf(c, tx, u.ID); err != nil {
				return nil, err
			}
		}
		e.password, e.removePassword = password.Hash(secret), false
	}

	var tenants []string
	if asked, ok := body["tenantIds"].([]any); ok {
		tenants, e.setTenants = texts(asked), true
	}
	if v, sent := body["roleId"]; sent {
		e.setRole = true
		e.role, _ = v.(string)
		if err := checkRole(c, tx, u.ID, self, provider, e, tenants); err != nil {
			return nil, err
		}
	}
	if e.setTenants {
		if !provider {
			return nil, forbidden("Tenant assignments can only be edited from the provider tenant")
		}
		if err := e.moveTenants(c, tx, u.ID, tenants); err != nil {
			return nil, err
		}
	}
	if e.setRole {
		if err := e.replaceRoles(c, tx, u.ID); err != nil {
			return nil, err
		}
	}
	if !e.setName && e.enabled == nil && e.localLogin == nil && e.password == "" && !e.setTenants && !e.setRole && !e.deleteTokens &&
		!has(body, "name") && !has(body, "enabled") && !has(body, "localLoginAllowed") {
		return nil, badRequest("No changes provided")
	}
	return e, nil
}

// checkRole refuses a role that may not be given in every tenant the user will
// be in.
func checkRole(c *api.Call, tx pgx.Tx, user string, self, provider bool, e *edits, tenants []string) error {
	switch {
	case !provider:
		return forbidden("Cross-tenant role propagation is only available from the provider tenant")
	case self:
		return badRequest("You cannot change your own roles")
	case e.role == "":
		return nil
	case slices.Contains(authz.ProtectedRoles, e.role):
		return forbidden("Protected roles can't be assigned through this endpoint")
	}
	if !e.setTenants {
		var err error
		if tenants, err = tenantsOf(c.Context(), tx, user); err != nil {
			return err
		}
	}
	if len(tenants) == 0 {
		tenants = []string{authz.DefaultTenant}
	}
	for _, t := range tenants {
		if err := rbac.Check(c, tx, rbac.Grant{Role: e.role, Tenant: t, User: user, Scope: authz.Scope{Type: authz.ScopeInherit}}); err != nil {
			return err
		}
	}
	return nil
}

func (e *edits) moveTenants(c *api.Call, tx pgx.Tx, user string, wanted []string) error {
	current, err := tenantsOf(c.Context(), tx, user)
	if err != nil {
		return err
	}
	e.added, e.removed = []string{}, []string{}
	for _, t := range wanted {
		if !slices.Contains(current, t) && !slices.Contains(e.added, t) {
			if err := tenant.AddMemberTx(c.Context(), tx, user, t, false); err != nil {
				return err
			}
			e.added = append(e.added, t)
		}
	}
	for _, t := range current {
		if !slices.Contains(wanted, t) {
			if err := tenant.RemoveMemberTx(c.Context(), tx, user, t); err != nil {
				return err
			}
			e.removed = append(e.removed, t)
		}
	}
	return nil
}

// replaceRoles gives the user one role in every tenant. Taking the roles away
// keeps the protected ones, which only the assignments page removes. The roles
// of the service desk follow their own assignments.
func (e *edits) replaceRoles(c *api.Call, tx pgx.Tx, user string) error {
	ctx := c.Context()
	keep := authz.ProtectedRoles
	if e.role != "" {
		keep = nil
		// Locked, so that two super admins cannot demote each other at once.
		rows, err := tx.Query(ctx, `SELECT user_id FROM rbac_user_roles WHERE role_id = $1 AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC') ORDER BY id FOR UPDATE`, authz.SuperAdminRole)
		if err != nil {
			return fmt.Errorf("list the super admins: %w", err)
		}
		supers, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("list the super admins: %w", err)
		}
		if slices.Contains(supers, user) && !slices.ContainsFunc(supers, func(s string) bool { return s != user }) {
			return withCode(http.StatusConflict, "Cannot demote the last super_admin. Grant role_super_admin to another user first.", "LAST_SUPER_ADMIN")
		}
	}
	tenants, err := tenantsOf(ctx, tx, user)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM rbac_user_roles WHERE user_id = $1 AND NOT starts_with(id, 'sd_') AND role_id <> ALL(coalesce($2::text[], '{}'))`, user, keep); err != nil {
		return fmt.Errorf("take roles away: %w", err)
	}
	e.roleTenants = len(tenants)
	if e.role == "" {
		return nil
	}
	for _, t := range tenants {
		_, err := tx.Exec(ctx, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_by, granted_at) VALUES ($1, $2, $3, 'inherit', $4, nullif($5, ''), $6)`,
			"tenant_role_"+t+"_"+user+"_"+ids.Nano(6), user, e.role, t, c.Caller.UserID, time.Now().UTC().Truncate(time.Millisecond))
		if err != nil {
			return fmt.Errorf("give a role: %w", err)
		}
	}
	return nil
}

// save writes the account and ends its sessions when its credentials changed.
func (e *edits) save(c *api.Call, tx pgx.Tx, u account) (account, error) {
	ctx := c.Context()
	if e.deleteTokens {
		var err error
		if e.tokens, err = c.Tokens.DeleteMadeBy(ctx, tx, u.ID, tokenTenant(c)); err != nil {
			return u, err
		}
	}
	if e.setName {
		u.Name = e.name
	}
	u.Enabled = *cmp.Or(e.enabled, &u.Enabled)
	u.LocalLogin = *cmp.Or(e.localLogin, &u.LocalLogin)
	if e.setName || e.enabled != nil || e.localLogin != nil || e.password != "" {
		u.Updated.Time = time.Now().UTC().Truncate(time.Millisecond)
		_, err := tx.Exec(ctx, `UPDATE users SET name = $2, enabled = $3, local_login_allowed = $4, updated_at = $5,
			password = CASE WHEN $7 THEN NULL ELSE coalesce(nullif($6, ''), password) END WHERE id = $1`,
			u.ID, u.Name, u.Enabled, u.LocalLogin, u.Updated.Time, e.password, e.removePassword)
		if err != nil {
			return u, fmt.Errorf("change a user: %w", err)
		}
	}
	if e.password != "" || e.removePassword || e.enabled != nil && !*e.enabled {
		// Whoever stole a session loses it too.
		if _, err := signOut(ctx, tx, u.ID); err != nil {
			return u, err
		}
	}
	return u, nil
}

func (e *edits) details() map[string]any {
	d := map[string]any{}
	if e.setName {
		d["name"] = e.name
	}
	if e.enabled != nil {
		d["enabled"] = *e.enabled
	}
	if e.password != "" {
		d["passwordChanged"] = true
	}
	if e.localLogin != nil {
		d["localLoginAllowed"] = *e.localLogin
	}
	if e.removePassword {
		d["passwordRemoved"] = true
	}
	if len(e.added)+len(e.removed) > 0 {
		d["tenants"] = map[string]any{"added": e.added, "removed": e.removed}
	}
	if e.setRole {
		var applied *string
		if e.role != "" {
			applied = &e.role
		}
		d["role"] = map[string]any{"applied": applied, "tenantCount": e.roleTenants}
	}
	if e.deleteTokens {
		d["apiTokensDeleted"] = deleted(e.tokens)
	}
	return d
}

// deleted names tokens by their prefix, which is what the page shows.
func deleted(tokens []apitoken.Removed) map[string]any {
	prefixes := make([]string, len(tokens))
	for i, t := range tokens {
		prefixes[i] = t.Prefix
	}
	return map[string]any{"count": len(tokens), "prefixes": prefixes}
}

// remove deletes a user. A customer tenant only takes the user out of itself,
// unless no other tenant is left.
func remove(c *api.Call) error {
	if err := c.CanGlobally("admin.users"); err != nil {
		return err
	}
	id := c.Param("id")
	if c.Caller.Kind == principal.Token && c.Caller.CreatorID == id {
		return forbidden(tokenOnCreator)
	}
	provider := c.Caller.Tenant == authz.DefaultTenant
	var tokens []apitoken.Removed
	err := c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		u, err := load(c, tx, id)
		if err != nil {
			return err
		}
		if c.Caller.UserID == id {
			return badRequest("You cannot delete your own account")
		}
		if !provider {
			if desk, err := rbac.DeskAccount(ctx, tx, id); err != nil {
				return err
			} else if desk {
				return rbac.ErrDeskAccount
			}
		}
		details := map[string]any{}
		if c.R.URL.Query().Get("deleteApiTokens") == "true" {
			// Before the user, whose tokens stay otherwise and lose their maker.
			if tokens, err = c.Tokens.DeleteMadeBy(ctx, tx, id, tokenTenant(c)); err != nil {
				return err
			}
			details["apiTokensDeleted"] = deleted(tokens)
		}
		from := "" // every tenant
		if !provider {
			var last bool
			if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id <> $2)`, id, c.Caller.Tenant).Scan(&last); err != nil {
				return fmt.Errorf("look for other tenants: %w", err)
			}
			if !last {
				from = c.Caller.Tenant
			}
		}
		for _, table := range []string{"rbac_user_roles", "rbac_user_permissions", "user_tenants"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE user_id = $1 AND ($2 = '' OR tenant_id = $2)`, id, from); err != nil {
				return fmt.Errorf("take a user out of a tenant: %w", err)
			}
		}
		if from == "" {
			if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id); err != nil {
				return fmt.Errorf("delete a user: %w", err)
			}
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "delete", Category: "users", ResourceType: "user", ResourceID: id, ResourceName: u.Email, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		Success bool `json:"success"`
		Tokens  int  `json:"api_tokens_deleted"`
	}{true, len(tokens)})
}
