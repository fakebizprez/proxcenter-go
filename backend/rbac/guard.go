// Package rbac has the routes that manage roles and who holds them, and the
// rules that every way of granting a role obeys.
package rbac

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// providerRoles are the built-in roles that a customer tenant must not have:
// they open pages about the provider's infrastructure.
var providerRoles = []string{"role_operator", "role_vm_admin", "role_viewer", "role_vm_user"}

// ForTenants reports whether a role can be for somebody in a whole customer
// tenant, as far as its id tells. The others are those of the provider, and those
// for the members of one Kubernetes project.
func ForTenants(id string) bool {
	return !slices.Contains(authz.ProtectedRoles, id) && !slices.Contains(providerRoles, id) && !slices.Contains(projectRoles, id)
}

// networkIdentity are the permissions to change a MAC address or a VLAN, which
// only a super admin grants.
var networkIdentity = []string{"vm.config.nic.mac", "vm.config.nic.vlan"}

// deskPrefix starts the ids of the assignments that follow a service desk
// assignment.
const deskPrefix = "sd_"

var (
	errNoUser = api.Refuse(http.StatusNotFound, "User not found")
	errNoRole = api.Refuse(http.StatusNotFound, "Role not found")
)

// ErrDeskAccount refuses to change an account of the provider's service desk
// from a customer tenant.
var ErrDeskAccount = &api.Refusal{Status: http.StatusForbidden, Body: struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}{"This is a provider service desk account; it is managed by the provider", "SERVICE_DESK_ACCOUNT"}}

// DB is the pool or a transaction.
type DB = authz.Querier

// Super reports whether the caller is a super admin. A token never is.
func Super(c *api.Call) (bool, error) {
	g, err := c.Grants()
	return g.IsSuperAdmin(), err
}

// ProtectedUsers lists the users who have a role that only a super admin may
// touch, in any tenant.
func ProtectedUsers(ctx context.Context, db DB) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT DISTINCT user_id FROM rbac_user_roles WHERE role_id = ANY($1) AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC')`, authz.ProtectedRoles)
	if err != nil {
		return nil, fmt.Errorf("list the protected users: %w", err)
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the protected users: %w", err)
	}
	return users, nil
}

// Protected reports whether a user has a role that only a super admin may
// touch, in any tenant.
func Protected(ctx context.Context, db DB, user string) (bool, error) {
	var is bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND role_id = ANY($2)
		AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC'))`, user, authz.ProtectedRoles).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("look for protected roles: %w", err)
	}
	return is, nil
}

// Untouchable refuses a protected user to everyone but a super admin, as if
// the user did not exist.
func Untouchable(c *api.Call, db DB, user string) error {
	super, err := Super(c)
	if err != nil || super {
		return err
	}
	is, err := Protected(c.Context(), db, user)
	if err != nil {
		return err
	}
	if is {
		return errNoUser
	}
	return nil
}

// Reachable returns the email address of a user the caller may act on, and the
// refusal otherwise: the user may not be protected, and must be in the tenant
// of the caller unless that is the provider. The caller must have checked the
// permission.
func Reachable(c *api.Call, db DB, user string) (email string, err error) {
	if err := Untouchable(c, db, user); err != nil {
		return "", err
	}
	err = db.QueryRow(c.Context(), `SELECT email FROM users WHERE id = $1
		AND ($2 = 'default' OR EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id = $2))`, user, c.Caller.Tenant).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNoUser
	}
	if err != nil {
		return "", fmt.Errorf("look up a user: %w", err)
	}
	return email, nil
}

// DeskAccount reports whether a user works for the provider's service desk. A
// customer tenant sees such a user among its members and must not change it.
func DeskAccount(ctx context.Context, db DB, user string) (bool, error) {
	var is bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_service_desk_assignments WHERE user_id = $1)
		OR EXISTS (SELECT 1 FROM rbac_user_roles a JOIN rbac_roles r ON r.id = a.role_id WHERE a.user_id = $1 AND r.audience = 'service_desk')`, user).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("look for service desk assignments: %w", err)
	}
	return is, nil
}

// role is a stored role, as the rules need it.
type role struct {
	id, name    string
	system      bool
	tenant      *string
	audience    *string
	publishAll  bool
	published   []string // tenants
	defaults    []byte   // default scopes
	permissions []string
}

func (r role) is(audience string) bool { return r.audience != nil && *r.audience == audience }

// assignable reports whether the ordinary routes may give the role in a tenant.
func (r role) assignable(tenant string) bool {
	switch {
	case r.system || r.tenant == nil:
		return true
	case r.audience == nil:
		return *r.tenant == tenant
	case r.is("provider"):
		return tenant == authz.DefaultTenant
	case r.is("service_desk") || tenant == authz.DefaultTenant:
		return false
	}
	return r.publishAll || slices.Contains(r.published, tenant)
}

func (r role) networkIdentity() bool {
	return slices.ContainsFunc(r.permissions, func(p string) bool { return slices.Contains(networkIdentity, p) })
}

// loadRole returns nil when there is no such role.
func loadRole(ctx context.Context, db DB, id string) (*role, error) {
	var r role
	err := db.QueryRow(ctx, `SELECT id, name, is_system, tenant_id, audience, publish_all, default_scopes,
			ARRAY(SELECT tenant_id FROM rbac_role_publications WHERE role_id = r.id ORDER BY 1),
			ARRAY(SELECT permission_id FROM rbac_role_permissions WHERE role_id = r.id ORDER BY 1)
		FROM rbac_roles r WHERE id = $1`, id).Scan(&r.id, &r.name, &r.system, &r.tenant, &r.audience, &r.publishAll, &r.defaults, &r.published, &r.permissions)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up a role: %w", err)
	}
	return &r, nil
}

// Grant is a role that somebody wants to give.
type Grant struct {
	Role   string
	Tenant string // where it is to hold
	User   string // who gets it
	Scope  authz.Scope
}

// Check refuses a grant that breaks one of these rules:
//
//   - The roles of the provider stay in the provider's tenant.
//   - Only a super admin gives a protected role, changes a protected user or
//     gives the permission to change a MAC address or a VLAN. A token never is
//     one.
//   - The role must be available in the tenant. A service desk role never is.
//   - Nobody gives a permission they do not hold themselves on the same scope.
//     Node has no such rule, so there an administrator of users can give any
//     role that is not protected.
//
// It does not check that the caller may grant roles at all, or in that tenant.
func Check(c *api.Call, db DB, g Grant) error {
	r, err := checkRole(c, db, g)
	if err != nil {
		return err
	}
	return holdsAll(c, db, r.permissions, authz.RoleScopes(g.Scope, r.defaults))
}

// checkRole has the rules that do not need the scope.
func checkRole(c *api.Call, db DB, g Grant) (*role, error) {
	ctx := c.Context()
	protected := slices.Contains(authz.ProtectedRoles, g.Role)
	if g.Tenant != authz.DefaultTenant && (protected || slices.Contains(providerRoles, g.Role)) {
		return nil, api.Refuse(http.StatusBadRequest, "This role can only be assigned in the provider tenant (default)")
	}
	if g.Role == authz.SuperAdminRole {
		var account bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND service_account)`, g.User).Scan(&account); err != nil {
			return nil, fmt.Errorf("look for a service account: %w", err)
		}
		if account {
			return nil, api.Refuse(http.StatusBadRequest, "A service account cannot be a super admin")
		}
	}
	super, err := Super(c)
	if err != nil {
		return nil, err
	}
	if !super {
		if protected {
			return nil, errNoRole
		}
		if err := Untouchable(c, db, g.User); err != nil {
			return nil, err
		}
	}
	r, err := loadRole(ctx, db, g.Role)
	if err != nil {
		return nil, err
	}
	if r != nil && r.is("service_desk") && super {
		return nil, api.Refuse(http.StatusBadRequest, "A service desk role is assigned from the service desk assignments, not per tenant")
	}
	if r == nil || !r.assignable(g.Tenant) {
		return nil, errNoRole
	}
	if !super && r.networkIdentity() {
		return nil, api.Refuse(http.StatusForbidden, "Only a super admin may grant NIC identity permissions")
	}
	return r, nil
}

// Holds refuses a role with a permission that the caller does not hold on the
// scope. It is the last rule of Check, for settings that hand out roles later
// and have their own rules about which. A role that does not exist gives
// nothing.
func Holds(c *api.Call, db DB, roleID string, scope authz.Scope) error {
	r, err := loadRole(c.Context(), db, roleID)
	if err != nil || r == nil {
		return err
	}
	return holdsAll(c, db, r.permissions, authz.RoleScopes(scope, r.defaults))
}

// HoldsAllOf refuses to take over the account of a user who holds anything, in
// any tenant, that the caller does not. A customer tenant holds nothing in the
// others.
func HoldsAllOf(c *api.Call, db DB, user string) error {
	mine, err := callerGrants(c, db)
	if err != nil || mine.IsSuperAdmin() {
		return err
	}
	rows, err := db.Query(c.Context(), `SELECT tenant_id FROM rbac_user_roles WHERE user_id = $1 UNION SELECT tenant_id FROM rbac_user_permissions WHERE user_id = $1`, user)
	if err != nil {
		return fmt.Errorf("list the tenants where a user holds something: %w", err)
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the tenants where a user holds something: %w", err)
	}
	for _, t := range tenants {
		theirs, err := authz.Load(c.Context(), db, user, t, time.Now())
		if err != nil {
			return err
		}
		here := mine
		if c.Caller.Tenant != authz.DefaultTenant && c.Caller.Tenant != t {
			here = authz.Grants{}
		}
		if !here.Covers(theirs) {
			return &api.Refusal{Status: http.StatusForbidden, Body: struct {
				Error string `json:"error"`
				Code  string `json:"code"`
			}{"This user has permissions you do not hold, so you cannot set their password", "PERMISSION_NOT_HELD"}}
		}
	}
	return nil
}

// callerGrants is what the caller may pass on. A token passes on what its
// creator could.
func callerGrants(c *api.Call, db DB) (authz.Grants, error) {
	if c.Caller.Kind == principal.Token && c.Caller.CreatorID != "" {
		return authz.Load(c.Context(), db, c.Caller.CreatorID, c.Caller.Tenant, time.Now())
	}
	return c.Grants()
}

// holdsAll refuses to give permissions that the caller does not hold.
func holdsAll(c *api.Call, db DB, permissions []string, scopes []authz.Scope) error {
	g, err := callerGrants(c, db)
	if err != nil {
		return err
	}
	missing := g.Missing(permissions, scopes)
	if len(missing) == 0 {
		return nil
	}
	return &api.Refusal{Status: http.StatusForbidden, Body: struct {
		Error       string   `json:"error"`
		Code        string   `json:"code"`
		Permissions []string `json:"permissions"`
	}{"You can only grant permissions you hold yourself: " + strings.Join(missing, ", "), "PERMISSION_NOT_HELD", missing}}
}
