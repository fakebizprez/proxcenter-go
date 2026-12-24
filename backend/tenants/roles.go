package tenants

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

var (
	// protectedRoles hold everything. Only a super admin gives them.
	protectedRoles = []string{authz.SuperAdminRole, "role_provider_admin"}
	// providerRoles open pages that no customer tenant has.
	providerRoles = []string{"role_operator", "role_vm_admin", "role_viewer", "role_vm_user"}
)

// now is the current time in the form the database keeps.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func holdsAny(ctx context.Context, db authz.Querier, user string, roles []string) (yes bool, err error) {
	err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND role_id = ANY ($2) AND (expires_at IS NULL OR expires_at > $3))`,
		user, roles, now()).Scan(&yes)
	return yes, err
}

// checkTokenTarget keeps an API token from changing who runs the provider, and
// from giving its own maker a place in a tenant.
func checkTokenTarget(c *api.Call, user string) error {
	if c.Caller.Kind != principal.Token {
		return nil
	}
	if user == c.Caller.CreatorID {
		return api.Refuse(http.StatusForbidden, "An API token cannot change the memberships of its creator")
	}
	protected, err := holdsAny(c.Context(), c.DB, user, protectedRoles)
	if err == nil && protected {
		err = api.Refuse(http.StatusNotFound, "User not found")
	}
	return err
}

// checkRole returns nil when the caller may give a role to someone in a tenant.
// The caller is empty for an API token, which is never a super admin.
func checkRole(ctx context.Context, db authz.Querier, caller, role, tenant string) error {
	if tenant != authz.DefaultTenant && (slices.Contains(providerRoles, role) || slices.Contains(protectedRoles, role)) {
		return api.Refuse(http.StatusBadRequest, "This role can only be assigned in the provider tenant (default)")
	}
	super, err := holdsAny(ctx, db, caller, []string{authz.SuperAdminRole})
	if err != nil {
		return err
	}
	unknown := api.Refuse(http.StatusNotFound, "Role not found")
	if !super && slices.Contains(protectedRoles, role) {
		return unknown
	}
	var (
		audience                        string
		global, own, published, network bool
	)
	err = db.QueryRow(ctx, `SELECT coalesce(audience, ''), is_system OR tenant_id IS NULL, coalesce(tenant_id = $2, false),
			publish_all OR EXISTS (SELECT 1 FROM rbac_role_publications WHERE role_id = r.id AND tenant_id = $2),
			EXISTS (SELECT 1 FROM rbac_role_permissions WHERE role_id = r.id AND permission_id IN ('vm.config.nic.mac', 'vm.config.nic.vlan'))
		FROM rbac_roles r WHERE id = $1`, role, tenant).Scan(&audience, &global, &own, &published, &network)
	if errors.Is(err, pgx.ErrNoRows) {
		return unknown
	}
	if err != nil {
		return fmt.Errorf("read a role: %w", err)
	}
	if audience == "service_desk" && super {
		return api.Refuse(http.StatusBadRequest, "A service desk role is assigned from the service desk assignments, not per tenant")
	}
	if !assignable(audience, tenant, global, own, published) {
		return unknown
	}
	if network && !super {
		return api.Refuse(http.StatusForbidden, "Only a super admin may grant NIC identity permissions")
	}
	return nil
}

// assignable reports whether a role may be given inside a tenant: a role of the
// system, one of its own, or one the provider made for it.
func assignable(audience, tenant string, global, own, published bool) bool {
	switch {
	case global:
		return true
	case audience == "":
		return own
	case audience == "provider":
		return tenant == authz.DefaultTenant
	case audience == "service_desk":
		return false
	}
	return tenant != authz.DefaultTenant && published
}

// syncServiceDesk gives everyone on the service desk whose role reaches all
// tenants a place in each of them, after a tenant was added or enabled. Such a
// place is a membership and a role assignment "sd_<assignment>_<tenant>".
func syncServiceDesk(ctx context.Context, tx pgx.Tx) error {
	at := now()
	rows, _ := tx.Query(ctx, `SELECT id FROM tenants WHERE enabled AND id <> 'default' ORDER BY created_at, id`)
	customers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the tenants of the service desk: %w", err)
	}
	type assignment struct {
		ID, User, Role string
		GrantedBy      *string
		GrantedAt      time.Time
		Expires        *time.Time
	}
	rows, _ = tx.Query(ctx, `SELECT a.id, a.user_id, a.role_id, a.granted_by, a.granted_at, a.expires_at FROM rbac_service_desk_assignments a JOIN rbac_roles r ON r.id = a.role_id
		WHERE a.all_tenants AND r.audience = 'service_desk' AND r.publish_all ORDER BY a.id FOR UPDATE OF a`)
	assignments, err := pgx.CollectRows(rows, pgx.RowToStructByPos[assignment])
	if err != nil {
		return fmt.Errorf("list the service desk: %w", err)
	}
	for _, a := range assignments {
		prefix, targets := "sd_"+a.ID+"_", customers
		if a.Expires != nil && !a.Expires.After(at) {
			targets = []string{}
		}
		for _, tenant := range targets {
			if err := ensureMember(ctx, tx, a.User, tenant, at); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_by, granted_at, expires_at)
				VALUES ($1, $2, $3, 'inherit', $4, $5, $6, $7) ON CONFLICT (id) DO UPDATE SET role_id = excluded.role_id, expires_at = excluded.expires_at`,
				prefix+tenant, a.User, a.Role, tenant, a.GrantedBy, a.GrantedAt, a.Expires); err != nil {
				return fmt.Errorf("give a role to the service desk: %w", err)
			}
		}
		if len(targets) > 0 {
			// The provider's tenant was only where the account was made.
			if err := release(ctx, tx, a.User, authz.DefaultTenant, at); err != nil {
				return err
			}
		}
		rows, _ := tx.Query(ctx, `DELETE FROM rbac_user_roles WHERE starts_with(id, $1) AND tenant_id <> ALL ($2) RETURNING tenant_id`, prefix, targets)
		left, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("take a role from the service desk: %w", err)
		}
		for _, tenant := range left {
			if err := release(ctx, tx, a.User, tenant, at); err != nil {
				return err
			}
		}
		if len(left) > 0 {
			if err := returnToProvider(ctx, tx, a.User, at); err != nil {
				return err
			}
		}
	}
	return nil
}

// ensureMember adds a membership. It is where the user starts only when no
// other one is.
func ensureMember(ctx context.Context, tx pgx.Tx, user, tenant string, at time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at)
		VALUES ($1, $2, NOT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND is_default), $3) ON CONFLICT DO NOTHING`, user, tenant, at)
	if err != nil {
		return fmt.Errorf("add the service desk to a tenant: %w", err)
	}
	return nil
}

// holdsIn reports whether a user holds any role or permission in these tenants.
func holdsIn(ctx context.Context, tx pgx.Tx, user string, tenants []string, at time.Time) (yes bool, err error) {
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND tenant_id = ANY ($2) AND (expires_at IS NULL OR expires_at > $3))
		OR EXISTS (SELECT 1 FROM rbac_user_permissions WHERE user_id = $1 AND tenant_id = ANY ($2) AND (expires_at IS NULL OR expires_at > $3))`, user, tenants, at).Scan(&yes)
	return yes, err
}

// release ends a membership that nothing stands behind any more. The last one
// of a user, and those of a super admin, stay.
func release(ctx context.Context, tx pgx.Tx, user, tenant string, at time.Time) error {
	held, err := holdsIn(ctx, tx, user, []string{tenant}, at)
	if err != nil || held {
		return err
	}
	if super, err := holdsAny(ctx, tx, user, []string{authz.SuperAdminRole}); err != nil || super {
		return err
	}
	var next string
	err = tx.QueryRow(ctx, `SELECT tenant_id FROM user_tenants WHERE user_id = $1 AND tenant_id <> $2 ORDER BY joined_at, tenant_id LIMIT 1`, user, tenant).Scan(&next)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var wasDefault bool
	err = tx.QueryRow(ctx, `DELETE FROM user_tenants WHERE user_id = $1 AND tenant_id = $2 RETURNING is_default`, user, tenant).Scan(&wasDefault)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !wasDefault {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE user_tenants SET is_default = true WHERE user_id = $1 AND tenant_id = $2`, user, next)
	return err
}

// returnToProvider brings an account that no customer tenant grants anything
// back to the provider's tenant, so that it does not stay a member of theirs.
func returnToProvider(ctx context.Context, tx pgx.Tx, user string, at time.Time) error {
	rows, _ := tx.Query(ctx, `SELECT tenant_id FROM user_tenants WHERE user_id = $1 AND tenant_id <> 'default' ORDER BY joined_at, tenant_id`, user)
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tenants) == 0 {
		return err
	}
	if held, err := holdsIn(ctx, tx, user, tenants, at); err != nil || held {
		return err
	}
	if err := ensureMember(ctx, tx, user, authz.DefaultTenant, at); err != nil {
		return err
	}
	for _, tenant := range tenants {
		if err := release(ctx, tx, user, tenant, at); err != nil {
			return err
		}
	}
	return nil
}
