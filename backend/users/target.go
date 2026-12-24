// Package users has the routes that manage accounts: the users themselves,
// their sessions and their second factor.
package users

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var errNoUser = api.Refuse(http.StatusNotFound, "User not found")

// superAdmin refuses everyone but a super admin.
func superAdmin(c *api.Call) error {
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !g.IsSuperAdmin() {
		return api.Refuse(http.StatusForbidden, "Forbidden")
	}
	return nil
}

// Protected reports whether a user has a role that only a super admin may
// touch, in any tenant.
func Protected(ctx context.Context, db querier, user string) (bool, error) {
	var is bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND role_id = ANY($2)
		AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC'))`, user, authz.ProtectedRoles).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("look for protected roles: %w", err)
	}
	return is, nil
}

// Reachable returns the email address of a user the caller may act on, and the
// refusal otherwise. A protected user does not exist for anyone but a super
// admin, and a user of another tenant only for the provider. The caller must
// have checked the permission.
func Reachable(c *api.Call, db querier, user string) (email string, err error) {
	g, err := c.Grants()
	if err != nil {
		return "", err
	}
	if !g.IsSuperAdmin() {
		if is, err := Protected(c.Context(), db, user); err != nil {
			return "", err
		} else if is {
			return "", errNoUser
		}
	}
	err = db.QueryRow(c.Context(), `SELECT email FROM users WHERE id = $1
		AND ($2 = 'default' OR EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id = $2))`, user, c.Caller.Tenant).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errNoUser
	}
	return email, err
}
