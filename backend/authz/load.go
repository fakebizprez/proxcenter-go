package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Querier is a pgx pool, connection or transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const superAdminSQL = `
SELECT EXISTS (
  SELECT 1 FROM rbac_user_roles
  WHERE user_id = $1 AND role_id = $2 AND (expires_at IS NULL OR expires_at > $3))`

const roleGrantsSQL = `
SELECT ur.scope_type, coalesce(ur.scope_target, ''), r.default_scopes, r.is_system, r.tenant_id, r.audience, r.publish_all,
  EXISTS (SELECT 1 FROM rbac_role_publications p WHERE p.role_id = r.id AND p.tenant_id = $2),
  ARRAY(SELECT pe.name FROM rbac_role_permissions rp JOIN rbac_permissions pe ON pe.id = rp.permission_id
        WHERE rp.role_id = r.id ORDER BY pe.name)
FROM rbac_user_roles ur JOIN rbac_roles r ON r.id = ur.role_id
WHERE ur.user_id = $1 AND ur.tenant_id = $2 AND (ur.expires_at IS NULL OR ur.expires_at > $3)
ORDER BY ur.id`

const directGrantsSQL = `
SELECT up.scope_type, coalesce(up.scope_target, ''), pe.name
FROM rbac_user_permissions up JOIN rbac_permissions pe ON pe.id = up.permission_id
WHERE up.user_id = $1 AND up.tenant_id = $2 AND (up.expires_at IS NULL OR up.expires_at > $3)
ORDER BY up.id`

// Load reads what a user holds in a tenant at a moment. On error it returns no
// grants, and the caller must refuse the request.
func Load(ctx context.Context, db Querier, userID, tenantID string, now time.Time) (Grants, error) {
	if userID == "" || tenantID == "" {
		return Grants{}, errors.New("load grants: a user and a tenant are required")
	}
	now = now.UTC() // Prisma stores UTC in columns without a time zone.
	var super bool
	if err := db.QueryRow(ctx, superAdminSQL, userID, SuperAdminRole, now).Scan(&super); err != nil {
		return Grants{}, fmt.Errorf("load super admin role: %w", err)
	}
	if super {
		return SuperAdmin(), nil
	}

	var out Grants
	rows, err := db.Query(ctx, roleGrantsSQL, userID, tenantID, now)
	if err != nil {
		return Grants{}, fmt.Errorf("load role grants: %w", err)
	}
	var (
		assigned    Scope
		defaults    []byte
		r           role
		permissions []string
	)
	_, err = pgx.ForEachRow(rows, []any{&assigned.Type, &assigned.Target, &defaults, &r.system, &r.tenant, &r.audience, &r.publishAll, &r.published, &permissions}, func() error {
		if !r.availableIn(tenantID) {
			return nil
		}
		for _, s := range effectiveScopes(assigned, parseDefaultScopes(defaults)) {
			out.Add(s, permissions...)
		}
		return nil
	})
	if err != nil {
		return Grants{}, fmt.Errorf("load role grants: %w", err)
	}

	rows, err = db.Query(ctx, directGrantsSQL, userID, tenantID, now)
	if err != nil {
		return Grants{}, fmt.Errorf("load direct grants: %w", err)
	}
	var (
		scope      Scope
		permission string
	)
	_, err = pgx.ForEachRow(rows, []any{&scope.Type, &scope.Target, &permission}, func() error {
		out.Add(scope, permission)
		return nil
	})
	if err != nil {
		return Grants{}, fmt.Errorf("load direct grants: %w", err)
	}
	return out, nil
}

// parseDefaultScopes returns nil only when the role has no default scopes. An
// entry it cannot read becomes an empty scope, which grants nothing, so a
// damaged row never widens access.
func parseDefaultScopes(raw []byte) []Scope {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return []Scope{{}}
	}
	out := make([]Scope, len(entries))
	for i, entry := range entries {
		var s Scope
		if json.Unmarshal(entry, &s) == nil {
			out[i] = s
		}
	}
	return out
}
