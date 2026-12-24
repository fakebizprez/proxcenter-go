package compliance

import (
	"context"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// querier is a pool or a transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// lock is a refusal to sign in after too many failures. Its key is what was
// typed as the account, an address, or the id of a user whose second factor
// failed.
type lock struct {
	Kind   string   `json:"kind"`
	Key    string   `json:"key"`
	Label  string   `json:"label"`
	Failed int      `json:"failedCount"`
	Last   web.Time `json:"lastFailedAt"`
	Until  web.Time `json:"lockedUntil"`
}

var lockKinds = map[string]string{"account": "login_account", "ip": "login_ip", "totp": "login_totp"}

// reachable limits a tenant to the locks of its own users, without those of
// super admins. An address or an account nobody has is a matter for the
// provider, as it says nothing about a tenant.
const reachable = `($1 = 'default' OR EXISTS (SELECT 1 FROM users u JOIN user_tenants m ON m.user_id = u.id
	WHERE m.tenant_id = $1 AND (l.kind = 'account' AND lower(u.email) = l.key OR l.kind = 'totp' AND u.id = l.key)
		AND NOT EXISTS (SELECT 1 FROM rbac_user_roles a WHERE a.user_id = u.id AND a.role_id = ANY($2) AND (a.expires_at IS NULL OR a.expires_at > now() AT TIME ZONE 'UTC'))))`

func listLocks(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT l.kind, l.key, coalesce((SELECT email FROM users WHERE id = l.key AND l.kind = 'totp'), l.key), l.failed_count, l.last_failed_at, l.locked_until
		FROM login_throttles l WHERE l.locked_until > now() AT TIME ZONE 'UTC' AND `+reachable+` ORDER BY l.locked_until DESC`, c.Caller.Tenant, authz.ProtectedRoles)
	if err != nil {
		return fmt.Errorf("list the login lockouts: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[lock])
	if err != nil {
		return fmt.Errorf("list the login lockouts: %w", err)
	}
	return c.JSON(http.StatusOK, object{"data": found})
}

func liftLock(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	query := c.R.URL.Query()
	kind, key := query.Get("kind"), query.Get("key")
	if lockKinds[kind] == "" || key == "" {
		return api.Refuse(http.StatusBadRequest, "kind (account|ip|totp) and key are required")
	}
	named := object{"kind": kind, "key": key}
	err := c.Tx(func(tx pgx.Tx) error {
		done, err := tx.Exec(c.Context(), `DELETE FROM login_throttles l WHERE `+reachable+` AND l.kind = $3 AND l.key = $4`, c.Caller.Tenant, authz.ProtectedRoles, kind, key)
		if err != nil {
			return fmt.Errorf("lift a login lockout: %w", err)
		}
		if done.RowsAffected() == 0 {
			return api.Refuse(http.StatusNotFound, "Not found")
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "login_unlocked", Category: "security", ResourceType: lockKinds[kind], ResourceID: key, ResourceName: key, Details: named})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": named})
}
