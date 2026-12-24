// Package kubectl takes back the personal access to Kubernetes clusters that
// ProxCenter gave its users.
//
// Node also deletes the account in the cluster at once. Go has no Kubernetes
// client yet, so it leaves the access marked in the database, and Node's
// sweeper, which runs every two minutes, deletes the account. The tokens of
// the kubectl relay stop working at once, because the relay reads them from
// the database. A change of rights needs nothing here: the sweeper compares
// every access with the rights of its user.
package kubectl

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

type db interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Lock takes back every access of a user.
func Lock(ctx context.Context, tx db, user, reason string) error {
	return revoke(ctx, tx, "user_id = $1", user, reason)
}

// LockEveryone takes back every access of every user.
func LockEveryone(ctx context.Context, tx db, reason string) error {
	return revoke(ctx, tx, "$1 = ''", "", reason)
}

func revoke(ctx context.Context, tx db, where, user, reason string) error {
	_, err := tx.Exec(ctx, `UPDATE k8s_relay_tokens SET revoked_at = date_trunc('milliseconds', now() AT TIME ZONE 'UTC'), revoked_reason = left($2, 200), revoked_by = NULL
		WHERE `+where+` AND revoked_at IS NULL AND expires_at > now() AT TIME ZONE 'UTC'`, user, reason)
	if err != nil {
		return fmt.Errorf("revoke kubectl tokens: %w", err)
	}
	_, err = tx.Exec(ctx, `UPDATE k8s_user_accesses SET state = 'revoke_pending', updated_at = date_trunc('milliseconds', now() AT TIME ZONE 'UTC') WHERE `+where, user)
	if err != nil {
		return fmt.Errorf("revoke kubectl accesses: %w", err)
	}
	return nil
}
