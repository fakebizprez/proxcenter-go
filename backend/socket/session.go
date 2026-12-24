package socket

import (
	"context"
	"errors"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/session"
)

// SessionEnded turns the error of c.Renew into the reason to close a socket.
// The error of a failed lookup stays what it is: nobody could tell.
func SessionEnded(ctx context.Context, c *api.Call, refused error) error {
	var other *api.Refusal
	if !session.SignedOut(refused) && !errors.As(refused, &other) {
		return refused
	}
	var enabled, tenantEnabled, mustEnroll bool
	err := c.DB.QueryRow(ctx, `SELECT coalesce((SELECT enabled AND NOT service_account FROM users WHERE id = $1), false),
		coalesce((SELECT enabled FROM tenants WHERE id = $2), false),
		EXISTS (SELECT 1 FROM users WHERE id = $1 AND require_2fa_enrollment AND NOT totp_enabled)`, c.Caller.UserID, c.Caller.Tenant).Scan(&enabled, &tenantEnabled, &mustEnroll)
	cause := "session_ended"
	switch {
	case err != nil: // it ended all the same
	case !enabled:
		cause = "account_disabled"
	case !tenantEnabled || other != nil:
		cause = "tenant_changed"
	case mustEnroll:
		cause = "enrollment_required"
	}
	return &Withdrawn{cause}
}
