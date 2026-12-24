package users

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/kubectl"
)

// requireTOTP makes a user set up a second factor at the next sign-in, or no
// longer.
func requireTOTP(required bool) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := superAdmin(c); err != nil {
			return err
		}
		user := c.Param("id")
		err := c.Tx(func(tx pgx.Tx) error {
			var email string
			var enabled bool
			err := tx.QueryRow(c.Context(), `UPDATE users SET require_2fa_enrollment = $2 WHERE id = $1 RETURNING email, totp_enabled`, user, required).Scan(&email, &enabled)
			if errors.Is(err, pgx.ErrNoRows) {
				return errNoUser
			}
			if err != nil {
				return fmt.Errorf("set the second factor requirement: %w", err)
			}
			e := audit.Entry{Action: "2fa_requirement_cleared", Category: "auth", ResourceType: "user", ResourceID: user, ResourceName: email, Details: map[string]any{}}
			if required {
				// It also holds for the sessions that are open now.
				var n int64
				if !enabled {
					if n, err = signOut(c.Context(), tx, user); err != nil {
						return err
					}
				}
				e.Action, e.Details = "2fa_required_for_user", map[string]any{"revokedSessions": n}
			}
			_, err = c.Audit.RecordTx(c.Context(), tx, e)
			return err
		})
		if err != nil {
			return err
		}
		return done(c)
	}
}

// disableTOTP removes the second factor of a user.
func disableTOTP(c *api.Call) error {
	if err := superAdmin(c); err != nil {
		return err
	}
	user := c.Param("id")
	err := c.Tx(func(tx pgx.Tx) error {
		if user == c.Caller.UserID {
			// The caller is a super admin, so the policy for them applies.
			var required bool
			if err := tx.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND require_2fa_enrollment)
				OR EXISTS (SELECT 1 FROM security_policies WHERE id = 'default' AND require_2fa_for_super_admin)`, user).Scan(&required); err != nil {
				return fmt.Errorf("read the second factor policy: %w", err)
			}
			if required {
				return api.Refuse(http.StatusConflict, "POLICY_LOCK")
			}
		}
		var email string
		err := tx.QueryRow(c.Context(), `UPDATE users SET totp_secret_enc = NULL, totp_enabled = false, totp_enrolled_at = NULL, totp_last_used_step = NULL
			WHERE id = $1 AND totp_enabled RETURNING email`, user).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return api.Refuse(http.StatusBadRequest, "2FA is not enabled on this user")
		}
		if err != nil {
			return fmt.Errorf("remove a second factor: %w", err)
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM user_totp_recovery_codes WHERE user_id = $1`, user); err != nil {
			return fmt.Errorf("remove recovery codes: %w", err)
		}
		// Personal kubectl access needs a second factor.
		if err := kubectl.Lock(c.Context(), tx, user, "second factor removed"); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "2fa_disabled", Category: "auth", ResourceType: "user", ResourceID: user, ResourceName: email, Details: map[string]any{"by": "admin"},
		})
		return err
	})
	if err != nil {
		return err
	}
	return done(c)
}
