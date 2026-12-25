package signin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

func withCode(status int, code, message string) error {
	return &api.Refusal{Status: status, Body: map[string]string{"error": message, "code": code}}
}

// changePassword sets a new password for the caller, who proves with the old one
// who they are. PATCH /api/v1/users/{id} does not ask for it, so only this route
// makes the password the caller's own. docs/portal.md has the design.
func changePassword(c *api.Call) error {
	ctx, user := c.Context(), c.Caller.UserID
	var in struct {
		Old  string `json:"password"`
		Code string `json:"totpCode"`
		New  string `json:"new"`
	}
	d := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 64<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return api.Refuse(http.StatusBadRequest, "The request body is not what this route takes")
	}
	var email, via, hash string
	var factor bool
	err := c.DB.QueryRow(ctx, `SELECT email, auth_provider, coalesce(password, ''), totp_enabled FROM users WHERE id = $1`, user).Scan(&email, &via, &hash, &factor)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusUnauthorized, unauthorized)
	}
	if err != nil {
		return fmt.Errorf("look up a user: %w", err)
	}
	if via != "credentials" || hash == "" {
		return withCode(http.StatusConflict, "PASSWORD_ELSEWHERE", "You sign in through an identity provider, so your password is changed there.")
	}
	// What the form gets wrong comes first, because a code works only once. It
	// tells nothing about the password.
	if err := CheckNewPassword(ctx, c.DB, "new", in.New); err != nil {
		return err
	}
	if in.New == in.Old {
		return RefuseSamePassword("new")
	}
	typed := strings.ToUpper(strings.TrimSpace(in.Code))
	if factor && typed == "" {
		return withCode(http.StatusBadRequest, "TOTP_REQUIRED", "Enter a code of your second factor as well.")
	}
	result, err := throttle(c, user, "reauth", func() (bool, error) { return prove(ctx, c, user, &hash, in.Old, typed, factor) })
	switch {
	case err != nil:
		return err
	case result == throttled:
		return lockedOut(c, user)
	case result == invalid:
		return withCode(http.StatusForbidden, "WRONG_PASSWORD", "The password or the code is wrong.")
	}

	fresh, ended := HashPassword(in.New), int64(0)
	err = c.Tx(func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET password = $2, updated_at = $3 WHERE id = $1 AND password = $4`, user, fresh, now(), hash)
		if err != nil {
			return fmt.Errorf("set a password: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return withCode(http.StatusConflict, "PASSWORD_CHANGED", "The password was changed at this moment. Nothing was changed by this request.")
		}
		if err := KeepOwnPassword(ctx, tx, user, fresh); err != nil {
			return err
		}
		if tag, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, user, c.Caller.SessionID, now()); err != nil {
			return fmt.Errorf("end the other sessions of a user: %w", err)
		}
		ended = tag.RowsAffected()
		if err := closeClusters(ctx, tx, user, "password changed"); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "password_changed", Category: "auth", ResourceType: "user", ResourceID: user, ResourceName: email, Details: map[string]any{"by": "self", "sessionsEnded": ended}})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"ok": true, "sessionsEnded": ended}})
}

// lockedOut is the answer to somebody who tried too often, with how long that
// lasts.
func lockedOut(c *api.Call, user string) error {
	var until time.Time
	err := c.DB.QueryRow(c.Context(), `SELECT coalesce(max(locked_until), now() AT TIME ZONE 'UTC') FROM login_throttles WHERE kind = 'totp' AND key = $1`, user).Scan(&until)
	if err != nil {
		return err
	}
	c.W.Header().Set("Retry-After", fmt.Sprint(max(1, int(until.Sub(now()).Seconds()))))
	return withCode(http.StatusTooManyRequests, "TOO_OFTEN", "Too many wrong tries. Try again later.")
}
