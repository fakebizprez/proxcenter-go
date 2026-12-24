package signin

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/skip2/go-qrcode"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// account is what the routes of the second factor need of a user.
type account struct {
	password *string
	enabled  bool // the second factor
	enrolled *web.Time
}

// readAccount returns nil when the user is gone.
func readAccount(ctx context.Context, c *api.Call) (*account, error) {
	var a account
	err := c.DB.QueryRow(ctx, `SELECT password, totp_enabled, totp_enrolled_at FROM users WHERE id = $1`, c.Caller.UserID).Scan(&a.password, &a.enabled, &a.enrolled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &a, err
}

func factorStatus(c *api.Call) error {
	a, err := readAccount(c.Context(), c)
	if err != nil {
		return err
	}
	if a == nil {
		a = &account{}
	}
	left := 0
	if a.enabled {
		if left, err = unusedRecoveryCodes(c.Context(), c, c.Caller.UserID); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{
		"enabled": a.enabled, "enrolledAt": a.enrolled, "recoveryCodesRemaining": left, "passwordRequired": a.password != nil && *a.password != "",
	}})
}

var errReauth = api.Refuse(http.StatusUnauthorized, "Re-authentication failed")

// startEnrollment answers with a new secret. It becomes the user's once
// finishEnrollment gets a code made from it.
func startEnrollment(c *api.Call) error {
	ctx, user := c.Context(), c.Caller.UserID
	a, err := readAccount(ctx, c)
	if err != nil {
		return err
	}
	if a == nil || c.Caller.Email == "" {
		return api.Refuse(http.StatusUnauthorized, unauthorized)
	}
	if a.enabled {
		body, err := object(c)
		if err != nil {
			body = nil // as if it were empty, which is not enough
		}
		if ok, err := reauthenticate(ctx, c, user, a.password, body); err != nil {
			return err
		} else if !ok {
			return errReauth
		}
	}
	secret := newSecret()
	address := fmt.Sprintf("otpauth://totp/ProxCenter:%s?secret=%s&issuer=ProxCenter", escape(c.Caller.Email), secret)
	picture, err := qrcode.Encode(address, qrcode.Medium, 256)
	if err != nil {
		return err
	}
	sealed, err := c.Keys.Encrypt(secret)
	if err != nil {
		return err
	}
	c.W.Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{
		"secret": secret, "otpauthUrl": address, "qrDataUrl": "data:image/png;base64," + base64.StdEncoding.EncodeToString(picture),
		"enrollToken": signEnrollment(user, sealed, c.Getenv("NEXTAUTH_SECRET"), time.Now()),
	}})
}

func finishEnrollment(c *api.Call) error {
	ctx, user := c.Context(), c.Caller.UserID
	body, err := object(c)
	if err != nil {
		return err
	}
	token, _ := body["enrollToken"].(string)
	enrollment, ok := readEnrollment(token, c.Getenv("NEXTAUTH_SECRET"), time.Now())
	if !ok {
		return api.Refuse(http.StatusBadRequest, "enroll_token_expired")
	}
	if enrollment.User != user {
		return api.Refuse(http.StatusBadRequest, "user_mismatch")
	}
	a, err := readAccount(ctx, c)
	if err != nil {
		return err
	}
	if a == nil {
		return api.Refuse(http.StatusUnauthorized, unauthorized)
	}
	if a.enabled {
		if ok, err := reauthenticate(ctx, c, user, a.password, body); err != nil {
			return err
		} else if !ok {
			return errReauth
		}
	}
	secret, err := c.Keys.Decrypt(enrollment.Sealed)
	if err != nil {
		return fmt.Errorf("open the new second factor: %w", err)
	}
	typed, _ := body["code"].(string)
	if _, ok := matchCode(secret, typed, time.Now()); !ok {
		return api.Refuse(http.StatusBadRequest, "invalid_code")
	}
	codes, at := newRecoveryCodes(), now()
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret_enc = $2, totp_enabled = true, totp_enrolled_at = $3, totp_last_used_step = NULL WHERE id = $1`,
			user, enrollment.Sealed, at); err != nil {
			return err
		}
		if err := saveRecoveryCodes(ctx, tx, user, codes, at); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "2fa_enrolled", Category: "auth", UserID: user})
		return err
	})
	if err != nil {
		return err
	}
	// The cookie says that a second factor is missing, so it needs a new one.
	if claims, err := c.Sessions.Claims(c.R); err == nil {
		claims["mustEnroll2fa"] = false
		value, err := c.Sessions.Seal("", claims, c.Sessions.Absolute())
		if err != nil {
			return err
		}
		http.SetCookie(c.W, cookie(c, c.Sessions.CookieName(), value))
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"recoveryCodes": codes}})
}

var errNoFactor = api.Refuse(http.StatusBadRequest, "2FA is not enabled")

func replaceRecoveryCodes(c *api.Call) error {
	ctx, user := c.Context(), c.Caller.UserID
	body, err := object(c)
	if err != nil {
		return err
	}
	a, err := readAccount(ctx, c)
	if err != nil {
		return err
	}
	if a == nil || !a.enabled {
		return errNoFactor
	}
	if ok, err := reauthenticate(ctx, c, user, a.password, body); err != nil {
		return err
	} else if !ok {
		return errReauth
	}
	codes := newRecoveryCodes()
	err = c.Tx(func(tx pgx.Tx) error {
		if err := saveRecoveryCodes(ctx, tx, user, codes, now()); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "2fa_recovery_regenerated", Category: "auth", UserID: user})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"recoveryCodes": codes}})
}

func disableFactor(c *api.Call) error {
	ctx, user := c.Context(), c.Caller.UserID
	if needed, err := mustEnroll(ctx, c, user); err != nil {
		return err
	} else if needed {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "Cannot disable 2FA: policy requires it on your account.", "code": "POLICY_LOCK"}}
	}
	body, err := object(c)
	if err != nil {
		return err
	}
	a, err := readAccount(ctx, c)
	if err != nil {
		return err
	}
	if a == nil || !a.enabled {
		return errNoFactor
	}
	if ok, err := reauthenticate(ctx, c, user, a.password, body); err != nil {
		return err
	} else if !ok {
		return errReauth
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret_enc = NULL, totp_enabled = false, totp_enrolled_at = NULL, totp_last_used_step = NULL WHERE id = $1`, user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_totp_recovery_codes WHERE user_id = $1`, user); err != nil {
			return err
		}
		if err := closeClusters(ctx, tx, user, "second factor removed"); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "2fa_disabled", Category: "auth", UserID: user, Details: map[string]any{"by": "self"}})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"ok": true}})
}
