package signin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// Codes as authenticator apps make them: RFC 6238 with SHA-1, 30 seconds and
// six digits.
const codeSeconds = 30

var base32Text = base32.StdEncoding.WithPadding(base32.NoPadding)

func code(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, step) // never fails
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func newSecret() string {
	key := make([]byte, 20)
	_, _ = rand.Read(key) // never fails
	return base32Text.EncodeToString(key)
}

// matchCode returns the time step a code belongs to. The clock of the phone may
// be one step off.
func matchCode(secret, typed string, at time.Time) (step int64, ok bool) {
	key, err := base32Text.DecodeString(strings.TrimRight(strings.ToUpper(secret), "="))
	if err != nil || len(key) < 16 {
		return 0, false
	}
	for _, off := range []int64{-1, 0, 1} {
		s := at.Unix()/codeSeconds + off
		if subtle.ConstantTimeCompare([]byte(code(key, s)), []byte(typed)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

// useCode checks a code of a user's authenticator app. Each code works once.
func useCode(ctx context.Context, c *api.Call, user, typed string) (bool, error) {
	var sealed *string
	err := c.DB.QueryRow(ctx, `SELECT totp_secret_enc FROM users WHERE id = $1`, user).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (sealed == nil || *sealed == "") {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	secret, err := c.Keys.Decrypt(*sealed)
	if err != nil {
		return false, fmt.Errorf("open the second factor of a user: %w", err)
	}
	step, ok := matchCode(secret, typed, time.Now())
	if !ok {
		return false, nil
	}
	tag, err := c.DB.Exec(ctx, `UPDATE users SET totp_last_used_step = $2 WHERE id = $1 AND (totp_last_used_step IS NULL OR totp_last_used_step < $2)`, user, step)
	return tag.RowsAffected() == 1, err
}

const (
	recoveryLetters = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	recoveryRounds  = 10000
)

var (
	sixDigits    = regexp.MustCompile(`^[0-9]{6}$`)
	recoveryForm = regexp.MustCompile(`^[A-Z2-9]{5}-[A-Z2-9]{5}$`)
)

// newRecoveryCodes returns ten codes that differ.
func newRecoveryCodes() []string {
	var codes []string
	seen := map[string]bool{}
	for len(codes) < 10 {
		var b strings.Builder
		for i := range 10 {
			if i == 5 {
				b.WriteByte('-')
			}
			b.WriteByte(recoveryLetters[below(len(recoveryLetters))])
		}
		if s := b.String(); !seen[s] {
			seen[s] = true
			codes = append(codes, s)
		}
	}
	return codes
}

// below returns a random number from 0 to n-1, all as likely. n is at most 256.
func below(n int) int {
	var b [1]byte
	for {
		_, _ = rand.Read(b[:]) // never fails
		if int(b[0]) < 256-256%n {
			return int(b[0]) % n
		}
	}
}

// saveRecoveryCodes replaces the codes of a user.
func saveRecoveryCodes(ctx context.Context, tx pgx.Tx, user string, codes []string, at time.Time) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_totp_recovery_codes WHERE user_id = $1`, user); err != nil {
		return err
	}
	for _, s := range codes {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt) // never fails
		if _, err := tx.Exec(ctx, `INSERT INTO user_totp_recovery_codes (id, user_id, code_hash, created_at) VALUES ($1, $2, $3, $4)`,
			newID(21), user, recoveryHash(s, salt), at); err != nil {
			return err
		}
	}
	return nil
}

func recoveryHash(clear string, salt []byte) string {
	text := fmt.Sprintf("%x", salt)
	return text + ":" + saltedHash(clear, text, recoveryRounds)
}

// findRecoveryCode returns the id of an unused code, or "".
func findRecoveryCode(ctx context.Context, c *api.Call, user, typed string) (string, error) {
	if !recoveryForm.MatchString(typed) {
		return "", nil
	}
	rows, err := c.DB.Query(ctx, `SELECT id, code_hash FROM user_totp_recovery_codes WHERE user_id = $1 AND consumed_at IS NULL`, user)
	if err != nil {
		return "", err
	}
	var id, hash, found string
	_, err = pgx.ForEachRow(rows, []any{&id, &hash}, func() error {
		if found == "" && checkSalted(typed, hash, recoveryRounds) {
			found = id
		}
		return nil
	})
	return found, err
}

func spendRecoveryCode(ctx context.Context, c *api.Call, id string) (bool, error) {
	tag, err := c.DB.Exec(ctx, `UPDATE user_totp_recovery_codes SET consumed_at = $2 WHERE id = $1 AND consumed_at IS NULL`, id, now())
	return tag.RowsAffected() == 1, err
}

func unusedRecoveryCodes(ctx context.Context, c *api.Call, user string) (n int, err error) {
	err = c.DB.QueryRow(ctx, `SELECT count(*) FROM user_totp_recovery_codes WHERE user_id = $1 AND consumed_at IS NULL`, user).Scan(&n)
	return n, err
}

// secondFactor checks what a user typed at sign-in: a code of the app or a
// recovery code. Every use of a recovery code and every failure is recorded.
func secondFactor(ctx context.Context, c *api.Call, user, typed string) (bool, error) {
	log := func(action, status string, details map[string]any) error {
		return record(c, audit.Entry{Action: action, Category: "auth", UserID: user, Status: status, Details: details})
	}
	failed := func(reason string) (bool, error) {
		return false, log("2fa_login_failed", audit.Failure, map[string]any{"reason": reason})
	}
	switch {
	case sixDigits.MatchString(typed):
		if ok, err := useCode(ctx, c, user, typed); ok || err != nil {
			return ok, err
		}
		return failed("invalid_code")
	case recoveryForm.MatchString(typed):
		id, err := findRecoveryCode(ctx, c, user, typed)
		if err != nil {
			return false, err
		}
		if id == "" {
			return failed("invalid_recovery")
		}
		if ok, err := spendRecoveryCode(ctx, c, id); err != nil {
			return false, err
		} else if !ok {
			return failed("invalid_recovery")
		}
		left, err := unusedRecoveryCodes(ctx, c, user)
		if err != nil {
			return false, err
		}
		details := map[string]any{"remaining": left}
		if err := log("2fa_recovery_used", audit.Success, details); err != nil {
			return false, err
		}
		if left < 3 {
			err = log("2fa_recovery_low", audit.Warning, details)
		}
		return err == nil, err
	}
	return failed("malformed")
}

// Reauthenticate checks that a signed-in user is who they are, before their
// second factor changes or they get a credential: the password, if there is
// one, and a code. hash is the stored password.
func Reauthenticate(ctx context.Context, c *api.Call, user string, hash *string, body map[string]any) (bool, error) {
	password, _ := body["password"].(string)
	typed, _ := body["totpCode"].(string)
	typed = strings.ToUpper(strings.TrimSpace(typed))
	result, err := throttle(c, user, "reauth", func() (bool, error) { return prove(ctx, c, user, hash, password, typed, true) })
	return result == valid, err
}

// prove checks the password, if there is one, and a code when the user has a
// second factor: one of the app or a recovery code. A code is not spent on a
// wrong password.
func prove(ctx context.Context, c *api.Call, user string, hash *string, password, typed string, factor bool) (bool, error) {
	known := hash == nil || *hash == "" || CheckPassword(password, *hash)
	if !factor {
		return known, nil
	}
	if recoveryForm.MatchString(typed) {
		id, err := findRecoveryCode(ctx, c, user, typed)
		if err != nil || id == "" || !known {
			return false, err
		}
		return spendRecoveryCode(ctx, c, id)
	}
	if !known {
		return false, nil
	}
	return useCode(ctx, c, user, typed)
}

// An enroll token carries the new secret, sealed, from the start of the
// enrollment to its end. It is a JWT with HS256, as Node makes it.
type enrollToken struct {
	User    string `json:"userId"`
	Sealed  string `json:"secretEnc"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

const enrollHeader = "eyJhbGciOiJIUzI1NiJ9" // {"alg":"HS256"}

func signature(text, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(text))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signEnrollment(user, sealed, secret string, at time.Time) string {
	body, err := json.Marshal(enrollToken{user, sealed, at.Unix(), at.Add(10 * time.Minute).Unix()})
	if err != nil {
		panic(err) // two texts and two numbers
	}
	text := enrollHeader + "." + base64.RawURLEncoding.EncodeToString(body)
	return text + "." + signature(text, secret)
}

func readEnrollment(token, secret string, at time.Time) (t enrollToken, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || !hmac.Equal([]byte(signature(parts[0]+"."+parts[1], secret)), []byte(parts[2])) {
		return t, false
	}
	var header struct {
		Alg  string          `json:"alg"`
		Crit json.RawMessage `json:"crit"`
	}
	for i, v := range []any{&header, &t} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, v) != nil {
			return t, false
		}
	}
	return t, header.Alg == "HS256" && header.Crit == nil && t.User != "" && t.Sealed != "" && t.Expires > at.Unix()
}
