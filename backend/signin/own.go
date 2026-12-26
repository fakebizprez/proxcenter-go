package signin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Whoever has admin.users in a tenant can make an account for any address, with a
// password of their choice. The table own_passwords says which passwords people
// set themselves, so that such an account gets into no second tenant. See
// docs/invites.md.

// PasswordPrint is what is kept of a stored password to notice later that it is
// another one. The stored hash has a salt of its own.
func PasswordPrint(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:])
}

// KeepOwnPassword notes that a user set the password themselves that is stored
// as hash. mailed says that they came with the link of a letter, and so have the
// mailbox too. It belongs into the transaction that stores the password.
func KeepOwnPassword(ctx context.Context, tx pgx.Tx, user, hash string, mailed bool) error {
	_, err := tx.Exec(ctx, `INSERT INTO own_passwords (user_id, password_print, set_at, mailed) VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id) DO UPDATE SET password_print = excluded.password_print, set_at = excluded.set_at, mailed = excluded.mailed`, user, PasswordPrint(hash), now(), mailed)
	if err != nil {
		return fmt.Errorf("note whose password it is: %w", err)
	}
	return nil
}

// IsOwnPassword reports whether a user set the password themselves that is
// stored as hash. With mailed only one counts that goes back to a letter: an
// administrator who made the account knew the old password too.
func IsOwnPassword(ctx context.Context, db authz.Querier, user, hash string, mailed bool) (yes bool, err error) {
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM own_passwords WHERE user_id = $1 AND password_print = $2 AND (mailed OR NOT $3))`, user, PasswordPrint(hash), mailed).Scan(&yes); err != nil {
		return false, fmt.Errorf("find out whose password it is: %w", err)
	}
	return yes, nil
}

// leastPassword is the shortest password, also when the policies ask for less.
const leastPassword = 8

// CheckNewPassword refuses a password that the security policies do not allow.
// field is where the caller typed it. The routes under "Users" ask only for eight
// characters, as Node does.
func CheckNewPassword(ctx context.Context, db authz.Querier, field, password string) error {
	var least int
	var capital, small, number, special bool
	err := db.QueryRow(ctx, `SELECT password_min_length, password_require_uppercase, password_require_lowercase, password_require_numbers, password_require_special
		FROM security_policies WHERE id = 'default'`).Scan(&least, &capital, &small, &number, &special)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read the rule for passwords: %w", err)
	}
	least = max(least, leastPassword)
	var missing []string
	if utf8.RuneCountInString(password) < least {
		missing = append(missing, fmt.Sprintf("at least %d characters", least))
	}
	for _, need := range []struct {
		asked bool
		is    func(rune) bool
		what  string
	}{
		{capital, unicode.IsUpper, "a capital letter"},
		{small, unicode.IsLower, "a small letter"},
		{number, unicode.IsDigit, "a number"},
		{special, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }, "a special character"},
	} {
		if need.asked && !strings.ContainsFunc(password, need.is) {
			missing = append(missing, need.what)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	list := missing[len(missing)-1]
	if len(missing) > 1 {
		list = strings.Join(missing[:len(missing)-1], ", ") + " and " + list
	}
	return RefuseField(field, "PASSWORD_RULE", "The password needs "+list+".")
}

// RefuseSamePassword refuses the password of now as a new one. Otherwise it would
// count as one that the person chose, while whoever set it still knows it.
func RefuseSamePassword(field string) error {
	return RefuseField(field, "SAME_PASSWORD", "Choose another password than the one you have.")
}

// RefuseField is an answer about one field, which a form shows beside it.
func RefuseField(field, code, message string) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{
		"error": message, "code": code, "details": map[string]any{"formErrors": []string{}, "fieldErrors": map[string][]string{field: {message}}},
	}}
}
