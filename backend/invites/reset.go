package invites

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

// errPasswordLink is the only answer for a link that sets no password, whatever
// the reason.
var errPasswordLink = refuse(http.StatusNotFound, "LINK_UNUSABLE", "This link cannot be used. Ask for a new one.")

// stale says why a link does not count any more, or "". It was made for the
// password whose print it has. So a link is dead when that changed in any way,
// without anybody telling this package.
func stale(ctx context.Context, db authz.Querier, a account, print string) (string, error) {
	switch {
	case !a.enabled:
		return "The account is disabled", nil
	case !a.local():
		return "The account signs in elsewhere", nil
	case signin.PasswordPrint(a.hash) != print:
		return "The password was changed since", nil
	}
	far, err := reachesFar(ctx, db, a.id)
	if err != nil {
		return "", fmt.Errorf("look for the rights of an account: %w", err)
	}
	if far {
		return "The account can change things for others", nil
	}
	return "", nil
}

// mostGuessed is how many passwords are compared with the present one in the
// time of a guessWindow.
const mostGuessed = 5

// reset sets a new password with the link of a letter. It signs nobody in, and
// the second factor stays.
func (o *office) reset(c *api.Call) error {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	ctx, link, row := c.Context(), hashOf(in.Token), audit.Entry{Action: doneAction, Category: accounts}
	var user, print string
	err := c.DB.QueryRow(ctx, `SELECT user_id, password_print FROM password_resets WHERE token_hash = $1 AND expires_at > $2`, link, now()).Scan(&user, &print)
	if errors.Is(err, pgx.ErrNoRows) {
		return o.wrong(c, row, errPasswordLink)
	}
	if err != nil {
		return fmt.Errorf("look up a link for a new password: %w", err)
	}
	var a account
	if err := a.scan(c.DB.QueryRow(ctx, accountSQL+`WHERE id = $1`, user)); errors.Is(err, pgx.ErrNoRows) {
		return o.wrong(c, row, errPasswordLink) // deleted at this moment, with its link
	} else if err != nil {
		return fmt.Errorf("look up a user: %w", err)
	}
	if reason, err := stale(ctx, c.DB, a, print); err != nil {
		return err
	} else if reason != "" {
		return o.dead(c, a, reason)
	}
	if err := signin.CheckNewPassword(ctx, c.DB, "password", in.Password); err != nil {
		return err
	}
	if a.hash != "" {
		// The answer says whether this is the password of now. A wrong guess sets it
		// and ends the link, but without a limit many requests at once would all be
		// compared before the first of them does.
		if wait, ok := o.guesses.use(o.clock(), limit{"same " + a.id, mostGuessed}); !ok {
			return tooOften(c, wait, "Too many tries. Try again later.")
		}
		if signin.CheckPassword(in.Password, a.hash) {
			return signin.RefuseSamePassword("password")
		}
	}

	hash, reason := signin.HashPassword(in.Password), ""
	err = c.Tx(func(tx pgx.Tx) error {
		// The user first, as whoever deletes one does.
		if err := a.scan(tx.QueryRow(ctx, accountSQL+`WHERE id = $1 FOR UPDATE`, user)); errors.Is(err, pgx.ErrNoRows) {
			return errTaken
		} else if err != nil {
			return fmt.Errorf("look up a user: %w", err)
		}
		// Only one request can take the link.
		tag, err := tx.Exec(ctx, `DELETE FROM password_resets WHERE token_hash = $1 AND expires_at > $2`, link, now())
		if err != nil {
			return fmt.Errorf("take a link for a new password: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return errTaken
		}
		if reason, err = stale(ctx, tx, a, print); err != nil {
			return err
		} else if reason != "" {
			return errPasswordLink
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET password = $2, updated_at = $3 WHERE id = $1`, user, hash, now()); err != nil {
			return fmt.Errorf("set a password: %w", err)
		}
		if err := signin.KeepOwnPassword(ctx, tx, user, hash, true); err != nil {
			return err
		}
		// Whoever stole a session loses it too, with the access to clusters.
		if _, err := signin.EndSessions(ctx, tx, user, "", "password reset"); err != nil {
			return err
		}
		// Nobody guessed at the new password. The lock of the second factor stays.
		if _, err := tx.Exec(ctx, `DELETE FROM login_throttles WHERE kind = 'account' AND key = $1`, a.email); err != nil {
			return fmt.Errorf("end the lock of an account: %w", err)
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: doneAction, Category: accounts, Tenant: authz.DefaultTenant, UserID: user, Email: a.email, ResourceType: "user", ResourceID: user, ResourceName: a.email})
		return err
	})
	switch {
	case errors.Is(err, errTaken):
		return o.wrong(c, row, errPasswordLink)
	case reason != "":
		return o.dead(c, a, reason)
	case err != nil:
		return err
	}
	later := &api.Call{Kit: c.Kit, R: audit.Later(c.R)}
	o.after.Go(func() { o.tellChanged(later, a) })
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]bool{"ok": true}})
}

// dead answers a link that does not count any more. The rows about one account
// have an end, because nobody is signed in here.
func (o *office) dead(c *api.Call, a account, reason string) error {
	if _, ok := o.guesses.use(o.clock(), limit{"password " + a.id, mostRefusals}); !ok {
		return errPasswordLink
	}
	return o.refused(c, audit.Entry{Action: doneAction, Category: accounts, Tenant: authz.DefaultTenant, Error: reason, ResourceType: "user", ResourceID: a.id, ResourceName: a.email}, errPasswordLink)
}

// tellChanged writes to the owner of an account, who may not have been the one
// with the link.
func (o *office) tellChanged(c *api.Call, a account) {
	text := fmt.Sprintf(`The password of %s on ProxCenter was changed on %s with a link from a letter to this address.

Whoever was signed in is signed out. The second factor and API tokens stay as they are.

If that was not you, ask an administrator to disable the account.
`, a.email, now().Format(dayAndTime))
	o.background(c, func() error { return o.mail(c, a, "Your password for ProxCenter was changed", text) })
}

// background does work after an answer. Nobody waits for it, so what fails goes
// to the log.
func (o *office) background(c *api.Call, do func() error) {
	ctx, cancel := context.WithTimeout(c.Context(), time.Minute)
	defer cancel()
	c.R = c.R.WithContext(ctx)
	defer func() {
		if p := recover(); p != nil {
			c.Log.Error("work after an answer crashed", "error", p)
		}
	}()
	if err := do(); err != nil {
		c.Log.Error("work after an answer failed", "path", c.R.URL.Path, "error", err)
	}
}
