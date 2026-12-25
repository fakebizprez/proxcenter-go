package invites

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"runtime/debug"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

const (
	resetLife     = 60 * time.Minute
	passwordPath  = "/portal/password#"
	mostAsked     = 10  // requests of a client in an hour
	mostStrangers = 100 // rows about addresses nobody has, when no client is known
	mostForgotten = 3   // letters to an address in an hour

	requestAction = "password_reset.request"
	mailAction    = "password_reset.mail"
	doneAction    = "password_reset.done"
)

var errNoMail = refuse(http.StatusConflict, "NO_MAIL", "This server sends no mail. Ask an administrator for a new password.")

// forgot takes an address and always answers the same. Who has it is looked up
// after the answer, so neither the time nor a letter that fails tells anything.
func (o *office) forgot(c *api.Call) error {
	var in struct {
		Email string `json:"email"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	if can, err := canMail(c.Context(), c.Kit); err != nil {
		return err
	} else if !can {
		return errNoMail
	}
	email := readAddress(in.Email)
	if email == "" {
		return bad("email: an address such as ann@example.com, in plain letters")
	}
	client := limit{signin.ClientKey(c.Audit.ClientIP(c.R)), mostAsked}
	if client.key == "" {
		client.most = mostStrangers
	}
	_, within := o.asked.use(o.clock(), client)
	// One limit for all clients together would let a stranger use it up, and nobody
	// would get a letter. So without their addresses only the one for each account
	// holds.
	if within || client.key == "" {
		later := &api.Call{Kit: c.Kit, R: audit.Later(c.R)}
		o.after.Go(func() { o.remind(later, email, within) })
	}
	return c.JSON(http.StatusAccepted, map[string]any{"message": "If this address has an account with a password here, a letter is on its way."})
}

// account is what a new password needs to know about a user.
type account struct {
	id, email, hash string
	via, connection string
	enabled         bool
}

const accountSQL = `SELECT id, email, coalesce(password, ''), auth_provider, coalesce(oidc_connection_id, ''), enabled AND NOT service_account FROM users `

func (a *account) scan(row pgx.Row) error {
	return row.Scan(&a.id, &a.email, &a.hash, &a.via, &a.connection, &a.enabled)
}

// local reports whether the account signs in with a password that is kept here.
func (a account) local() bool { return a.via == "credentials" }

// reachesFar reports whether an account is one that no mailbox may open: a
// super admin, a provider admin, one of the service desk, and whoever may change
// something at the provider. Otherwise the person who runs a mail server could
// get the whole platform with one letter.
func reachesFar(ctx context.Context, db authz.Querier, user string) (bool, error) {
	for _, is := range []func(context.Context, rbac.DB, string) (bool, error){rbac.Protected, rbac.DeskAccount} {
		if yes, err := is(ctx, db, user); err != nil || yes {
			return yes, err
		}
	}
	var member bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id = 'default')`, user).Scan(&member); err != nil || !member {
		return false, err
	}
	g, err := authz.Load(ctx, db, user, authz.DefaultTenant, time.Now())
	return g.Changes(), err
}

// remind does what comes after the answer: it looks for the account and sends a
// letter. within says that a row about an address nobody has may be written.
func (o *office) remind(c *api.Call, email string, within bool) {
	ctx, cancel := context.WithTimeout(c.Context(), time.Minute)
	defer cancel()
	c.R = c.R.WithContext(ctx)
	defer func() {
		if p := recover(); p != nil {
			c.Log.Error("a letter about a password crashed", "error", p, "stack", string(debug.Stack()))
		}
	}()
	if err := o.write(c, email, within); err != nil {
		c.Log.Error("cannot answer somebody who forgot their password", "error", err)
	}
}

func (o *office) write(c *api.Call, email string, within bool) error {
	ctx := c.Context()
	var a account
	err := a.scan(c.DB.QueryRow(ctx, accountSQL+`WHERE email = $1`, email))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("look for the account: %w", err)
	}
	if !a.enabled { // or there is none
		if !within {
			return nil
		}
		return o.note(c, requestAction, a, email, map[string]any{"answer": "none"}, nil)
	}
	// Over the limit the last link stays as it is, so nobody can keep somebody else
	// from using it.
	if _, ok := o.forgotten.use(o.clock(), limit{a.id, mostForgotten}); !ok {
		return nil
	}
	what, title, text, err := o.letterFor(c, a)
	if err != nil {
		return err
	}
	if err := o.note(c, requestAction, a, email, map[string]any{"answer": what}, nil); err != nil {
		return err
	}
	return o.mail(c, a, title, text)
}

// mail sends a letter to the owner of an account and notes how that went.
func (o *office) mail(c *api.Call, a account, title, text string) error {
	ctx, cancel := context.WithTimeout(c.Context(), sendTime)
	defer cancel()
	return o.note(c, mailAction, a, a.email, nil, alerts.Mail(ctx, c.Kit, []string{a.email}, title, text))
}

// note writes a row into the log of the provider.
func (o *office) note(c *api.Call, action string, a account, email string, details map[string]any, problem error) error {
	e := audit.Entry{Action: action, Category: "auth", Tenant: authz.DefaultTenant, ResourceType: "user", ResourceID: a.id, ResourceName: email, Details: details}
	if problem != nil {
		e.Status, e.Error = audit.Failure, problem.Error()
	}
	_, err := c.Audit.Record(c.Context(), e)
	return err
}

// letterFor decides what an account gets. The table in docs/invites.md has the
// cases.
func (o *office) letterFor(c *api.Call, a account) (what, title, text string, err error) {
	ctx, base := c.Context(), signin.PublicAddress(c.Kit)
	const nothing = "If that was not you, do nothing."
	hello := fmt.Sprintf("Somebody asked for a new password for %s on ProxCenter.\n\n", a.email)
	if !a.local() {
		where, page := "the identity provider of your organization", "/portal/sign-in"
		if a.via == "ldap" {
			where = "the directory of your organization"
		} else if a.connection != "" && a.connection != authz.DefaultTenant {
			var slug string
			if err := c.DB.QueryRow(ctx, `SELECT slug FROM tenants WHERE id = $1`, a.connection).Scan(&slug); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return "", "", "", fmt.Errorf("look up a tenant: %w", err)
			}
			page += "?at=" + url.QueryEscape(slug)
		}
		return "elsewhere", "Your password for ProxCenter", hello + fmt.Sprintf("This account signs in through %s, so no password can be set here. Change it there, and sign in at\n\n%s\n\n%s\n", where, base+page, nothing), nil
	}
	far, err := reachesFar(ctx, c.DB, a.id)
	if err != nil {
		return "", "", "", fmt.Errorf("look for the rights of an account: %w", err)
	}
	if far {
		return "administrator", "Your password for ProxCenter", hello + "This account can change things for others, so its password is not reset by mail. Ask a super admin to set a new one.\n\n" + nothing + "\n", nil
	}
	token, hash := newToken()
	at := now()
	ends := at.Add(resetLife)
	// Stored before the letter goes out, so that a link that arrives works.
	if _, err := c.DB.Exec(ctx, `INSERT INTO password_resets (user_id, token_hash, password_print, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (user_id) DO UPDATE SET token_hash = excluded.token_hash, password_print = excluded.password_print, created_at = excluded.created_at, expires_at = excluded.expires_at`,
		a.id, hash, signin.PasswordPrint(a.hash), at, ends); err != nil {
		return "", "", "", fmt.Errorf("keep a link for a new password: %w", err)
	}
	return "link", "Set a new password for ProxCenter", hello + fmt.Sprintf("Open this link to set one. It works once, until %s:\n\n%s\n\n%s Your password stays as it is.\n", ends.Format(dayAndTime), base+passwordPath+token, nothing), nil
}
