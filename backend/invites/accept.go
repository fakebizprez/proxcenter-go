package invites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	tokenHeader  = "X-Invite-Token"
	guessWindow  = 10 * time.Minute
	mostGuesses  = 20  // wrong tokens of a client
	mostTogether = 200 // of all clients, when the server does not know them
	mostRefusals = 20  // rows about one invitation, or about the link of one account
)

// errLink is the only answer for a link that does not work, whatever the reason.
var errLink = refuse(http.StatusNotFound, "LINK_UNUSABLE", "This link cannot be used. If you already have an account with this address, sign in and open the link again. Otherwise ask for a new one.")

// promise is an open invitation, as its link finds it.
type promise struct {
	offer
	id, hash                 string // of the invitation, and of its token
	tenant, roleName, print  string
	inviter, address, worked string // who invited: the id, the address, and the tenant they worked in
	enabled                  bool   // the tenant
	byHand                   bool   // the inviter knew the link
	ends                     time.Time
	way                      signin.WayIn
}

// client is what wrong tokens are counted by. When the server does not know the
// addresses of its clients, they all count as one.
func (o *office) client(c *api.Call) limit {
	if ip := signin.ClientKey(c.Audit.ClientIP(c.R)); ip != "" {
		return limit{ip, mostGuesses}
	}
	return limit{"", mostTogether}
}

// wrong answers a token that finds nothing. Only these are counted, so nobody
// can shut out others with them: a right token always works.
func (o *office) wrong(c *api.Call, row audit.Entry, answer error) error {
	if wait, ok := o.guesses.use(o.clock(), o.client(c)); !ok {
		return tooOften(c, wait, "Too many links that do not work. Try again later.")
	}
	row.Tenant, row.Error = authz.DefaultTenant, "Nothing has this token"
	return o.refused(c, row, answer)
}

// refused writes why a link does not work into the log, and returns the answer.
func (o *office) refused(c *api.Call, e audit.Entry, answer error) error {
	e.Status = audit.Failure
	if _, err := c.Audit.Record(c.Context(), e); err != nil {
		return err
	}
	return answer
}

const acceptAction = "invite.accept"

// find looks for the open invitation of a token.
func (o *office) find(c *api.Call, token string) (*promise, error) {
	p := promise{hash: hashOf(token)}
	err := c.DB.QueryRow(c.Context(), `SELECT i.id, i.tenant_id, i.email, i.role_id, i.scope_type, i.scope_target, t.name, t.enabled, i.role_name, i.role_print, i.inviter_id, i.inviter_email, i.inviter_tenant, i.expires_at, i.by_hand
		FROM invites i JOIN tenants t ON t.id = i.tenant_id WHERE i.token_hash = $1 AND i.ended_at IS NULL AND i.expires_at > $2`, p.hash, now()).
		Scan(&p.id, &p.Tenant, &p.Email, &p.Role, &p.Scope.Type, &p.Scope.Target, &p.tenant, &p.enabled, &p.roleName, &p.print, &p.inviter, &p.address, &p.worked, &p.ends, &p.byHand)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, o.wrong(c, audit.Entry{Action: acceptAction, Category: category}, errLink)
	}
	if err != nil {
		return nil, fmt.Errorf("look up an invitation: %w", err)
	}
	reason, err := o.stands(c, &p)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return nil, o.broken(c, &p, reason)
	}
	return &p, nil
}

// stands asks whether the inviter could still send this very invitation, with
// the rights they have now. It returns what stands in the way.
func (o *office) stands(c *api.Call, p *promise) (reason string, err error) {
	if !p.enabled {
		return "The tenant is disabled", nil
	}
	by, err := c.Acting(c.Context(), p.inviter, p.worked)
	if errors.Is(err, api.ErrNobody) {
		return "The inviter has no account in their tenant any more", nil
	}
	if err != nil {
		return "", err
	}
	if err := p.check(by); err != nil {
		if text, is := refusalText(err); is {
			return "The inviter could not send this any more: " + text, nil
		}
		return "", err
	}
	role, err := rbac.Look(c.Context(), c.DB, p.Role)
	if err != nil {
		if text, is := refusalText(err); is { // deleted since the check
			return text, nil
		}
		return "", err
	}
	if role.Print != p.print {
		return "The role gives something else by now", nil
	}
	if p.way, err = signin.WayInto(c, p.Tenant, p.Email); err != nil {
		return "", err
	}
	if p.way.Nobody() {
		return "The tenant only lets in addresses of its identity provider", nil
	}
	return "", nil
}

// refusalText returns the text of an error that says no, as opposed to one that
// says that something failed.
func refusalText(err error) (string, bool) {
	var own *api.Refusal
	var scope *tenant.Refusal
	switch {
	case errors.As(err, &own):
		var body struct{ Error string }
		if text, err := json.Marshal(own.Body); err == nil && json.Unmarshal(text, &body) == nil && body.Error != "" {
			return body.Error, true
		}
		return own.Error(), true
	case errors.As(err, &scope) && scope.Unwrap() == nil:
		return scope.Message, true
	}
	return "", false
}

// broken turns an invitation down for a reason about the inviter, the role or
// the tenant. The inviter sees it in the list. A reason that is there already is
// not written down again, so that nobody fills the log of the tenant.
func (o *office) broken(c *api.Call, p *promise, reason string) error {
	tag, err := c.DB.Exec(c.Context(), `UPDATE invites SET problem = $3 WHERE id = $1 AND token_hash = $2 AND problem <> $3`, p.id, p.hash, reason)
	if err != nil {
		return fmt.Errorf("note why an invitation does not work: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errLink
	}
	return o.refused(c, p.row(p.Tenant, reason), errLink)
}

// hidden turns an invitation down for a reason about a person or their account.
// Only the provider reads it: the inviter may not learn who has an account.
func (o *office) hidden(c *api.Call, p *promise, reason string, answer error) error {
	if _, ok := o.guesses.use(o.clock(), limit{kind + " " + p.id, mostRefusals}); !ok {
		return answer
	}
	return o.refused(c, p.row(authz.DefaultTenant, reason), answer)
}

func (p *promise) row(tenant, reason string) audit.Entry {
	return audit.Entry{Action: acceptAction, Category: category, Tenant: tenant, Error: reason, ResourceType: kind, ResourceID: p.id, ResourceName: p.Email, Details: map[string]any{"tenant": p.Tenant, "inviter": p.address}}
}

// look tells what a link is for. It changes nothing, because the scanner of a
// mail server opens links too.
func (o *office) look(c *api.Call) error {
	p, err := o.find(c, c.R.Header.Get(tokenHeader))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		Tenant   string         `json:"tenant"`
		Role     string         `json:"role"`
		Inviter  string         `json:"inviter"` // the address, or "" when it is no plain one
		Email    string         `json:"email"`
		Expires  web.Time       `json:"expires"`
		Password bool           `json:"password"` // somebody new may set one
		Provider *signin.SignOn `json:"provider"` // that knows the address
	}{p.tenant, p.roleName, shown(p.address), p.Email, web.Time{Time: p.ends}, p.way.Password, p.way.Provider}})
}

func (o *office) accept(c *api.Call) error {
	var in struct {
		Token    string  `json:"token"`
		Name     string  `json:"name"`
		Password *string `json:"password"` // only from somebody new
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	p, err := o.find(c, in.Token)
	if err != nil {
		return err
	}
	if in.Password == nil {
		return o.join(c, p)
	}
	return o.welcome(c, p, strings.TrimSpace(in.Name), *in.Password)
}

var (
	errTaken   = errors.New("the invitation ended meanwhile")
	errAccount = errors.New("the address has an account")
)

// lapsed is why an invitation stopped to count while somebody accepted it.
type lapsed string

func (l lapsed) Error() string { return "the invitation does not count any more: " + string(l) }

// end takes an invitation. Only one transaction can do that, and it must be the
// first thing it does.
func (p *promise) end(ctx context.Context, tx pgx.Tx, user string) error {
	at := now()
	tag, err := tx.Exec(ctx, `UPDATE invites SET ended_at = $3, outcome = 'accepted', user_id = $4, problem = '', token_hash = NULL WHERE id = $1 AND token_hash = $2 AND ended_at IS NULL AND expires_at > $3`, p.id, p.hash, at, user)
	if err != nil {
		return fmt.Errorf("end an invitation: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errTaken
	}
	return nil
}

// letIn runs the transaction of somebody who accepts, one at a time.
func (o *office) letIn(c *api.Call, f func(pgx.Tx) error) error {
	o.admitting.Lock()
	defer o.admitting.Unlock()
	return c.Tx(f)
}

// welcome makes the account of somebody new. It signs nobody in.
func (o *office) welcome(c *api.Call, p *promise, name, password string) error {
	ctx := c.Context()
	switch {
	case !p.way.Password:
		return o.hidden(c, p, "Somebody new sent a password, and the identity provider of the tenant knows the address", errSignInThere)
	case name == "" || session.LongName(name) || strings.ContainsFunc(name, unicode.IsControl):
		return signin.RefuseField("name", "NAME", fmt.Sprintf("Enter a name of up to %d characters.", session.LongestName))
	}
	if err := signin.CheckNewPassword(ctx, c.DB, "password", password); err != nil {
		return err
	}
	// Before anybody looks for an account, so that the time tells nothing.
	hash, user, at := signin.HashPassword(password), ids.Nano(21), now()
	err := o.letIn(c, func(tx pgx.Tx) error {
		if err := p.end(ctx, tx, user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO users (id, email, password, name, role, auth_provider, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, 'user', 'credentials', true, $5, $5)`, user, p.Email, hash, name, at)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.ConstraintName == "users_email_key" {
			return errAccount
		}
		if err != nil {
			return fmt.Errorf("add a user: %w", err)
		}
		if err := signin.KeepOwnPassword(ctx, tx, user, hash, !p.byHand); err != nil {
			return err
		}
		return o.admit(c, tx, p, user, true)
	})
	var gone lapsed
	switch {
	case errors.As(err, &gone):
		return o.broken(c, p, string(gone))
	case errors.Is(err, errTaken):
		return o.wrong(c, audit.Entry{Action: acceptAction, Category: category}, errLink)
	case errors.Is(err, errAccount):
		return o.hidden(c, p, "The address has an account, and nobody is signed in", errLink)
	case err != nil:
		return err
	}
	return joined(c, p, true)
}

// These are for somebody who is signed in, and so has shown who they are.
var (
	errSignIn      = refuse(http.StatusUnauthorized, "SIGN_IN", "Sign in with the address of the invitation first")
	errSignInThere = refuse(http.StatusConflict, "SIGN_IN_THERE", "Sign in through the identity provider of this tenant to join it")
	errOther       = refuse(http.StatusForbidden, "OTHER_ACCOUNT", "This invitation is for another address than the one you are signed in with")
	errOwn         = refuse(http.StatusConflict, "OWN_INVITE", "You cannot accept an invitation that you sent yourself")
	errProvider    = refuse(http.StatusConflict, "OTHER_PROVIDER", "The identity provider of another tenant signs you in, and whoever runs it could get in here too. The provider of this platform can add you.")
	errDesk        = refuse(http.StatusConflict, "SERVICE_DESK_ACCOUNT", "This is an account of the service desk. The provider assigns it to tenants.")
	errHigh        = refuse(http.StatusConflict, "PROTECTED_ACCOUNT", "An administrator of the provider joins no tenant with a link")
)

// notOwn refuses an account whose password somebody else may know. way says how
// its owner gets out of that.
func notOwn(way, message string) error {
	return &api.Refusal{Status: http.StatusConflict, Body: refusal{Error: message, Code: "PASSWORD_NOT_OWN", Way: way}}
}

var (
	errNeedsLetter   = notOwn("letter", "Somebody else may know the password of your account. Ask for a letter with a link to set a new one, then accept again.")
	errNeedsChange   = notOwn("account", "Somebody else set the password of your account and may know it. Change it, then accept again.")
	errNeedsProvider = notOwn("provider", "Somebody else may know the password that your account has here beside its identity provider. The provider of this platform can add you.")
)

// join adds the account that is signed in. Everybody else who is signed in with
// it is signed out: they may have used a password that somebody else chose and
// that is gone by now, and would come along into this tenant.
func (o *office) join(c *api.Call, p *promise) error {
	ctx := c.Context()
	u, err := c.Sessions.Find(c.R, session.Rules{Own: true})
	if session.IsSignedOut(err) {
		return errSignIn
	}
	if err != nil {
		return err
	}
	audit.SetActor(ctx, audit.Actor{UserID: u.ID, Email: u.Email, Tenant: u.Tenant})
	letters, err := canMail(ctx, c.Kit)
	if err != nil {
		return err
	}
	err = o.letIn(c, func(tx pgx.Tx) error {
		if err := p.end(ctx, tx, u.ID); err != nil {
			return err
		}
		if err := mayJoin(ctx, tx, p, u.ID, letters); err != nil {
			return err
		}
		if _, err := signin.EndSessions(ctx, tx, u.ID, u.Session, "joined another tenant"); err != nil {
			return err
		}
		return o.admit(c, tx, p, u.ID, false)
	})
	if gone := lapsed(""); errors.As(err, &gone) {
		audit.SetActor(ctx, audit.Actor{}) // the log of the tenant does not tell who has an account
		return o.broken(c, p, string(gone))
	}
	if errors.Is(err, errTaken) {
		return o.wrong(c, audit.Entry{Action: acceptAction, Category: category}, errLink)
	}
	if err != nil {
		if reason, is := refusalText(err); is {
			return o.hidden(c, p, reason, err)
		}
		return err
	}
	return joined(c, p, false)
}

// mayJoin refuses an account that may not take an invitation. The account stays
// locked until the end of the transaction. So nobody sets its password between
// the look at whose it is and the membership, and after that it belongs to two
// tenants, and neither of them can. letters says that links are mailed.
func mayJoin(ctx context.Context, tx pgx.Tx, p *promise, user string, letters bool) error {
	var email, via, connection, hash string
	err := tx.QueryRow(ctx, `SELECT email, auth_provider, coalesce(oidc_connection_id, ''), coalesce(password, '') FROM users WHERE id = $1 AND enabled AND NOT service_account FOR UPDATE`, user).Scan(&email, &via, &connection, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return errSignIn
	}
	if err != nil {
		return fmt.Errorf("look up a user: %w", err)
	}
	switch {
	case email != p.Email:
		return errOther
	case user == p.inviter:
		return errOwn
	case connection != "" && connection != authz.DefaultTenant && connection != p.Tenant:
		return errProvider
	}
	if desk, err := rbac.DeskAccount(ctx, tx, user); err != nil {
		return err
	} else if desk {
		return errDesk
	}
	if high, err := rbac.Protected(ctx, tx, user); err != nil {
		return err
	} else if high {
		return errHigh
	}
	if !p.way.Admits(via, connection) {
		return errSignInThere
	}
	if hash == "" {
		return nil
	}
	return ownPassword(ctx, tx, user, via, hash, letters)
}

// ownPassword refuses an account whose password somebody else may know. An
// administrator who made the account could change the password with the old one,
// and accept a link that was passed on by hand. So while letters go out, only the
// link of one counts. Whoever gets no such letter needs the old password.
func ownPassword(ctx context.Context, tx pgx.Tx, user, via, hash string, letters bool) error {
	if letters {
		far, err := reachesFar(ctx, tx, user)
		if err != nil {
			return fmt.Errorf("look for the rights of an account: %w", err)
		}
		letters = !far
	}
	own, err := signin.IsOwnPassword(ctx, tx, user, hash, letters)
	switch {
	case err != nil || own:
		return err
	case !(account{via: via}).local():
		return errNeedsProvider
	case letters:
		return errNeedsLetter
	}
	return errNeedsChange
}

func joined(c *api.Call, p *promise, fresh bool) error {
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		Tenant named  `json:"tenant"`
		Email  string `json:"email"`
		New    bool   `json:"new"` // the account was made
	}{named{p.Tenant, p.tenant}, p.Email, fresh}})
}

// admit makes a user a member with the role. Somebody who is a member of another
// tenant goes on working there. It looks once more whether the invitation counts, because
// that can have changed since find.
func (o *office) admit(c *api.Call, tx pgx.Tx, p *promise, user string, fresh bool) error {
	ctx := c.Context()
	if reason, err := o.stands(c, p); err != nil {
		return err
	} else if reason != "" {
		return lapsed(reason)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, NOT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1), $3) ON CONFLICT DO NOTHING`, user, p.Tenant, now()); err != nil {
		return fmt.Errorf("add a user to a tenant: %w", err)
	}
	if err := rbac.Give(ctx, tx, rbac.Grant{Role: p.Role, Tenant: p.Tenant, User: user, Scope: p.Scope}, p.inviter); err != nil {
		return err
	}
	audit.SetActor(ctx, audit.Actor{UserID: user, Email: p.Email, Tenant: p.Tenant})
	return o.record(c, tx, acceptAction, p.id, p.offer, map[string]any{"inviter": p.address, "new_account": fresh})
}
