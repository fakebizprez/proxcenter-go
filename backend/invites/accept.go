package invites

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	tokenHeader  = "X-Invite-Token"
	longestName  = 200
	guessWindow  = 10 * time.Minute
	mostGuesses  = 20  // wrong tokens of a client
	mostTogether = 200 // of all clients, when the server does not know them
	mostRefusals = 20  // rows about one invitation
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
func (o *office) wrong(c *api.Call, action string, answer error) error {
	if wait, ok := o.guesses.use(o.clock(), o.client(c)); !ok {
		return tooOften(c, wait, "Too many links that do not work. Try again later.")
	}
	return o.refused(c, audit.Entry{Action: action, Tenant: authz.DefaultTenant, Error: "Nothing has this token"}, answer)
}

// refused writes why a link does not work into the log, and returns the answer.
func (o *office) refused(c *api.Call, e audit.Entry, answer error) error {
	e.Category, e.Status = category, audit.Failure
	if _, err := c.Audit.Record(c.Context(), e); err != nil {
		return err
	}
	return answer
}

const acceptAction = "invite.accept"

// find looks for the open invitation of a token.
func (o *office) find(c *api.Call, token string) (*promise, error) {
	p := promise{hash: hashOf(token)}
	err := c.DB.QueryRow(c.Context(), `SELECT i.id, i.tenant_id, i.email, i.role_id, i.scope_type, i.scope_target, t.name, t.enabled, i.role_name, i.role_print, i.inviter_id, i.inviter_email, i.inviter_tenant, i.expires_at
		FROM invites i JOIN tenants t ON t.id = i.tenant_id WHERE i.token_hash = $1 AND i.ended_at IS NULL AND i.expires_at > $2`, p.hash, now()).
		Scan(&p.id, &p.Tenant, &p.Email, &p.Role, &p.Scope.Type, &p.Scope.Target, &p.tenant, &p.enabled, &p.roleName, &p.print, &p.inviter, &p.address, &p.worked, &p.ends)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, o.wrong(c, acceptAction, errLink)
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
	if errors.As(err, &own) || errors.As(err, &scope) && scope.Unwrap() == nil {
		return err.Error(), true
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
		audit.HasRow(c.Context())
		return errLink
	}
	return o.refused(c, p.row(p.Tenant, reason), errLink)
}

// hidden turns an invitation down for a reason about the account of a person.
// Only the provider reads it: the inviter may not learn who has an account.
func (o *office) hidden(c *api.Call, p *promise, reason string, answer error) error {
	if _, ok := o.guesses.use(o.clock(), limit{kind + " " + p.id, mostRefusals}); !ok {
		audit.HasRow(c.Context())
		return answer
	}
	return o.refused(c, p.row(authz.DefaultTenant, reason), answer)
}

func (p *promise) row(tenant, reason string) audit.Entry {
	return audit.Entry{Action: acceptAction, Tenant: tenant, Error: reason, ResourceType: kind, ResourceID: p.id, ResourceName: p.Email, Details: map[string]any{"tenant": p.Tenant, "inviter": p.address}}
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
		Inviter  string         `json:"inviter"`
		Email    string         `json:"email"`
		Expires  web.Time       `json:"expires"`
		Password bool           `json:"password"` // somebody new may set one
		Provider *signin.SignOn `json:"provider"` // that knows the address
	}{p.tenant, p.roleName, p.address, p.Email, web.Time{Time: p.ends}, p.way.Password, p.way.Provider}})
}

func (o *office) accept(c *api.Call) error {
	var in struct {
		Token    string `json:"token"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if err := decode(c, &in); err != nil {
		audit.HasRow(c.Context()) // anybody can send this
		return err
	}
	p, err := o.find(c, in.Token)
	if err != nil {
		return err
	}
	return o.welcome(c, p, strings.TrimSpace(in.Name), in.Password)
}

var (
	errTaken   = errors.New("the invitation ended meanwhile")
	errAccount = errors.New("the address has an account")
)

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

// welcome makes the account of somebody new. It signs nobody in.
func (o *office) welcome(c *api.Call, p *promise, name, password string) error {
	ctx := c.Context()
	switch {
	case !p.way.Password:
		return refuse(http.StatusConflict, "SIGN_IN_THERE", "Sign in through "+p.way.Provider.Name+" to join this tenant")
	case name == "" || utf8.RuneCountInString(name) > longestName || strings.ContainsFunc(name, unicode.IsControl):
		return signin.RefuseField("name", "NAME", fmt.Sprintf("Enter a name of up to %d characters.", longestName))
	}
	if err := signin.CheckNewPassword(ctx, c.DB, "password", password); err != nil {
		return err
	}
	// Before anybody looks for an account, so that the time tells nothing.
	hash, user, at := signin.HashPassword(password), ids.Nano(21), now()
	err := c.Tx(func(tx pgx.Tx) error {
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
		if err := signin.KeepOwnPassword(ctx, tx, user, hash); err != nil {
			return err
		}
		return o.admit(c, tx, p, user, true)
	})
	switch {
	case errors.Is(err, errTaken):
		return o.wrong(c, acceptAction, errLink)
	case errors.Is(err, errAccount):
		return o.hidden(c, p, "The address has an account, and nobody is signed in", errLink)
	case err != nil:
		return err
	}
	return joined(c, p, true)
}

func joined(c *api.Call, p *promise, fresh bool) error {
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		Tenant named  `json:"tenant"`
		Email  string `json:"email"`
		New    bool   `json:"new"` // the account was made
	}{named{p.Tenant, p.tenant}, p.Email, fresh}})
}

// admit makes a user a member with the role. Somebody who is a member of another
// tenant goes on working there.
func (o *office) admit(c *api.Call, tx pgx.Tx, p *promise, user string, fresh bool) error {
	ctx := c.Context()
	if _, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, NOT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1), $3) ON CONFLICT DO NOTHING`, user, p.Tenant, now()); err != nil {
		return fmt.Errorf("add a user to a tenant: %w", err)
	}
	if err := rbac.Give(ctx, tx, rbac.Grant{Role: p.Role, Tenant: p.Tenant, User: user, Scope: p.Scope}, p.inviter); err != nil {
		return err
	}
	audit.SetActor(ctx, audit.Actor{UserID: user, Email: p.Email, Tenant: p.Tenant})
	return o.record(c, tx, acceptAction, p.id, p.offer, map[string]any{"inviter": p.address, "new_account": fresh})
}
