// Package invites lets somebody into a tenant with a link, and lets somebody
// who forgot their password set a new one. docs/invites.md has the design.
//
// A link has a random token after the #, so it is in no log. Only its SHA-256
// is stored. Whoever invites is asked twice whether they may: when they do it,
// and with the rights they have then when somebody accepts.
package invites

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	longest     = 64 << 10 // of a request body
	usualDays   = 7
	mostDays    = 30
	mostOpen    = 100 // invitations of a tenant
	mostListed  = 1000
	category    = "users"
	kind        = "invite"
	serviceMail = "@service-account.invalid"
)

// office has what the routes share.
type office struct {
	clock   func() time.Time // for the counts
	letters counts           // by tenant, and by tenant and address
	guesses counts           // links that do not work, by client, rows about an invitation or an account, and guesses at a password

	// admitting lets one person in at a time. That transaction asks for the rights of the
	// inviter over other connections, and many at once could wait for each other's.
	admitting sync.Mutex

	asked     counts         // for a new password, by client
	forgotten counts         // letters about a password, by user
	after     sync.WaitGroup // work that goes on after an answer
}

func newOffice() *office {
	return &office{clock: time.Now, letters: counts{window: time.Hour}, guesses: counts{window: guessWindow}, asked: counts{window: time.Hour}, forgotten: counts{window: time.Hour}}
}

// Register adds the routes and the job that deletes what is old. An API token
// reaches none of the routes.
func Register(k *api.Kit) {
	newOffice().register(k)
	k.Background(func(ctx context.Context) { tidy(ctx, k) })
}

func (o *office) register(k *api.Kit) {
	row := func(action string) *audit.Route {
		return &audit.Route{Category: category, Action: action, ResourceType: kind, ResourceParam: "id"}
	}
	k.Path("/api/v1/invites", map[string]api.Route{
		"GET":  {Do: unkept(o.list)},
		"POST": {Do: unkept(o.create), Audit: &audit.Route{Category: category, Action: "invite.create", ResourceType: kind, ResourceNameBodyField: "email"}},
	})
	k.Path("/api/v1/invites/accept", map[string]api.Route{
		"GET":  {Do: unkept(o.look), Public: "whoever has a link asks what it is for"},
		"POST": {Do: unkept(ownRows(o.accept)), Public: "somebody new has no session yet", Audit: &audit.Route{Category: category, Action: acceptAction, ResourceType: kind, OmitRequestBody: true}},
	})
	k.Path("/api/v1/invites/{id}/resend", map[string]api.Route{"POST": {Do: unkept(o.resend), Audit: row("invite.resend")}})
	k.Path("/api/v1/auth/password/forgot", map[string]api.Route{"POST": {
		Do: unkept(o.forgot), Public: "whoever forgot their password is not signed in", NoAudit: "the work after the answer writes its own rows",
	}})
	k.Path("/api/v1/auth/password/reset", map[string]api.Route{
		"GET":  {Do: unkept(o.whose), Public: "whoever has a link asks whose password it sets"},
		"POST": {Do: unkept(ownRows(o.reset)), Public: "the link from a letter is enough", Audit: &audit.Route{Category: accounts, Action: doneAction, ResourceType: "user", OmitRequestBody: true}},
	})
	k.Path("/api/v1/invites/{id}", map[string]api.Route{"DELETE": {Do: unkept(o.revoke), Audit: row("invite.revoke")}})
}

// unkept keeps every answer of a route out of all caches, also a refusal.
func unkept(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		c.W.Header().Set("Cache-Control", "no-store")
		return do(c)
	}
}

// ownRows is for a public route that writes a row itself for each refusal that
// needs one, and counts them. Without it every refusal would leave one, also for
// a form with mistakes, and anybody with a link could fill the log.
func ownRows(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		err := do(c)
		if _, is := refusalText(err); is {
			audit.HasRow(c.Context())
		}
		return err
	}
}

// invite is an invitation as people see it. It says nothing about an account
// until somebody joined with it.
type invite struct {
	ID      string    `json:"id"`
	Email   string    `json:"email"`
	Tenant  named     `json:"tenant"`
	Role    named     `json:"role"`
	Scope   place     `json:"scope"`
	VDC     *named    `json:"vdc"` // the virtual datacenter behind the pool of the scope
	State   string    `json:"state"`
	Inviter string    `json:"inviter"` // the address
	ByHand  bool      `json:"byHand"`
	Problem string    `json:"problem"` // why nobody could accept it
	Created web.Time  `json:"created"`
	Sent    *web.Time `json:"sent"`
	Expires web.Time  `json:"expires"`
	Ended   *web.Time `json:"ended"`
	User    *string   `json:"user"` // the id of who joined
}

type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type place struct {
	Type   string `json:"type"`
	Target string `json:"target,omitempty"`
}

const inviteSQL = `SELECT i.id, i.email, jsonb_build_object('id', t.id, 'name', t.name), jsonb_build_object('id', i.role_id, 'name', i.role_name),
		jsonb_build_object('type', i.scope_type, 'target', i.scope_target),
		(SELECT jsonb_build_object('id', v.id, 'name', v.name) FROM vdcs v WHERE i.scope_type = 'pool' AND v.tenant_id = i.tenant_id AND v.pve_pool_name = i.scope_target LIMIT 1),
		coalesce(i.outcome, CASE WHEN i.expires_at > now() AT TIME ZONE 'UTC' THEN 'open' ELSE 'expired' END),
		i.inviter_email, i.by_hand, i.problem, i.created_at, i.sent_at, i.expires_at, i.ended_at, i.user_id
	FROM invites i JOIN tenants t ON t.id = i.tenant_id `

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// refusal is an answer with a code that a page can look for.
type refusal struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	ID    string `json:"id,omitempty"`  // of the invitation that is in the way
	Way   string `json:"way,omitempty"` // to a password of one's own: letter, account or provider
}

func refuse(status int, code, message string) error {
	return &api.Refusal{Status: status, Body: refusal{Error: message, Code: code}}
}

var (
	errNone      = api.Refuse(http.StatusNotFound, "Invitation not found")
	errEnded     = refuse(http.StatusConflict, "INVITE_ENDED", "This invitation has ended. Make a new one.")
	errProtected = refuse(http.StatusBadRequest, "PROTECTED_ROLE", "No link gives this role. Invite with a lesser one and raise it afterwards.")
	errMember    = refuse(http.StatusConflict, "ALREADY_MEMBER", "This person is already in the tenant")
	errTooMany   = refuse(http.StatusConflict, "TOO_MANY_INVITES", fmt.Sprintf("A tenant can have %d open invitations. Revoke one first.", mostOpen))
	errOutside   = refuse(http.StatusConflict, "NOT_ITS_DOMAIN", "This tenant only lets in addresses of its identity provider")
)

// decode reads a small JSON body with the fields of v and no others.
func decode(c *api.Call, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, longest))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil || d.More() {
		return bad("The request body is not what this route takes")
	}
	return nil
}

func (o *office) list(c *api.Call) error {
	if err := c.CanGlobally("admin.users.view"); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), inviteSQL+`WHERE $1 = 'default' OR i.tenant_id = $1 ORDER BY i.ended_at IS NOT NULL, i.created_at DESC, i.id LIMIT $2`, c.Caller.Tenant, mostListed+1)
	if err != nil {
		return fmt.Errorf("list the invitations: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[invite])
	if err != nil {
		return fmt.Errorf("list the invitations: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all[:min(len(all), mostListed)], "truncated": len(all) > mostListed})
}

func read(c *api.Call, id string) (invite, error) {
	rows, err := c.DB.Query(c.Context(), inviteSQL+`WHERE i.id = $1`, id)
	if err != nil {
		return invite{}, fmt.Errorf("read an invitation: %w", err)
	}
	i, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[invite])
	if err != nil {
		return i, fmt.Errorf("read an invitation: %w", err)
	}
	return i, nil
}

// offer is what an invitation is about.
type offer struct {
	Tenant, Email, Role string
	Scope               authz.Scope
}

// mayInvite refuses somebody who may not invite at all, into a tenant.
func mayInvite(c *api.Call, tenant string) error {
	for _, permission := range []string{"admin.users", "admin.rbac"} {
		if err := c.CanGlobally(permission); err != nil {
			return err
		}
	}
	if tenant == c.Caller.Tenant {
		return nil
	}
	return c.ProviderAdmin("admin.tenants")
}

// check refuses an offer that the caller may not make. It is asked when the
// invitation is sent, and with the rights of the inviter when somebody accepts.
func (of offer) check(c *api.Call) error {
	if err := mayInvite(c, of.Tenant); err != nil {
		return err
	}
	if slices.Contains(authz.ProtectedRoles, of.Role) {
		return errProtected
	}
	if err := rbac.Check(c, c.DB, rbac.Grant{Role: of.Role, Tenant: of.Tenant, Scope: of.Scope}); err != nil {
		return err
	}
	return rbac.CheckScope(c, of.Tenant, of.Role, of.Scope)
}

const atHost = `@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`

var (
	// address is an e-mail address in plain letters. No letter of another alphabet
	// can pass for one of them, and none ends a line or a list of a letter.
	address = regexp.MustCompile("^[a-z0-9.!#$%&'*+/=?^_{|}~-]+" + atHost)
	// plain is an address that somebody else may read. An administrator of a tenant
	// can make an account with nearly any text for an address, also with a link.
	plain = regexp.MustCompile("^[a-z0-9._+-]{1,64}" + atHost)
)

// shown returns the address of an inviter for somebody outside of the tenant, or
// "" when it could be a message.
func shown(inviter string) string {
	if len(inviter) > 254 || !plain.MatchString(inviter) {
		return ""
	}
	return inviter
}

// mailbox is where the letters to an address arrive. Many mail servers put
// name+anything into the box of name.
func mailbox(address string) string {
	name, host, _ := strings.Cut(address, "@")
	name, _, _ = strings.Cut(name, "+")
	return name + "@" + host
}

// readAddress returns an address as the table users has it, or "".
func readAddress(typed string) string {
	typed = strings.TrimSpace(typed)
	if len(typed) > 254 || strings.ContainsFunc(typed, func(r rune) bool { return r > 126 }) {
		return "" // before it is put into small letters, which turns some letters into plain ones
	}
	if typed = strings.ToLower(typed); !address.MatchString(typed) {
		return ""
	}
	return typed
}

func (o *office) create(c *api.Call) error {
	var in struct {
		Email  string `json:"email"`
		Role   string `json:"role"`
		Scope  place  `json:"scope"`
		VDC    string `json:"vdc"`
		Days   *int   `json:"days"`
		Tenant string `json:"tenant"`
	}
	if err := mayInvite(c, c.Caller.Tenant); err != nil {
		return err
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	if in.Tenant != "" && c.Caller.Tenant != authz.DefaultTenant {
		return api.Refuse(http.StatusForbidden, "Only the provider can invite into another tenant")
	}
	of := offer{Tenant: c.Caller.Tenant, Email: readAddress(in.Email), Role: in.Role}
	if in.Tenant != "" {
		of.Tenant = in.Tenant
	}
	if err := mayInvite(c, of.Tenant); err != nil {
		return err
	}
	switch {
	case of.Email == "":
		return bad("email: an address such as ann@example.com, in plain letters")
	case strings.HasSuffix(of.Email, serviceMail):
		return bad("This address is reserved for service accounts")
	case of.Role == "":
		return bad("role: the id of a role")
	}
	days, err := readDays(in.Days)
	if err != nil {
		return err
	}
	if of.Scope, err = rbac.ReadScope(c, of.Tenant, of.Role, in.Scope.Type, in.Scope.Target, in.VDC); err != nil {
		return err
	}
	p, err := o.prepare(c, of)
	if err != nil {
		return err
	}

	id, at := ids.CUID(), now()
	ends := at.AddDate(0, 0, days)
	token, hash := newToken()
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		if err := room(ctx, tx, of.Tenant, "", at); err != nil {
			return err
		}
		// One that ran out makes way for this one.
		if _, err := tx.Exec(ctx, `UPDATE invites SET ended_at = expires_at, outcome = 'expired', token_hash = NULL WHERE tenant_id = $1 AND email = $2 AND ended_at IS NULL AND expires_at <= $3`, of.Tenant, of.Email, at); err != nil {
			return err
		}
		var same string
		err := tx.QueryRow(ctx, `SELECT id FROM invites WHERE tenant_id = $1 AND email = $2 AND ended_at IS NULL`, of.Tenant, of.Email).Scan(&same)
		if err == nil {
			return &api.Refusal{Status: http.StatusConflict, Body: refusal{Error: "This address has an open invitation. Send that one again, or revoke it.", Code: "ALREADY_INVITED", ID: same}}
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := o.stamp(c, of, p); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO invites (id, tenant_id, email, role_id, role_name, role_print, scope_type, scope_target, inviter_id, inviter_email, inviter_tenant, token_hash, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`, id, of.Tenant, of.Email, of.Role, p.role.Name, p.role.Print, of.Scope.Type, of.Scope.Target,
			c.Caller.UserID, p.inviter, c.Caller.Tenant, hash, at, ends); err != nil {
			return fmt.Errorf("add an invitation: %w", err)
		}
		return o.record(c, tx, "invite.create", id, of, map[string]any{"days": days})
	})
	if err != nil {
		return err
	}
	return o.deliver(c, http.StatusCreated, id, token, p, of.Email, ends)
}

// room refuses one more open invitation of a tenant when there are enough. Those
// who ask for one take turns until the end of the transaction. except is an
// invitation that does not count.
func room(ctx context.Context, tx pgx.Tx, tenant, except string, at time.Time) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('invites:' || $1, 0))`, tenant); err != nil {
		return err
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM invites WHERE tenant_id = $1 AND id <> $2 AND ended_at IS NULL AND expires_at > $3`, tenant, except, at).Scan(&open); err != nil {
		return err
	}
	if open >= mostOpen {
		return errTooMany
	}
	return nil
}

// resend makes a new link and ends the old one. The caller becomes the inviter,
// so everything is checked as for a new invitation.
func (o *office) resend(c *api.Call) error {
	if err := mayInvite(c, c.Caller.Tenant); err != nil {
		return err
	}
	var in struct {
		Days *int `json:"days"`
	}
	if c.R.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return err
		}
	}
	days, err := readDays(in.Days)
	if err != nil {
		return err
	}
	id := c.Param("id")
	of, state, err := lookUp(c, c.DB, id)
	if err != nil {
		return err
	}
	if state == ended {
		return errEnded
	}
	p, err := o.prepare(c, of)
	if err != nil {
		return err
	}
	at := now()
	ends := at.AddDate(0, 0, days)
	token, hash := newToken()
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		if err := room(ctx, tx, of.Tenant, id, at); err != nil {
			return err
		}
		if err := o.stamp(c, of, p); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE invites SET token_hash = $2, expires_at = $3, role_name = $4, role_print = $5, inviter_id = $6, inviter_email = $7, inviter_tenant = $8,
			by_hand = false, sent_at = NULL, problem = '' WHERE id = $1 AND ended_at IS NULL`, id, hash, ends, p.role.Name, p.role.Print, c.Caller.UserID, p.inviter, c.Caller.Tenant)
		if err != nil {
			return fmt.Errorf("renew an invitation: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return errEnded
		}
		return o.record(c, tx, "invite.resend", id, of, map[string]any{"days": days})
	})
	if err != nil {
		return err
	}
	return o.deliver(c, http.StatusOK, id, token, p, of.Email, ends)
}

func readDays(days *int) (int, error) {
	switch {
	case days == nil:
		return usualDays, nil
	case *days < 1 || *days > mostDays:
		return 0, bad(fmt.Sprintf("days: between 1 and %d", mostDays))
	}
	return *days, nil
}

// prepared is what is known about an offer that may go out.
type prepared struct {
	tenant  string // its name
	inviter string // the address
	role    rbac.Likeness
	way     signin.WayIn
	mail    bool // a letter goes out
}

// prepare checks an offer before it is sent. The answer must not tell who has an
// account elsewhere, so it asks for nobody but the members whom the caller sees
// in the list of users.
func (o *office) prepare(c *api.Call, of offer) (p prepared, err error) {
	ctx := c.Context()
	err = c.DB.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1 AND enabled`, of.Tenant).Scan(&p.tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, api.Refuse(http.StatusNotFound, "Tenant not found")
	}
	if err != nil {
		return p, fmt.Errorf("look up a tenant: %w", err)
	}
	if err := of.check(c); err != nil {
		return p, err
	}
	if p.role, err = rbac.Look(ctx, c.DB, of.Role); err != nil {
		return p, err
	}
	if err := c.DB.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, c.Caller.UserID).Scan(&p.inviter); err != nil {
		return p, fmt.Errorf("look up a user: %w", err)
	}
	if p.inviter == of.Email {
		return p, bad("You cannot invite yourself")
	}
	super, err := rbac.Super(c)
	if err != nil {
		return p, err
	}
	var user string
	err = c.DB.QueryRow(ctx, `SELECT u.id FROM users u JOIN user_tenants m ON m.user_id = u.id AND m.tenant_id = $1 WHERE u.email = $2`, of.Tenant, of.Email).Scan(&user)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return p, fmt.Errorf("look for a member: %w", err)
	}
	if err == nil {
		hidden, err := rbac.Protected(ctx, c.DB, user)
		if err != nil {
			return p, err
		}
		if super || !hidden {
			return p, errMember
		}
	}
	if p.way, err = signin.WayInto(c, of.Tenant, of.Email); err != nil {
		return p, err
	}
	if p.way.Nobody() {
		return p, errOutside
	}
	p.mail, err = canMail(ctx, c.Kit)
	return p, err
}

// record writes a row into the log of the tenant of an invitation.
func (o *office) record(c *api.Call, tx pgx.Tx, action, id string, of offer, details map[string]any) error {
	details["role_id"], details["scope_type"] = of.Role, of.Scope.Type
	if of.Scope.Target != "" {
		details["scope_target"] = of.Scope.Target
	}
	_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: action, Category: category, ResourceType: kind, ResourceID: id, ResourceName: of.Email, Tenant: of.Tenant, Details: details})
	return err
}

func (o *office) revoke(c *api.Call) error {
	if err := c.CanGlobally("admin.users"); err != nil {
		return err
	}
	id := c.Param("id")
	err := c.Tx(func(tx pgx.Tx) error {
		of, state, err := lookUp(c, tx, id)
		if err != nil {
			return err
		}
		if state != open {
			return errEnded
		}
		if _, err := tx.Exec(c.Context(), `UPDATE invites SET ended_at = $2, outcome = 'revoked', token_hash = NULL WHERE id = $1`, id, now()); err != nil {
			return fmt.Errorf("revoke an invitation: %w", err)
		}
		return o.record(c, tx, "invite.revoke", id, of, map[string]any{})
	})
	if err != nil {
		return err
	}
	i, err := read(c, id)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": i})
}

// The states of an invitation that a route tells apart.
const (
	open   = "open"
	ranOut = "expired"
	ended  = "ended"
)

// lookUp returns an invitation that the caller sees in the list. In a transaction
// it is locked.
func lookUp(c *api.Call, db rbac.DB, id string) (of offer, state string, err error) {
	lock := ""
	if _, ok := db.(pgx.Tx); ok {
		lock = " FOR UPDATE"
	}
	err = db.QueryRow(c.Context(), `SELECT tenant_id, email, role_id, scope_type, scope_target, CASE WHEN ended_at IS NOT NULL THEN $4 WHEN expires_at > $3 THEN $5 ELSE $6 END FROM invites
		WHERE id = $1 AND ($2 = 'default' OR tenant_id = $2)`+lock, id, c.Caller.Tenant, now(), ended, open, ranOut).Scan(&of.Tenant, &of.Email, &of.Role, &of.Scope.Type, &of.Scope.Target, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return of, "", errNone
	}
	if err != nil {
		return of, "", fmt.Errorf("look up an invitation: %w", err)
	}
	return of, state, nil
}
