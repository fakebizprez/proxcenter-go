// Package invites lets somebody into a tenant with a link, and lets somebody
// who forgot their password set a new one. docs/invites.md has the design.
//
// A link has a random token after the #, so it is in no log. Only its SHA-256
// is stored. Whoever invites is asked twice whether they may: when they do it,
// and with the rights they have then when somebody accepts.
package invites

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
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
type office struct{ kit *api.Kit }

func newOffice(k *api.Kit) *office { return &office{kit: k} }

// Register adds the routes. An API token reaches none of them.
func Register(k *api.Kit) {
	o := newOffice(k)
	row := func(action string) *audit.Route {
		return &audit.Route{Category: category, Action: action, ResourceType: kind, ResourceParam: "id"}
	}
	k.Path("/api/v1/invites", map[string]api.Route{
		"GET":  {Do: unkept(o.list)},
		"POST": {Do: unkept(o.create), Audit: &audit.Route{Category: category, Action: "invite.create", ResourceType: kind, ResourceNameBodyField: "email"}},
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
	ID    string `json:"id,omitempty"` // of the invitation that is in the way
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
// user is who accepts, and empty before that.
func (of offer) check(c *api.Call, user string) error {
	if err := mayInvite(c, of.Tenant); err != nil {
		return err
	}
	if slices.Contains(authz.ProtectedRoles, of.Role) {
		return errProtected
	}
	if err := rbac.Check(c, c.DB, rbac.Grant{Role: of.Role, Tenant: of.Tenant, User: user, Scope: of.Scope}); err != nil {
		return err
	}
	return rbac.CheckScope(c, of.Tenant, of.Role, of.Scope)
}

// address is an e-mail address in plain letters. No letter of another alphabet
// can pass for one of them, and none ends a line or a list of a letter.
var address = regexp.MustCompile(`^[a-z0-9.!#$%&'*+/=?^_{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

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
	_, hash := newToken()
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		// Those of one tenant take turns, so that all of them are counted.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('invites:' || $1, 0))`, of.Tenant); err != nil {
			return err
		}
		// One that ran out makes room for this one.
		if _, err := tx.Exec(ctx, `UPDATE invites SET ended_at = expires_at, outcome = 'expired', token_hash = NULL WHERE tenant_id = $1 AND email = $2 AND ended_at IS NULL AND expires_at <= $3`, of.Tenant, of.Email, at); err != nil {
			return err
		}
		var open int
		var same *string
		if err := tx.QueryRow(ctx, `SELECT count(*), min(id) FILTER (WHERE email = $2) FROM invites WHERE tenant_id = $1 AND ended_at IS NULL AND expires_at > $3`, of.Tenant, of.Email, at).Scan(&open, &same); err != nil {
			return err
		}
		if same != nil {
			return &api.Refusal{Status: http.StatusConflict, Body: refusal{"This address has an open invitation. Send that one again, or revoke it.", "ALREADY_INVITED", *same}}
		}
		if open >= mostOpen {
			return errTooMany
		}
		if _, err := tx.Exec(ctx, `INSERT INTO invites (id, tenant_id, email, role_id, role_name, role_print, scope_type, scope_target, inviter_id, inviter_email, inviter_tenant, token_hash, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`, id, of.Tenant, of.Email, of.Role, p.role.Name, p.role.Print, of.Scope.Type, of.Scope.Target,
			c.Caller.UserID, p.inviter, c.Caller.Tenant, hash, at, at.AddDate(0, 0, days)); err != nil {
			return fmt.Errorf("add an invitation: %w", err)
		}
		return o.record(c, tx, "invite.create", id, of, map[string]any{"days": days})
	})
	if err != nil {
		return err
	}
	made, err := read(c, id)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": made})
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
	if err := of.check(c, ""); err != nil {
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
	return p, nil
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
		of, open, err := lock(c, tx, id)
		if err != nil {
			return err
		}
		if !open {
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

// lock returns an invitation that the caller sees in the list, and holds it for
// the transaction. open is false when it ended or ran out.
func lock(c *api.Call, tx pgx.Tx, id string) (of offer, open bool, err error) {
	err = tx.QueryRow(c.Context(), `SELECT tenant_id, email, role_id, scope_type, scope_target, ended_at IS NULL AND expires_at > $3 FROM invites
		WHERE id = $1 AND ($2 = 'default' OR tenant_id = $2) FOR UPDATE`, id, c.Caller.Tenant, now()).Scan(&of.Tenant, &of.Email, &of.Role, &of.Scope.Type, &of.Scope.Target, &open)
	if errors.Is(err, pgx.ErrNoRows) {
		return of, false, errNone
	}
	if err != nil {
		return of, false, fmt.Errorf("look up an invitation: %w", err)
	}
	return of, open, nil
}
