package signin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// person is who just signed in, as the session cookie will say.
type person struct {
	id, email, role, via string
	name                 *string
}

// refused is why a sign-in fails. The text is for the user, who sees it on the
// sign-in page.
type refused string

func (e refused) Error() string { return string(e) }

const (
	errInvalid     = refused("Invalid credentials")
	errInvalidLDAP = refused("Invalid LDAP credentials")
	errNoTenant    = refused("Account has no tenant, contact your administrator")
	errDenied      = refused("AccessDenied")
)

// elsewhere sends the user to a page that says why the sign-in failed.
type elsewhere string

func (e elsewhere) Error() string { return "sent to " + string(e) }

// Addresses that end so belong to service accounts, which only use API tokens.
const serviceAddress = "@service-account.invalid"

// closedOut reports whether a user only belongs to disabled tenants.
func closedOut(ctx context.Context, c *api.Call, user string) (yes bool, err error) {
	err = c.DB.QueryRow(ctx, `SELECT coalesce(NOT bool_or(t.enabled), false) FROM user_tenants m JOIN tenants t ON t.id = m.tenant_id WHERE m.user_id = $1`, user).Scan(&yes)
	return yes, err
}

// adopt gives a super admin without a tenant the provider's. Another user
// without a tenant cannot sign in.
func adopt(ctx context.Context, tx pgx.Tx, user string) (ok bool, err error) {
	at := now()
	var member, super bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1), `+superAdmin, user, at).Scan(&member, &super); err != nil || member || !super {
		return member, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, 'default', true, $2) ON CONFLICT DO NOTHING`, user, at)
	return err == nil, err
}

// lastLocalAdmin reports whether a user is a super admin and no other one can
// sign in with a password. That password keeps working, so that nobody is
// locked out when the identity provider is down.
func lastLocalAdmin(ctx context.Context, c *api.Call, user string) (yes bool, err error) {
	err = c.DB.QueryRow(ctx, `SELECT `+superAdmin+` AND NOT EXISTS (
		SELECT 1 FROM users u JOIN rbac_user_roles a ON a.user_id = u.id
		WHERE u.id <> $1 AND u.enabled AND u.password IS NOT NULL AND (u.auth_provider = 'credentials' OR u.local_login_allowed)
			AND a.role_id = 'role_super_admin' AND (a.expires_at IS NULL OR a.expires_at > $2))`, user, now()).Scan(&yes)
	return yes, err
}

func recordKeptPassword(c *api.Call, email, provider string) error {
	return record(c, audit.Entry{
		Action: "update", Category: "auth", Email: email, ResourceType: "user", ResourceName: email,
		Details: map[string]any{"localLoginAllowed": true, "reason": "last_super_admin", "provider": provider},
	})
}

// withPassword signs in with an email address and a password.
func withPassword(c *api.Call, typed, password, codeTyped string) (*person, error) {
	ctx := c.Context()
	if typed == "" || password == "" {
		return nil, refused("Email and password are required")
	}
	email := strings.TrimSpace(strings.ToLower(typed))
	try, locked, err := begin(c, email, "credentials")
	if err != nil {
		return nil, err
	}
	if locked {
		return nil, errInvalid
	}
	// fail counts a failure and records it. known says that it also counts
	// against the account.
	fail := func(reason string, count, known bool, answer refused) (*person, error) {
		if count {
			if err := try.fail(known); err != nil {
				return nil, err
			}
		}
		err := record(c, audit.Entry{
			Action: "login_failed", Category: "auth", Email: email, Status: audit.Failure, Error: reason,
			Details: map[string]any{"reason": reason, "provider": "credentials"},
		})
		if err != nil {
			return nil, err
		}
		return nil, answer
	}

	p := person{via: "credentials"}
	var (
		stored                 *string
		via                    string
		allowed, enabled, code bool
	)
	err = c.DB.QueryRow(ctx, `SELECT id, email, password, name, role, auth_provider, local_login_allowed, enabled, totp_enabled FROM users WHERE email = $1`, email).
		Scan(&p.id, &p.email, &stored, &p.name, &p.role, &via, &allowed, &enabled, &code)
	if errors.Is(err, pgx.ErrNoRows) {
		burn(password)
		return fail("User not found", true, false, errInvalid)
	}
	if err != nil {
		return nil, err
	}
	hash := ""
	if stored != nil {
		hash = *stored
	}
	if !enabled {
		return fail("Account disabled", true, hash != "", "Account disabled")
	}
	if hash == "" {
		burn(password)
		return fail("No local password", true, false, "This account uses another authentication method")
	}
	keep := false
	if external := via == "oidc" || via == "ldap"; external && !allowed {
		if keep, err = lastLocalAdmin(ctx, c, p.id); err != nil {
			return nil, err
		}
		if !keep {
			burn(password)
			return fail("Local password of an SSO account", true, false, errInvalid)
		}
	}
	if !CheckPassword(password, hash) {
		return fail("Incorrect password", true, true, errInvalid)
	}
	if keep {
		if _, err := c.DB.Exec(ctx, `UPDATE users SET local_login_allowed = true WHERE id = $1`, p.id); err != nil {
			return nil, err
		}
		if err := recordKeptPassword(c, p.email, via); err != nil {
			return nil, err
		}
	}
	if closed, err := closedOut(ctx, c, p.id); err != nil {
		return nil, err
	} else if closed {
		return fail("Tenant disabled", false, false, "Tenant disabled")
	}
	if code {
		if codeTyped == "" {
			return nil, refused("TOTP_REQUIRED")
		}
		result, err := throttle(c, p.id, "login", func() (bool, error) { return secondFactor(ctx, c, p.id, codeTyped) })
		if err != nil {
			return nil, err
		}
		if result == throttled {
			return fail("2FA throttled", true, true, errInvalid)
		}
		if result == invalid {
			return fail("Invalid TOTP", true, true, errInvalid)
		}
	}
	var fresh *string
	if outdated(hash) {
		h := HashPassword(password)
		fresh = &h
	}
	member := false
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET last_login_at = $2, password = coalesce($3, password) WHERE id = $1`, p.id, now(), fresh); err != nil {
			return err
		}
		member, err = adopt(ctx, tx, p.id)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !member {
		return fail("No tenant membership", false, false, errNoTenant)
	}
	return &p, try.succeed()
}

// withDirectory signs in with a directory account. The orchestrator asks the
// directory, and Go has none.
func withDirectory(c *api.Call, user, password string) (*person, error) {
	if user == "" || password == "" {
		return nil, refused("Username and password are required")
	}
	var enabled bool
	err := c.DB.QueryRow(c.Context(), `SELECT enabled FROM ldap_config WHERE id = 'default'`).Scan(&enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !enabled {
		return nil, refused("LDAP authentication is not configured")
	}
	if _, locked, err := begin(c, user, "ldap"); err != nil {
		return nil, err
	} else if locked {
		return nil, errInvalidLDAP
	}
	return nil, refused("Communication error with the orchestrator during LDAP authentication")
}

// refuseLink records why an identity may not use an account, or have one. The
// user only learns that it was refused.
func refuseLink(c *api.Call, o *connection, email, reason, page string) error {
	c.Log.Warn("single sign-on refused", "email", email, "connection", o.ID, "reason", reason)
	err := record(c, audit.Entry{
		Action: "login_failed", Category: "auth", Email: email, Status: audit.Failure, Error: reason,
		Details: map[string]any{"reason": reason, "provider": "oidc", "connection": o.ID},
	})
	if err != nil {
		return err
	}
	return elsewhere("/login?error=" + page)
}

const (
	linkRefused   = "OidcLinkRefused"
	groupRequired = "OidcGroupRequired"
)

// claimText returns the first claim that says something.
func claimText(claims map[string]any, names ...string) string {
	for _, n := range names {
		if truthy(claims[n]) {
			return words(claims[n])
		}
	}
	return ""
}

// withIdentity signs in someone an identity provider vouches for. The claims
// come from a token that was checked.
func withIdentity(c *api.Call, o *connection, claims map[string]any) (*person, error) {
	ctx := c.Context()
	if !o.Enabled || !o.tenantEnabled {
		return nil, errDenied
	}
	sub, _ := claims["sub"].(string)
	email := strings.TrimSpace(strings.ToLower(claimText(claims, o.ClaimEmail, "email")))
	name := orElse(claimText(claims, o.ClaimName, "name"), email)
	if sub == "" || email == "" {
		return nil, errDenied
	}
	groups, list := groupsOf(claims[o.ClaimGroups])

	p := &person{email: email, name: &name, via: "oidc"}
	var err error
	if o.ID == home {
		err = providerIdentity(ctx, c, o, p, sub, claims["email_verified"], groups, list)
	} else {
		err = tenantIdentity(ctx, c, o, p, sub, groups, list)
	}
	if err != nil {
		return nil, err
	}
	if closed, err := closedOut(ctx, c, p.id); err != nil {
		return nil, err
	} else if closed {
		return nil, errDenied
	}
	return p, nil
}

// vouched reports whether the identity provider says that an address belongs to
// the user. Some send the answer as text, and some never send it.
func (o *connection) vouched(verified any) bool {
	return verified == true || verified == "true" || verified == nil && o.VouchesForAll
}

func (p *person) scan(row pgx.Row, more ...any) (found bool, err error) {
	err = row.Scan(append([]any{&p.id, &p.email, &p.role}, more...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// create adds the account of someone new to a tenant.
func (p *person) create(ctx context.Context, c *api.Call, o *connection, sub string) error {
	at := now()
	p.id = newID(21)
	return c.Tx(func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, name, role, auth_provider, oidc_sub, oidc_connection_id, enabled, created_at, updated_at, last_login_at)
			VALUES ($1, $2, $3, $4, $5, 'oidc', $6, $2, true, $7, $7, $7)`, p.id, o.ID, p.email, p.name, p.role, sub, at)
		if err != nil {
			return fmt.Errorf("add a user: %w", err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, $3)`, p.id, o.ID, at)
		return err
	})
}

// providerIdentity finds, links or makes the account of an identity from the
// provider's own identity provider. It may link an account by its address when
// that address is vouched for.
func providerIdentity(ctx context.Context, c *api.Call, o *connection, p *person, sub string, verified any, groups []string, list bool) error {
	email := p.email
	if strings.HasSuffix(email, serviceAddress) {
		return errDenied
	}
	if o.NeedGroup && !slices.ContainsFunc(o.Mapping, func(g grant) bool { return slices.Contains(groups, g.Group) }) {
		return refuseLink(c, o, email, "no_mapped_group", groupRequired)
	}
	const read = `SELECT id, email, role, enabled, coalesce(oidc_sub, ''), coalesce(password, ''), local_login_allowed FROM users WHERE `
	var (
		enabled, allowed bool
		known, password  string
	)
	more := []any{&enabled, &known, &password, &allowed}
	found, err := p.scan(c.DB.QueryRow(ctx, read+`oidc_sub = $1 AND (oidc_connection_id = 'default' OR oidc_connection_id IS NULL) ORDER BY oidc_connection_id NULLS LAST LIMIT 1`, sub), more...)
	if err != nil {
		return err
	}
	byEmail := !found
	if byEmail {
		if found, err = p.scan(c.DB.QueryRow(ctx, read+`email = $1`, email), more...); err != nil {
			return err
		}
	}
	created := !found
	switch {
	case created:
		if !o.Provision {
			return errDenied
		}
		p.role = strings.TrimPrefix(o.firstRole(groups), "role_")
		if err := p.create(ctx, c, o, sub); err != nil {
			return err
		}
	case !enabled:
		return errDenied
	default:
		if byEmail {
			if err := mayLink(ctx, c, o, p.id, email, known, verified); err != nil {
				return err
			}
		}
		if err := link(ctx, c, p, sub, password, allowed); err != nil {
			return err
		}
	}

	s := roleSync{user: p.id, mapped: list && len(o.Mapping) > 0, start: orElse(roleID(o.DefaultRole), "role_viewer"), fallback: "role_viewer", tenant: home}
	if s.mapped {
		rows, err := o.spread(ctx, c, o.matching(groups))
		if err != nil {
			return err
		}
		vdcs, err := readVDCs(ctx, c, rows)
		if err != nil {
			return err
		}
		s.grants = place(c, rows, vdcs)
	}
	if err := s.apply(ctx, c); err != nil {
		return err
	}
	if created {
		// Someone whose groups only name other tenants has no business here.
		var stays bool
		if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND tenant_id = 'default'`+inForce+`)`, p.id, now()).Scan(&stays); err != nil {
			return err
		}
		if !stays {
			leave(ctx, c, p.id, home)
		}
	}
	return nil
}

// firstRole is the role shown for a new user in lists. It gives nothing.
func (o *connection) firstRole(groups []string) string {
	if len(o.Mapping) == 0 {
		return orElse(roleID(o.DefaultRole), "role_viewer")
	}
	rows := o.matching(groups)
	for _, g := range rows {
		if g.Tenant == home {
			return g.Role
		}
	}
	if len(rows) > 0 {
		return rows[0].Role
	}
	return "role_tenant_viewer"
}

// mayLink decides whether an identity may take over an account that has the
// same address. known is the identity the account has already.
func mayLink(ctx context.Context, c *api.Call, o *connection, user, email, known string, verified any) error {
	if known != "" {
		return refuseLink(c, o, email, "oidc_sub_mismatch", linkRefused)
	}
	if o.vouched(verified) {
		return nil
	}
	refuse := o.NeedVerified
	if !refuse {
		// Never for an administrator.
		err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1`+inForce+` AND role_id = ANY($3))`, user, now(), protectedRoles).Scan(&refuse)
		if err != nil {
			return err
		}
	}
	if refuse {
		return refuseLink(c, o, email, "email_not_verified", linkRefused)
	}
	c.Log.Warn("an account was linked to an address nobody vouches for", "email", email)
	return record(c, audit.Entry{
		Action: "login", Category: "auth", Email: email, Status: audit.Warning,
		Details: map[string]any{"reason": "email_not_verified", "provider": "oidc", "linked": true, "connection": o.ID},
	})
}

// link makes an account belong to an identity. The account loses its password,
// which would be a way around the identity provider, unless it is needed for
// emergencies.
func link(ctx context.Context, c *api.Call, p *person, sub, password string, allowed bool) error {
	last := false
	if password != "" && !allowed {
		var err error
		if last, err = lastLocalAdmin(ctx, c, p.id); err != nil {
			return err
		}
	}
	drop := password != "" && !allowed && !last
	member := false
	err := c.Tx(func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE users SET name = $2, oidc_sub = $3, oidc_connection_id = 'default', auth_provider = 'oidc', last_login_at = $4, updated_at = $4,
			local_login_allowed = local_login_allowed OR $5, password = CASE WHEN $6 THEN NULL ELSE password END WHERE id = $1`, p.id, p.name, sub, now(), last, drop)
		if err != nil {
			return err
		}
		member, err = adopt(ctx, tx, p.id)
		return err
	})
	if err != nil {
		return err
	}
	if last {
		if err := recordKeptPassword(c, p.email, "oidc"); err != nil {
			return err
		}
	}
	if !member {
		return errNoTenant
	}
	return nil
}

// tenantIdentity finds or makes the account of an identity from a tenant's own
// identity provider. The tenant decides what that provider says, so an account
// is never linked by its address, and it gets roles in that tenant only.
func tenantIdentity(ctx context.Context, c *api.Call, o *connection, p *person, sub string, groups []string, list bool) error {
	email := p.email
	if strings.HasSuffix(email, serviceAddress) {
		return refuseLink(c, o, email, "service_account", linkRefused)
	}
	start := orElse(roleID(o.DefaultRole), "role_viewer")
	roleIDs := []string{start}
	for _, r := range rolesOf(o.Mapping) {
		roleIDs = append(roleIDs, roleID(r))
	}
	roles, err := readRoles(ctx, c, roleIDs)
	if err != nil {
		return err
	}
	vdcs, err := readVDCs(ctx, c, o.Mapping)
	if err != nil {
		return err
	}
	const fallback = "role_tenant_viewer"
	if !roles[start].grantableBy(o.ID) {
		start = fallback
	}
	s := roleSync{mapped: list && len(o.Mapping) > 0, start: start, fallback: fallback, tenant: o.ID}
	if s.mapped {
		own := *o
		own.Mapping = o.confined(roles, vdcs)
		s.grants = place(c, own.matching(groups), vdcs)
	}
	if !o.allowsDomain(email) {
		return refuseLink(c, o, email, "email_domain_not_allowed", linkRefused)
	}
	if o.NeedGroup && len(s.grants) == 0 {
		return refuseLink(c, o, email, "no_mapped_group", groupRequired)
	}

	var enabled, member bool
	found, err := p.scan(c.DB.QueryRow(ctx, `SELECT id, email, role, enabled, EXISTS (SELECT 1 FROM user_tenants m WHERE m.user_id = u.id AND m.tenant_id = $1)
		FROM users u WHERE oidc_connection_id = $1 AND oidc_sub = $2 LIMIT 1`, o.ID, sub), &enabled, &member)
	if err != nil {
		return err
	}
	if found {
		// An administrator who took the user out of the tenant has the last word,
		// unless the mapping gives a role.
		if !enabled || !member && len(s.grants) == 0 {
			return errDenied
		}
		if _, err := c.DB.Exec(ctx, `UPDATE users SET name = $2, last_login_at = $3, updated_at = $3 WHERE id = $1`, p.id, p.name, now()); err != nil {
			return err
		}
	} else {
		var taken bool
		if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)`, email).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return refuseLink(c, o, email, "email_in_use", linkRefused)
		}
		if !o.Provision {
			return errDenied
		}
		p.role = strings.TrimPrefix(start, "role_")
		if len(s.grants) > 0 {
			p.role = strings.TrimPrefix(s.grants[0].role, "role_")
		}
		if err := p.create(ctx, c, o, sub); err != nil {
			return err
		}
	}
	s.user = p.id
	return s.apply(ctx, c)
}
