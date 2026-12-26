package signin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/idp"
)

// directoryTime is how long a directory gets for all questions of a sign-in.
const directoryTime = 15 * time.Second

// directory is how to ask an LDAP directory. docs/ldap.md has the design.
type directory struct {
	Address, BindDN, Password   string
	Base, Filter                string
	Email, Name, GroupAttribute string
	Insecure                    bool
	CA                          string

	log *slog.Logger
}

// entry is what a directory knows of someone.
type entry struct {
	DN     string   `json:"dn"`
	Email  string   `json:"email"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

// The ways in which a directory does not let someone in. Any other error is
// trouble with the directory itself.
var (
	errNobody        = errors.New("no such user")
	errWrongPassword = errors.New("wrong password")
)

// open connects and signs in with the account of the settings.
func (d directory) open(ctx context.Context) (*ldap.Conn, error) {
	u, err := url.Parse(d.Address)
	if err != nil || u.Host == "" || u.Scheme != "ldap" && u.Scheme != "ldaps" {
		return nil, errors.New("the address must start with ldap:// or ldaps://")
	}
	secure := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: d.Insecure}
	if d.CA != "" {
		if secure.RootCAs, err = x509.SystemCertPool(); err != nil {
			return nil, err
		}
		if !secure.RootCAs.AppendCertsFromPEM([]byte(d.CA)) {
			return nil, errors.New("the certificate of the authority cannot be read")
		}
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"ldap": "389", "ldaps": "636"}[u.Scheme]
	}
	connect := func() (*ldap.Conn, error) {
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
		if err != nil {
			return nil, fmt.Errorf("connect: %w", err)
		}
		if end, ok := ctx.Deadline(); ok {
			_ = raw.SetDeadline(end)
		}
		if u.Scheme == "ldaps" {
			wrapped := tls.Client(raw, secure)
			if err := wrapped.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, fmt.Errorf("connect: %w", err)
			}
			raw = wrapped
		}
		conn := ldap.NewConn(raw, u.Scheme == "ldaps")
		conn.Start()
		conn.SetTimeout(directoryTime)
		return conn, nil
	}
	conn, err := connect()
	if err != nil {
		return nil, err
	}
	if u.Scheme == "ldap" {
		// A refusal is an answer of the directory. Anything else, such as a
		// certificate that is not good, ends here.
		if err := conn.StartTLS(secure); err != nil {
			_ = conn.Close() // the library cannot go on with it
			var no *ldap.Error
			if !errors.As(err, &no) || no.ResultCode >= ldap.ErrorNetwork {
				return nil, fmt.Errorf("encrypt the connection: %w", err)
			}
			d.log.Warn("the directory does not encrypt, so passwords go over the network in the clear", "address", d.Address)
			if conn, err = connect(); err != nil {
				return nil, err
			}
		}
	}
	if d.BindDN == "" {
		err = conn.UnauthenticatedBind("")
	} else {
		err = conn.Bind(d.BindDN, d.Password)
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sign in with the account of the settings: %w", err)
	}
	return conn, nil
}

// find looks for the one entry of a user.
func (d directory) find(conn *ldap.Conn, user string) (entry, error) {
	if !strings.Contains(d.Filter, "{{username}}") {
		return entry{}, errors.New("the filter has no {{username}}")
	}
	filter := strings.ReplaceAll(d.Filter, "{{username}}", ldap.EscapeFilter(user))
	found, err := conn.Search(ldap.NewSearchRequest(d.Base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(directoryTime.Seconds()), false, filter, []string{d.Email, d.Name, d.GroupAttribute}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return entry{}, fmt.Errorf("look for the user: %w", err)
	}
	switch {
	case err != nil || len(found.Entries) > 1:
		return entry{}, errors.New("the filter finds more than one entry")
	case len(found.Entries) == 0:
		return entry{}, errNobody
	}
	e := found.Entries[0]
	out := entry{DN: e.DN, Email: strings.ToLower(strings.TrimSpace(e.GetEqualFoldAttributeValue(d.Email))), Name: strings.TrimSpace(e.GetEqualFoldAttributeValue(d.Name)), Groups: []string{}}
	for _, g := range e.GetEqualFoldAttributeValues(d.GroupAttribute) {
		if g = strings.TrimSpace(g); g != "" {
			out.Groups = append(out.Groups, g)
		}
	}
	if out.DN == "" {
		return entry{}, errors.New("the entry has no name") // a sign-in with it would be one without a name
	}
	return out, nil
}

// check returns the entry of a user whose password is right.
func (d directory) check(ctx context.Context, user, password string) (entry, error) {
	if password == "" {
		return entry{}, errWrongPassword
	}
	ctx, cancel := context.WithTimeout(ctx, directoryTime)
	defer cancel()
	conn, err := d.open(ctx)
	if err != nil {
		return entry{}, err
	}
	defer func() { _ = conn.Close() }()
	found, err := d.find(conn, user)
	if err != nil {
		return entry{}, err
	}
	err = conn.Bind(found.DN, password)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return entry{}, errWrongPassword
	}
	if err != nil {
		return entry{}, fmt.Errorf("check the password: %w", err)
	}
	if found.Email == "" {
		return entry{}, errors.New("the entry has no e-mail address")
	}
	return found, nil
}

// names returns the ways to write a group: its whole name and its first part.
func names(group string) []string {
	out := []string{group}
	if len(group) > 3 && strings.EqualFold(group[:3], "cn=") {
		first, _, _ := strings.Cut(group[3:], ",")
		if first = strings.TrimSpace(first); first != "" {
			out = append(out, first)
		}
	}
	return out
}

// in reports whether someone is in a group.
func (e entry) in(group string) bool {
	return slices.ContainsFunc(e.Groups, func(g string) bool {
		return slices.ContainsFunc(names(g), func(n string) bool { return strings.EqualFold(n, strings.TrimSpace(group)) })
	})
}

// membership is what the settings make of an entry.
type membership struct {
	Mapping   []roleRow
	Start     string
	NeedGroup bool
	Allowed   []string
}

// lets reports whether somebody may sign in. Without a list of groups nobody may,
// when one is needed.
func (p membership) lets(e entry) bool {
	return !p.NeedGroup || slices.ContainsFunc(p.Allowed, func(g string) bool { return strings.TrimSpace(g) != "" && e.in(g) })
}

// role returns the role of the first row that fits, or the default one.
func (p membership) role(e entry) string {
	for _, r := range p.Mapping {
		if r.Role != "" && r.Group != "" && e.in(r.Group) {
			return roleID(r.Role)
		}
	}
	return orElse(roleID(p.Start), "role_viewer")
}

// storedDirectory reads the settings. on is false when nobody may sign in with
// them.
func storedDirectory(c *api.Call) (d directory, p membership, on bool, err error) {
	var sealed string
	var mapping, allowed []byte
	err = c.DB.QueryRow(c.Context(), `SELECT enabled, url, coalesce(bind_dn, ''), coalesce(bind_password_enc, ''), base_dn, user_filter, email_attribute, name_attribute, coalesce(nullif(group_attribute, ''), 'memberOf'),
		tls_insecure, coalesce(ca_cert, ''), group_role_mapping, coalesce(default_role, ''), require_group, allowed_groups FROM ldap_config WHERE id = 'default'`).
		Scan(&on, &d.Address, &d.BindDN, &sealed, &d.Base, &d.Filter, &d.Email, &d.Name, &d.GroupAttribute, &d.Insecure, &d.CA, &mapping, &p.Start, &p.NeedGroup, &allowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, p, false, nil
	}
	if err != nil {
		return d, p, false, fmt.Errorf("read the settings of the directory: %w", err)
	}
	d.log = c.Log
	p.Mapping = roleRows(mapping)
	if list, ok := decoded(allowed).([]any); ok {
		for _, g := range list {
			p.Allowed = append(p.Allowed, words(g))
		}
	}
	if sealed != "" && on {
		if d.Password, err = c.Keys.Decrypt(sealed); err != nil {
			return d, p, false, fmt.Errorf("read the password for the directory: %w", err)
		}
	}
	return d, p, on, nil
}

// withDirectory signs in with a directory account.
func withDirectory(c *api.Call, user, password, codeTyped string) (*person, error) {
	ctx := c.Context()
	user = strings.TrimSpace(user)
	if user == "" || password == "" {
		return nil, refused("Username and password are required")
	}
	d, rules, on, err := storedDirectory(c)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, refused("LDAP authentication is not configured")
	}
	try, locked, err := begin(c, user, "ldap")
	if err != nil {
		return nil, err
	}
	if locked {
		return nil, errInvalidLDAP
	}
	no := func(reason, detail string, answer refused) (*person, error) {
		c.Log.Warn("a sign-in with the directory was refused", "user", user, "reason", reason, "detail", detail)
		if err := record(c, audit.Entry{Action: "login_failed", Category: "auth", Email: user, Status: audit.Failure, Error: reason, Details: map[string]any{"reason": reason, "provider": "ldap", "detail": detail}}); err != nil {
			return nil, err
		}
		return nil, answer
	}
	found, err := d.check(ctx, user, password)
	switch {
	case errors.Is(err, errNobody), errors.Is(err, errWrongPassword):
		known := errors.Is(err, errWrongPassword)
		if err := try.fail(known); err != nil {
			return nil, err
		}
		return no(map[bool]string{true: "invalid_password", false: "user_not_found"}[known], "", errInvalidLDAP)
	case err != nil:
		return no("directory_error", err.Error(), errInvalidLDAP)
	case !rules.lets(found):
		return no("not_in_allowed_group", found.DN, "Access denied: your LDAP account is not in an authorized group")
	case strings.HasSuffix(found.Email, serviceAddress):
		return no("service_account", found.DN, errInvalidLDAP)
	}

	p := &person{email: found.Email, via: "ldap", role: "viewer"}
	name := orElse(found.Name, found.Email)
	p.name = &name
	var (
		enabled, allowed, code bool
		connection, localWord  string
	)
	known, err := p.scan(c.DB.QueryRow(ctx, `SELECT id, email, role, enabled, coalesce(password, ''), local_login_allowed, coalesce(oidc_connection_id, ''), totp_enabled FROM users WHERE email = $1 AND NOT service_account`, found.Email), &enabled, &localWord, &allowed, &connection, &code)
	if err != nil {
		return nil, fmt.Errorf("look for the account of a directory user: %w", err)
	}
	switch {
	case known && connection != "" && connection != home:
		// The tenant could have reserved the address of someone who works for the
		// provider.
		return no("tenant_idp_account", found.DN, errInvalidLDAP)
	case known && !enabled:
		return no("account_disabled", found.DN, "Account disabled")
	}
	if known && code { // before anything about the account changes
		if codeTyped == "" {
			return nil, refused("TOTP_REQUIRED")
		}
		result, err := throttle(c, p.id, "login", func() (bool, error) { return secondFactor(ctx, c, p.id, codeTyped) })
		if err != nil {
			return nil, err
		}
		if result == throttled || result == invalid {
			if err := try.fail(true); err != nil {
				return nil, err
			}
			return no("invalid_code", found.DN, errInvalidLDAP)
		}
	}
	switch {
	case known:
		if err := takeOver(ctx, c, p, found.DN, localWord, allowed); errors.Is(err, errNoTenant) {
			return no("no_tenant", found.DN, errNoTenant)
		} else if err != nil {
			return nil, err
		}
	default:
		if err := newFromDirectory(ctx, c, p, found.DN); err != nil {
			return nil, err
		}
	}
	if closed, err := closedOut(ctx, c, p.id); err != nil {
		return nil, err
	} else if closed {
		return no("tenant_disabled", found.DN, "Tenant disabled")
	}
	roles := roleSync{user: p.id, prefix: "ldap_", mapped: len(rules.Mapping) > 0, start: orElse(roleID(rules.Start), "role_viewer"), fallback: "role_viewer", tenant: home}
	if roles.mapped {
		roles.grants = []held{{home, rules.role(found), "inherit", ""}}
	}
	if err := roles.apply(ctx, c); err != nil {
		return nil, fmt.Errorf("give the roles of the directory: %w", err)
	}
	return p, try.succeed()
}

// newFromDirectory makes the account of someone new.
func newFromDirectory(ctx context.Context, c *api.Call, p *person, dn string) error {
	at := now()
	p.id = newID(21)
	return c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, name, role, auth_provider, ldap_dn, enabled, created_at, updated_at, last_login_at)
			VALUES ($1, 'default', $2, $3, $4, 'ldap', $5, true, $6, $6, $6)`, p.id, p.email, p.name, p.role, dn, at); err != nil {
			return fmt.Errorf("add a user of the directory: %w", err)
		}
		_, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, 'default', true, $2)`, p.id, at)
		return err
	})
}

// takeOver makes an account belong to the directory. Its password goes, because it
// would be a way around the directory, unless it is needed for emergencies, and
// so does whoever signed in with it.
func takeOver(ctx context.Context, c *api.Call, p *person, dn, password string, allowed bool) error {
	last := false
	if password != "" && !allowed {
		var err error
		if last, err = lastLocalAdmin(ctx, c, p.id); err != nil {
			return err
		}
	}
	drop, member := password != "" && !allowed && !last, false
	err := c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET name = $2, ldap_dn = $3, auth_provider = 'ldap', last_login_at = $4, updated_at = $4,
			local_login_allowed = local_login_allowed OR $5, password = CASE WHEN $6 THEN NULL ELSE password END WHERE id = $1`, p.id, p.name, dn, now(), last, drop); err != nil {
			return err
		}
		if drop {
			if _, err := EndSessions(ctx, tx, p.id, "", "account taken over by the directory"); err != nil {
				return err
			}
		}
		var err error
		member, err = adopt(ctx, tx, p.id)
		return err
	})
	if err != nil {
		return err
	}
	if last {
		if err := recordKeptPassword(c, p.email, "ldap"); err != nil {
			return err
		}
	}
	if !member {
		return errNoTenant
	}
	return nil
}

// tryLDAP checks settings that need not be saved, and what they make of a user
// if one is named. It takes no password of a user and changes nothing.
func tryLDAP(c *api.Call) error {
	if err := c.ProviderAdmin(manageSettings); err != nil {
		return err
	}
	f, err := readForm(c)
	if err != nil {
		return err
	}
	d := directory{
		Address: f.text("url", ""), BindDN: f.text("bind_dn", ""), Password: f.text("bind_password", ""), Base: f.text("base_dn", ""), Filter: f.text("user_filter", userFilter),
		Email: f.text("email_attribute", "mail"), Name: f.text("name_attribute", "cn"), GroupAttribute: f.text("group_attribute", "memberOf"), Insecure: f.on("tls_insecure"), CA: trimmed(f.values["ca_cert"]), log: c.Log,
	}
	p := membership{Mapping: roleRows(f.raw["group_role_mapping"]), Start: f.text("default_role", ""), NeedGroup: f.on("require_group")}
	user := strings.TrimSpace(f.text("test_username", ""))
	if f.err != nil {
		return f.err
	}
	if list, ok := f.values["allowed_groups"].([]any); ok {
		for _, g := range list {
			p.Allowed = append(p.Allowed, words(g))
		}
	}
	if d.Address == "" {
		return api.Refuse(http.StatusBadRequest, "LDAP URL is required")
	}
	if d.BindDN != "" && d.Password == "" {
		stored, _, _, err := storedDirectory(c)
		if err != nil {
			return err
		}
		if stored.Address != "" && idp.Moved(stored.Address, d.Address) {
			return api.Refuse(http.StatusBadRequest, "The LDAP address changed: enter the bind password again")
		}
		if d.Password, err = storedPassword(c); err != nil {
			return err
		}
	}
	type someone struct {
		entry
		Lets bool   `json:"allowed"`
		Role string `json:"role"`
	}
	answer := struct {
		OK    bool     `json:"success"`
		Error string   `json:"error,omitempty"`
		User  *someone `json:"user,omitempty"`
	}{}
	err = func() error {
		ctx, cancel := context.WithTimeout(c.Context(), directoryTime)
		defer cancel()
		conn, err := d.open(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if user == "" {
			// The place to look in must be there.
			_, err := conn.Search(ldap.NewSearchRequest(d.Base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"1.1"}, nil))
			return err
		}
		found, err := d.find(conn, user)
		if err == nil {
			answer.User = &someone{found, p.lets(found) && found.Email != "", p.role(found)}
		}
		return err
	}()
	status := audit.Success
	if answer.OK = err == nil; err != nil {
		answer.Error, status = err.Error(), audit.Failure
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "test", Category: "settings", ResourceType: "ldap_config", ResourceID: home, ResourceName: "LDAP configuration", Status: status, Error: answer.Error,
		Details: map[string]any{"url": d.Address, "base_dn": d.Base, "test_username": user}}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, answer)
}

func storedPassword(c *api.Call) (string, error) {
	var sealed string
	err := c.DB.QueryRow(c.Context(), `SELECT coalesce(bind_password_enc, '') FROM ldap_config WHERE id = 'default'`).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && sealed == "" {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return c.Keys.Decrypt(sealed)
}
