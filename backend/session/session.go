// Package session finds out who sent a request, from the session cookie and
// the database row behind it. It also makes and opens the tokens NextAuth keeps
// in cookies, so that Go and Node accept each other's.
package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// LongestName is how many characters the name of a person may have. The cookie holds it,
// and nobody can sign in with one that no browser takes.
const LongestName = 200

// LongName reports whether a name has more than that.
func LongName(name string) bool { return utf8.RuneCountInString(name) > LongestName }

// How often the last use of a session is written.
const touchEvery = time.Minute

// User is a signed-in user, working in one tenant.
type User struct {
	ID, Email, Tenant string
	Session           string // its id
	// Enrolling means that the user must still set up a second factor. Only
	// Find with Rules.Enrolling returns such a user.
	Enrolling bool
	SignedIn  time.Time
}

// Rules loosen the checks for a route about the caller's own account.
type Rules struct {
	// Own lets in a user who belongs to no tenant, or whose cookie names no
	// address. They count as one of the provider's, so the route must show and
	// change nothing but their account.
	Own bool
	// Enrolling lets in a user who must still set up a second factor.
	Enrolling bool
	// Quiet does not count the look as a use of the session. It is for a live
	// stream, which would keep the session of someone who left alive.
	Quiet bool
}

// Config has the settings Go shares with Node.
type Config struct {
	Secret    string // NEXTAUTH_SECRET
	PublicURL string // NEXTAUTH_URL, which decides the name of the cookie
	Idle      time.Duration
	Absolute  time.Duration
}

// Sessions checks requests.
type Sessions struct {
	db     *pgxpool.Pool
	log    *slog.Logger
	key    []byte
	cookie string // its name
	config Config
	now    func() time.Time
}

// New returns a checker. Idle and Absolute have Node's defaults when zero.
func New(db *pgxpool.Pool, log *slog.Logger, c Config) (*Sessions, error) {
	if c.Secret == "" {
		return nil, errors.New("the session secret is empty")
	}
	if c.Idle <= 0 {
		c.Idle = 12 * time.Hour
	}
	if c.Absolute <= 0 {
		c.Absolute = 7 * 24 * time.Hour
	}
	key, err := tokenKey(c.Secret)
	if err != nil {
		return nil, err
	}
	s := &Sessions{db: db, log: log, key: key, cookie: "next-auth.session-token", config: c, now: time.Now}
	if strings.HasPrefix(c.PublicURL, "https://") {
		s.cookie = "__Secure-" + s.cookie
	}
	return s, nil
}

// Alive returns the oldest last use and the oldest sign-in a live session can
// have now.
func (s *Sessions) Alive() (lastUse, signIn time.Time) {
	now := s.now().UTC()
	return now.Add(-s.config.Idle), now.Add(-s.config.Absolute)
}

// refusal is an answer that ends the request.
type refusal struct {
	status int
	body   any
}

func (r *refusal) Error() string { return fmt.Sprintf("refused with status %d", r.status) }

var (
	errNotAuthenticated = &refusal{http.StatusUnauthorized, web.Error{Error: "Not authenticated"}}
	errEnroll           = &refusal{http.StatusForbidden, struct {
		Error    string `json:"error"`
		Redirect string `json:"redirect"`
	}{"ENROLLMENT_REQUIRED", "/profile/2fa/enrollment"}}
	// Node answers both of these with 500.
	errTenant   = &refusal{http.StatusInternalServerError, web.Error{Error: "Tenant not available for this session"}}
	errAPIToken = &refusal{http.StatusInternalServerError, web.Error{Error: "Invalid or expired API token"}}
)

// WriteRefusal answers with an error of User that is meant for the caller. It
// returns false, and writes nothing, for any other error.
func WriteRefusal(w http.ResponseWriter, err error) bool {
	var refused *refusal
	if !errors.As(err, &refused) {
		return false
	}
	web.JSON(w, refused.status, refused.body)
	return true
}

// SignedOut reports whether an error of User means that nobody has finished
// signing in, as opposed to someone who is refused or a failed lookup.
func SignedOut(err error) bool {
	return errors.Is(err, errNotAuthenticated) || errors.Is(err, errEnroll)
}

// IsSignedOut reports whether an error of User means that nobody is signed in.
func IsSignedOut(err error) bool { return errors.Is(err, errNotAuthenticated) }

// CookieName is the name of the session cookie.
func (s *Sessions) CookieName() string { return s.cookie }

// Absolute is how long a session lasts at most.
func (s *Sessions) Absolute() time.Duration { return s.config.Absolute }

// Idle is how long a session lasts without use.
func (s *Sessions) Idle() time.Duration { return s.config.Idle }

// Seal makes a token for a cookie. The purpose is empty for a session, and the
// name of the cookie for anything else.
func (s *Sessions) Seal(purpose string, claims map[string]any, life time.Duration) (string, error) {
	key, err := purposeKey(s.config.Secret, purpose)
	if err != nil {
		return "", err
	}
	return seal(key, claims, s.now(), life)
}

// Unseal returns the claims of a token in force that has this purpose. Numbers
// are of type json.Number, so that a token can be made again without loss.
func (s *Sessions) Unseal(purpose, token string) (map[string]any, error) {
	key, err := purposeKey(s.config.Secret, purpose)
	if err != nil {
		return nil, err
	}
	raw, err := decrypt(key, token, s.now())
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var claims map[string]any
	if err := d.Decode(&claims); err != nil || claims == nil {
		return nil, errToken
	}
	return claims, nil
}

// Claims returns what the session cookie of a request holds, without asking
// the database whether the session is still alive.
func (s *Sessions) Claims(r *http.Request) (map[string]any, error) {
	return s.Unseal("", cookieValue(r, s.cookie))
}

// HasCookie lets a request through to h with a readable cookie, without asking
// the database. It is for answers that say nothing about anyone.
func (s *Sessions) HasCookie(h http.Handler) http.Handler { return s.Gate(Rules{}, h) }

// Gate is HasCookie with looser rules.
func (s *Sessions) Gate(rules Rules, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, refused := s.read(r, rules); refused != nil {
			web.JSON(w, refused.status, refused.body)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Sessions) read(r *http.Request, rules Rules) (*claims, *refusal) {
	c, err := open(s.key, cookieValue(r, s.cookie), s.now())
	if err != nil {
		return nil, errNotAuthenticated
	}
	if c.MustEnroll2FA && !rules.Enrolling {
		return nil, errEnroll
	}
	return c, nil
}

const userSQL = `
SELECT u.enabled AND NOT u.service_account,
       s.created_at, s.last_seen_at, s.revoked_at IS NOT NULL,
       coalesce(m.tenant_id, 'default'),
       coalesce(t.enabled, false),
       admin.yes OR m.tenant_id IS NOT NULL,
       NOT u.totp_enabled AND (u.require_2fa_enrollment OR admin.yes AND
           coalesce((SELECT require_2fa_for_super_admin FROM security_policies WHERE id = 'default'), false))
FROM users u
JOIN sessions s ON s.id = $2 AND s.user_id = u.id
CROSS JOIN LATERAL (SELECT EXISTS (
    SELECT 1 FROM rbac_user_roles r
    WHERE r.user_id = u.id AND r.role_id = 'role_super_admin' AND (r.expires_at IS NULL OR r.expires_at > $3)) AS yes) admin
LEFT JOIN LATERAL (
    SELECT ut.tenant_id FROM user_tenants ut JOIN tenants ON tenants.id = ut.tenant_id
    WHERE ut.user_id = u.id
    ORDER BY tenants.enabled DESC, ut.is_default DESC, ut.joined_at LIMIT 1) m ON true
LEFT JOIN tenants t ON t.id = coalesce(m.tenant_id, 'default')
WHERE u.id = $1`

// User returns who sent a request with a live session. It is for requests that
// do not use an API token.
func (s *Sessions) User(r *http.Request) (User, error) { return s.Find(r, Rules{}) }

// Find is User with looser rules.
func (s *Sessions) Find(r *http.Request, rules Rules) (User, error) {
	c, refused := s.read(r, rules)
	if refused != nil {
		return User{}, refused
	}
	if c.ID == "" || c.SID == "" || c.Email == "" && !rules.Own {
		return User{}, errNotAuthenticated
	}
	ctx, now := r.Context(), s.now().UTC()
	var (
		created, seen                                   time.Time
		enabled, revoked, tenantEnabled, member, enroll bool
		user                                            = User{ID: c.ID, Email: c.Email, Session: c.SID}
	)
	err := s.db.QueryRow(ctx, userSQL, c.ID, c.SID, now).Scan(&enabled, &created, &seen, &revoked, &user.Tenant, &tenantEnabled, &member, &enroll)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, errNotAuthenticated
	}
	if err != nil {
		return User{}, fmt.Errorf("look up the session: %w", err)
	}
	if !enabled || revoked || now.Sub(created) > s.config.Absolute || now.Sub(seen) > s.config.Idle {
		return User{}, errNotAuthenticated
	}
	if !tenantEnabled {
		return User{}, errNotAuthenticated
	}
	user.Enrolling, user.SignedIn = enroll, created
	// The second factor became required after sign-in: sign in again.
	if enroll && !c.MustEnroll2FA {
		if err := s.update(ctx, `UPDATE sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, c.SID, now); err != nil {
			s.log.Error("cannot revoke a session", "error", err)
		}
		return User{}, errNotAuthenticated
	}
	if now.Sub(seen) > touchEvery && !rules.Quiet {
		if err := s.update(ctx, `UPDATE sessions SET last_seen_at = $2 WHERE id = $1 AND revoked_at IS NULL`, c.SID, now); err != nil {
			s.log.Warn("cannot save the last use of a session", "error", err)
		}
	}
	if rules.Own {
		return user, nil
	}
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer pxc_") {
		return User{}, errAPIToken
	}
	if !member {
		return User{}, errTenant
	}
	return user, nil
}

func (s *Sessions) update(ctx context.Context, sql, id string, at time.Time) error {
	_, err := s.db.Exec(ctx, sql, id, at.Truncate(time.Millisecond))
	return err
}
