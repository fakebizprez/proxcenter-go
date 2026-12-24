package signin

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// now is the current time in the form the database keeps.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

const jsTime = "2006-01-02T15:04:05.000Z"

// The most rows login_throttles may have.
const maxCounts = 10000

// policy says when failed sign-ins lock an account or a client. A count of zero
// turns that lock off.
type policy struct {
	account, ip, proxies int
	length               time.Duration
}

func readPolicy(ctx context.Context, c *api.Call) (p policy, err error) {
	var minutes int
	err = c.DB.QueryRow(ctx, `SELECT login_max_failed_attempts, login_ip_max_failed_attempts, login_trusted_proxies, login_lockout_duration_minutes
		FROM security_policies WHERE id = 'default' AND tenant_id = 'default'`).Scan(&p.account, &p.ip, &p.proxies, &minutes)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy{}, nil
	}
	if err != nil {
		return policy{}, fmt.Errorf("read the login policy: %w", err)
	}
	if minutes <= 0 {
		return policy{}, nil
	}
	if p.proxies < 0 {
		p.proxies = 1
	}
	p.account, p.ip = max(p.account, 0), max(p.ip, 0)
	p.length = time.Duration(minutes) * time.Minute
	return p, nil
}

// attempt is one try to sign in with a password.
type attempt struct {
	c        *api.Call
	policy   policy
	account  string // the address typed, in small letters
	ip       string
	provider string
}

// begin starts a try. It reports whether the account or the client is locked,
// and then the try is in the audit log.
func begin(c *api.Call, typed, provider string) (a attempt, locked bool, err error) {
	ctx := c.Context()
	a = attempt{c: c, account: strings.TrimSpace(lowered(typed)), provider: provider}
	if a.policy, err = readPolicy(ctx, c); err != nil {
		return a, false, err
	}
	a.ip = audit.ClientAddress(c.R, a.policy.proxies)
	var by *string
	err = c.DB.QueryRow(ctx, `SELECT min(kind) FROM login_throttles
		WHERE locked_until > $1 AND (kind = 'account' AND key = $2 AND $3 > 0 OR kind = 'ip' AND key = $4 AND $5 > 0)`,
		now(), a.account, a.policy.account, clientKey(a.ip), a.policy.ip).Scan(&by)
	if err != nil || by == nil {
		return a, false, err
	}
	err = record(c, audit.Entry{
		Action: "login_failed", Category: "auth", Email: a.account, IP: a.ip, Status: audit.Failure, Error: "Locked out",
		Details: map[string]any{"reason": "Locked out", "lockedBy": *by, "provider": provider},
	})
	return a, true, err
}

// fail counts a failure against the client, and against the account when it
// exists.
func (a attempt) fail(accountExists bool) error {
	if accountExists && a.policy.account > 0 {
		if err := a.count("account", a.account, a.policy.account); err != nil {
			return err
		}
	}
	if a.ip != "" && a.policy.ip > 0 {
		if err := a.count("ip", clientKey(a.ip), a.policy.ip); err != nil {
			return err
		}
	}
	if a.policy.account == 0 && a.policy.ip == 0 {
		return nil
	}
	return sweepCounts(a.c.Context(), a.c, max(24*time.Hour, a.policy.length))
}

func (a attempt) count(kind, key string, limit int) error {
	failures, until, err := countFailure(a.c.Context(), a.c, kind, key, limit, a.policy.length, a.policy.length)
	if err != nil || until.IsZero() {
		return err
	}
	e := audit.Entry{
		Action: "login_locked", Category: "auth", IP: a.ip, ResourceType: "login_" + kind, ResourceID: key, ResourceName: key, Status: audit.Warning,
		Details: map[string]any{"kind": kind, "key": key, "provider": a.provider, "failedAttempts": failures, "lockedUntil": until.Format(jsTime)},
	}
	if kind == "account" {
		e.Email = key
	}
	return record(a.c, e)
}

// succeed forgets the failures of the account. Those of the client stay.
func (a attempt) succeed() error {
	if a.policy.account == 0 && a.policy.ip == 0 {
		return nil
	}
	return forget(a.c.Context(), a.c, "account", a.account)
}

func forget(ctx context.Context, c *api.Call, kind, key string) error {
	_, err := c.DB.Exec(ctx, `DELETE FROM login_throttles WHERE kind = $1 AND key = $2`, kind, key)
	return err
}

// countFailure adds a failure. It starts again from one when the first failure
// is older than window or a lock has ended. When this failure reaches the
// limit, it locks and returns until when.
func countFailure(ctx context.Context, c *api.Call, kind, key string, limit int, window, length time.Duration) (failures int, until time.Time, err error) {
	at := now()
	const over = `(t.first_failed_at < $4 OR t.locked_until <= $3)`
	err = c.DB.QueryRow(ctx, `INSERT INTO login_throttles AS t (kind, key, failed_count, first_failed_at, last_failed_at) VALUES ($1, $2, 1, $3, $3)
		ON CONFLICT (kind, key) DO UPDATE SET last_failed_at = $3,
			failed_count = CASE WHEN `+over+` THEN 1 ELSE t.failed_count + 1 END,
			first_failed_at = CASE WHEN `+over+` THEN $3 ELSE t.first_failed_at END,
			locked_until = CASE WHEN `+over+` THEN NULL ELSE t.locked_until END
		RETURNING failed_count`, kind, key, at, at.Add(-window)).Scan(&failures)
	if err != nil || failures < limit {
		return failures, time.Time{}, err
	}
	end := at.Add(length)
	tag, err := c.DB.Exec(ctx, `UPDATE login_throttles SET locked_until = $3 WHERE kind = $1 AND key = $2 AND locked_until IS NULL`, kind, key, end)
	if err != nil || tag.RowsAffected() == 0 {
		return failures, time.Time{}, err
	}
	return failures, end, nil
}

// sweepCounts drops old counts, and the oldest ones when there are too many. A
// lock in force always stays.
func sweepCounts(ctx context.Context, c *api.Call, age time.Duration) error {
	at := now()
	const idle = `(locked_until IS NULL OR locked_until <= $1)`
	if _, err := c.DB.Exec(ctx, `DELETE FROM login_throttles WHERE last_failed_at < $2 AND `+idle, at, at.Add(-age)); err != nil {
		return err
	}
	_, err := c.DB.Exec(ctx, `DELETE FROM login_throttles WHERE (kind, key) IN (SELECT kind, key FROM login_throttles WHERE `+idle+`
		ORDER BY last_failed_at LIMIT greatest((SELECT count(*) FROM login_throttles) - $2::bigint, 0))`, at, maxCounts)
	return err
}

// clientKey is what the failures of a client are counted by: its IPv4 address,
// or the /64 network of an IPv6 address, which one client has to itself.
func clientKey(ip string) string {
	ip, _, _ = strings.Cut(strings.Trim(strings.TrimSpace(ip), "[]"), "%")
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if addr = addr.Unmap(); addr.Is4() {
		return addr.String()
	}
	b := addr.As16()
	return fmt.Sprintf("%x:%x:%x:%x::/64", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]), uint16(b[4])<<8|uint16(b[5]), uint16(b[6])<<8|uint16(b[7]))
}

// Guessing a code of six digits is limited more strictly than a password, and
// whatever the policy says.
const (
	maxCodes   = 5
	codeWindow = 15 * time.Minute
)

// guessing makes the checks of one user wait for each other. At the same time,
// they would all pass before the first failure counts.
var guessing [64]sync.Mutex

func turnOf(user string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(user)) // never fails
	return &guessing[h.Sum32()%uint32(len(guessing))]
}

type outcome int

const (
	valid outcome = iota
	invalid
	throttled
)

// throttle runs a check of a second factor, unless the user failed too often.
// The use is "login" or "reauth".
func throttle(c *api.Call, user, use string, check func() (bool, error)) (outcome, error) {
	turn := turnOf(user)
	turn.Lock()
	defer turn.Unlock()
	ctx := c.Context()
	var locked bool
	if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM login_throttles WHERE kind = 'totp' AND key = $1 AND locked_until > $2)`, user, now()).Scan(&locked); err != nil {
		return invalid, err
	}
	if locked {
		return throttled, record(c, audit.Entry{Action: "2fa_login_failed", Category: "auth", UserID: user, Status: audit.Failure, Details: map[string]any{"reason": "throttled", "context": use}})
	}
	ok, err := check()
	if err != nil {
		return invalid, err
	}
	if ok {
		return valid, forget(ctx, c, "totp", user)
	}
	failures, until, err := countFailure(ctx, c, "totp", user, maxCodes, codeWindow, codeWindow)
	if err != nil || until.IsZero() {
		return invalid, err
	}
	at := now()
	if _, err := c.DB.Exec(ctx, `DELETE FROM login_throttles WHERE kind = 'totp' AND last_failed_at < $1 AND (locked_until IS NULL OR locked_until <= $2)`, at.Add(-24*time.Hour), at); err != nil {
		return invalid, err
	}
	name := user
	var email string
	if err := c.DB.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, user).Scan(&email); err == nil {
		name = email
	}
	return invalid, record(c, audit.Entry{
		Action: "login_locked", Category: "auth", UserID: user, Email: email, ResourceType: "login_totp", ResourceID: user, ResourceName: name, Status: audit.Warning,
		Details: map[string]any{"kind": "totp", "key": user, "context": use, "failedAttempts": failures, "lockedUntil": until.Format(jsTime)},
	})
}
