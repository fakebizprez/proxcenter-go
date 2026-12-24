package users

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/kubectl"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// maxSessions is how many sessions the list has. The answer says when there
// are more.
const maxSessions = 500

type signIn struct {
	ID       string   `json:"id"`
	User     string   `json:"userId"`
	Email    string   `json:"userEmail"`
	Tenant   string   `json:"tenantName"`
	Created  web.Time `json:"createdAt"`
	LastSeen web.Time `json:"lastSeenAt"`
	IP       *string  `json:"ipAddress"`
	Browser  *string  `json:"browser"`
	OS       *string  `json:"os"`
	Current  bool     `json:"current"`
}

// listSessions answers with every live session of every tenant.
func listSessions(c *api.Call) error {
	if err := superAdmin(c); err != nil {
		return err
	}
	lastUse, created := c.Sessions.Alive()
	rows, err := c.DB.Query(c.Context(), `SELECT s.id, s.user_id, u.email, coalesce(t.name, u.tenant_id), s.created_at, s.last_seen_at, s.ip_address, coalesce(s.user_agent, '')
		FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN tenants t ON t.id = u.tenant_id
		WHERE s.revoked_at IS NULL AND s.last_seen_at >= $1 AND s.created_at >= $2 ORDER BY s.last_seen_at DESC LIMIT $3`, lastUse, created, maxSessions+1)
	if err != nil {
		return fmt.Errorf("list the sessions: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (signIn, error) {
		var s signIn
		var agent string
		err := row.Scan(&s.ID, &s.User, &s.Email, &s.Tenant, &s.Created, &s.LastSeen, &s.IP, &agent)
		s.Browser, s.OS = device(agent)
		s.Current = s.ID == c.Caller.SessionID
		return s, err
	})
	if err != nil {
		return fmt.Errorf("list the sessions: %w", err)
	}
	return c.JSON(http.StatusOK, struct {
		Data      []signIn `json:"data"`
		Truncated bool     `json:"truncated"`
	}{found[:min(len(found), maxSessions)], len(found) > maxSessions})
}

type named struct {
	pattern *regexp.Regexp
	name    string
}

// The order counts: Edge and Opera also say Chrome, and Chrome says Safari.
var (
	browsers = []named{
		{regexp.MustCompile(`(?i)\bEdg(?:e|A|iOS)?/`), "Edge"},
		{regexp.MustCompile(`(?i)\bOPR/|\bOpera/`), "Opera"},
		{regexp.MustCompile(`(?i)\bChrome/|\bCriOS/`), "Chrome"},
		{regexp.MustCompile(`(?i)\bFirefox/|\bFxiOS/`), "Firefox"},
		{regexp.MustCompile(`(?i)\bSafari/`), "Safari"},
	}
	systems = []named{
		{regexp.MustCompile(`(?i)\bAndroid\b`), "Android"},
		{regexp.MustCompile(`(?i)\biPhone\b|\biPad\b|\biPod\b|\biOS\b`), "iOS"},
		{regexp.MustCompile(`(?i)\bWindows\b`), "Windows"},
		{regexp.MustCompile(`(?i)\bMac OS X\b|\bMacintosh\b`), "macOS"},
		{regexp.MustCompile(`(?i)\bLinux\b|\bX11\b`), "Linux"},
	}
)

// device guesses the browser and the system from a user agent. Both are nil
// when unknown.
func device(agent string) (browser, system *string) {
	first := func(table []named) *string {
		for _, n := range table {
			if n.pattern.MatchString(agent) {
				return &n.name
			}
		}
		return nil
	}
	return first(browsers), first(systems)
}

func revokeEverySession(c *api.Call) error {
	if err := superAdmin(c); err != nil {
		return err
	}
	var n int64
	err := c.Tx(func(tx pgx.Tx) error {
		tag, err := tx.Exec(c.Context(), `UPDATE sessions SET revoked_at = date_trunc('milliseconds', now() AT TIME ZONE 'UTC') WHERE revoked_at IS NULL`)
		if err != nil {
			return fmt.Errorf("revoke every session: %w", err)
		}
		n = tag.RowsAffected()
		if err := kubectl.LockEveryone(c.Context(), tx, "every session revoked"); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "sessions_revoked_all", Category: "auth", ResourceType: "user", ResourceID: c.Caller.UserID, ResourceName: "every session in the installation",
			Details: map[string]any{"by": "admin", "revoked": n},
		})
		return err
	})
	if err != nil {
		return err
	}
	return revoked(c, n)
}

func revoked(c *api.Call, n int64) error {
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"revoked": n}})
}

func done(c *api.Call) error {
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"ok": true}})
}

// revokeSession ends one session and takes away personal kubectl access, which
// whoever used the session may have copied. Node leaves that access.
func revokeSession(c *api.Call) error {
	if err := superAdmin(c); err != nil {
		return err
	}
	err := c.Tx(func(tx pgx.Tx) error {
		var user, email string
		err := tx.QueryRow(c.Context(), `UPDATE sessions s SET revoked_at = date_trunc('milliseconds', now() AT TIME ZONE 'UTC') FROM users u
			WHERE s.id = $1 AND s.revoked_at IS NULL AND u.id = s.user_id RETURNING u.id, u.email`, c.Param("sid")).Scan(&user, &email)
		if errors.Is(err, pgx.ErrNoRows) {
			return api.Refuse(http.StatusNotFound, "Not found")
		}
		if err != nil {
			return fmt.Errorf("revoke a session: %w", err)
		}
		if err := kubectl.Lock(c.Context(), tx, user, "sessions revoked"); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "session_revoked_single", Category: "auth", ResourceType: "user", ResourceID: user, ResourceName: email, Details: map[string]any{"by": "admin"},
		})
		return err
	})
	if err != nil {
		return err
	}
	return done(c)
}

func revokeUserSessions(c *api.Call) error {
	if err := c.CanGlobally("admin.users"); err != nil {
		return err
	}
	user := c.Param("id")
	var n int64
	err := c.Tx(func(tx pgx.Tx) error {
		email, err := rbac.Reachable(c, tx, user)
		if err != nil {
			return err
		}
		if n, err = signOut(c.Context(), tx, user); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "sessions_revoked", Category: "auth", ResourceType: "user", ResourceID: user, ResourceName: email, Details: map[string]any{"by": "admin", "revoked": n},
		})
		return err
	})
	if err != nil {
		return err
	}
	return revoked(c, n)
}

// signOut ends every session of a user, with the personal kubectl access.
func signOut(ctx context.Context, tx pgx.Tx, user string) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = date_trunc('milliseconds', now() AT TIME ZONE 'UTC') WHERE user_id = $1 AND revoked_at IS NULL`, user)
	if err != nil {
		return 0, fmt.Errorf("revoke the sessions of a user: %w", err)
	}
	return tag.RowsAffected(), kubectl.Lock(ctx, tx, user, "sessions revoked")
}
