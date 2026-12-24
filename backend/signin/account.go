package signin

import (
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type label struct {
	form *regexp.Regexp
	name string
}

// The order counts: Edge and Opera also name Chrome, and Chrome names Safari.
var (
	browsers = []label{
		{regexp.MustCompile(`(?i)\bEdg(?:e|A|iOS)?/`), "Edge"},
		{regexp.MustCompile(`(?i)\bOPR/|\bOpera/`), "Opera"},
		{regexp.MustCompile(`(?i)\bChrome/|\bCriOS/`), "Chrome"},
		{regexp.MustCompile(`(?i)\bFirefox/|\bFxiOS/`), "Firefox"},
		{regexp.MustCompile(`(?i)\bSafari/`), "Safari"},
	}
	systems = []label{
		{regexp.MustCompile(`(?i)\bAndroid\b`), "Android"},
		{regexp.MustCompile(`(?i)\biPhone\b|\biPad\b|\biPod\b|\biOS\b`), "iOS"},
		{regexp.MustCompile(`(?i)\bWindows\b`), "Windows"},
		{regexp.MustCompile(`(?i)\bMac OS X\b|\bMacintosh\b`), "macOS"},
		{regexp.MustCompile(`(?i)\bLinux\b|\bX11\b`), "Linux"},
	}
)

func nameOf(agent *string, labels []label) *string {
	if agent == nil {
		return nil
	}
	for _, l := range labels {
		if l.form.MatchString(*agent) {
			return &l.name
		}
	}
	return nil
}

type sessionRow struct {
	ID        string   `json:"id"`
	Current   bool     `json:"current"`
	Browser   *string  `json:"browser"`
	OS        *string  `json:"os"`
	UserAgent *string  `json:"userAgent"`
	IP        *string  `json:"ipAddress"`
	Created   web.Time `json:"createdAt"`
	LastSeen  web.Time `json:"lastSeenAt"`
}

func listSessions(c *api.Call) error {
	at := now()
	rows, err := c.DB.Query(c.Context(), `SELECT id, id = $2, user_agent, ip_address, created_at, last_seen_at FROM sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND last_seen_at >= $3 AND created_at >= $4 ORDER BY last_seen_at DESC`,
		c.Caller.UserID, c.Caller.SessionID, at.Add(-c.Sessions.Idle()), at.Add(-c.Sessions.Absolute()))
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s sessionRow, err error) {
		err = row.Scan(&s.ID, &s.Current, &s.UserAgent, &s.IP, &s.Created, &s.LastSeen)
		s.Browser, s.OS = nameOf(s.UserAgent, browsers), nameOf(s.UserAgent, systems)
		return s, err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": found})
}

// endOtherSessions signs the user out everywhere but here.
func endOtherSessions(c *api.Call) error {
	var ended int64
	err := c.Tx(func(tx pgx.Tx) error {
		tag, err := tx.Exec(c.Context(), `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, c.Caller.UserID, c.Caller.SessionID, now())
		if err != nil {
			return err
		}
		ended = tag.RowsAffected()
		return closeClusters(c.Context(), tx, c.Caller.UserID, "sessions revoked")
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"revoked": ended}})
}

func endSession(c *api.Call) error {
	err := c.Tx(func(tx pgx.Tx) error {
		tag, err := tx.Exec(c.Context(), `UPDATE sessions SET revoked_at = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, c.Param("sid"), c.Caller.UserID, now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return api.Refuse(http.StatusNotFound, "Not found")
		}
		return closeClusters(c.Context(), tx, c.Caller.UserID, "sessions revoked")
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"ok": true}})
}

func myTenants(c *api.Call) error {
	found, err := c.Tenants.ForUser(c.Context(), c.Caller.UserID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": found, "currentTenantId": c.Caller.Tenant})
}

// switchTenant makes another tenant the one the user works in.
func switchTenant(c *api.Call) error {
	ctx, user := c.Context(), c.Caller.UserID
	body, err := object(c)
	if err != nil {
		return err
	}
	if !truthy(body["tenantId"]) {
		return api.Refuse(http.StatusBadRequest, "tenantId is required")
	}
	id, _ := body["tenantId"].(string)
	if ok, err := c.Tenants.HasAccess(ctx, user, id); err != nil {
		return err
	} else if !ok {
		return api.Refuse(http.StatusForbidden, "Access denied to this tenant")
	}
	var name string
	err = c.Tx(func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1 AND enabled FOR SHARE`, id).Scan(&name)
		if err == pgx.ErrNoRows {
			return api.Refuse(http.StatusNotFound, "Tenant not found or disabled")
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE user_tenants SET is_default = false WHERE user_id = $1`, user); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, true, $3)
			ON CONFLICT (user_id, tenant_id) DO UPDATE SET is_default = true`, user, id, now()); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "tenant.switch", Category: "auth", Tenant: id, ResourceType: "tenant", ResourceID: id, ResourceName: name})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true, "tenantId": id, "tenantName": name, "message": "Tenant switched. Please refresh the page to apply."})
}
