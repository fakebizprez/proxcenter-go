package alerts

import (
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/issues"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type silence struct {
	ID          string    `json:"id"`
	Tenant      string    `json:"tenantId"`
	Fingerprint string    `json:"fingerprint"`
	By          string    `json:"silencedBy"`
	At          web.Time  `json:"silencedAt"`
	Until       *web.Time `json:"silencedUntil"`
	Reason      *string   `json:"reason"`
	Created     web.Time  `json:"createdAt"`
}

const silenceColumns = `id, tenant_id, fingerprint, silenced_by, silenced_at, silenced_until, reason, created_at`

// lengths are how long an alert can be silenced, 0 for ever.
var lengths = map[string]time.Duration{"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "indefinite": 0}

// silences answers GET.
func silences(c *api.Call) error {
	if err := c.CanGlobally(view); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+silenceColumns+` FROM alert_silences WHERE tenant_id = $1 ORDER BY silenced_at DESC`, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("list the silences: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[silence])
	if err != nil {
		return fmt.Errorf("list the silences: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": found})
}

// maySilence refuses a caller who sees only a part of the tenant. Node lets
// them silence an alert of the orchestrator they can see, and there is none.
func maySilence(c *api.Call) error {
	limited, err := restricted(c, manage)
	if err != nil {
		return err
	}
	if limited {
		return api.Refuse(http.StatusNotFound, "Alert not found")
	}
	return nil
}

// mute answers POST.
func mute(c *api.Call) error {
	if _, err := c.Scope(manage); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	v, found := issues.Check(body)
	var (
		fingerprint, duration string
		reason                *string
	)
	if v.Object() {
		fingerprint = v.Key("fingerprint").Text(1, math.MaxInt)
		duration = v.Key("duration").OneOf("1h", "6h", "24h", "7d", "indefinite")
		if part := v.Key("reason"); part.Set {
			if text := part.Text(0, math.MaxInt); text != "" {
				reason = &text
			}
		}
	}
	if err := invalid(*found, map[string]string{"fingerprint too_small": "fingerprint is required"}); err != nil {
		return err
	}
	if err := maySilence(c); err != nil {
		return err
	}
	at := now()
	var until *time.Time
	if length := lengths[duration]; length > 0 {
		end := at.Add(length)
		until = &end
	}
	rows, err := c.DB.Query(c.Context(), `INSERT INTO alert_silences (id, tenant_id, fingerprint, silenced_by, silenced_at, silenced_until, reason, created_at) VALUES ($1, $2, $3, 'user', $4, $5, $6, $4)
		ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET silenced_by = excluded.silenced_by, silenced_at = excluded.silenced_at, silenced_until = excluded.silenced_until, reason = excluded.reason
		RETURNING `+silenceColumns, ids.CUID(), c.Caller.Tenant, fingerprint, at, until, reason)
	if err != nil {
		return fmt.Errorf("store a silence: %w", err)
	}
	stored, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[silence])
	if err != nil {
		return fmt.Errorf("store a silence: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": stored})
}

// lift answers DELETE.
func lift(c *api.Call) error {
	if _, err := c.Scope(manage); err != nil {
		return err
	}
	fingerprint := c.R.URL.Query().Get("fingerprint")
	if fingerprint == "" {
		return api.Refuse(http.StatusBadRequest, "fingerprint is required")
	}
	if err := maySilence(c); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM alert_silences WHERE tenant_id = $1 AND fingerprint = $2`, c.Caller.Tenant, fingerprint)
	if err != nil {
		return fmt.Errorf("lift a silence: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"deleted": tag.RowsAffected()}})
}
