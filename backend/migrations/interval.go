package migrations

import (
	"context"
	"errors"
	"math"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// The seconds between two copies of what changed, while a warm migration waits
// for the operator to cut it over.
const (
	leastInterval   = 60
	mostInterval    = 86400
	defaultInterval = 60
)

// intervalOf reads an interval, or 0 when there is none within the bounds.
func intervalOf(v any) int {
	n, ok := loose.Numeric(v)
	if !ok || n != math.Trunc(n) || n < leastInterval || n > mostInterval {
		return 0
	}
	return int(n)
}

// settingOf reads a setting of a connection of the tenant, or 0 without one.
// known is false when the tenant has no such connection.
func settingOf(ctx context.Context, db authz.Querier, tenant, connection, column string) (n int, known bool, err error) {
	err = db.QueryRow(ctx, `SELECT coalesce(`+pgx.Identifier{column}.Sanitize()+`, 0) FROM "Connection" WHERE id = $1 AND tenant_id = $2`, connection, tenant).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return n, err == nil, err
}

// sourceIntervalOf is the interval of the jobs that have none of their own.
func sourceIntervalOf(ctx context.Context, db authz.Querier, tenant, connection string) (n int, known bool, err error) {
	n, known, err = settingOf(ctx, db, tenant, connection, "migrationSyncIntervalSec")
	if n = intervalOf(float64(n)); n == 0 {
		n = defaultInterval
	}
	return n, known, err
}

// sourceInterval shows the interval a migration from a connection starts with,
// to someone who may migrate from it.
func sourceInterval(c *api.Call) error {
	if _, err := may(c); err != nil {
		return err
	}
	source := c.R.URL.Query().Get("sourceConnectionId")
	if source == "" {
		return bad("sourceConnectionId is required")
	}
	if err := c.Can(permission, authz.Connection(source)); err != nil {
		return err
	}
	n, known, err := sourceIntervalOf(c.Context(), c.DB, c.Caller.Tenant, source)
	if err != nil {
		return err
	}
	if !known {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return ok(c, object{"defaultSyncIntervalSec": n})
}

// waits reports whether the interval still matters: the job is a warm migration
// with a manual cutover, which nobody has asked for yet.
func (j withConfig) waits() bool {
	config := j.config()
	return config["migrationType"] == "warm" && config["cutoverMode"] == "manual" && !over(j.Status) && j.CutoverAsked == nil
}

// interval shows the interval of a job, with what is known to estimate a cutover.
func interval(c *api.Call) error {
	j, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	setting, _, err := sourceIntervalOf(c.Context(), c.DB, c.Caller.Tenant, j.Source)
	if err != nil {
		return err
	}
	own := intervalOf(j.config()["syncIntervalSec"])
	now := own
	if own == 0 {
		now = setting
	}
	return ok(c, object{
		"syncIntervalSec": now, "overridden": own != 0, "defaultSyncIntervalSec": setting, "suggestedSyncIntervalSec": j.Suggested,
		"measure": measured(j.Measure), "editable": j.waits(),
	})
}

// measured keeps what a cutover is estimated from, or returns nil when a part
// is missing.
func measured(v any) object {
	from, _ := v.(object)
	out := object{}
	for _, key := range []string{"changeRateBytesPerSec", "throughputBytesPerSec", "passOverheadSec", "fixedDowntimeSec"} {
		n, ok := from[key].(float64)
		if !ok || n < 0 {
			return nil
		}
		out[key] = n
	}
	if n, ok := from["targetDowntimeSec"].(float64); ok && n > 0 {
		out["targetDowntimeSec"] = n
	}
	return out
}

// wantedInterval reads the interval of a request, or 0 for that of the source.
func wantedInterval(body loose.Object) (int, error) {
	v, sent := body["syncIntervalSec"]
	if sent && v == nil {
		return 0, nil
	}
	if _, number := v.(float64); number {
		if n := intervalOf(v); n != 0 {
			return n, nil
		}
	}
	return 0, bad("syncIntervalSec must be an integer between 60 and 86400 seconds, or null for the setting of the source connection")
}

// Both set the interval in $2 of a job, or drop it for 0. The other choices in
// the config stay as they are now.
const setInterval = `config = config - 'syncIntervalSec' || CASE $2::int WHEN 0 THEN '{}'::jsonb ELSE jsonb_build_object('syncIntervalSec', $2::int) END`

func changeInterval(c *api.Call) error {
	if _, err := find(c, c.DB, ""); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	n, err := wantedInterval(body)
	if err != nil {
		return err
	}
	var source string
	err = change(c, func(j withLog) (string, []any, error) {
		source = j.Source
		if !j.waits() {
			return "", nil, bad("Only a warm migration that waits for a manual cutover has an interval between two syncs")
		}
		return setInterval, []any{n}, nil
	})
	if err != nil {
		return err
	}
	now := n
	if n == 0 {
		if now, _, err = sourceIntervalOf(c.Context(), c.DB, c.Caller.Tenant, source); err != nil {
			return err
		}
	}
	return ok(c, object{"syncIntervalSec": now, "overridden": n != 0})
}
