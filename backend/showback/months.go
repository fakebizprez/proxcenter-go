package showback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// A month that is over closes: what it cost is written down, so that a new price
// does not change last year for the tenant.
const (
	// closeAfter is how long the provider can still correct a price.
	closeAfter = 3 * 24 * time.Hour
	// leastDays is how long the history must be kept for any month to close.
	leastDays = 35
)

// history says for how many days what is priced here is kept, and from when on
// nothing of it was deleted yet. That goes back only as far as the shortest time that
// was ever set.
type history struct {
	usage, cards int
	whole        time.Time
}

func loadHistory(ctx context.Context, k *api.Kit) (history, error) {
	s, err := vdc.LoadSampling(ctx, k.DB)
	if err != nil {
		return history{}, err
	}
	cards, err := gpu.StateOf(ctx, k, clock())
	if err != nil {
		return history{}, err
	}
	whole, err := vdc.WholeSince(ctx, k.DB)
	return history{s.RetentionDays, cards.Days, whole}, err
}

// oldest is the time from which nothing was deleted yet, and nothing is about to be.
func (h history) oldest(now time.Time) time.Time {
	if kept := now.UTC().AddDate(0, 0, -min(h.usage, h.cards)); kept.After(h.whole) {
		return kept
	}
	return h.whole
}

// isWhole reports whether everything that was counted in a month is still there. Ask
// it after the month was worked out, because a part can be deleted meanwhile.
func isWhole(ctx context.Context, k *api.Kit, month string, now time.Time) (bool, error) {
	h, err := loadHistory(ctx, k)
	if err != nil {
		return false, err
	}
	from, err := time.Parse(monthOf, month)
	return err == nil && !from.Before(h.oldest(now)), err
}

// closedMonth reads a month that is closed, or returns false.
func closedMonth(ctx context.Context, db authz.Querier, p vdc.Place, month string) (s statement, closed bool, err error) {
	var lines []byte
	err = db.QueryRow(ctx, `SELECT currency, total, lines FROM cost_months WHERE vdc_id = $1 AND month = $2 AND tenant_id = $3`, p.ID, month, p.Tenant).Scan(&s.currency, &s.total, &lines)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, false, nil
	}
	if err == nil {
		err = json.Unmarshal(lines, &s.entries)
	}
	if err != nil {
		return s, false, fmt.Errorf("read a closed month: %w", err)
	}
	s.closed = true
	return s, true, nil
}

// statementOf returns a month as it was closed, or works it out.
func statementOf(ctx context.Context, k *api.Kit, p vdc.Place, month string) (statement, error) {
	s, closed, err := closedMonth(ctx, k.DB, p, month)
	if err != nil || closed {
		return s, err
	}
	if s, err = workOut(ctx, k, p.ID, month); err != nil {
		return s, err
	}
	whole, err := isWhole(ctx, k, month, clock())
	s.incomplete = !whole
	return s, err
}

// monthsBefore lists the months before the running one that the tenant sees, the
// newest first: those that are closed, and the last one also while it is open.
func monthsBefore(ctx context.Context, k *api.Kit, p vdc.Place, shown choice, running string) ([]costMonth, error) {
	since := ""
	if shown.Since != nil {
		since = *shown.Since
	}
	rows, err := k.DB.Query(ctx, `SELECT month, total, currency, true, false FROM cost_months WHERE vdc_id = $1 AND tenant_id = $2 AND month >= $3 AND month < $4 ORDER BY month DESC`, p.ID, p.Tenant, since, running)
	if err != nil {
		return nil, fmt.Errorf("list the closed months: %w", err)
	}
	months, err := pgx.CollectRows(rows, pgx.RowToStructByPos[costMonth])
	if err != nil {
		return nil, fmt.Errorf("list the closed months: %w", err)
	}
	first, err := time.Parse(monthOf, running)
	if err != nil {
		return nil, err
	}
	last := first.AddDate(0, -1, 0).Format(monthOf)
	if last < since || len(months) > 0 && months[0].Month == last {
		return append([]costMonth{}, months...), nil
	}
	s, err := statementOf(ctx, k, p, last)
	if err != nil {
		return nil, err
	}
	if s.total != nil || len(s.entries) > 0 {
		months = append([]costMonth{{last, s.total, s.currency, s.closed, s.incomplete}}, months...)
	}
	return append([]costMonth{}, months...), nil
}

// closable are the months of vDCs that nobody closed yet: of tenants that see them,
// with something measured, and between two times. The vDCs that were deleted come
// from the usage history and the meters, one step in the index for each.
const closable = `WITH RECURSIVE sampled AS (
		SELECT min(vdc_id) AS id FROM vdc_usage_history
		UNION ALL SELECT (SELECT min(vdc_id) FROM vdc_usage_history WHERE vdc_id > s.id) FROM sampled s WHERE s.id IS NOT NULL),
	metered AS (
		SELECT min(vdc_id) AS id FROM meter_hours
		UNION ALL SELECT (SELECT min(vdc_id) FROM meter_hours WHERE vdc_id > m.id) FROM metered m WHERE m.id IS NOT NULL),
	owned AS (SELECT id, tenant_id FROM vdcs
		UNION ALL SELECT g.id, coalesce((SELECT tenant_id FROM vdc_usage_history WHERE vdc_id = g.id ORDER BY sampled_at DESC LIMIT 1), (SELECT tenant_id FROM meter_hours WHERE vdc_id = g.id ORDER BY hour DESC LIMIT 1))
			FROM (SELECT id FROM sampled UNION SELECT id FROM metered) g WHERE g.id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM vdcs WHERE id = g.id))
	SELECT o.id, to_char(m.at, 'YYYY-MM') FROM owned o JOIN tenant_cost_settings c ON c.tenant_id = o.tenant_id AND c.shown,
		generate_series(greatest((c.since || '-01')::timestamp, $1::timestamp), $2::timestamp, interval '1 month') AS m(at)
	WHERE NOT EXISTS (SELECT 1 FROM cost_months WHERE vdc_id = o.id AND month = to_char(m.at, 'YYYY-MM'))
		AND (EXISTS (SELECT 1 FROM vdc_usage_history WHERE vdc_id = o.id AND sampled_at >= m.at AND sampled_at < m.at + interval '1 month')
			OR EXISTS (SELECT 1 FROM meter_hours WHERE vdc_id = o.id AND hour >= m.at AND hour < m.at + interval '1 month')
			OR EXISTS (SELECT 1 FROM gpu_usage_hours WHERE tenant_id = o.tenant_id AND vdc_id = o.id AND hour >= m.at AND hour < m.at + interval '1 month'))
	ORDER BY 2, 1`

// closeMonths closes every month that is over for long enough. One that fails holds
// up no other, and is tried again an hour later. take tells whether this process
// still has the lease.
func closeMonths(ctx context.Context, k *api.Kit, take func(context.Context) (bool, error), now time.Time) error {
	h, err := loadHistory(ctx, k)
	if err != nil || min(h.usage, h.cards) < leastDays {
		return err
	}
	first := h.oldest(now)
	if month := monthStart(first); month.Before(first) {
		first = month.AddDate(0, 1, 0) // of the one before, a part is gone
	}
	last := monthStart(now.UTC().Add(-closeAfter)).AddDate(0, -1, 0)
	rows, err := k.DB.Query(ctx, closable, first, last)
	if err != nil {
		return fmt.Errorf("find the months to close: %w", err)
	}
	type open struct{ VDC, Month string }
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[open])
	if err != nil {
		return fmt.Errorf("find the months to close: %w", err)
	}
	for _, o := range all {
		if mine, err := take(ctx); err != nil || !mine {
			return err
		}
		if err := closeMonth(ctx, k, o.VDC, o.Month, now); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			k.Log.Warn("a month was not closed", "vdc", o.VDC, "month", o.Month, "error", err)
		}
	}
	return nil
}

func monthStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// priced reports whether a month can be finished: it has a total, and what the usage
// history counted is in it. Otherwise it waits for the provider to set prices. One for
// a card or a meter does not say that processors are meant to be free. One of 0 does.
func (s statement) priced() bool {
	missing := false
	for _, e := range s.entries {
		if _, counted := kinds[e.Kind]; counted && e.Cost != nil {
			return true
		} else if counted {
			missing = true
		}
	}
	return s.total != nil && !missing
}

// closeMonth writes a month down, unless that was done.
func closeMonth(ctx context.Context, k *api.Kit, id, month string, now time.Time) error {
	p, err := vdc.ByID(ctx, k.DB, id)
	if err != nil {
		return err
	}
	s, err := workOut(ctx, k, id, month)
	if err != nil || !s.priced() {
		return err
	}
	if whole, err := isWhole(ctx, k, month, now); err != nil || !whole {
		return err
	}
	if _, err := k.DB.Exec(ctx, `INSERT INTO cost_months (vdc_id, month, tenant_id, vdc_name, connection_id, pve_pool_name, currency, total, lines, closed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (vdc_id, month) DO NOTHING`,
		id, month, p.Tenant, p.Name, p.Connection, p.Pool, s.currency, s.total, s.entries, now.UTC()); err != nil {
		return fmt.Errorf("store a closed month: %w", err)
	}
	return nil
}

// less reports whether something was counted for less than before, because a part of
// the history is gone. Storage is not compared: a price for one storage changes how
// it is counted.
func (s statement) less(than statement) bool {
	sums := func(s statement) map[string]float64 {
		out := map[string]float64{}
		for _, e := range s.entries {
			out[e.Kind] += e.Quantity
		}
		return out
	}
	now := sums(s)
	for kind, was := range sums(than) {
		if kind != "storage" && loose.Round(now[kind], 2) < loose.Round(was, 2) {
			return true
		}
	}
	return false
}

// rework works a closed month out again at today's prices, for every vDC of a
// tenant, and says what changed.
func rework(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	ctx, tenant, month := c.Context(), c.Param("tenantId"), c.Param("month")
	if !isMonth(month) {
		return bad("month must be YYYY-MM")
	}
	rows, err := c.DB.Query(ctx, `SELECT vdc_id, vdc_name FROM cost_months WHERE tenant_id = $1 AND month = $2 ORDER BY vdc_name, vdc_id`, tenant, month)
	if err != nil {
		return fmt.Errorf("list the closed months: %w", err)
	}
	type (
		amount struct {
			Total    *float64 `json:"total,omitempty"`
			Currency string   `json:"currency"`
		}
		change struct {
			VDC    string `json:"vdcId"`
			Name   string `json:"vdcName"`
			Before amount `json:"before"`
			After  amount `json:"after"`
			lines  []entry
		}
	)
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (out change, err error) {
		err = r.Scan(&out.VDC, &out.Name)
		return out, err
	})
	if err != nil {
		return fmt.Errorf("list the closed months: %w", err)
	}
	if len(all) == 0 {
		return api.Refuse(http.StatusNotFound, "This month is not closed for this tenant")
	}
	gone := &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "A part of the usage history of this month was deleted, so the result would be too small", "code": "HISTORY_NOT_WHOLE"}}
	for i := range all {
		o := &all[i]
		was, _, err := closedMonth(ctx, c.DB, vdc.Place{ID: o.VDC, Tenant: tenant}, month)
		if err != nil {
			return err
		}
		is, err := workOut(ctx, c.Kit, o.VDC, month)
		if err != nil {
			return err
		}
		if is.less(was) {
			return gone
		}
		if !is.priced() {
			return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": "There are no prices now for what " + o.Name + " used in this month, so its costs would be lost", "code": noPrices}}
		}
		o.Before, o.After, o.lines = amount{was.total, was.currency}, amount{is.total, is.currency}, is.entries
	}
	if whole, err := isWhole(ctx, c.Kit, month, clock()); err != nil {
		return err
	} else if !whole {
		return gone
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		for _, o := range all {
			if _, err := tx.Exec(ctx, `UPDATE cost_months SET currency = $4, total = $5, lines = $6, closed_at = $7 WHERE vdc_id = $1 AND month = $2 AND tenant_id = $3`,
				o.VDC, month, tenant, o.After.Currency, o.After.Total, o.lines, clock().UTC()); err != nil {
				return fmt.Errorf("store a closed month: %w", err)
			}
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "rework", Category: "settings", ResourceType: "tenant_costs", ResourceID: tenant, Details: map[string]any{"month": month, "vdcs": all}})
		return err
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]any{"month": month, "vdcs": all}})
}
