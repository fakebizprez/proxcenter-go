package showback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// A tenant sees what its virtual datacenters cost only when the provider says so,
// and only from the month the provider chose. docs/tenant-costs.md has the design.

const (
	longestNote = 500
	monthOf     = "2006-01"
)

// choice is what the provider decided for a tenant.
type choice struct {
	Shown bool    `json:"shown"`
	Since *string `json:"since"` // the first month, such as 2026-12
	Note  string  `json:"note"`  // that stands under the costs
}

// covers reports whether the tenant sees a month.
func (c choice) covers(month string) bool { return c.Shown && c.Since != nil && *c.Since <= month }

// loadChoice reads it. A tenant without one sees nothing.
func loadChoice(ctx context.Context, db authz.Querier, tenant string) (c choice, err error) {
	err = db.QueryRow(ctx, `SELECT shown, since, note FROM tenant_cost_settings WHERE tenant_id = $1`, tenant).Scan(&c.Shown, &c.Since, &c.Note)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return choice{}, fmt.Errorf("read what a tenant sees of its costs: %w", err)
	}
	return c, nil
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// decode reads a body that has nothing but the fields of v.
func decode(c *api.Call, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return bad("The request body is not valid")
	}
	if _, err := d.Token(); err != io.EOF {
		return bad("The request body is not valid")
	}
	return nil
}

// isMonth reports whether a text is a month such as 2026-12.
func isMonth(s string) bool {
	_, err := time.Parse(monthOf, s)
	return err == nil && monthForm.MatchString(s) && s >= "2000"
}

// listTenants answers with every tenant that can have virtual datacenters.
func listTenants(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	type row struct {
		ID   string `json:"tenantId"`
		Name string `json:"tenantName"`
		choice
		ChangedAt *web.Time `json:"changedAt"`
		ChangedBy *string   `json:"changedBy"`
		Closed    []string  `json:"closedMonths"` // that can be worked out again
	}
	rows, err := c.DB.Query(c.Context(), `SELECT t.id, t.name, coalesce(s.shown, false), s.since, coalesce(s.note, ''), s.updated_at, u.email, ARRAY(SELECT DISTINCT month FROM cost_months WHERE tenant_id = t.id ORDER BY month DESC)
		FROM tenants t LEFT JOIN tenant_cost_settings s ON s.tenant_id = t.id LEFT JOIN users u ON u.id = s.updated_by
		WHERE t.operating_model = 'iaas' ORDER BY lower(t.name), t.id`)
	if err != nil {
		return fmt.Errorf("list who sees costs: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (out row, err error) {
		err = r.Scan(&out.ID, &out.Name, &out.Shown, &out.Since, &out.Note, &out.ChangedAt, &out.ChangedBy, &out.Closed)
		return out, err
	})
	if err != nil {
		return fmt.Errorf("list who sees costs: %w", err)
	}
	wrong, err := problems(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]any{"tenants": append([]row{}, all...), "problems": wrong}})
}

const noPrices = "NO_PRICES"

type problem struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// problems names what keeps the costs from being right, for the provider only.
func problems(ctx context.Context, k *api.Kit) ([]problem, error) {
	v, err := pricing(ctx, k)
	if err != nil {
		return nil, err
	}
	sampling, err := vdc.LoadSampling(ctx, k.DB)
	if err != nil {
		return nil, err
	}
	cards, err := gpu.StateOf(ctx, k, clock())
	if err != nil {
		return nil, err
	}
	out := []problem{}
	add := func(is bool, code, text string) {
		if is {
			out = append(out, problem{code, text})
		}
	}
	add(!v.settings.priced(), noPrices, "There are no prices yet for processors, memory, storage or guests. Tenants see how much they used and not what it costs, and no month in which they used any of it is closed. A price of 0 says that something is free.")
	add(cards.Priced && cards.Currency != v.settings.Currency, "CARDS_IN_ANOTHER_CURRENCY",
		fmt.Sprintf("The prices of graphics cards are in %s and the others in %s. Tenants see the hours of cards and not what they cost.", cards.Currency, v.settings.Currency))
	add(!sampling.Enabled, "NOT_MEASURED", "The usage of virtual datacenters is not being measured, so nothing new is counted.")
	const short = "%s is kept for %d days. No month can be closed with less than %d, so a new price would change months that are over. What was deleted stays away: a month closes only when all of it was kept."
	add(sampling.RetentionDays < leastDays, "HISTORY_TOO_SHORT", fmt.Sprintf(short, "The usage history", sampling.RetentionDays, leastDays))
	add(cards.Days < leastDays, "CARD_HISTORY_TOO_SHORT", fmt.Sprintf(short, "The usage of graphics cards", cards.Days, leastDays))
	return out, nil
}

// saveTenant decides whether a tenant sees its costs.
func saveTenant(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	var in struct {
		Shown *bool   `json:"shown"`
		Since *string `json:"since"`
		Note  string  `json:"note"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	in.Note = strings.TrimSpace(in.Note)
	switch {
	case in.Shown == nil:
		return bad("shown must be true or false")
	case in.Since == nil && *in.Shown:
		return bad("since must be the first month that is shown, as YYYY-MM")
	case in.Since != nil && !isMonth(*in.Since):
		return bad("since must be YYYY-MM")
	case utf8.RuneCountInString(in.Note) > longestNote:
		return bad(fmt.Sprintf("note can have %d characters", longestNote))
	}
	id, model := c.Param("tenantId"), new(string)
	err := c.DB.QueryRow(c.Context(), `SELECT operating_model FROM tenants WHERE id = $1`, id).Scan(&model)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusNotFound, "Tenant not found")
	}
	if err != nil {
		return fmt.Errorf("look up a tenant: %w", err)
	}
	if model == nil || *model != "iaas" {
		return bad("Only a tenant with virtual datacenters can see what they cost")
	}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO tenant_cost_settings (tenant_id, shown, since, note, updated_at, updated_by) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id) DO UPDATE SET shown = excluded.shown, since = excluded.since, note = excluded.note, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		id, *in.Shown, in.Since, in.Note, clock().UTC(), c.Caller.UserID); err != nil {
		return fmt.Errorf("store what a tenant sees of its costs: %w", err)
	}
	return c.JSON(http.StatusOK, data{choice{*in.Shown, in.Since, in.Note}})
}
