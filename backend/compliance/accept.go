package compliance

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// approval says who accepted a risk, why, and until when.
type approval struct {
	Why   string    `json:"justification"`
	By    string    `json:"acceptedBy"`
	At    web.Time  `json:"acceptedAt"`
	Until *web.Time `json:"expiresAt"`
}

func (a approval) stands() bool { return a.Until == nil || a.Until.After(time.Now()) }

// risks are the accepted ones of a connection or cluster, by check.
type risks map[string]approval

// apply marks the failing checks whose risk is accepted.
func (r risks) apply(checks []check) []check {
	marked := make([]check, len(checks))
	for i, c := range checks {
		if a, ok := r[c.ID]; ok && (c.Status == fail || c.Status == warning) {
			c.Raw, c.Status, c.Acceptance = c.Status, accepted, &a
		}
		marked[i] = c
	}
	return marked
}

// ledger is where the accepted risks of one kind of target are, and what can
// be accepted there. The names are ours, never those of a request.
type ledger struct {
	table, column string
	checks        []string
}

var onConnections = ledger{"compliance_risk_acceptances", "connection_id", checkNames}

// acceptance is a stored one, as the API shows it.
type acceptance struct {
	Check  string    `json:"check_id"`
	Why    string    `json:"justification"`
	By     string    `json:"accepted_by"`
	At     web.Time  `json:"accepted_at"`
	Until  *web.Time `json:"expires_at"`
	Active bool      `json:"active" db:"-"`
}

func (a acceptance) approval() approval { return approval{a.Why, a.By, a.At, a.Until} }

func (l ledger) list(c *api.Call, id string) ([]acceptance, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT check_id, justification, accepted_by, accepted_at, expires_at FROM `+l.table+` WHERE tenant_id = $1 AND `+l.column+` = $2 ORDER BY accepted_at DESC`, c.Caller.Tenant, id)
	if err != nil {
		return nil, fmt.Errorf("read the accepted risks: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[acceptance])
	if err != nil {
		return nil, fmt.Errorf("read the accepted risks: %w", err)
	}
	for i := range found {
		found[i].Active = found[i].approval().stands()
	}
	return found, nil
}

// acceptedRisks returns those that stand now.
func acceptedRisks(c *api.Call, l ledger, id string) (risks, error) {
	found, err := l.list(c, id)
	standing := risks{}
	for _, a := range found {
		if a.Active {
			standing[a.Check] = a.approval()
		}
	}
	return standing, err
}

const (
	shortestReason = 10
	longestReason  = 1000
)

// read reads the form of an acceptance.
func (l ledger) read(c *api.Call) (acceptance, error) {
	refuse := func(why string) (acceptance, error) { return acceptance{}, api.Refuse(http.StatusBadRequest, why) }
	form, err := loose.Read(c.R.Body)
	if err != nil {
		form = nil
	}
	a := acceptance{Check: schema.Trim(form.String("check_id")), Why: schema.Trim(form.String("justification"))}
	if !slices.Contains(l.checks, a.Check) {
		return refuse("Unknown check")
	}
	if n := settings.Len(a.Why); n < shortestReason {
		return refuse("A justification of at least " + strconv.Itoa(shortestReason) + " characters is required")
	} else if n > longestReason {
		return refuse("The justification is limited to " + strconv.Itoa(longestReason) + " characters")
	}
	if until := form["expires_at"]; until != nil && until != "" {
		s, isText := until.(string)
		at, isDate := loose.Date(s)
		if !isText || !isDate {
			return refuse("Invalid expiry date")
		}
		if !at.After(time.Now()) {
			return refuse("The expiry date must be in the future")
		}
		a.Until = &web.Time{Time: at.UTC()}
	}
	a.By = c.Caller.Email
	a.At = web.Time{Time: time.Now().UTC().Truncate(time.Millisecond)}
	a.Active = true
	return a, nil
}

// accept stores an acceptance, in place of the one the check may have.
func (l ledger) accept(c *api.Call, id string) error {
	a, err := l.read(c)
	if err != nil {
		return err
	}
	var until *time.Time
	if a.Until != nil {
		until = &a.Until.Time
	}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO `+l.table+` (id, tenant_id, `+l.column+`, check_id, justification, accepted_by, accepted_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, `+l.column+`, check_id) DO UPDATE SET justification = excluded.justification, accepted_by = excluded.accepted_by, accepted_at = excluded.accepted_at, expires_at = excluded.expires_at`,
		ids.Nano(21), c.Caller.Tenant, id, a.Check, a.Why, a.By, a.At.Time, until); err != nil {
		return fmt.Errorf("accept a risk: %w", err)
	}
	return c.JSON(http.StatusOK, object{"data": a})
}

func (l ledger) answer(c *api.Call, id string) error {
	found, err := l.list(c, id)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": found})
}

func (l ledger) withdraw(c *api.Call, id string) error {
	check := c.R.URL.Query().Get("checkId")
	if !slices.Contains(l.checks, check) {
		return api.Refuse(http.StatusBadRequest, "Unknown check")
	}
	done, err := c.DB.Exec(c.Context(), `DELETE FROM `+l.table+` WHERE tenant_id = $1 AND `+l.column+` = $2 AND check_id = $3`, c.Caller.Tenant, id, check)
	if err != nil {
		return fmt.Errorf("withdraw an accepted risk: %w", err)
	}
	if done.RowsAffected() == 0 {
		return api.Refuse(http.StatusNotFound, "No risk acceptance for this check")
	}
	return c.JSON(http.StatusOK, object{"success": true})
}

// onConnection makes a route about one connection of what a ledger does.
func onConnection(do func(c *api.Call, id string) error) func(*api.Call) error {
	return func(c *api.Call) error {
		id := c.Param("connectionId")
		if err := allow(c, id); err != nil {
			return err
		}
		return do(c, id)
	}
}
