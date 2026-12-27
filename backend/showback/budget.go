package showback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// A budget is one amount for each month of a vDC, which its tenant sets. It only
// warns: nothing is stopped or refused because of it.
const (
	leastBudget   = 0.01
	largestBudget = 1e12
	mostReaders   = 50 // of one letter
	manage        = "costs.manage"
	// lookBack is for how long the job still looks at the month before: what a vDC
	// cost after the last pass of a month can reach a level too, and a mail server can
	// be away.
	lookBack = 24 * time.Hour
)

// sendTime is how long a letter may take. Tests make it shorter.
var sendTime = 20 * time.Second

// The levels at which a letter goes out, in percent.
const (
	nearly = 80
	used   = 100
)

type budget struct {
	Amount      float64  `json:"amount"`
	Currency    string   `json:"currency"`
	UsedPercent *float64 `json:"usedPercent,omitempty"`
	Problem     string   `json:"problem"`
}

// budgetOf returns the budget of a vDC with how much of it is used, or nil.
func budgetOf(ctx context.Context, db authz.Querier, id string, s statement) (*budget, error) {
	var b budget
	err := db.QueryRow(ctx, `SELECT amount, currency, problem FROM vdc_budgets WHERE vdc_id = $1`, id).Scan(&b.Amount, &b.Currency, &b.Problem)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read a budget: %w", err)
	}
	if b.Currency != s.currency {
		b.Problem = fmt.Sprintf("This budget is in %s, and the prices are in %s now. It rests until somebody sets it again.", b.Currency, s.currency)
	} else if s.total != nil {
		percent := percentOf(*s.total, b.Amount)
		b.UsedPercent = &percent
	}
	return &b, nil
}

// percentOf returns how much of a budget is used, rounded down. So it says 80 and 100
// when a letter goes out about that, and not before. It counts in cents, because a
// fraction can be a little less than what it stands for.
func percentOf(total, amount float64) float64 {
	return math.Floor(math.Round(total*100) * 100 / math.Round(amount*100))
}

// saveBudget sets the budget of a vDC, or takes it away. That is for the tenant
// alone, because it is its letter that goes out.
func saveBudget(c *api.Call) error {
	if c.Caller.Tenant == authz.DefaultTenant {
		return api.Refuse(http.StatusForbidden, "Only the tenant sets the budget of its virtual datacenter")
	}
	p, err := vdc.May(c, manage, c.Param("id"))
	if err != nil {
		return err
	}
	audit.Called(c.Context(), p.Name)
	shown, err := loadChoice(c.Context(), c.DB, p.Tenant)
	if err != nil {
		return err
	}
	if !shown.covers(clock().UTC().Format(monthOf)) {
		return errNotShown
	}
	var in struct {
		Amount json.RawMessage `json:"amount"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	if string(in.Amount) == "null" {
		if _, err := c.DB.Exec(c.Context(), `DELETE FROM vdc_budgets WHERE vdc_id = $1`, p.ID); err != nil {
			return fmt.Errorf("delete a budget: %w", err)
		}
		return c.JSON(http.StatusOK, data{nil})
	}
	s, err := loadSettings(c.Context(), c.DB)
	if err != nil {
		return err
	}
	b := budget{Currency: s.Currency}
	if json.Unmarshal(in.Amount, &b.Amount) != nil || !(b.Amount >= leastBudget && b.Amount <= largestBudget) {
		return bad("amount must be a number from 0.01 up, or null for no budget")
	}
	b.Amount = cents(b.Amount)
	// Another budget warns again, and the same one does not.
	if err := c.DB.QueryRow(c.Context(), `INSERT INTO vdc_budgets AS b (vdc_id, amount, currency, updated_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (vdc_id) DO UPDATE SET amount = excluded.amount, currency = excluded.currency, updated_at = excluded.updated_at,
			warned_month = CASE WHEN b.amount = excluded.amount AND b.currency = excluded.currency THEN b.warned_month ELSE '' END,
			warned_level = CASE WHEN b.amount = excluded.amount AND b.currency = excluded.currency THEN b.warned_level ELSE 0 END,
			problem = CASE WHEN b.amount = excluded.amount AND b.currency = excluded.currency THEN b.problem ELSE '' END
		RETURNING problem`, p.ID, b.Amount, b.Currency, clock().UTC()).Scan(&b.Problem); err != nil {
		return fmt.Errorf("store a budget: %w", err)
	}
	return c.JSON(http.StatusOK, data{b})
}

// watched is a budget that the job looks at.
type watched struct {
	VDC, Name, Tenant string
	Amount            float64
	Currency          string
	SetAt             time.Time
	Since             string // the first month that the tenant sees
	Month             string // of the last letter
	Level             int    // that it was about
	Problem           string
}

// warn sends the letters about budgets that are used up, or nearly.
func warn(ctx context.Context, k *api.Kit, take func(context.Context) (bool, error), now time.Time) error {
	rows, err := k.DB.Query(ctx, `SELECT v.id, v.name, v.tenant_id, b.amount, b.currency, b.updated_at, s.since, b.warned_month, b.warned_level, b.problem
		FROM vdc_budgets b JOIN vdcs v ON v.id = b.vdc_id JOIN tenants t ON t.id = v.tenant_id AND t.enabled JOIN tenant_cost_settings s ON s.tenant_id = t.id AND s.shown AND s.since <= $1
		ORDER BY v.id`, now.UTC().Format(monthOf))
	if err != nil {
		return fmt.Errorf("list the budgets: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[watched])
	if err != nil {
		return fmt.Errorf("list the budgets: %w", err)
	}
	p := &post{kit: k}
	for _, w := range all {
		if mine, err := take(ctx); err != nil || !mine {
			return err
		}
		if err := w.check(ctx, p, now); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			k.Log.Warn("a budget was not checked", "vdc", w.VDC, "error", err)
		}
	}
	return nil
}

// check looks at the running month, and on its first day at the one before once more.
// A budget that was set since then is not about that one, and after a letter about the
// running month it is forgotten.
func (w watched) check(ctx context.Context, p *post, now time.Time) error {
	this := monthStart(now.UTC())
	before := this.AddDate(0, -1, 0)
	if now.Sub(this) < lookBack && w.SetAt.Before(this) && w.Since <= before.Format(monthOf) && w.Month != this.Format(monthOf) {
		if done, err := w.look(ctx, p, before, now); err != nil || done {
			return err
		}
	}
	done, err := w.look(ctx, p, this, now)
	if err != nil || done || w.Problem == "" {
		return err
	}
	return w.store(ctx, p.kit, w.Month, w.Level, "") // the problem was about another month
}

// look sends a letter when a month reached a level that none was about. That it went
// out is stored afterwards, so after a crash it can come twice, and is never missing.
// done is true when there was something to send.
func (w watched) look(ctx context.Context, p *post, first, now time.Time) (done bool, err error) {
	month, was := first.Format(monthOf), 0
	if w.Month == month {
		was = w.Level
	}
	if was == used {
		return false, nil
	}
	s, err := workOut(ctx, p.kit, w.VDC, month)
	if err != nil || s.total == nil || s.currency != w.Currency {
		return false, err
	}
	level := 0
	if *s.total >= w.Amount {
		level = used
	} else if *s.total >= w.Amount*nearly/used {
		level = nearly
	}
	if level <= was {
		return false, nil
	}
	if problem := p.send(ctx, w, first, level, *s.total, now); problem != "" {
		return true, w.store(ctx, p.kit, w.Month, w.Level, problem)
	}
	return true, w.store(ctx, p.kit, month, level, "")
}

// store writes what became of a letter, unless the budget was changed meanwhile.
func (w watched) store(ctx context.Context, k *api.Kit, month string, level int, problem string) error {
	if _, err := k.DB.Exec(ctx, `UPDATE vdc_budgets SET warned_month = $4, warned_level = $5, problem = $6 WHERE vdc_id = $1 AND amount = $2 AND currency = $3`,
		w.VDC, w.Amount, w.Currency, month, level, problem); err != nil {
		return fmt.Errorf("store what became of a letter: %w", err)
	}
	return nil
}

// post sends the letters of one pass. When the mail server lets nobody in, the others
// are not tried before the next one: each would wait for it again.
type post struct {
	kit    *api.Kit
	closed bool
}

const notSent = "The letter did not go out. It is tried again every hour."

// send returns what the tenant may know when it fails. The server and its answer go
// only to the log.
func (p *post) send(ctx context.Context, w watched, month time.Time, level int, total float64, now time.Time) (problem string) {
	k := p.kit
	ctx, stop := context.WithTimeout(ctx, sendTime)
	defer stop()
	to, err := readers(ctx, k, w.Tenant)
	if err == nil && len(to) == 0 {
		return "No letter can go out, because nobody with an e-mail address may manage the costs of the whole tenant."
	}
	if p.closed {
		return notSent
	}
	if err == nil {
		name := strings.Join(strings.Fields(w.Name), " ")
		title := fmt.Sprintf("%d percent of the budget for %s is used", level, name)
		if level == used {
			title = fmt.Sprintf("The budget for %s is used up", name)
		}
		so := "so far "
		if monthStart(now.UTC()).After(month) {
			so = ""
		}
		err = alerts.MailAny(ctx, k, to, title, fmt.Sprintf("The virtual datacenter %s cost %.2f %s %sin %s. Its budget for the month is %.2f %s.\n\nA budget only warns. Nothing was stopped because of it.\n\nProxCenter sent this by itself on %s.",
			name, total, w.Currency, so, month.Format("January 2006"), w.Amount, w.Currency, now.UTC().Format("2006-01-02 at 15:04 UTC")))
	}
	if errors.Is(err, alerts.ErrNoMail) {
		return "No letter can go out, because no mail server is set up."
	}
	if err != nil {
		p.closed = errors.As(err, new(alerts.Closed))
		k.Log.Warn("a letter about a budget was not sent", "vdc", w.VDC, "error", err)
		return notSent
	}
	return ""
}

// readers are the administrators of a tenant: enabled members who may manage the
// costs of all of it. A super admin of the provider who is a member is none.
func readers(ctx context.Context, k *api.Kit, tenant string) ([]string, error) {
	rows, err := k.DB.Query(ctx, `SELECT u.id, u.email FROM user_tenants m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = $1 AND u.enabled AND NOT u.service_account ORDER BY m.joined_at, u.id`, tenant)
	if err != nil {
		return nil, fmt.Errorf("list the members of a tenant: %w", err)
	}
	type person struct{ ID, Email string }
	people, err := pgx.CollectRows(rows, pgx.RowToStructByPos[person])
	if err != nil {
		return nil, fmt.Errorf("list the members of a tenant: %w", err)
	}
	var out []string
	for _, p := range people {
		address, err := mail.ParseAddress(p.Email)
		if err != nil {
			continue // one that is wrong would keep the letter from all
		}
		g, err := authz.Load(ctx, k.DB, p.ID, tenant, time.Now())
		if err != nil {
			return nil, err
		}
		if g.IsSuperAdmin() || !g.CanGlobally(manage) {
			continue
		}
		if out = append(out, address.Address); len(out) == mostReaders {
			break
		}
	}
	return out, nil
}
