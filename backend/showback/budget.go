package showback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// A budget is one amount for each month of a vDC, which its tenant sets. It only
// warns: nothing is stopped or refused because of it.
const (
	largestBudget = 1e12
	mostReaders   = 50 // of one letter
	manage        = "costs.manage"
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
		percent := loose.Round(*s.total/b.Amount*100, 0)
		b.UsedPercent = &percent
	}
	return &b, nil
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
	if json.Unmarshal(in.Amount, &b.Amount) != nil || !(b.Amount > 0 && b.Amount <= largestBudget) {
		return bad("amount must be a number above 0, or null for no budget")
	}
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
	Month             string // of the last letter
	Level             int    // that it was about
	Problem           string
}

// warn sends the letters about budgets that are used up, or nearly.
func warn(ctx context.Context, k *api.Kit, take func(context.Context) (bool, error), now time.Time) error {
	month := now.UTC().Format(monthOf)
	rows, err := k.DB.Query(ctx, `SELECT v.id, v.name, v.tenant_id, b.amount, b.currency, b.warned_month, b.warned_level, b.problem
		FROM vdc_budgets b JOIN vdcs v ON v.id = b.vdc_id JOIN tenants t ON t.id = v.tenant_id AND t.enabled JOIN tenant_cost_settings s ON s.tenant_id = t.id AND s.shown AND s.since <= $1
		ORDER BY v.id`, month)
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
		if err := w.check(ctx, p, month, now); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			k.Log.Warn("a budget was not checked", "vdc", w.VDC, "error", err)
		}
	}
	return nil
}

// check sends a letter when a level is reached that none was about this month. That
// it went out is stored afterwards, so after a crash it can come twice, and is never
// missing.
func (w watched) check(ctx context.Context, p *post, month string, now time.Time) error {
	k := p.kit
	if w.Month != month {
		w.Level = 0
	}
	level, s := 0, statement{}
	if w.Level < used {
		var err error
		if s, err = workOut(ctx, k, w.VDC, month); err != nil {
			return err
		}
		if s.total != nil && s.currency == w.Currency {
			if *s.total >= w.Amount {
				level = used
			} else if *s.total >= w.Amount*nearly/used {
				level = nearly
			}
		}
	}
	if level <= w.Level {
		if w.Problem == "" {
			return nil
		}
		return w.store(ctx, k, w.Month, w.Level, "") // it was about another month
	}
	if problem := p.send(ctx, w, level, *s.total, now); problem != "" {
		return w.store(ctx, k, w.Month, w.Level, problem)
	}
	return w.store(ctx, k, month, level, "")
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
func (p *post) send(ctx context.Context, w watched, level int, total float64, now time.Time) (problem string) {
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
		err = alerts.MailAny(ctx, k, to, title, fmt.Sprintf("The virtual datacenter %s cost %.2f %s so far in %s. Its budget for the month is %.2f %s.\n\nA budget only warns. Nothing was stopped because of it.\n\nProxCenter sent this by itself on %s.",
			name, total, w.Currency, now.UTC().Format("January 2006"), w.Amount, w.Currency, now.UTC().Format("2006-01-02 at 15:04 UTC")))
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
