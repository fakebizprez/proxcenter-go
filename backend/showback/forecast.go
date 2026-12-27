package showback

import (
	"context"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// forecast is what the running month will probably cost: what it cost so far, and
// for the hours that are left what the vDC costs in an hour now. The average of the
// days before would be wrong for weeks after somebody adds or deletes a large guest.
type forecast struct {
	Total       float64  `json:"total"`
	PerHour     float64  `json:"perHour"`
	HoursLeft   float64  `json:"hoursLeft"`
	Approximate []string `json:"approximate"` // what makes it rough: cards, noPrice
}

// missed is how many intervals may pass without a sample before nobody seems to
// measure a vDC any more, and late how old the last pass of a meter may be.
const (
	missed = 3
	late   = time.Hour
)

// forecastOf returns nil when it would be a guess: nothing has a price, or something
// that the vDC uses is not being counted now.
func forecastOf(ctx context.Context, k *api.Kit, p vdc.Place, s statement, now time.Time) (*forecast, error) {
	if s.total == nil && len(s.entries) > 0 {
		return nil, nil
	}
	now = now.UTC()
	left := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Sub(now).Hours()
	f := &forecast{HoursLeft: cents(left), Approximate: []string{}}
	perHour, noPrice := 0.0, len(s.noPrice()) > 0
	if !p.Gone {
		r, err := rateOf(ctx, k, p.ID, s, now)
		if err != nil || !r.measured {
			return nil, err
		}
		if perHour = r.perHour; r.cards {
			f.Approximate = append(f.Approximate, "cards") // a guest that stops pays another price
		}
		noPrice = noPrice || r.noPrice
	}
	if noPrice {
		f.Approximate = append(f.Approximate, "noPrice")
	}
	so := 0.0 // in the first minutes of a month there is nothing yet
	if s.total != nil {
		so = *s.total
	}
	f.PerHour, f.Total = readable(perHour), cents(so+perHour*left)
	return f, nil
}

// readable rounds a price for an hour to four decimals, or to more when the first two
// digits come later. Otherwise a small one would be 0, and that says that it is free.
func readable(n float64) float64 {
	if n <= 0 {
		return n
	}
	return loose.Round(n, max(4, 1-int(math.Floor(math.Log10(n)))))
}

// rate is what a vDC costs in an hour now.
type rate struct {
	measured, cards, noPrice bool
	perHour                  float64
}

// rateOf takes the newest sample of the usage, and the last full hour of what is
// counted by the hour.
func rateOf(ctx context.Context, k *api.Kit, id string, s statement, now time.Time) (r rate, err error) {
	v, err := pricing(ctx, k)
	if err != nil {
		return r, err
	}
	newest, known, err := newestSample(ctx, k.DB, id, now)
	if err != nil || !known {
		return r, err
	}
	if now.Sub(newest.At) > missed*newest.lasts(v.usual) {
		return r, nil
	}
	hour := now.Truncate(time.Hour).Add(-time.Hour)
	v.from, v.to, v.hourly = hour, hour.Add(time.Hour), true
	v.hold(newest, newest, hour, 1)
	if err := v.addMeters(ctx, k.DB, question{span: timespan{from: v.from, to: v.to}, vdc: id}); err != nil {
		return r, err
	}
	bill, err := gpu.BillOfVDC(ctx, k, id, v.from, v.to)
	if err != nil {
		return r, err
	}

	uses := func(kind string) bool {
		return slices.ContainsFunc(s.entries, func(e entry) bool { return e.Kind == kind }) || slices.ContainsFunc(v.lines, func(l *line) bool { return l.sku == kind })
	}
	if len(bill.Guests) > 0 || uses(cardKind) {
		if state, err := gpu.StateOf(ctx, k, now); err != nil || !state.Counting {
			return r, err
		}
	}
	passes, err := lastPasses(ctx, k.DB)
	if err != nil {
		return r, err
	}
	for _, m := range v.meters {
		if uses(m.Name) && now.Sub(passes[m.Name]) > late {
			return r, nil
		}
	}

	charges, unpriced := v.result()
	r.measured, r.noPrice = true, len(unpriced) > 0
	for _, c := range charges {
		r.perHour += c.cost
	}
	for _, u := range bill.Guests {
		if u.Cost == nil || bill.Currency != v.settings.Currency {
			r.noPrice = true
			continue
		}
		r.cards = true
		for _, d := range u.Days {
			r.perHour += d.Running*u.Prices.Running + d.Stopped*u.Prices.Stopped
		}
	}
	return r, nil
}

func newestSample(ctx context.Context, db authz.Querier, id string, now time.Time) (sample, bool, error) {
	rows, err := db.Query(ctx, `SELECT `+sampleColumns+` FROM vdc_usage_history WHERE vdc_id = $1 AND sampled_at <= $2 ORDER BY sampled_at DESC, id DESC LIMIT 1`, id, now)
	if err != nil {
		return sample{}, false, fmt.Errorf("read the newest sample of a vDC: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sample])
	if err != nil {
		return sample{}, false, fmt.Errorf("read the newest sample of a vDC: %w", err)
	}
	if len(found) == 0 {
		return sample{}, false, nil
	}
	return found[0], true, nil
}
