package resources

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// remember stores the health of today, unless it is there already, and reads
// that of the last 90 days. The page draws both as one line, so the score is
// made as the page makes it.
func (o *Overview) remember(v view, parts []part) error {
	now := time.Now().UTC()
	rate := func(f figures, trends []Trend) int { return health(f, forecast(f, trends, o.Thresholds), o.Thresholds) }
	today := &pgx.Batch{}
	store := func(connection string, score int, cpu, ram, storage float64) {
		date, id := now.Format(time.DateOnly), "hs_"+now.Format(time.DateOnly)
		var of *string
		if connection != "" {
			date, id, of = date+"_"+connection, id+"_"+connection, &connection
		}
		today.Queue(`INSERT INTO health_score_history (id, tenant_id, date, score, cpu_pct, ram_pct, storage_pct, connection_id, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT DO NOTHING`, id+"_"+v.Caller.Tenant, v.Caller.Tenant, date, score, cpu, ram, storage, of, now.Truncate(time.Millisecond))
	}
	all := v.whole(parts)
	if all {
		k := o.KPIs
		store(v.filter, rate(k.figures(), o.Trends), k.CPU.Used, k.RAM.Used, round1(share(k.Storage.Used, k.Storage.Total)))
	}
	if v.filter == "" {
		// So a cluster has its line also when nobody opens it alone.
		whole := map[string]bool{}
		for _, p := range parts {
			whole[p.ID] = p.whole
		}
		for _, c := range o.Clusters {
			if whole[c.ID] {
				store(c.ID, rate(c.figures(), c.Trends), c.CPU.Used, c.RAM.Percent, c.Storage.Percent)
			}
		}
	}
	if today.Len() > 0 {
		if err := v.DB.SendBatch(v.Context(), today).Close(); err != nil {
			v.Log.Warn("cannot store the health of today", "error", err)
		}
	}
	if !all {
		return nil
	}
	var err error
	o.Scores, err = v.scores(v.Context(), now.AddDate(0, 0, -90).Format(time.DateOnly))
	return err
}

func (v view) scores(ctx context.Context, since string) ([]score, error) {
	if v.filter != "" {
		since += "_" + v.filter
	}
	rows, err := v.DB.Query(ctx, `SELECT date, score, coalesce(cpu_pct, 0), coalesce(ram_pct, 0), coalesce(storage_pct, 0) FROM health_score_history
		WHERE tenant_id = $1 AND connection_id IS NOT DISTINCT FROM nullif($2, '') AND date >= $3 ORDER BY date`, v.Caller.Tenant, v.filter, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (s score, err error) {
		err = row.Scan(&s.Date, &s.Score, &s.CPU, &s.RAM, &s.Storage)
		s.Date, _, _ = strings.Cut(s.Date, "_")
		return s, err
	})
}
