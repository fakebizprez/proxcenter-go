package migrations

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the zones of the operators, on a server that has none

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Limit is how fast a copy may read from the source, in MiB a second. 0 is no
// limit.
type Limit struct {
	Rate     int       `json:"mbps"`
	Schedule *Schedule `json:"schedule,omitempty"`
}

// Schedule gives another limit outside some hours of the day.
type Schedule struct {
	From string `json:"from"`
	To   string `json:"to"`
	Zone string `json:"tz"`
	Rest int    `json:"offHoursMbps"`
}

var hour = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

func rateOf(v any) (int, bool) {
	n, ok := v.(float64)
	return int(n), ok && n == math.Trunc(n) && n >= 0 && n <= 100_000
}

var offsetZone = regexp.MustCompile(`^([+-])([01]\d|2[0-3])(?::?([0-5]\d))?$`)

// zone finds a time zone as browsers name them: "Europe/Paris", "UTC", "+02:00".
func zone(name string) (*time.Location, bool) {
	if m := offsetZone.FindStringSubmatch(name); m != nil {
		hours, _ := strconv.Atoi(m[2])
		minutes, _ := strconv.Atoi(m[3])
		seconds := (hours*60 + minutes) * 60
		if m[1] == "-" {
			seconds = -seconds
		}
		return time.FixedZone(name, seconds), true
	}
	if name == "" || strings.EqualFold(name, "local") {
		return nil, false
	}
	at, err := time.LoadLocation(name)
	return at, err == nil
}

// limitOf reads a limit, and ok false when it is not in the right form. nil is
// no limit.
func limitOf(v any) (limit *Limit, ok bool) {
	if v == nil {
		return nil, true
	}
	o, _ := v.(object)
	rate, ok := rateOf(o["mbps"])
	if !ok {
		return nil, false
	}
	if o["schedule"] == nil {
		return &Limit{Rate: rate}, true
	}
	s, _ := o["schedule"].(object)
	from, _ := s["from"].(string)
	to, _ := s["to"].(string)
	name, _ := s["tz"].(string)
	rest, ok := rateOf(s["offHoursMbps"])
	if _, known := zone(name); !ok || !known || !hour.MatchString(from) || !hour.MatchString(to) {
		return nil, false
	}
	return &Limit{rate, &Schedule{from, to, name, rest}}, true
}

// at is the limit at a moment.
func (l *Limit) at(now time.Time) int {
	if l == nil {
		return 0
	}
	s := l.Schedule
	if s == nil || s.From == s.To {
		return l.Rate
	}
	in, known := zone(s.Zone)
	if !known {
		return l.Rate
	}
	clock := now.In(in).Format("15:04")
	inside := clock >= s.From && clock < s.To
	if s.From > s.To { // past midnight
		inside = clock >= s.From || clock < s.To
	}
	if inside {
		return l.Rate
	}
	return s.Rest
}

// share is what one of some copies gets of a limit, never less than 1.
func share(limit, copies int) int {
	if limit <= 0 {
		return 0
	}
	return max(1, limit/max(1, copies))
}

// host is the machine a job reads from: a host of a vCenter, or the connection.
func (j withConfig) host() [2]string {
	name, _ := j.config()["vcenterHost"].(string)
	return [2]string{j.Source, name}
}

// A copy counts while it says so, which it does every ten seconds.
const fresh = 30 * time.Second

func (j Job) copies(now time.Time) bool { return j.Copying != nil && now.Sub(j.Copying.Time) < fresh }

// speed is what a job may copy at now, 0 for no limit: a part of the limit of
// its batch, or its own, and of the limit of the host it reads from. reason says
// which of them it is.
func speed(ctx context.Context, db authz.Querier, j withConfig, own *Limit, perHost int, now time.Time) (rate int, reason string, err error) {
	rows, err := db.Query(ctx, `SELECT `+columns+` FROM migration_jobs WHERE tenant_id = $1 AND copy_active_at >= $2 AND (batch_id = $3 OR source_connection_id = $4) AND id <> $5`,
		j.Tenant, now.UTC().Add(-fresh), j.Batch, j.Source, j.ID)
	if err != nil {
		return 0, "", err
	}
	others, err := pgx.CollectRows(rows, pgx.RowToStructByName[withConfig])
	if err != nil {
		return 0, "", err
	}
	batch, host := 1, 1
	for _, o := range others {
		if j.Batch != nil && o.Batch != nil && *o.Batch == *j.Batch {
			batch++
		}
		if o.host() == j.host() {
			host++
		}
	}
	copies := func(n int) string {
		if n == 1 {
			return "1 copy"
		}
		return fmt.Sprintf("%d copies", n)
	}
	limit := own.at(now)
	mine, its := share(limit, batch), share(perHost, host)
	switch {
	case its != 0 && (mine == 0 || its < mine):
		return its, fmt.Sprintf("source host cap %d MB/s shared by %s", perHost, copies(host)), nil
	case mine == 0:
		return 0, "no cap", nil
	case j.Batch == nil:
		return mine, fmt.Sprintf("migration cap %d MB/s", limit), nil
	}
	return mine, fmt.Sprintf("batch cap %d MB/s shared by %s", limit, copies(batch)), nil
}

// batchLimit reads the limit of a batch as it is stored.
func batchLimit(ctx context.Context, db authz.Querier, tenant, id string) (*Limit, error) {
	var stored any
	rows, err := db.Query(ctx, `SELECT copy_rate_limit FROM migration_batches WHERE id = $1 AND tenant_id = $2`, id, tenant)
	if err != nil {
		return nil, err
	}
	if _, err := pgx.ForEachRow(rows, []any{&stored}, func() error { return nil }); err != nil {
		return nil, err
	}
	limit, _ := limitOf(stored)
	return limit, nil
}

func perHost(c *api.Call, source string) (n int, shown *int, err error) {
	n, _, err = settingOf(c.Context(), c.DB, c.Caller.Tenant, source, "migrationCopyRateLimitPerHostMBps")
	if n != 0 {
		shown = &n
	}
	return n, shown, err
}

// limited reports whether a job has a limit that still matters.
func (j withConfig) limited() bool { return j.config()["migrationType"] == "warm" && !over(j.Status) }

// rate shows the limit of a job, or of its batch, and what it copies at now.
func rate(c *api.Call) error {
	j, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	of := "job"
	own, _ := limitOf(j.config()["copyRateLimit"])
	if j.Batch != nil {
		of = "batch"
		if own, err = batchLimit(c.Context(), c.DB, c.Caller.Tenant, *j.Batch); err != nil {
			return err
		}
	}
	host, shown, err := perHost(c, j.Source)
	if err != nil {
		return err
	}
	var now *int
	if at := time.Now(); j.copies(at) {
		n, _, err := speed(c.Context(), c.DB, j.withConfig, own, host, at)
		if err != nil {
			return err
		}
		now = &n
	}
	return ok(c, object{"copyRateLimit": own, "scope": of, "batchId": j.Batch, "perHostMbps": shown, "effectiveMbps": now, "editable": j.limited()})
}

// wantedLimit reads the limit of a request, nil for none.
func wantedLimit(body loose.Object) (*Limit, error) {
	if v, sent := body["copyRateLimit"]; sent {
		if limit, ok := limitOf(v); ok {
			return limit, nil
		}
	}
	return nil, bad(`copyRateLimit must be null (no cap) or { mbps } with mbps 0 (unlimited) or an integer between 1 and 100000 MB/s, and an optional schedule { from: "HH:MM", to: "HH:MM", tz, offHoursMbps }`)
}

func changeRate(c *api.Call) error {
	if _, err := find(c, c.DB, ""); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	limit, err := wantedLimit(body)
	if err != nil {
		return err
	}
	err = change(c, func(j withLog) (string, []any, error) {
		if !j.limited() {
			return "", nil, bad("Only a warm migration that is not over has a copy rate cap")
		}
		if j.Batch != nil {
			return "", nil, api.Refuse(http.StatusConflict, "This migration belongs to a batch: change the copy rate cap of the batch")
		}
		return `config = config - 'copyRateLimit' || CASE WHEN $2::jsonb IS NULL THEN '{}' ELSE jsonb_build_object('copyRateLimit', $2::jsonb) END`, []any{limit}, nil
	})
	if err != nil {
		return err
	}
	return ok(c, object{"copyRateLimit": limit})
}
