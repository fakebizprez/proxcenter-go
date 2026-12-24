package vdc

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Sampling says how the usage history is kept.
type Sampling struct {
	Enabled         bool
	IntervalMinutes int
	RetentionDays   int
}

// LoadSampling reads the settings. One wrong value sets all to the default.
func LoadSampling(ctx context.Context, db authz.Querier) (Sampling, error) {
	usual := Sampling{Enabled: true, IntervalMinutes: 15, RetentionDays: 400}
	value, err := Setting(ctx, db, "vdc.usageHistory")
	if err != nil || value == nil {
		return usual, err
	}
	o, ok := value.(map[string]any)
	if !ok {
		return usual, nil
	}
	s := usual
	if v, has := o["enabled"]; has {
		if s.Enabled, ok = v.(bool); !ok {
			return usual, nil
		}
	}
	for key, field := range map[string]*int{"intervalMinutes": &s.IntervalMinutes, "retentionDays": &s.RetentionDays} {
		most := map[string]int{"intervalMinutes": 1440, "retentionDays": 3650}[key]
		if v, has := o[key]; has {
			if *field, ok = loose.Integer(v); !ok || *field < 1 || *field > most {
				return usual, nil
			}
		}
	}
	return s, nil
}

// Setting returns a setting of the provider as decoded JSON, or nil.
func Setting(ctx context.Context, db authz.Querier, key string) (any, error) {
	rows, err := db.Query(ctx, `SELECT value FROM settings WHERE key = $1 AND tenant_id = $2`, key, authz.DefaultTenant)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[any])
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return found[0], nil
}

type sample struct {
	at        time.Time
	used      [6]float64 // in the order of counters
	byStorage json.RawMessage
}

// counters are the figures of a sample: the name in JSON and in CSV.
var counters = [6][2]string{{"usedVcpus", "vcpus"}, {"usedRamMb", "ram_mb"}, {"usedStorageMb", "storage_mb"}, {"usedVms", "vms"}, {"usedSnapshots", "snapshots"}, {"usedBackups", "backups"}}

type stats struct {
	Max  float64 `json:"max"`
	Avg  float64 `json:"avg"`
	Last float64 `json:"last"`

	sum   float64
	count int
}

func (s *stats) add(v float64) {
	if s.count == 0 || v > s.Max {
		s.Max = v
	}
	s.sum += v
	s.count++
	s.Last, s.Avg = v, loose.Round(s.sum/float64(s.count), 2)
}

type period struct {
	Start    web.Time          `json:"periodStart"`
	End      web.Time          `json:"periodEnd"`
	Samples  int               `json:"samples"`
	Counters map[string]*stats `json:"counters"`
	Storages map[string]*stats `json:"storages"`
}

// periodOf returns the hour, day or month of a time in UTC. A sample that is
// not grouped is its own period.
func periodOf(at time.Time, bucket string) (start, end time.Time) {
	y, m, d := at.Date()
	switch bucket {
	case "hour":
		start = at.Truncate(time.Hour)
		return start, start.Add(time.Hour)
	case "day":
		start = time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		return start, start.AddDate(0, 0, 1)
	case "month":
		start = time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
		return start, start.AddDate(0, 1, 0)
	}
	return at, at
}

// StorageMB reads what a sample measured on each storage. The column is free
// JSON, of which only numbers count.
func StorageMB(raw json.RawMessage) map[string]float64 {
	var o map[string]any
	out := map[string]float64{}
	if json.Unmarshal(raw, &o) == nil {
		for id, v := range o {
			if n, ok := v.(float64); ok && !math.IsInf(n, 0) {
				out[id] = n
			}
		}
	}
	return out
}

// aggregate groups samples in the order of time.
func aggregate(samples []sample, bucket string) []*period {
	periods := []*period{}
	for _, s := range samples {
		start, end := periodOf(s.at, bucket)
		n := len(periods)
		if n == 0 || bucket == "sample" || !periods[n-1].Start.Equal(start) {
			p := &period{Start: web.Time{Time: start}, End: web.Time{Time: end}, Counters: map[string]*stats{}, Storages: map[string]*stats{}}
			for _, c := range counters {
				p.Counters[c[0]] = &stats{}
			}
			periods, n = append(periods, p), n+1
		}
		p := periods[n-1]
		p.Samples++
		for i, c := range counters {
			p.Counters[c[0]].add(s.used[i])
		}
		for id, mb := range StorageMB(s.byStorage) {
			if p.Storages[id] == nil {
				p.Storages[id] = &stats{}
			}
			p.Storages[id].add(mb)
		}
	}
	return periods
}

// historyQuery is what a request for the history asks.
type historyQuery struct {
	from, to       time.Time
	bucket, format string
}

const day = 24 * time.Hour

func parseHistoryQuery(q url.Values, now time.Time) (historyQuery, error) {
	bad := func(message string) (historyQuery, error) {
		return historyQuery{}, api.Refuse(http.StatusBadRequest, message)
	}
	h := historyQuery{to: now, format: "json"}
	for name, at := range map[string]*time.Time{"from": &h.from, "to": &h.to} {
		if text := q.Get(name); text != "" {
			t, ok := loose.Date(text)
			if !ok {
				return bad("from and to must be ISO dates")
			}
			*at = t
		}
	}
	if q.Get("from") == "" {
		h.from = h.to.Add(-day)
	}
	if !h.from.Before(h.to) {
		return bad("from must be before to")
	}
	span := h.to.Sub(h.from)
	if span > 3660*day {
		return bad("The range cannot exceed 3660 days")
	}
	buckets := []string{"sample", "hour", "day", "month"}
	if h.bucket = q.Get("bucket"); h.bucket != "" && !slices.Contains(buckets, h.bucket) {
		return bad("bucket must be one of " + strings.Join(buckets, ", "))
	}
	if !q.Has("bucket") {
		switch {
		case span <= 2*day:
			h.bucket = "sample"
		case span <= 14*day:
			h.bucket = "hour"
		case span <= 92*day:
			h.bucket = "day"
		default:
			h.bucket = "month"
		}
	}
	if h.bucket == "sample" && span > 31*day {
		return bad("Raw samples are limited to 31 days, pick an hour, day or month bucket")
	}
	if q.Has("format") {
		h.format = q.Get("format")
	}
	if h.format != "json" && h.format != "csv" {
		return bad("format must be json or csv")
	}
	return h, nil
}

// history answers with what a vDC of the caller's tenant used. The samples of a
// deleted one stay until their time is over.
func history(c *api.Call) error {
	v, err := own(c, livePlace, gonePlace)
	if err != nil {
		return err
	}
	return answerHistory(c, v)
}

func answerHistory(c *api.Call, v Place) error {
	q, err := parseHistoryQuery(c.R.URL.Query(), time.Now().UTC().Truncate(time.Millisecond))
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_snapshots, used_backups, used_storage_by_storage
		FROM vdc_usage_history WHERE vdc_id = $1 AND sampled_at >= $2 AND sampled_at < $3 ORDER BY sampled_at`, v.ID, q.from, q.to)
	if err != nil {
		return err
	}
	samples, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (sample, error) {
		var s sample
		u := &s.used
		err := row.Scan(&s.at, &u[0], &u[1], &u[2], &u[3], &u[4], &u[5], &s.byStorage)
		return s, err
	})
	if err != nil {
		return err
	}
	settings, err := LoadSampling(c.Context(), c.DB)
	if err != nil {
		return err
	}
	var last *web.Time
	if err := c.DB.QueryRow(c.Context(), `SELECT max(sampled_at) FROM vdc_usage_history WHERE vdc_id = $1`, v.ID).Scan(&last); err != nil {
		return err
	}
	periods := aggregate(samples, q.bucket)
	if q.format == "csv" {
		return SendCSV(c, historyFile(v.Name, q), historyCSV(v, periods))
	}
	return c.JSON(http.StatusOK, data{struct {
		ID        string    `json:"vdcId"`
		Name      string    `json:"vdcName"`
		From      web.Time  `json:"from"`
		To        web.Time  `json:"to"`
		Bucket    string    `json:"bucket"`
		Deleted   bool      `json:"deleted"`
		Enabled   bool      `json:"enabled"`
		Interval  int       `json:"intervalMinutes"`
		Retention int       `json:"retentionDays"`
		Last      *web.Time `json:"lastSampledAt"`
		Periods   []*period `json:"periods"`
	}{v.ID, v.Name, web.Time{Time: q.from}, web.Time{Time: q.to}, q.bucket, v.Gone, settings.Enabled, settings.IntervalMinutes, settings.RetentionDays, last, periods}})
}

// SendCSV answers with a file to download.
func SendCSV(c *api.Call, name, text string) error {
	h := c.W.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	_, err := c.W.Write([]byte(text))
	return err
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func historyFile(name string, q historyQuery) string {
	safe := strings.Trim(notInName.ReplaceAllString(name, "_"), "_")
	if safe == "" {
		safe = "vdc"
	}
	return safe + "-usage-" + q.bucket + "-" + q.from.UTC().Format(time.DateOnly) + "-" + q.to.UTC().Format(time.DateOnly) + ".csv"
}

// Harmless puts a quote before a text that a spreadsheet would run as a
// formula.
func Harmless(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// historyCSV writes a line for each period: the vDC, the bounds, and the
// figures of each counter and of each storage seen.
func historyCSV(v Place, periods []*period) string {
	var ids []string
	for _, p := range periods {
		for id := range p.Storages {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	slices.SortFunc(ids, loose.Compare)
	head := []string{"vdc_id", "vdc_name", "period_start", "period_end", "samples"}
	for _, c := range counters {
		head = append(head, c[1]+"_max", c[1]+"_avg", c[1]+"_last")
	}
	for _, id := range ids {
		head = append(head, "storage_"+id+"_mb_max", "storage_"+id+"_mb_avg", "storage_"+id+"_mb_last")
	}
	text := func(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }
	iso := func(t web.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
	lines := [][]string{head}
	for _, p := range periods {
		line := []string{Harmless(v.ID), Harmless(v.Name), iso(p.Start), iso(p.End), strconv.Itoa(p.Samples)}
		for _, c := range counters {
			s := p.Counters[c[0]]
			line = append(line, text(s.Max), text(s.Avg), text(s.Last))
		}
		for _, id := range ids {
			if s := p.Storages[id]; s != nil {
				line = append(line, text(s.Max), text(s.Avg), text(s.Last))
			} else {
				line = append(line, "", "", "")
			}
		}
		lines = append(lines, line)
	}
	return WriteCSV(lines, "", "\r\n")
}

// WriteCSV joins cells. A cell with a comma, a quote, a line break or one of the
// characters of also is put in quotes.
func WriteCSV(lines [][]string, also, newline string) string {
	var b strings.Builder
	for _, line := range lines {
		for i, cell := range line {
			if i > 0 {
				b.WriteByte(',')
			}
			if strings.ContainsAny(cell, ",\"\r\n"+also) {
				cell = `"` + strings.ReplaceAll(cell, `"`, `""`) + `"`
			}
			b.WriteString(cell)
		}
		b.WriteString(newline)
	}
	return b.String()
}

// deletedHistories lists the deleted vDCs that still have samples.
func deletedHistories(c *api.Call) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	if err := c.CanGlobally("admin.settings"); err != nil {
		return err
	}
	type gone struct {
		ID         string   `json:"vdcId"`
		Name       string   `json:"vdcName"`
		Tenant     string   `json:"tenantId"`
		TenantName string   `json:"tenantName"`
		First      web.Time `json:"firstSampledAt"`
		Last       web.Time `json:"lastSampledAt"`
		Samples    int      `json:"samples"`
	}
	rows, err := c.DB.Query(c.Context(), `SELECT g.vdc_id, l.vdc_name, l.tenant_id, l.tenant_name, g.first, g.last, g.samples
		FROM (SELECT vdc_id, min(sampled_at) AS first, max(sampled_at) AS last, count(*) AS samples FROM vdc_usage_history h
			WHERE NOT EXISTS (SELECT FROM vdcs WHERE id = h.vdc_id) GROUP BY vdc_id) g,
		LATERAL (SELECT vdc_name, tenant_id, tenant_name FROM vdc_usage_history WHERE vdc_id = g.vdc_id ORDER BY sampled_at DESC LIMIT 1) l
		ORDER BY g.last DESC`)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gone])
	if err != nil {
		return err
	}
	if found == nil {
		found = []gone{}
	}
	return c.JSON(http.StatusOK, data{found})
}
