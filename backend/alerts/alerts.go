// Package alerts keeps ProxCenter's own alerts, the silences that hide them,
// and the rules of a tenant. The alerts of the rules engine belong to the closed
// orchestrator and are not here.
//
// Intended differences from Node:
//
//   - What belongs to the whole tenant, such as a rule or the list of silences,
//     needs the permission for the whole tenant.
//   - Someone limited to a part of the tenant may silence only an alert of the
//     orchestrator they can see. There are none, so they silence nothing. The
//     same now holds for lifting a silence.
//   - A rule for one connection needs a connection of the tenant.
package alerts

import (
	"cmp"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/issues"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	path   = "/api/v1/alerts"
	view   = "alerts.view"
	manage = "alerts.manage"
)

// Register adds the routes.
func Register(k *api.Kit) {
	row := func(kind string) *audit.Route { return &audit.Route{Category: "alerts", ResourceType: kind} }
	k.Path(path, map[string]api.Route{
		"GET": {Do: list}, "POST": {Do: add, Audit: row("alert")}, "PATCH": {Do: mark, Audit: row("alert")}, "DELETE": {Do: purge, Audit: row("alert")},
	})
	k.Path(path+"/batch", map[string]api.Route{"DELETE": {Do: remove, Audit: row("batch")}})
	k.Path(path+"/sync", map[string]api.Route{"POST": {Do: synchronize, NoAudit: "The dashboard reports what it sees by itself, not on request of a user"}})
	silence := &audit.Route{Category: "alerts", ResourceType: "alert", Action: "update"}
	k.Path(path+"/silence", map[string]api.Route{"GET": {Do: silences}, "POST": {Do: mute, Audit: silence}, "DELETE": {Do: lift, Audit: silence}})

	k.Path(path+"/messages", map[string]api.Route{"GET": {Do: showMessages}, "PUT": {Do: changeMessages, Audit: &audit.Route{Category: "settings", ResourceType: "alert_messages", Action: "update"}}})
	k.Path(path+"/messages/test", map[string]api.Route{"POST": {Do: tryMessages, Audit: &audit.Route{Category: "settings", ResourceType: "alert_messages", Action: "test"}}})
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "alert-rules", watchLease)
		defer l.Release()
		newWatch(k, l.Take).run(ctx)
	})

	rule := &audit.Route{Category: "alerts", ResourceType: "alert_rule", ResourceParam: "id"}
	k.Path(rules, map[string]api.Route{"GET": {Do: listRules}, "POST": {Do: addRule, Audit: row("alert_rule")}})
	k.Path(rules+"/{id}", map[string]api.Route{"GET": {Do: readRule}, "PUT": {Do: changeRule, Audit: rule}, "PATCH": {Do: switchRule, Audit: rule}, "DELETE": {Do: removeRule, Audit: rule}})
}

type alert struct {
	ID             string    `json:"id" db:"id"`
	Fingerprint    string    `json:"fingerprint" db:"fingerprint"`
	Severity       string    `json:"severity" db:"severity"`
	Message        string    `json:"message" db:"message"`
	Source         string    `json:"source" db:"source"`
	SourceType     string    `json:"sourceType" db:"source_type"`
	EntityType     *string   `json:"entityType" db:"entity_type"`
	EntityID       *string   `json:"entityId" db:"entity_id"`
	EntityName     *string   `json:"entityName" db:"entity_name"`
	Metric         *string   `json:"metric" db:"metric"`
	Value          *float64  `json:"currentValue" db:"current_value"`
	Threshold      *float64  `json:"threshold" db:"threshold"`
	Status         string    `json:"status" db:"status"`
	AcknowledgedAt *web.Time `json:"acknowledgedAt" db:"acknowledged_at"`
	AcknowledgedBy *string   `json:"acknowledgedBy" db:"acknowledged_by"`
	ResolvedAt     *web.Time `json:"resolvedAt" db:"resolved_at"`
	FirstSeen      web.Time  `json:"firstSeenAt" db:"first_seen_at"`
	LastSeen       web.Time  `json:"lastSeenAt" db:"last_seen_at"`
	Occurrences    int       `json:"occurrences" db:"occurrences"`
}

// stored is an alert with everything the table has of it.
type stored struct {
	alert
	Tenant  string   `json:"tenantId" db:"tenant_id"`
	Created web.Time `json:"createdAt" db:"created_at"`
	Updated web.Time `json:"updatedAt" db:"updated_at"`
}

const columns = `id, fingerprint, severity, message, source, source_type, entity_type, entity_id, entity_name, metric, current_value, threshold,
	status, acknowledged_at, acknowledged_by, resolved_at, first_seen_at, last_seen_at, occurrences`

// read returns alerts of the tenant. rest follows WHERE tenant_id = $1.
func read(c *api.Call, rest string, args ...any) ([]alert, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM frontend_alerts WHERE tenant_id = $1 `+rest, append([]any{c.Caller.Tenant}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("list the alerts: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[alert])
	if err != nil {
		return nil, fmt.Errorf("list the alerts: %w", err)
	}
	return all, nil
}

const mostRead = 5000 // alerts read for a caller who sees only some

var leadingNumber = regexp.MustCompile(`^\s*[+-]?\d+`)

// limit reads the number of alerts asked for as JavaScript's parseInt does.
func limit(text string) (int, bool) {
	if text == "" {
		return 100, true
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(leadingNumber.FindString(text)), 64)
	return int(max(min(n, 500), math.MinInt32)), err == nil
}

// list answers GET. A negative limit counts from the end, as in Node.
func list(c *api.Call) error {
	if _, err := c.Scope(view); err != nil {
		return err
	}
	query := c.R.URL.Query()
	status, severity, source := cmp.Or(query.Get("status"), "all"), cmp.Or(query.Get("severity"), "all"), cmp.Or(query.Get("source"), "all")
	most, isNumber := limit(query.Get("limit"))
	visible, err := filter(c, view)
	if err != nil {
		return err
	}
	var (
		found []alert
		count tally
	)
	if visible != nil {
		all, err := read(c, `ORDER BY last_seen_at DESC LIMIT $2`, mostRead)
		if err != nil {
			return err
		}
		all = slices.DeleteFunc(all, func(a alert) bool { return !visible(a) })
		slices.SortStableFunc(all, func(a, b alert) int {
			return cmp.Or(loose.Compare(a.Status, b.Status), loose.Compare(a.Severity, b.Severity), b.LastSeen.Compare(a.LastSeen.Time))
		})
		for _, a := range all {
			count.add(a.Status, a.Severity, 1)
			if (status == "all" || a.Status == status) && (severity == "all" || a.Severity == severity) && (source == "all" || a.Source == source) {
				found = append(found, a)
			}
		}
		if most < 0 {
			most += len(found)
		}
		if !isNumber {
			most = 0
		}
		found = found[:max(0, min(most, len(found)))]
	} else {
		if !isNumber {
			return api.Refuse(http.StatusInternalServerError, "limit must be a number")
		}
		order := `ORDER BY status, severity, last_seen_at DESC`
		if most < 0 {
			order = `ORDER BY status DESC, severity DESC, last_seen_at`
		}
		found, err = read(c, `AND ($2 = 'all' OR status = $2) AND ($3 = 'all' OR severity = $3) AND ($4 = 'all' OR source = $4) `+order+` LIMIT $5`, status, severity, source, max(most, -most))
		if err != nil {
			return err
		}
		if most < 0 {
			slices.Reverse(found)
		}
		rows, err := c.DB.Query(c.Context(), `SELECT status, severity, count(*) FROM frontend_alerts WHERE tenant_id = $1 GROUP BY 1, 2`, c.Caller.Tenant)
		if err != nil {
			return fmt.Errorf("count the alerts: %w", err)
		}
		var n int
		if _, err := pgx.ForEachRow(rows, []any{&status, &severity, &n}, func() error { count.add(status, severity, n); return nil }); err != nil {
			return fmt.Errorf("count the alerts: %w", err)
		}
	}
	if found == nil {
		found = []alert{}
	}
	count.Total = len(found)
	return c.JSON(http.StatusOK, map[string]any{"data": found, "stats": count})
}

// tally counts all alerts the caller sees. Total is the length of the page.
type tally struct {
	Total        int `json:"total"`
	Active       int `json:"active"`
	Acknowledged int `json:"acknowledged"`
	Resolved     int `json:"resolved"`
	Open         struct {
		Critical int `json:"crit"`
		Warning  int `json:"warn"`
		Info     int `json:"info"`
	} `json:"bySeverity"`
}

func (t *tally) add(status, severity string, n int) {
	switch status {
	case "active":
		t.Active += n
	case "acknowledged":
		t.Acknowledged += n
	case "resolved":
		t.Resolved += n
		return
	default:
		return
	}
	switch severity {
	case "crit":
		t.Open.Critical += n
	case "warn":
		t.Open.Warning += n
	case "info":
		t.Open.Info += n
	}
}

// input is an alert as a client reports it. hasValue tells null from nothing.
type input struct {
	severity, message, source              string
	sourceType                             string
	entityType, entityID, entityName, name *string
	value, threshold                       *float64
	hasValue                               bool
}

func readInput(v issues.Value) (in input) {
	if !v.Object() {
		return in
	}
	optional := func(key string) *string {
		part := v.Key(key)
		if !part.Set || part.Null() {
			return nil
		}
		text := part.Text(0, math.MaxInt)
		return &text
	}
	number := func(key string) *float64 {
		part := v.Key(key)
		if !part.Set || part.Null() {
			return nil
		}
		n := part.Number(math.Inf(-1), math.Inf(1))
		return &n
	}
	in.severity, in.message, in.source = v.Key("severity").Text(1, math.MaxInt), v.Key("message").Text(1, math.MaxInt), v.Key("source").Text(1, math.MaxInt)
	if kind := v.Key("sourceType"); kind.Set {
		in.sourceType = kind.Text(0, math.MaxInt)
	}
	in.entityType, in.entityID, in.entityName, in.name = optional("entityType"), optional("entityId"), optional("entityName"), optional("metric")
	in.value, in.threshold = number("currentValue"), number("threshold")
	in.hasValue = v.Key("currentValue").Set
	return in
}

// fingerprint tells whether two alerts are about the same problem. The
// dashboard and Node write the same ones.
func (in input) fingerprint() string {
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	sum := md5.Sum([]byte(strings.Join([]string{in.source, in.severity, text(in.entityType), text(in.entityID), text(in.name)}, "|")))
	return hex.EncodeToString(sum[:])
}

// invalid refuses a body, or returns nil when nothing is wrong. words replaces
// the message about a field that is too short or too long.
func invalid(found []issues.Issue, words map[string]string) error {
	if len(found) == 0 {
		return nil
	}
	for _, i := range found {
		if path := i["path"].([]any); len(path) == 1 {
			if text := words[fmt.Sprint(path[0], " ", i["code"])]; text != "" {
				i["message"] = text
			}
		}
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{"error": "Invalid input", "details": issues.Flatten(found)}}
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// lock makes changes that start or end many alerts wait for each other. The
// dashboard takes the same lock.
func lock(c *api.Call, tx pgx.Tx) error { return lockAlerts(c.Context(), tx, c.Caller.Tenant) }

func lockAlerts(ctx context.Context, tx pgx.Tx, tenant string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('frontend_alerts:' || $1))`, tenant); err != nil {
		return fmt.Errorf("wait for the alerts: %w", err)
	}
	return nil
}

func insert(c *api.Call, tx pgx.Tx, in input, at time.Time, conflict string) (pgx.Rows, error) {
	return tx.Query(c.Context(), `INSERT INTO frontend_alerts AS old (id, tenant_id, fingerprint, severity, message, source, source_type, entity_type, entity_id, entity_name, metric, current_value, threshold,
			status, occurrences, first_seen_at, last_seen_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'active', 1, $14, $14, $14, $14) `+conflict+`
		RETURNING `+columns+`, tenant_id, created_at, updated_at`,
		ids.CUID(), c.Caller.Tenant, in.fingerprint(), in.severity, in.message, in.source, cmp.Or(in.sourceType, "pve"), in.entityType, in.entityID, in.entityName, in.name, in.value, in.threshold, at)
}

// add answers POST. An alert that is already there becomes active again.
func add(c *api.Call) error {
	if err := wholeTenant(c); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	v, found := issues.Check(body)
	in := readInput(v)
	if err := invalid(*found, map[string]string{"severity too_small": "severity is required", "message too_small": "message is required", "source too_small": "source is required"}); err != nil {
		return err
	}
	var row stored
	value := `old.current_value`
	if in.hasValue {
		value = `excluded.current_value`
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := lock(c, tx); err != nil {
			return err
		}
		rows, err := insert(c, tx, in, now(), `ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET status = 'active', resolved_at = NULL, last_seen_at = excluded.last_seen_at,
			updated_at = excluded.updated_at, occurrences = old.occurrences + 1, current_value = `+value)
		if err != nil {
			return err
		}
		row, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[stored])
		return err
	})
	if err != nil {
		return fmt.Errorf("store an alert: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": row})
}

// readIDs reads the list of alerts a request is about.
func readIDs(v issues.Value) (out []string) {
	list := v.Key("ids")
	list.Array(500, func(id issues.Value) { out = append(out, id.Text(1, math.MaxInt)) })
	list.Least(1)
	return out
}

// mine keeps the alerts the caller may change.
func mine(c *api.Call, all []string) ([]string, error) {
	visible, err := filter(c, manage)
	if err != nil || visible == nil {
		return all, err
	}
	found, err := read(c, `AND id = ANY($2)`, all)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, a := range found {
		if visible(a) {
			out = append(out, a.ID)
		}
	}
	return out, nil
}

// mark answers PATCH.
func mark(c *api.Call) error {
	if _, err := c.Scope(manage); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	v, found := issues.Check(body)
	var (
		all             []string
		action, claimed string
	)
	if v.Object() {
		all = readIDs(v)
		action = v.Key("action").OneOf("acknowledge", "resolve", "reopen")
		if user := v.Key("userId"); user.Set {
			claimed = user.Text(0, math.MaxInt)
		}
	}
	if err := invalid(*found, map[string]string{"ids too_small": "ids array is required", "ids too_big": "at most 500 ids"}); err != nil {
		return err
	}
	if all, err = mine(c, all); err != nil {
		return err
	}
	args := []any{c.Caller.Tenant, all, now()}
	change := `status = 'active', acknowledged_at = NULL, acknowledged_by = NULL, resolved_at = NULL`
	switch action {
	case "acknowledge":
		change = `status = 'acknowledged', acknowledged_at = $3, acknowledged_by = $4`
		by, err := acknowledger(c, claimed)
		if err != nil {
			return err
		}
		args = append(args, by)
	case "resolve":
		change = `status = 'resolved', resolved_at = $3`
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE frontend_alerts SET updated_at = $3, `+change+` WHERE tenant_id = $1 AND id = ANY($2)`, args...)
	if err != nil {
		return fmt.Errorf("mark the alerts: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"updated": tag.RowsAffected(), "action": action}})
}

// acknowledger is the name kept with an alert: always the caller's own. A page
// may choose between their name and their address.
func acknowledger(c *api.Call, claimed string) (string, error) {
	var name, email *string
	if err := c.DB.QueryRow(c.Context(), `SELECT name, email FROM users WHERE id = $1`, c.Caller.UserID).Scan(&name, &email); err != nil {
		return "", fmt.Errorf("find who acknowledges: %w", err)
	}
	var own []string
	for _, s := range []*string{name, email} {
		if s != nil && *s != "" {
			own = append(own, *s)
		}
	}
	if slices.Contains(own, claimed) {
		return claimed, nil
	}
	return append(own, "unknown")[0], nil
}

var days = regexp.MustCompile(`^\d{1,5}$`)

// purge answers DELETE: it removes the alerts that were resolved long ago.
func purge(c *api.Call) error {
	if _, err := c.Scope(manage); err != nil {
		return err
	}
	age := 30
	if query := c.R.URL.Query(); query.Has("olderThanDays") {
		text := query.Get("olderThanDays")
		age, _ = strconv.Atoi(text)
		if !days.MatchString(text) || age < 1 || age > 36500 {
			return api.Refuse(http.StatusBadRequest, "olderThanDays must be a whole number of days, from 1 to 36500")
		}
	}
	before := time.Now().AddDate(0, 0, -age).UTC().Truncate(time.Millisecond)
	visible, err := filter(c, manage)
	if err != nil {
		return err
	}
	const old = `tenant_id = $1 AND status = 'resolved' AND resolved_at < $2`
	where, args := old, []any{c.Caller.Tenant, before}
	if visible != nil {
		found, err := read(c, `AND status = 'resolved' AND resolved_at < $2`, before)
		if err != nil {
			return err
		}
		seen := []string{}
		for _, a := range found {
			if visible(a) {
				seen = append(seen, a.ID)
			}
		}
		where, args = old+` AND id = ANY($3)`, append(args, seen)
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM frontend_alerts WHERE `+where, args...)
	if err != nil {
		return fmt.Errorf("delete old alerts: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{
		"deleted": tag.RowsAffected(), "message": "Deleted alerts resolved before " + before.Format("2006-01-02T15:04:05.000Z"),
	}})
}

// remove answers DELETE of some alerts.
func remove(c *api.Call) error {
	if _, err := c.Scope(manage); err != nil {
		return err
	}
	var all []string
	body, err := settings.Body(c)
	v, found := issues.Check(body)
	if err == nil && v.Object() {
		all = readIDs(v)
	}
	if err != nil || len(*found) > 0 {
		return api.Refuse(http.StatusBadRequest, "ids array is required")
	}
	if all, err = mine(c, all); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM frontend_alerts WHERE tenant_id = $1 AND id = ANY($2)`, c.Caller.Tenant, all)
	if err != nil {
		return fmt.Errorf("delete alerts: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"deleted": tag.RowsAffected(), "message": fmt.Sprintf("%d alert(s) deleted", tag.RowsAffected())}})
}

// synchronize answers the page that watches the clusters. It keeps the alerts
// the page reports and ends all others, unless they were seen a minute ago or
// come from a rule.
func synchronize(c *api.Call) error {
	if err := wholeTenant(c); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	v, found := issues.Check(body)
	var reported []input
	if v.Object() {
		v.Key("alerts").Array(math.MaxInt, func(item issues.Value) { reported = append(reported, readInput(item)) })
	}
	if err := invalid(*found, nil); err != nil {
		return err
	}
	at, prints := now(), []string{}
	var created, updated, resolved int64
	err = c.Tx(func(tx pgx.Tx) error {
		if err := lock(c, tx); err != nil {
			return err
		}
		for _, in := range reported {
			prints = append(prints, in.fingerprint())
			rows, err := insert(c, tx, in, at, `ON CONFLICT DO NOTHING`)
			if err != nil {
				return err
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if rows.CommandTag().RowsAffected() == 1 {
				created++
				continue
			}
			// One that was resolved less than five minutes ago stays so, and one
			// that is silenced is left alone.
			tag, err := tx.Exec(c.Context(), `UPDATE frontend_alerts SET
					last_seen_at = CASE status WHEN 'silenced' THEN last_seen_at ELSE $3 END, updated_at = CASE status WHEN 'silenced' THEN updated_at ELSE $3 END,
					current_value = CASE WHEN status = 'silenced' OR NOT $4 THEN current_value ELSE $5 END, occurrences = occurrences + CASE WHEN status IN ('silenced', 'resolved') THEN 0 ELSE 1 END,
					resolved_at = CASE status WHEN 'resolved' THEN NULL ELSE resolved_at END, status = CASE status WHEN 'resolved' THEN 'active' ELSE status END
				WHERE tenant_id = $1 AND fingerprint = $2 AND (status <> 'resolved' OR resolved_at < $3::timestamp - interval '5 minutes')`,
				c.Caller.Tenant, in.fingerprint(), at, in.hasValue, in.value)
			if err != nil {
				return err
			}
			updated += tag.RowsAffected()
		}
		tag, err := tx.Exec(c.Context(), `UPDATE frontend_alerts SET status = 'resolved', resolved_at = $2, updated_at = $2
			WHERE tenant_id = $1 AND status = 'active' AND source_type <> ALL($4) AND fingerprint <> ALL($3) AND last_seen_at < $2::timestamp - interval '1 minute'`, c.Caller.Tenant, at, prints, lasting(c.Kit))
		resolved = tag.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("synchronize the alerts: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"processed": len(reported), "created": created, "updated": updated, "resolved": resolved, "timestamp": web.Time{Time: at}}})
}
