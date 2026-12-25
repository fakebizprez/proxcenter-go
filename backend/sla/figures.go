package sla

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/uptime"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	usualTarget = 99.9
	targetKey   = "sla.default_target"
	mostNames   = 1000
	longestTime = 400 * 24 * time.Hour
)

var periods = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "1y": 365 * 24 * time.Hour}

// period reads the time that a request asks for: a period up to now, or
// "custom" with from and to.
func period(c *api.Call, usual string) (from, to time.Time, err error) {
	q := c.R.URL.Query()
	name := q.Get("period")
	if name == "" {
		name = usual
	}
	invalid := code(http.StatusBadRequest, "invalid_period")
	if name == "custom" {
		a, ok1 := instant(q.Get("from"))
		b, ok2 := instant(q.Get("to"))
		if long := b.Sub(a.Time); !ok1 || !ok2 || long <= 0 || long > longestTime {
			return from, to, invalid
		}
		return a.Time, b.Time, nil
	}
	long, ok := periods[name]
	if !ok {
		return from, to, invalid
	}
	return now().Add(-long), now(), nil
}

// windows are the times of planned work of the tenant. Those of one policy
// count only for it.
func (r reach) windows(from, to time.Time, policy string) ([]uptime.Window, error) {
	rows, err := r.DB.Query(r.Context(), `SELECT`+windowColumns+`FROM sla_maintenance_windows WHERE tenant_id = $1 AND starts_at < $3 AND ends_at > $2 AND (scope <> 'policy' OR policy_id = $4)`,
		r.Caller.Tenant, from.UTC(), to.UTC(), policy)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[window])
	if err != nil {
		return nil, err
	}
	out := make([]uptime.Window, len(all))
	for i, w := range all {
		out[i] = uptime.Window{From: w.Starts.Time, To: w.Ends.Time, Covers: w.covers}
	}
	return out, nil
}

// covers tells whether a window is about an object. The window of a node also
// covers the guests that are on it.
func (w window) covers(r uptime.Ref, node string) bool {
	if w.Scope == "policy" {
		return true
	}
	if w.Connection == nil || *w.Connection != r.Connection {
		return false
	}
	switch w.Scope {
	case "connection":
		return true
	case "node":
		return w.Node != nil && (r.Kind == uptime.Node && r.ID == *w.Node || r.Kind == uptime.Guest && node == *w.Node)
	case "guest":
		return w.VMID != nil && r.Kind == uptime.Guest && r.ID == strconv.Itoa(*w.VMID)
	}
	return false
}

// budget is what the target of a policy allows, in seconds.
type budget struct {
	Allowed int64 `json:"allowed"`
	Left    int64 `json:"left"` // below 0 when the policy is missed
}

type figures struct {
	uptime.Figures
	Availability *float64 `json:"availability"`
	Coverage     *float64 `json:"coverage"`
	Guests       int      `json:"guests"`
	Below        int      `json:"below"` // guests under the target
	Budget       budget   `json:"budget"`
}

// evaluate measures the guests of a policy that the caller may see.
func (r reach) evaluate(p policy, seen []uptime.Object, from, to time.Time) (figures, []uptime.Result, error) {
	var mine []uptime.Object
	for _, o := range seen {
		chosen := slices.ContainsFunc(p.Guests, func(g guest) bool { return g.Connection == o.Connection && strconv.Itoa(g.VMID) == o.ID })
		if chosen || o.State != "gone" && (o.Pool != "" && slices.Contains(p.Pools, o.Pool) || slices.ContainsFunc(o.Tags, func(t string) bool { return slices.Contains(p.Tags, t) })) {
			mine = append(mine, o)
		}
	}
	windows, err := r.windows(from, to, p.ID)
	if err != nil {
		return figures{}, nil, err
	}
	results, err := uptime.Measure(r.Context(), r.Kit, mine, from, to, windows)
	if err != nil {
		return figures{}, nil, err
	}
	uptime.Worst(results)
	f := figures{Figures: uptime.Total(results), Guests: len(results)}
	f.Availability, f.Coverage = f.Figures.Availability(), f.Figures.Coverage()
	for _, one := range results {
		if one.Availability != nil && *one.Availability < p.Target {
			f.Below++
		}
	}
	f.Budget.Allowed = int64(float64(f.Up+f.Down) * (100 - p.Target) / 100)
	f.Budget.Left = f.Budget.Allowed - f.Down
	return f, results, nil
}

// guestsSeen lists the guests of the connections that the caller sees whole.
func (r reach) guestsSeen() ([]uptime.Object, error) {
	whole := slices.DeleteFunc(slices.Clone(r.connections), func(id string) bool { return !r.whole(id) })
	return uptime.Objects(r.Context(), r.Kit, whole, []string{uptime.Guest})
}

func listPolicies(c *api.Call) error {
	r, err := reachOf(c)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	if q.Has("fields") {
		if q.Get("fields") != "names" {
			return code(http.StatusBadRequest, "invalid_fields")
		}
		return r.names()
	}
	from, to, err := period(c, "30d")
	if err != nil {
		return err
	}
	at, ok := page(q.Get("page"))
	if !ok {
		return code(http.StatusBadRequest, "invalid_page")
	}
	rows, err := c.DB.Query(c.Context(), `SELECT`+policyColumns+`FROM sla_policies WHERE tenant_id = $1 ORDER BY name, id`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (policy, error) { return scanPolicy(row) })
	if err != nil {
		return err
	}
	seen, err := r.guestsSeen()
	if err != nil {
		return err
	}
	type row struct {
		policy
		Figures figures `json:"figures"`
	}
	first := min((at-1)*pageSize, len(all))
	out := []row{}
	for _, p := range all[first:min(first+pageSize, len(all))] {
		f, _, err := r.evaluate(p, seen, from, to)
		if err != nil {
			return err
		}
		out = append(out, row{p, f})
	}
	target, err := usual(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out, "total": len(all), "page": at, "pageSize": pageSize, "from": web.Time{Time: from}, "to": web.Time{Time: to}, "defaultTarget": target})
}

// names lists all policies for a choice, without figures.
func (r reach) names() error {
	rows, err := r.DB.Query(r.Context(), `SELECT id, name, enabled FROM sla_policies WHERE tenant_id = $1 ORDER BY name, id LIMIT $2`, r.Caller.Tenant, mostNames)
	if err != nil {
		return err
	}
	type name struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[name])
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, map[string]any{"items": append([]name{}, all...)})
}

func readPolicy(c *api.Call) error {
	r, err := reachOf(c)
	if err != nil {
		return err
	}
	id, err := r.rowID()
	if err != nil {
		return err
	}
	from, to, err := period(c, "30d")
	if err != nil {
		return err
	}
	p, found, err := r.policy(id)
	if err != nil {
		return err
	}
	if !found {
		return errNotFound
	}
	seen, err := r.guestsSeen()
	if err != nil {
		return err
	}
	f, results, err := r.evaluate(p, seen, from, to)
	if err != nil {
		return err
	}
	names, err := r.namesOf()
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"policy": p, "figures": f, "results": results, "connections": names, "from": web.Time{Time: from}, "to": web.Time{Time: to}})
}

// namesOf returns the names of the connections of the caller.
func (r reach) namesOf() (map[string]string, error) {
	rows, err := r.DB.Query(r.Context(), `SELECT id, name FROM "Connection" WHERE id = ANY($1)`, r.connections)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var id, name string
	_, err = pgx.ForEachRow(rows, []any{&id, &name}, func() error { out[id] = name; return nil })
	return out, err
}

// overview shows clusters and their nodes over a time.
func overview(c *api.Call) error {
	r, err := reachOf(c)
	if err != nil {
		return err
	}
	from, to, err := period(c, "24h")
	if err != nil {
		return err
	}
	seen, err := uptime.Objects(c.Context(), c.Kit, r.connections, []string{uptime.Cluster, uptime.Node})
	if err != nil {
		return err
	}
	seen = slices.DeleteFunc(seen, func(o uptime.Object) bool {
		return o.Kind == uptime.Cluster && !r.whole(o.Connection) || o.Kind == uptime.Node && !r.node(o.Connection, o.ID)
	})
	windows, err := r.windows(from, to, "")
	if err != nil {
		return err
	}
	results, err := uptime.Measure(c.Context(), c.Kit, seen, from, to, windows)
	if err != nil {
		return err
	}
	names, err := r.namesOf()
	if err != nil {
		return err
	}
	type cluster struct {
		ID      string          `json:"id"`
		Name    string          `json:"name"`
		Cluster *uptime.Result  `json:"cluster"` // nil when the caller sees only some nodes
		Nodes   []uptime.Result `json:"nodes"`
	}
	out := []*cluster{}
	for _, id := range r.connections {
		one := &cluster{ID: id, Name: names[id], Nodes: []uptime.Result{}}
		for _, result := range results {
			switch {
			case result.Connection != id:
			case result.Kind == uptime.Cluster:
				one.Cluster = &result
			case result.Up+result.Down+result.Maintenance+result.Unmeasured > 0:
				one.Nodes = append(one.Nodes, result)
			}
		}
		out = append(out, one)
	}
	slices.SortStableFunc(out, func(a, b *cluster) int { return loose.CompareNatural(a.Name, b.Name) })
	return c.JSON(http.StatusOK, map[string]any{"data": out, "from": web.Time{Time: from}, "to": web.Time{Time: to}, "canConfigure": c.ProviderAdmin("admin.settings") == nil})
}

// usual is the target of new policies.
func usual(c *api.Call) (float64, error) {
	var target float64
	err := c.DB.QueryRow(c.Context(), `SELECT CASE WHEN jsonb_typeof(value) = 'number' THEN value::float8 ELSE 0 END FROM settings WHERE key = $1 AND tenant_id = 'default'`, targetKey).Scan(&target)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (target < lowestTarget || target > topTarget) {
		return usualTarget, nil
	}
	return target, err
}

func showSettings(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	return answerSettings(c)
}

func answerSettings(c *api.Call) error {
	target, err := usual(c)
	if err != nil {
		return err
	}
	days, err := uptime.Keep(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"retentionDays": days, "defaultTarget": target})
}

func saveSettings(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	body, err := reach{Call: c}.body()
	if err != nil {
		return err
	}
	set := map[string]any{}
	if v, there := body["retentionDays"]; there {
		days, ok := loose.Integer(v)
		if !ok || days < uptime.KeepLeast || days > uptime.KeepLonger {
			return code(http.StatusBadRequest, "invalid_retention")
		}
		set[uptime.KeepKey] = days
	}
	if v, there := body["defaultTarget"]; there {
		target, ok := v.(float64)
		if !ok || target < lowestTarget || target > topTarget {
			return code(http.StatusBadRequest, "invalid_target")
		}
		set[targetKey] = target
	}
	if len(set) == 0 {
		return errBody
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		for key, value := range set {
			if _, err := tx.Exec(c.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ($1, 'default', $2, now() AT TIME ZONE 'UTC')
				ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, key, value); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return answerSettings(c)
}
