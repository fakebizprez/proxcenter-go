package incidents

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/uptime"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	before = 2 * time.Hour
	most   = 200
)

// outage is something that was down while the incident went on.
type outage struct {
	Connection string    `json:"connection"`
	Cluster    string    `json:"cluster"`
	Kind       string    `json:"kind"`
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Still      bool      `json:"still"`
}

// deed is a change somebody made.
type deed struct {
	At     web.Time `json:"at"`
	Who    string   `json:"who"`
	Action string   `json:"action"`
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	Failed bool     `json:"failed"`
}

// around shows what else happened during an incident.
func around(c *api.Call) error {
	i, err := find(c, view)
	if err != nil {
		return err
	}
	from, to := i.Started.Add(-before), now()
	if i.Ended != nil {
		to = i.Ended.Time
	}
	alerts, err := alertsOf(c, i.ID)
	if err != nil {
		return fmt.Errorf("read the alerts of an incident: %w", err)
	}
	out := map[string]any{"from": from, "to": to, "outages": []outage{}, "changes": []deed{}, "changesHidden": false}
	if c.NotIaaS() == nil {
		if out["outages"], err = outages(c, alerts, from, to); err != nil {
			return fmt.Errorf("read what was down: %w", err)
		}
	}
	if c.CanGlobally("admin.audit") != nil {
		out["changesHidden"] = true
		return c.JSON(http.StatusOK, map[string]any{"data": out})
	}
	rows, err := c.DB.Query(c.Context(), `SELECT timestamp, coalesce(user_email, ''), action, coalesce(resource_type, ''), coalesce(resource_name, resource_id, ''), status <> 'success' FROM audit_logs
		WHERE tenant_id = $1 AND timestamp >= $2 AND timestamp <= $3 AND category NOT IN ('auth', 'security') AND coalesce(resource_type, '') <> 'incident' ORDER BY timestamp DESC LIMIT $4`, c.Caller.Tenant, from, to, most)
	if err != nil {
		return fmt.Errorf("read what was changed: %w", err)
	}
	changes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[deed])
	if err != nil {
		return fmt.Errorf("read what was changed: %w", err)
	}
	out["changes"] = append([]deed{}, changes...)
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

// outages looks at the clusters that the alerts are about, or at all of the
// tenant when none says so. Only those that the caller sees whole count.
func outages(c *api.Call, alerts []alert, from, to time.Time) ([]outage, error) {
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve'`)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	var id, name string
	mine, every := infra.Connections()
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		if (every || mine.Has(id)) && c.Can("connection.view", authz.Connection(id)) == nil {
			names[id] = name
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var about, all []string
	for id := range names {
		all = append(all, id)
		if slices.ContainsFunc(alerts, func(a alert) bool {
			p := strings.Split(a.Fingerprint, ":")
			return len(p) > 2 && p[0] == "rule" && p[2] == id
		}) {
			about = append(about, id)
		}
	}
	if len(about) == 0 {
		about = all
	}
	objects, err := uptime.Objects(c.Context(), c.Kit, about, []string{uptime.Cluster, uptime.Node, uptime.Guest})
	if err != nil {
		return nil, err
	}
	results, err := uptime.Measure(c.Context(), c.Kit, objects, from, to, nil)
	if err != nil {
		return nil, err
	}
	out := []outage{}
	for _, r := range results {
		for _, s := range r.Spans {
			// What was down all the time has nothing to do with it.
			if s.State != "down" || !s.From.After(from) {
				continue
			}
			out = append(out, outage{r.Connection, names[r.Connection], r.Kind, r.ID, cmp.Or(r.Name, r.ID), s.From, s.To, !s.To.Before(to) || time.Since(s.To) < 2*time.Minute})
		}
	}
	slices.SortFunc(out, func(a, b outage) int { return a.From.Compare(b.From) })
	return out[:min(len(out), most)], nil
}
