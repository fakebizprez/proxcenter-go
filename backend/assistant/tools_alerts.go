package assistant

import (
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

type alert struct {
	severity, message, source, status string
	entityType, entityID, entityName  string // "" when unknown
	metric                            *string
	value, threshold                  *float64
	first, last                       time.Time
}

func same(a, b string) bool { return a != "" && b != "" && strings.EqualFold(a, b) }

// shows reports whether the caller sees what an alert is about.
func (s snapshot) shows(a alert) bool {
	switch strings.ToLower(a.entityType) {
	case "node":
		return slices.ContainsFunc(s.hosts, func(h host) bool {
			return (same(h.name, a.entityID) || same(h.name, a.entityName)) && (a.source == "" || same(h.cluster, a.source))
		})
	case "cluster":
		return slices.ContainsFunc(s.clusters, func(c cluster) bool { return c.id == a.entityID || same(c.name, a.entityName) })
	case "vm", "qemu", "lxc", "ct", "guest":
		return slices.ContainsFunc(s.guests, func(g guest) bool {
			return (g.vmid == a.entityID || same(g.name, a.entityName)) && (a.source == "" || same(g.cluster, a.source))
		})
	}
	return !s.restricted
}

// loadAlerts returns the alerts the caller may see, the newest first, and none
// when they may not or cannot be read. Someone who may view the alerts of a
// part of the tenant only gets those of that part.
func loadAlerts(c *api.Call, seen snapshot, status ...string) []alert {
	scope, err := c.Scope("alerts.view")
	if err != nil {
		return nil
	}
	if !scope.All() {
		if seen, err = seen.reached(c, "alerts.view"); err != nil {
			c.Log.Error("cannot tell which alerts the caller may see", "error", err)
			return nil
		}
	}
	rows, err := c.DB.Query(c.Context(), `SELECT severity, message, source, coalesce(entity_type, ''), coalesce(entity_id, ''), coalesce(entity_name, ''), metric, current_value, threshold, status, first_seen_at, last_seen_at
		FROM frontend_alerts WHERE tenant_id = $1 AND status = ANY($2) ORDER BY last_seen_at DESC LIMIT 500`, c.Caller.Tenant, status)
	var out []alert
	if err == nil {
		var a alert
		_, err = pgx.ForEachRow(rows, []any{&a.severity, &a.message, &a.source, &a.entityType, &a.entityID, &a.entityName, &a.metric, &a.value, &a.threshold, &a.status, &a.first, &a.last}, func() error {
			if seen.shows(a) {
				out = append(out, a)
			}
			a = alert{}
			return nil
		})
	}
	if err != nil {
		c.Log.Error("cannot read the alerts for the assistant", "error", err)
		return nil
	}
	return out
}

func minute(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") }

func listAlerts(q *question, a args) (*result, error) {
	severity, err := a.choice("severity", "all", "all", "crit", "warn", "info")
	if err != nil {
		return nil, err
	}
	status, err := a.choice("status", "active", "active", "acknowledged", "resolved", "all")
	if err != nil {
		return nil, err
	}
	on, err := q.seen.clusterOf(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	var at *host
	if ref := a.text("node"); ref != "" {
		_, h, err := q.seen.findHost(ref, a.text("cluster"))
		if err != nil {
			return nil, err
		}
		at = &h
	}
	wanted := []string{status}
	if status == "all" {
		wanted = []string{"active", "acknowledged", "resolved"}
	}
	count := map[string]int{}
	found := keep(loadAlerts(q.Call, q.seen, wanted...), func(a alert) bool {
		ok := (severity == "all" || a.severity == severity) &&
			(on == nil || same(a.source, on.name) || a.entityID == on.id) &&
			(at == nil || a.entityType == "node" && (same(a.entityID, at.name) || same(a.entityName, at.name)))
		if ok {
			count[a.severity]++
		}
		return ok
	})
	return answer(o("total", len(found), "bySeverity", o("crit", count["crit"], "warn", count["warn"], "info", count["info"]),
		"alerts", list(cut(found, a.number("limit", 30, 1, 100)), func(a alert) object {
			entity := a.entityName
			if entity == "" {
				entity = a.entityID
			}
			return o("severity", a.severity, "status", a.status, "message", a.message, "entity", textOrNull(entity), "entityType", textOrNull(a.entityType), "cluster", a.source,
				"metric", orNull(a.metric), "value", orNull(a.value), "threshold", orNull(a.threshold), "sinceUtc", minute(a.first), "lastSeenUtc", minute(a.last))
		}))), nil
}
