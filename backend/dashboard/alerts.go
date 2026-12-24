package dashboard

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// alert is a problem the page found while it read the clusters. The alerts of
// the rules engine come from the orchestrator, which does not exist here.
type alert struct {
	Severity   string   `json:"severity"` // "crit" or "warn"
	Message    string   `json:"message"`
	Key        string   `json:"i18nKey"`
	Params     Row      `json:"i18nParams"`
	Source     string   `json:"source"`
	SourceType string   `json:"sourceType"`
	EntityType string   `json:"entityType"`
	EntityID   string   `json:"entityId"`
	EntityName string   `json:"entityName"`
	Connection string   `json:"connId,omitempty"`
	Metric     string   `json:"metric"`
	Value      *float64 `json:"currentValue,omitempty"`
	Unit       string   `json:"unit,omitempty"`
	Threshold  *float64 `json:"threshold,omitempty"`
	Time       web.Time `json:"time"`
}

// rank puts warnings before critical alerts, as Node does.
func (a alert) rank() int {
	if a.Severity == "warn" {
		return 1
	}
	return 2
}

// fingerprint tells whether two alerts are about the same problem. It is not a
// secret, and Node writes and reads the same ones.
func (a alert) fingerprint() string {
	sum := md5.Sum([]byte(strings.Join([]string{a.Source, a.Severity, a.EntityType, a.EntityID, a.Metric}, "|")))
	return hex.EncodeToString(sum[:])
}

// limits are the percentages from which something is a problem.
type limits struct{ cpu, memory, storage limit }

type limit struct{ warning, critical float64 }

// of returns the severity of a value, its word in a message, and the limit it
// is above, or "".
func (l limit) of(value float64) (severity, word string, above float64) {
	switch {
	case value > l.critical:
		return "crit", "critical", l.critical
	case value > l.warning:
		return "warn", "high", l.warning
	}
	return "", "", 0
}

func readLimits(c *api.Call) (limits, error) {
	l := limits{limit{80, 90}, limit{80, 90}, limit{80, 90}}
	stored, _, err := settings.Get(c.Context(), c.DB, "alert_thresholds", c.Caller.Tenant)
	if err != nil {
		return l, err
	}
	set, _ := stored.(map[string]any)
	for name, to := range map[string]*float64{
		"cpu_warning": &l.cpu.warning, "cpu_critical": &l.cpu.critical, "memory_warning": &l.memory.warning, "memory_critical": &l.memory.critical,
		"storage_warning": &l.storage.warning, "storage_critical": &l.storage.critical,
	} {
		if n, ok := set[name].(float64); ok {
			*to = n
		}
	}
	return l, nil
}

func nodeAlerts(c *cluster, n node, cpu, memory float64, l limits) (out []alert) {
	add := func(severity, message, key string, params Row, metric string) *alert {
		out = append(out, alert{Severity: severity, Message: "Node " + n.name + ": " + message, Key: "alerts.messages." + key, Params: params, Source: c.Name, SourceType: "pve",
			EntityType: "node", EntityID: n.name, EntityName: n.name, Connection: c.ID, Metric: metric, Time: web.Time{Time: now()}})
		return &out[len(out)-1]
	}
	if n.status != "online" {
		add("crit", "OFFLINE", "nodeOffline", Row{"node": n.name}, "status")
	}
	for _, use := range []struct {
		word, metric string
		value        float64
		limit        limit
	}{{"RAM", "ram", memory, l.memory}, {"CPU", "cpu", cpu, l.cpu}} {
		severity, word, above := use.limit.of(use.value)
		if severity == "" {
			continue
		}
		key := use.metric + strings.ToUpper(word[:1]) + word[1:]
		a := add(severity, fmt.Sprintf("%s %s (%s%%)", use.word, word, loose.Text(use.value)), key, Row{"node": n.name, "value": use.value}, use.metric)
		a.Value, a.Unit, a.Threshold = &use.value, "%", &above
	}
	return out
}

func (b *board) addClusterAlerts() {
	add := func(info Row, severity, message, key string, params Row, kind, metric string) *alert {
		id, name := info["id"].(string), info["name"].(string)
		params["cluster"] = name
		b.alerts = append(b.alerts, alert{Severity: severity, Message: message, Key: "alerts.messages." + key, Params: params, Source: name, SourceType: kind,
			EntityType: "cluster", EntityID: id, EntityName: name, Metric: metric, Time: web.Time{Time: now()}})
		return &b.alerts[len(b.alerts)-1]
	}
	for _, info := range b.infos {
		if health := fleet.Text(info["cephHealth"]); health != "" && health != "HEALTH_OK" {
			severity := "crit"
			if health == "HEALTH_WARN" {
				severity = "warn"
			}
			add(info, severity, fmt.Sprintf("Ceph %s: %s", info["name"], health), "cephHealth", Row{"status": health}, "ceph", "health").Connection = info["id"].(string)
		}
	}
	for _, info := range b.infos {
		if quorum, ok := info["quorum"].(Row); ok && !loose.Truthy(quorum["quorate"]) {
			add(info, "crit", fmt.Sprintf("Cluster %s: Quorum lost!", info["name"]), "quorumLost", Row{}, "pve", "quorum")
		}
	}
}

func serverAlerts(s *server, full float64, l limits) (out []alert) {
	add := func(severity, message, key string, params Row, metric string, value float64) *alert {
		params["server"] = s.Name
		out = append(out, alert{Severity: severity, Message: "PBS " + s.Name + ": " + message, Key: "alerts.messages." + key, Params: params, Source: s.Name, SourceType: "pbs",
			EntityType: "server", EntityID: s.ID, EntityName: s.Name, Metric: metric, Value: &value, Time: web.Time{Time: now()}})
		return &out[len(out)-1]
	}
	if severity, word, above := l.storage.of(full); severity != "" {
		a := add(severity, fmt.Sprintf("Storage %s (%s%%)", word, loose.Text(full)), "pbsStorage"+strings.ToUpper(word[:1])+word[1:], Row{"value": full}, "storage", full)
		a.Unit, a.Threshold = "%", &above
	}
	if s.failed > 0 {
		add("warn", fmt.Sprintf("%d backup(s) failed (24h)", s.failed), "pbsBackupFailed", Row{"count": s.failed}, "backup", float64(s.failed))
	}
	return out
}

func readMuted(c *api.Call) (map[string]bool, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT fingerprint FROM alert_silences WHERE tenant_id = $1 AND (silenced_until IS NULL OR silenced_until > now() AT TIME ZONE 'UTC')`, c.Caller.Tenant)
	if err != nil {
		return nil, fmt.Errorf("list the muted alerts: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the muted alerts: %w", err)
	}
	out := map[string]bool{}
	for _, f := range all {
		out[f] = true
	}
	return out, nil
}

// store keeps the alerts of the tenant, for the page that lists them. One that
// was not seen for two minutes is solved, unless its connection could not be
// read. One that was solved less than five minutes ago stays so.
func store(c *api.Call, alerts []alert, unread []source) error {
	at := time.Now().UTC().Truncate(time.Millisecond)
	seen, names, connections := []string{}, []string{}, []string{}
	for _, s := range unread {
		names, connections = append(names, s.ID, s.Name), append(connections, s.ID)
	}
	return c.Tx(func(tx pgx.Tx) error {
		// Two pages that load together must not wait for each other's rows.
		if _, err := tx.Exec(c.Context(), `SELECT pg_advisory_xact_lock(hashtext('frontend_alerts:' || $1))`, c.Caller.Tenant); err != nil {
			return fmt.Errorf("wait for the alerts: %w", err)
		}
		for _, a := range alerts {
			seen = append(seen, a.fingerprint())
			if _, err := tx.Exec(c.Context(), `INSERT INTO frontend_alerts AS old (id, tenant_id, fingerprint, severity, message, source, source_type, entity_type, entity_id, entity_name, metric, current_value, threshold,
					status, occurrences, first_seen_at, last_seen_at, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'active', 1, $14, $14, $14, $14)
				ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET message = excluded.message, current_value = coalesce(excluded.current_value, old.current_value), last_seen_at = excluded.last_seen_at, updated_at = excluded.updated_at,
					occurrences = old.occurrences + CASE old.status WHEN 'resolved' THEN 0 ELSE 1 END, resolved_at = CASE old.status WHEN 'resolved' THEN NULL ELSE old.resolved_at END,
					status = CASE old.status WHEN 'resolved' THEN 'active' ELSE old.status END
				WHERE old.status <> 'resolved' OR old.resolved_at < excluded.last_seen_at - interval '5 minutes'`,
				ids.CUID(), c.Caller.Tenant, seen[len(seen)-1], a.Severity, a.Message, a.Source, a.SourceType, a.EntityType, a.EntityID, a.EntityName, a.Metric, a.Value, a.Threshold, at); err != nil {
				return fmt.Errorf("store an alert: %w", err)
			}
		}
		_, err := tx.Exec(c.Context(), `UPDATE frontend_alerts SET status = 'resolved', resolved_at = $2, updated_at = $2
			WHERE tenant_id = $1 AND status = 'active' AND last_seen_at < $2::timestamp - interval '2 minutes' AND fingerprint <> ALL($3) AND source <> ALL($4) AND (entity_id IS NULL OR entity_id <> ALL($5))`,
			c.Caller.Tenant, at, seen, names, connections)
		if err != nil {
			return fmt.Errorf("mark the solved alerts: %w", err)
		}
		return nil
	})
}
