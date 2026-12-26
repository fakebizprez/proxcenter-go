package alerts

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// The watch applies the rules to the clusters. docs/alerts.md has the design.
// Node only stored rules: its closed service applied them.
const (
	watchTick  = time.Minute
	watchLease = 3 * time.Minute
	calm       = 5 * time.Minute // an alert that ended does not open again before
	readTime   = 20 * time.Second
	fromRule   = "rule" // the source_type of these alerts
)

type watch struct {
	kit *api.Kit
	// take takes or keeps the lease, and tells whether this process has it.
	take func(context.Context) (bool, error)
	// since says when a rule began to hold for something, by fingerprint.
	since map[string]time.Time
	// failed counts the checks in a row in which a cluster did not answer.
	failed map[string]int
	post   *post
}

func newWatch(k *api.Kit, take func(context.Context) (bool, error)) *watch {
	return &watch{kit: k, take: take, since: map[string]time.Time{}, failed: map[string]int{}, post: &post{kit: k, waiting: map[string][]message{}}}
}

func (w *watch) run(ctx context.Context) {
	lease.Every(ctx, watchTick, watchTick, func(ctx context.Context) {
		if err := w.pass(ctx, now()); err != nil && ctx.Err() == nil {
			w.kit.Log.Error("cannot check the alert rules", "error", err)
		}
	})
}

// cluster is what a connection answered. An err means that nothing is known.
type cluster struct {
	id, name string
	rows     []tenant.Row
	err      error
}

func (w *watch) pass(ctx context.Context, at time.Time) error {
	mine, err := w.take(ctx)
	if err != nil {
		return err
	}
	if !mine {
		clear(w.since) // another process watches, and knows better
		clear(w.failed)
		clear(w.post.waiting)
		return nil
	}
	byTenant, tenants, err := w.rules(ctx)
	if err != nil {
		return err
	}
	clusters, err := w.clusters(ctx, byTenant)
	if err != nil {
		return err
	}
	holding := map[string]bool{}
	for _, t := range tenants {
		infra, err := w.kit.Tenants.Infra(ctx, t, "")
		if err != nil {
			return fmt.Errorf("find what the tenant %s has: %w", t, err)
		}
		holds, ripe, inUse := map[string]input{}, map[string]bool{}, map[string]bool{}
		for _, r := range byTenant[t] {
			inUse[r.ID] = true
			for _, c := range clusters {
				if ids, all := infra.Connections(); !all && !ids.Has(c.id) {
					continue
				}
				for print, in := range w.check(r, c, infra) {
					holding[print] = true
					began, known := w.since[print]
					if !known {
						began, w.since[print] = at, at
					}
					holds[print], ripe[print] = in, at.Sub(began) >= time.Duration(r.Duration)*time.Minute
				}
			}
		}
		opened, ended, err := w.store(ctx, t, fromRule, at, holds, ripe, func(print string) bool { return inUse[ruleOf(print)] && silent(print, clusters) })
		if err != nil {
			return fmt.Errorf("store the alerts of the tenant %s: %w", t, err)
		}
		w.post.tell(ctx, t, opened, ended)
	}
	w.others(ctx, at)
	w.post.deliver(ctx, at)
	for print := range w.since {
		// What a silent cluster had before still counts once it answers.
		if !holding[print] && !silent(print, clusters) {
			delete(w.since, print)
		}
	}
	return nil
}

// rules returns the rules in use by tenant, and the tenants that have some or
// still have alerts of a rule.
func (w *watch) rules(ctx context.Context) (map[string][]rule, []string, error) {
	rows, err := w.kit.DB.Query(ctx, `SELECT r.tenant_id, r.id, r.name, r.enabled, r.metric, r.operator, r.threshold, r.duration, r.severity, r.scope_type, r.scope_target
		FROM alert_rules r JOIN tenants t ON t.id = r.tenant_id WHERE r.enabled AND t.enabled ORDER BY r.tenant_id, r.id`)
	if err != nil {
		return nil, nil, fmt.Errorf("read the alert rules: %w", err)
	}
	out := map[string][]rule{}
	var (
		r     rule
		owner string
	)
	_, err = pgx.ForEachRow(rows, []any{&owner, &r.ID, &r.Name, &r.Enabled, &r.Metric, &r.Operator, &r.Threshold, &r.Duration, &r.Severity, &r.ScopeType, &r.ScopeTarget}, func() error {
		one := r
		if r.ScopeTarget != nil {
			target := *r.ScopeTarget
			one.ScopeTarget = &target
		}
		out[owner] = append(out[owner], one)
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read the alert rules: %w", err)
	}
	rows, err = w.kit.DB.Query(ctx, `SELECT DISTINCT a.tenant_id FROM frontend_alerts a JOIN tenants t ON t.id = a.tenant_id WHERE t.enabled AND a.source_type = $1 AND a.status IN ('active', 'acknowledged')`, fromRule)
	if err != nil {
		return nil, nil, fmt.Errorf("find the tenants with alerts: %w", err)
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, fmt.Errorf("find the tenants with alerts: %w", err)
	}
	for t := range out {
		if !slices.Contains(tenants, t) {
			tenants = append(tenants, t)
		}
	}
	slices.Sort(tenants)
	return out, tenants, nil
}

// clusters reads every cluster once, unless nothing watches any.
func (w *watch) clusters(ctx context.Context, byTenant map[string][]rule) ([]cluster, error) {
	if len(byTenant) == 0 {
		clear(w.failed)
		return nil, nil
	}
	rows, err := w.kit.DB.Query(ctx, `SELECT id, name FROM "Connection" WHERE type = 'pve' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list the clusters: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c cluster, err error) { return c, row.Scan(&c.id, &c.name) })
	if err != nil {
		return nil, fmt.Errorf("list the clusters: %w", err)
	}
	var work sync.WaitGroup
	for i := range all {
		work.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, readTime)
			defer cancel()
			conn, err := w.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), all[i].id)
			if err == nil {
				all[i].rows, err = proxmox.Get[[]tenant.Row](ctx, w.kit.Proxmox, conn, "/cluster/resources")
			}
			if err == nil && len(all[i].rows) == 0 {
				err = errors.New("the cluster names no nodes") // for a token without rights
			}
			all[i].err = err
		})
	}
	work.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	known := map[string]int{}
	for _, c := range all {
		if c.err != nil {
			known[c.id] = w.failed[c.id] + 1
			w.kit.Log.Warn("a cluster did not answer the check of the alert rules", "connection", c.id, "error", c.err)
		}
	}
	w.failed = known
	return all, nil
}

func printOf(r rule, c cluster, kind, id string) string {
	return "rule:" + r.ID + ":" + c.id + ":" + kind + ":" + id
}

// silent reports whether an alert is about a cluster that did not answer.
func silent(print string, clusters []cluster) bool {
	return slices.ContainsFunc(clusters, func(c cluster) bool {
		return c.err != nil && strings.Contains(print, ":"+c.id+":")
	})
}

// check returns what a rule holds for in a cluster, by fingerprint.
func (w *watch) check(r rule, c cluster, infra tenant.Infra) map[string]input {
	out := map[string]input{}
	target := ""
	if r.ScopeTarget != nil {
		target = *r.ScopeTarget
	}
	if r.ScopeType != "all" {
		connection, _, _ := strings.Cut(target, "/")
		if connection != c.id {
			return out
		}
	}
	scope, masked := infra.Mask()
	add := func(kind, id, name, text string, value float64) {
		if !reaches(value, r.Operator, r.Threshold) {
			return
		}
		out[printOf(r, c, kind, id)] = input{
			severity: map[string]string{"critical": "crit", "warning": "warn"}[r.Severity], message: text + ` (rule "` + r.Name + `")`, source: c.name, sourceType: fromRule,
			entityType: &kind, entityID: &id, entityName: &name, name: &r.Metric, value: &value, threshold: &r.Threshold, hasValue: true,
		}
	}
	if c.err != nil {
		if r.Metric == "node_offline" && r.ScopeType != "node" && r.ScopeType != "vm" && !masked && w.failed[c.id] >= 2 {
			add("cluster", c.id, c.name, "The cluster "+c.name+" does not answer", 1)
		}
		return out
	}
	for _, row := range c.rows {
		kind, node := loose.Text(row["type"]), loose.Text(row["node"])
		switch kind {
		case "node":
			if masked || r.ScopeType == "vm" || r.ScopeType == "node" && target != c.id+"/"+node {
				continue
			}
			if value, text, ok := measure(r.Metric, row, "node", node, row["status"] == "online"); ok {
				add("node", node, node, text, value)
			}
		case "qemu", "lxc":
			vmid := loose.Text(row["vmid"])
			if loose.Truthy(row["template"]) || r.ScopeType == "node" && (r.Metric != "vm_stopped" || target != c.id+"/"+node) || r.ScopeType == "vm" && target != c.id+"/"+vmid {
				continue
			}
			if masked {
				own := scope.On(c.id)
				if own == nil || !own.ShowsGuest(node, loose.Text(row["pool"])) {
					continue
				}
			}
			name := loose.Text(row["name"])
			if row["name"] == nil || name == "" {
				name = kind + "/" + vmid
			}
			if value, text, ok := measure(r.Metric, row, "guest", name, row["status"] == "running"); ok {
				add(kind, vmid, name, text, value)
			}
		}
	}
	return out
}

// measure returns the number that a rule looks at, and says it in words. ok is
// false when there is none.
func measure(metric string, row tenant.Row, what, name string, up bool) (value float64, text string, ok bool) {
	number := func(key string) float64 { n, _ := loose.Numeric(row[key]); return n }
	share := func(label string, used, of float64) (float64, string, bool) {
		v := loose.Round(used/of*100, 1)
		return v, fmt.Sprintf("%s of %s is %s %%", label, name, strconv.FormatFloat(v, 'f', -1, 64)), up && of > 0
	}
	yes := func(is bool, state string) (float64, string, bool) {
		if is {
			return 1, name + " is " + state, true
		}
		return 0, name + " is not " + state, true
	}
	switch metric {
	case "cpu":
		return share("Processor use", number("cpu"), 1)
	case "memory":
		return share("Memory use", number("mem"), number("maxmem"))
	case "disk":
		if what == "guest" && number("disk") == 0 {
			return 0, "", false // Proxmox does not know it for a virtual machine
		}
		return share("Disk use", number("disk"), number("maxdisk"))
	case "uptime":
		v := loose.Round(number("uptime")/86400, 1)
		return v, fmt.Sprintf("%s has been up for %s days", name, strconv.FormatFloat(v, 'f', -1, 64)), up
	case "node_offline":
		if what == "node" {
			return yes(!up, "offline")
		}
	case "vm_stopped":
		if what == "guest" {
			return yes(row["status"] == "stopped", "stopped")
		}
	}
	return 0, "", false
}

func reaches(value float64, operator string, limit float64) bool {
	const close = 1e-9
	switch operator {
	case "gt":
		return value > limit
	case "gte":
		return value >= limit
	case "lt":
		return value < limit
	case "lte":
		return value <= limit
	case "eq":
		return math.Abs(value-limit) < close
	case "neq":
		return math.Abs(value-limit) >= close
	}
	return false
}

// store opens and keeps the alerts of rules that hold, and ends the others, unless
// nobody can tell whether they hold (unsure). Only one that is ripe, which means it held
// long enough, opens. It returns the alerts that opened and ended and that nobody silenced.
func (w *watch) store(ctx context.Context, owner, from string, at time.Time, holds map[string]input, ripe map[string]bool, unsure func(print string) bool) (opened, ended []alert, err error) {
	err = pgx.BeginFunc(ctx, w.kit.DB, func(tx pgx.Tx) error {
		if err := lockAlerts(ctx, tx, owner); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+columns+` FROM frontend_alerts WHERE tenant_id = $1 AND source_type = $2`, owner, from)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, pgx.RowToStructByName[alert])
		if err != nil {
			return err
		}
		there := map[string]alert{}
		for _, a := range all {
			there[a.Fingerprint] = a
		}
		for print, in := range holds {
			old, known := there[print]
			opens := !known || old.Status == "resolved"
			if opens && !ripe[print] || known && opens && old.ResolvedAt != nil && at.Sub(old.ResolvedAt.Time) < calm {
				continue
			}
			rows, err := tx.Query(ctx, `INSERT INTO frontend_alerts AS old (id, tenant_id, fingerprint, severity, message, source, source_type, entity_type, entity_id, entity_name, metric, current_value, threshold,
					status, occurrences, first_seen_at, last_seen_at, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'active', 1, $14, $14, $14, $14)
				ON CONFLICT (tenant_id, fingerprint) DO UPDATE SET severity = excluded.severity, message = excluded.message, source = excluded.source, entity_name = excluded.entity_name,
					current_value = excluded.current_value, threshold = excluded.threshold, last_seen_at = excluded.last_seen_at, updated_at = excluded.updated_at,
					occurrences = old.occurrences + CASE old.status WHEN 'resolved' THEN 1 ELSE 0 END, status = CASE old.status WHEN 'resolved' THEN 'active' ELSE old.status END,
					resolved_at = NULL, acknowledged_at = CASE old.status WHEN 'resolved' THEN NULL ELSE old.acknowledged_at END, acknowledged_by = CASE old.status WHEN 'resolved' THEN NULL ELSE old.acknowledged_by END
				RETURNING `+columns,
				ids.CUID(), owner, print, orInfo(in.severity), in.message, in.source, from, in.entityType, in.entityID, in.entityName, in.name, in.value, in.threshold, at)
			if err != nil {
				return err
			}
			a, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[alert])
			if err != nil {
				return err
			}
			if opens {
				opened = append(opened, a)
			}
		}
		for print, a := range there {
			_, on := holds[print]
			if on || a.Status != "active" && a.Status != "acknowledged" || unsure(print) {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE frontend_alerts SET status = 'resolved', resolved_at = $2, updated_at = $2 WHERE id = $1`, a.ID, at); err != nil {
				return err
			}
			ended = append(ended, a)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	muted, err := w.muted(ctx, owner, at)
	if err != nil {
		return nil, nil, err
	}
	quiet := func(a alert) bool { return muted[a.Fingerprint] }
	order := func(a, b alert) int { return strings.Compare(a.Fingerprint, b.Fingerprint) }
	opened, ended = slices.DeleteFunc(opened, quiet), slices.DeleteFunc(ended, quiet)
	slices.SortFunc(opened, order)
	slices.SortFunc(ended, order)
	return opened, ended, nil
}

func orInfo(severity string) string {
	if severity == "" {
		return "info"
	}
	return severity
}

// ruleOf returns the rule in a fingerprint.
func ruleOf(print string) string {
	id, _, _ := strings.Cut(strings.TrimPrefix(print, "rule:"), ":")
	return id
}

func (w *watch) muted(ctx context.Context, owner string, at time.Time) (map[string]bool, error) {
	rows, err := w.kit.DB.Query(ctx, `SELECT fingerprint FROM alert_silences WHERE tenant_id = $1 AND (silenced_until IS NULL OR silenced_until > $2)`, owner, at)
	if err != nil {
		return nil, fmt.Errorf("read the silences: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read the silences: %w", err)
	}
	out := map[string]bool{}
	for _, print := range all {
		out[print] = true
	}
	return out, nil
}
