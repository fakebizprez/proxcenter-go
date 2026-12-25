// Package uptime measures how long clusters, nodes and guests were up.
// docs/availability.md has the design.
package uptime

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	tick      = time.Minute
	leaseTime = 3 * time.Minute
	readTime  = 20 * time.Second
	hole      = 3 * time.Minute // between two readings, before the time between them is not measured
)

// The kinds of objects.
const (
	Cluster = "cluster"
	Node    = "node"
	Guest   = "guest"
)

// The states that are stored.
const (
	up          = "up"
	down        = "down"
	maintenance = "maintenance"
	gone        = "gone" // the object is not there any more
)

// Watch adds the job that reads the clusters.
func Watch(k *api.Kit) {
	w := &watch{kit: k}
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "uptime", leaseTime)
		defer l.Release()
		lease.Every(ctx, 20*time.Second, tick, func(ctx context.Context) {
			mine, err := l.Take(ctx)
			if err == nil && mine {
				err = w.pass(ctx, time.Now().UTC())
			}
			if err != nil && ctx.Err() == nil {
				k.Log.Error("cannot measure the availability of the clusters", "error", err)
			}
		})
	})
}

type watch struct {
	kit     *api.Kit
	cleaned time.Time
}

// object is a cluster, a node or a guest as it is now.
type object struct {
	Kind, ID, State, Name, Type, Node, Pool string
	Tags                                    []string
}

func (w *watch) pass(ctx context.Context, at time.Time) error {
	rows, err := w.kit.DB.Query(ctx, `SELECT id FROM "Connection" WHERE type = 'pve' ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	failed := make([]error, len(ids))
	var work sync.WaitGroup
	for i, id := range ids {
		work.Go(func() {
			found, err := w.read(ctx, id)
			if err != nil {
				w.kit.Log.Warn("the availability of a cluster is not measured now", "connection", id, "error", err)
				return
			}
			if err := w.store(ctx, id, at, found); err != nil {
				failed[i] = fmt.Errorf("store the availability of %s: %w", id, err)
			}
		})
	}
	work.Wait()
	if err := errors.Join(failed...); err != nil {
		return err
	}
	if at.Sub(w.cleaned) > 24*time.Hour {
		if err := w.clean(ctx, at); err != nil {
			return fmt.Errorf("delete old availability: %w", err)
		}
		w.cleaned = at
	}
	return nil
}

func (w *watch) read(ctx context.Context, id string) ([]object, error) {
	ctx, cancel := context.WithTimeout(ctx, readTime)
	defer cancel()
	conn, err := w.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
	if err != nil {
		return nil, err
	}
	resources, err := proxmox.Get[[]tenant.Row](ctx, w.kit.Proxmox, conn, "/cluster/resources")
	if err != nil {
		return nil, err
	}
	status, err := proxmox.Get[[]tenant.Row](ctx, w.kit.Proxmox, conn, "/cluster/status")
	if err != nil {
		return nil, err
	}
	return objects(resources, status), nil
}

// objects reads the states. An empty one is not known.
func objects(resources, status []tenant.Row) []object {
	yes := func(v any) bool { n, _ := loose.Numeric(v); return v == true || n == 1 }
	whole := object{Kind: Cluster, State: up} // a node without a cluster has no majority to lose
	online := map[string]bool{}
	for _, row := range status {
		switch row["type"] {
		case "cluster":
			whole.Name = loose.Text(row["name"])
			if !yes(row["quorate"]) {
				whole.State = down
			}
		case "node":
			online[loose.Text(row["name"])] = yes(row["online"])
		}
	}
	out := []object{whole}
	for _, row := range resources {
		if row["type"] != "node" {
			continue
		}
		o := object{Kind: Node, ID: loose.Text(row["node"])}
		o.Name = o.ID
		on, known := online[o.ID]
		if !known {
			on = row["status"] == "online"
			known = on || row["status"] == "offline"
			online[o.ID] = on
		}
		switch {
		case !known:
			delete(online, o.ID)
		case !on:
			o.State = down
		case row["hastate"] == "maintenance":
			o.State = maintenance
		default:
			o.State = up
		}
		out = append(out, o)
	}
	for _, row := range resources {
		if row["type"] != "qemu" && row["type"] != "lxc" || yes(row["template"]) {
			continue
		}
		text := func(key string) string {
			if row[key] == nil {
				return ""
			}
			return loose.Text(row[key])
		}
		o := object{Kind: Guest, ID: text("vmid"), Name: text("name"), Type: text("type"), Node: text("node"), Pool: text("pool"), Tags: tags(text("tags"))}
		on, known := online[o.Node]
		switch {
		case known && !on, row["status"] == "stopped":
			o.State = down
		case row["status"] == "running", row["status"] == "paused", row["status"] == "suspended":
			o.State = up
		}
		out = append(out, o)
	}
	return out
}

func tags(text string) []string {
	out := []string{}
	for _, t := range strings.FieldsFunc(text, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// store writes what changed since the last reading of a cluster.
func (w *watch) store(ctx context.Context, connection string, at time.Time, found []object) error {
	return pgx.BeginFunc(ctx, w.kit.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, object, state, name, type, node, pool, tags FROM uptime_objects WHERE connection_id = $1 FOR UPDATE`, connection)
		if err != nil {
			return err
		}
		before, err := pgx.CollectRows(rows, pgx.RowToStructByPos[object])
		if err != nil {
			return err
		}
		known := make(map[[2]string]object, len(before))
		for _, o := range before {
			known[[2]string{o.Kind, o.ID}] = o
		}
		var batch pgx.Batch
		put := func(o object, changed bool) {
			batch.Queue(`INSERT INTO uptime_objects (connection_id, kind, object, state, name, type, node, pool, tags) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
				ON CONFLICT (connection_id, kind, object) DO UPDATE SET state = $4, name = $5, type = $6, node = $7, pool = $8, tags = $9`, connection, o.Kind, o.ID, o.State, o.Name, o.Type, o.Node, o.Pool, o.Tags)
			if changed {
				batch.Queue(`INSERT INTO uptime_states (connection_id, kind, object, since, state, node) VALUES ($1, $2, $3, $4, $5, $6)
					ON CONFLICT (connection_id, kind, object, since) DO UPDATE SET state = $5, node = $6`, connection, o.Kind, o.ID, at, o.State, o.Node)
			}
		}
		for _, o := range found {
			if o.Tags == nil {
				o.Tags = []string{}
			}
			key := [2]string{o.Kind, o.ID}
			old, there := known[key]
			delete(known, key)
			if o.State == "" {
				if !there || old.State == gone {
					continue // nothing is known about it yet
				}
				o.State = old.State
			}
			if changed := !there || old.State != o.State || old.Node != o.Node; changed || old.Name != o.Name || old.Type != o.Type || old.Pool != o.Pool || !slices.Equal(old.Tags, o.Tags) {
				put(o, changed)
			}
		}
		for _, o := range known {
			if o.State != gone {
				o.State = gone
				put(o, true)
			}
		}
		if batch.Len() > 0 {
			if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE uptime_seen SET to_at = $2 WHERE connection_id = $1 AND to_at >= $3 AND to_at <= $2
			AND from_at = (SELECT max(from_at) FROM uptime_seen WHERE connection_id = $1)`, connection, at, at.Add(-hole))
		if err != nil || tag.RowsAffected() > 0 {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO uptime_seen (connection_id, from_at, to_at) VALUES ($1, $2, $2) ON CONFLICT DO NOTHING`, connection, at)
		return err
	})
}

// The setting with the number of days, and its limits.
const (
	KeepKey    = "sla.retention_days"
	KeepUsual  = 400
	KeepLeast  = 30
	KeepLonger = 1825
)

// Keep returns for how many days figures are kept.
func Keep(ctx context.Context, k *api.Kit) (int, error) {
	var days int
	err := k.DB.QueryRow(ctx, `SELECT CASE WHEN value::text ~ '^[0-9]{1,5}$' THEN value::text::int ELSE 0 END FROM settings WHERE key = $1 AND tenant_id = 'default'`, KeepKey).Scan(&days)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (days < KeepLeast || days > KeepLonger) {
		return KeepUsual, nil
	}
	return days, err
}

// clean deletes what is older than the settings say. The last state before that
// time stays, because it still held then.
func (w *watch) clean(ctx context.Context, at time.Time) error {
	days, err := Keep(ctx, w.kit)
	if err != nil {
		return err
	}
	old := at.AddDate(0, 0, -days)
	for _, q := range []string{
		`DELETE FROM uptime_seen WHERE to_at < $1`,
		`DELETE FROM uptime_states s WHERE since < $1 AND EXISTS (SELECT 1 FROM uptime_states n WHERE n.connection_id = s.connection_id AND n.kind = s.kind AND n.object = s.object AND n.since > s.since AND n.since <= $1)`,
		`DELETE FROM uptime_states s WHERE since < $1 AND state = 'gone' AND NOT EXISTS (SELECT 1 FROM uptime_states n WHERE n.connection_id = s.connection_id AND n.kind = s.kind AND n.object = s.object AND n.since > s.since)`,
		`DELETE FROM uptime_objects o WHERE state = 'gone' AND $1::timestamp IS NOT NULL AND NOT EXISTS (SELECT 1 FROM uptime_states n WHERE n.connection_id = o.connection_id AND n.kind = o.kind AND n.object = o.object)`,
	} {
		if _, err := w.kit.DB.Exec(ctx, q, old); err != nil {
			return err
		}
	}
	return nil
}
