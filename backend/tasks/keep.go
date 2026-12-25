package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	keepEvery  = 15 * time.Minute
	keepLease  = 40 * time.Minute
	usualDays  = 90
	fewestDays = 7
	mostDays   = longestWindow / day
	mostStored = 20000 // tasks of one cluster in one answer

	// A task is listed by its start and copied after its end. One that ran
	// longer than this between two readings is missed.
	overlap = 3 * day

	daysKey = "task_history_days"
)

// keeper copies finished tasks of all clusters, because a node only remembers
// some and takes them along when it goes.
type keeper struct {
	kit     *api.Kit
	cleaned time.Time
}

func (r *keeper) run(ctx context.Context) {
	l := lease.New(r.kit.DB, r.kit.Getenv, "task-log", keepLease)
	defer l.Release()
	lease.Every(ctx, 2*time.Minute, keepEvery, func(ctx context.Context) {
		mine, err := l.Take(ctx)
		if err == nil && mine {
			err = r.pass(ctx, time.Now())
		}
		if err != nil && ctx.Err() == nil {
			r.kit.Log.Error("cannot copy the tasks of the clusters", "error", err)
		}
	})
}

func (r *keeper) pass(ctx context.Context, now time.Time) error {
	days, err := keptDays(ctx, r.kit.DB)
	if err != nil {
		return err
	}
	rows, err := r.kit.DB.Query(ctx, `SELECT id FROM "Connection" WHERE type = 'pve' ORDER BY id`)
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	oldest := now.Unix() - int64(days)*day
	failed := make([]error, len(ids))
	fleet.Each(ids, func(i int, id string) { failed[i] = r.copy(ctx, id, oldest) })
	if now.Sub(r.cleaned) > 12*time.Hour {
		if _, err := r.kit.DB.Exec(ctx, `DELETE FROM task_log WHERE started < $1`, oldest); err != nil {
			return fmt.Errorf("delete old tasks: %w", err)
		}
		r.cleaned = now
	}
	return errors.Join(failed...)
}

// copy copies the tasks of one cluster. A node that does not answer is tried
// again the next time, from where its copy ends.
func (r *keeper) copy(ctx context.Context, id string, oldest int64) error {
	open, err := r.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
	if err != nil {
		return fmt.Errorf("open %s: %w", id, err)
	}
	nodes, err := fleet.Rows(ctx, r.kit, open, "/nodes")
	if err != nil {
		r.kit.Log.Warn("the tasks of a cluster are not copied", "connection", id, "error", err)
		return nil
	}
	rows, err := r.kit.DB.Query(ctx, `SELECT node, max(started) FROM task_log WHERE connection_id = $1 GROUP BY node`, id)
	if err != nil {
		return fmt.Errorf("read how far the copy of %s goes: %w", id, err)
	}
	last := map[string]int64{}
	var node string
	var at int64
	if _, err := pgx.ForEachRow(rows, []any{&node, &at}, func() error { last[node] = at; return nil }); err != nil {
		return fmt.Errorf("read how far the copy of %s goes: %w", id, err)
	}
	var mu sync.Mutex
	var failed error
	fleet.Each(nodes, func(_ int, n fleet.Row) {
		name := fleet.Text(n["node"])
		if name == "" || fleet.Text(n["status"]) == "offline" {
			return
		}
		data, err := r.kit.Proxmox.PVE(ctx, open, proxmox.Request{Timeout: time.Minute,
			Path: fmt.Sprintf("/nodes/%s/tasks?source=archive&since=%d&limit=%d", proxmox.Escape(name), max(oldest, last[name]-overlap), mostPerNode)})
		if err != nil {
			r.kit.Log.Warn("the tasks of a node are not copied", "connection", id, "node", name, "error", err)
			return
		}
		if err := r.store(ctx, id, name, readTasks(fleet.Objects(data))); err != nil {
			mu.Lock()
			failed = errors.Join(failed, err)
			mu.Unlock()
		}
	})
	return failed
}

func (r *keeper) store(ctx context.Context, id, node string, all []task) error {
	var upids, kinds, objects, who, statuses []string
	var started, ended []int64
	for _, t := range all {
		if t.upid == "" || t.status == "" || t.end == 0 {
			continue // it still runs
		}
		upids, kinds, objects, who, statuses = append(upids, t.upid), append(kinds, t.kind), append(objects, t.id), append(who, t.user), append(statuses, t.status)
		started, ended = append(started, t.start), append(ended, t.end)
	}
	if _, err := r.kit.DB.Exec(ctx, `INSERT INTO task_log (connection_id, node, upid, kind, object, who, status, started, ended)
		SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::bigint[], $9::bigint[]) ON CONFLICT DO NOTHING`,
		id, node, upids, kinds, objects, who, statuses, started, ended); err != nil {
		return fmt.Errorf("store the tasks of %s: %w", node, err)
	}
	return nil
}

// readLog reads the copy, the newest first.
func readLog(ctx context.Context, db authz.Querier, connection string, q archiveQuery) ([]task, error) {
	rows, err := db.Query(ctx, `SELECT upid, node, kind, object, who, status, started, ended FROM task_log
		WHERE connection_id = $1 AND started >= $2 AND started <= $3 AND ($4 = '' OR node = $4) ORDER BY started DESC LIMIT $5`, connection, q.since, q.until, q.node, mostStored)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (t task, err error) {
		err = row.Scan(&t.upid, &t.node, &t.kind, &t.id, &t.user, &t.status, &t.start, &t.end)
		return t, err
	})
}

func keptDays(ctx context.Context, db authz.Querier) (int, error) {
	days := usualDays
	err := db.QueryRow(ctx, `SELECT value::text::int FROM settings WHERE key = $1 AND tenant_id = 'default'`, daysKey).Scan(&days)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("read how long tasks are kept: %w", err)
	}
	return days, nil
}

func showKeeping(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	days, err := keptDays(c.Context(), c.DB)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]int{"days": days}})
}

func setKeeping(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	var in struct{ Days int }
	if err := json.NewDecoder(c.R.Body).Decode(&in); err != nil || in.Days < fewestDays || in.Days > mostDays {
		return api.Refuse(http.StatusBadRequest, fmt.Sprintf("Give a number of days from %d to %d", fewestDays, mostDays))
	}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ($1, 'default', $2, now() AT TIME ZONE 'UTC')
		ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, daysKey, in.Days); err != nil {
		return fmt.Errorf("store how long tasks are kept: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
