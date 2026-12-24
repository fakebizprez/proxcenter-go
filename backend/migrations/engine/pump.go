package engine

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

// The batch pump starts the jobs that wait in a batch, as far as the limits of
// the batch, the target and the source allow. It runs after a change of the
// batch, after each of its jobs, and every half minute.

const (
	jobRevoked   = "Not started: the user who created this bulk migration no longer holds the rights this VM's migration needs (pinned copy adapter or network settings). Start it again."
	batchRevoked = "Not started: the user who created this bulk migration may no longer migrate between these clusters. Start the remaining VMs again."
)

func (e *Engine) pumpAll(ctx context.Context) {
	rows, err := e.DB.Query(ctx, `SELECT id FROM migration_batches WHERE status = 'running'`)
	var ids []string
	if err == nil {
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err != nil {
		e.Log.Error("cannot list the migration batches", "error", err)
	}
	for _, id := range ids {
		e.Pump(id)
	}
}

// Pump starts the next jobs of a batch.
func (e *Engine) Pump(batch string) {
	if err := e.pump(e.ctx, batch); err != nil && e.ctx.Err() == nil {
		e.Log.Error("cannot start the next migrations of a batch", "batch", batch, "error", err)
	}
}

const lockBatch = `UPDATE migration_batches SET updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`

func (e *Engine) pump(ctx context.Context, id string) error {
	rows, err := e.DB.Query(ctx, `SELECT `+migrations.BatchColumns+` FROM migration_batches WHERE id = $1`, id)
	if err != nil {
		return err
	}
	b, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[migrations.Batch])
	if err != nil {
		return err
	}
	var waits bool
	if err := e.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM migration_jobs WHERE batch_id = $1 AND status = 'queued')`, id).Scan(&waits); err != nil {
		return err
	}
	var rights authz.Grants
	if waits {
		allowed := false
		if rights, allowed, err = e.rightsOf(ctx, b); err != nil {
			return err
		}
		if !allowed {
			e.Log.Warn("cancelled the rest of a migration batch: its user lost the right to migrate", "batch", id)
			return e.endBatch(ctx, id)
		}
	}
	var claimed []claim
	err = pgx.BeginFunc(ctx, e.DB, func(tx pgx.Tx) (err error) {
		claimed, err = e.claim(ctx, tx, b)
		return err
	})
	if err != nil {
		return err
	}
	for _, c := range claimed {
		if !migrations.JobRights(rights, b.Tenant, migrations.Job{Source: b.Source, Target: c.Target, Node: c.Node}, c.Config) {
			e.Log.Warn("a migration of a batch was not started: its user lost a right", "batch", id, "job", c.ID)
			if _, err := e.DB.Exec(ctx, `UPDATE migration_jobs SET status = 'failed', error = $2, completed_at = now() AT TIME ZONE 'UTC', updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND status = 'pending'`, c.ID, jobRevoked); err != nil {
				return err
			}
			continue
		}
		e.launch(c.ID, nil, id)
	}
	return nil
}

// rightsOf reads what the user who made a batch may do now, and whether they
// may still migrate between its clusters.
func (e *Engine) rightsOf(ctx context.Context, b migrations.Batch) (g authz.Grants, allowed bool, err error) {
	if b.CreatedBy == nil {
		return g, false, nil
	}
	var enabled bool
	if err := e.DB.QueryRow(ctx, `SELECT coalesce((SELECT enabled FROM users WHERE id = $1), false)`, *b.CreatedBy).Scan(&enabled); err != nil || !enabled {
		return g, false, err
	}
	infra, err := e.Tenants.Infra(ctx, b.Tenant, "")
	if err != nil {
		return g, false, err
	}
	if g, err = authz.Load(ctx, e.DB, *b.CreatedBy, b.Tenant, time.Now()); err != nil {
		return g, false, err
	}
	allowed = b.SeenBy(g, infra) && g.Can("connection.view", authz.Connection(b.Source)) && g.Can("connection.view", authz.Connection(b.Target))
	return g, allowed, nil
}

// endBatch cancels the jobs that wait, and the batch.
func (e *Engine) endBatch(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, e.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, lockBatch, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE migration_jobs SET status = 'cancelled', current_step = 'cancelled', error = $2, completed_at = now() AT TIME ZONE 'UTC', updated_at = now() AT TIME ZONE 'UTC' WHERE batch_id = $1 AND status = 'queued'`, id, batchRevoked); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE migration_batches SET status = 'cancelled' WHERE id = $1 AND status IN ('running', 'paused')`, id)
		return err
	})
}

// slot is a job that runs or waits, as the limits count it.
type slot struct {
	ID     string         `db:"id"`
	Status string         `db:"status"`
	Idle   bool           `db:"idle"` // it waits for the operator, and needs no slot
	Source string         `db:"source"`
	Target string         `db:"target"`
	Node   string         `db:"node"`
	Batch  *string        `db:"batch"`
	Config map[string]any `db:"config"`
}

type claim = slot

// host is the host of a vCenter that a machine is read from.
func (s slot) host() string { h, _ := s.Config["vcenterHost"].(string); return h }

// limits of what may run at once.
type limits struct{ batch, cluster, node, host int }

const mostAtOnce = 20

func limit(n *int, usual int) int {
	if n == nil || *n < 1 {
		return usual
	}
	return min(*n, mostAtOnce)
}

// pick chooses the waiting jobs that may start. active are all jobs that run
// now, of the same target or source.
func pick(waiting, active []slot, inBatch int, b migrations.Batch, most limits) []slot {
	onTarget, nodes, hosts := 0, map[string]int{}, map[string]int{}
	for _, s := range active {
		if s.Target == b.Target {
			onTarget++
			nodes[s.Node]++
		}
		if s.Source == b.Source {
			hosts[s.host()]++
		}
	}
	free := min(min(most.batch, most.cluster)-inBatch, most.cluster-onTarget)
	var out []slot
	for _, s := range waiting {
		if len(out) >= free {
			break
		}
		if nodes[s.Node] >= most.node || hosts[s.host()] >= most.host {
			continue
		}
		nodes[s.Node]++
		hosts[s.host()]++
		out = append(out, s)
	}
	return out
}

const slotColumns = `SELECT id, status, hold_idle_at IS NOT NULL AS idle, source_connection_id AS source, target_connection_id AS target, target_node AS node, batch_id AS batch, coalesce(config, '{}') AS config FROM migration_jobs `

// busySlots are the jobs that take a slot at a target or a source.
const busySlots = `WHERE status NOT IN ('queued', 'completed', 'failed', 'cancelled') AND hold_idle_at IS NULL AND (target_connection_id = $1 OR source_connection_id = $2)`

func slotsOf(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]slot, error) {
	rows, err := tx.Query(ctx, slotColumns+where, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[slot])
}

// lockLimits reads how many jobs a target and a source may have at once. Until
// the transaction ends, nobody else takes a slot there.
func lockLimits(ctx context.Context, tx pgx.Tx, target, source string) (most limits, err error) {
	for _, lock := range []string{"migration-target:" + target, "migration-source:" + source} {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lock); err != nil {
			return most, err
		}
	}
	var cluster, node, host *int
	var kind *string
	if err := tx.QueryRow(ctx, `SELECT (SELECT "migrationMaxParallel" FROM "Connection" WHERE id = $1), (SELECT "migrationMaxPerNode" FROM "Connection" WHERE id = $1),
		(SELECT type FROM "Connection" WHERE id = $2), (SELECT "migrationMaxPerSourceHost" FROM "Connection" WHERE id = $2)`, target, source).Scan(&cluster, &node, &kind, &host); err != nil {
		return most, err
	}
	most.host = math.MaxInt
	most.cluster = limit(cluster, 5)
	most.node = min(most.cluster, limit(node, 2))
	if kind != nil && *kind == "vmware" {
		most.host = limit(host, 4)
	}
	return most, nil
}

// claim makes the next jobs of a batch those of this server. The locks keep two
// servers from filling the same place.
func (e *Engine) claim(ctx context.Context, tx pgx.Tx, b migrations.Batch) ([]claim, error) {
	var status string
	if err := tx.QueryRow(ctx, lockBatch+` RETURNING status, concurrency`, b.ID).Scan(&status, &b.AtOnce); err != nil || status != "running" {
		return nil, err
	}
	own, err := slotsOf(ctx, tx, `WHERE batch_id = $1 AND status NOT IN ('completed', 'failed', 'cancelled') ORDER BY batch_order, created_at`, b.ID)
	if err != nil {
		return nil, err
	}
	if len(own) == 0 {
		_, err := tx.Exec(ctx, `UPDATE migration_batches SET status = 'completed' WHERE id = $1`, b.ID)
		return nil, err
	}
	most, err := lockLimits(ctx, tx, b.Target, b.Source)
	if err != nil {
		return nil, err
	}
	most.batch = min(max(b.AtOnce, 1), mostAtOnce)
	active, err := slotsOf(ctx, tx, busySlots, b.Target, b.Source)
	if err != nil {
		return nil, err
	}
	var waiting []slot
	inBatch := 0
	for _, s := range own {
		if s.Status == "queued" {
			waiting = append(waiting, s)
		} else if !s.Idle {
			inBatch++
		}
	}
	var out []claim
	for _, s := range pick(waiting, active, inBatch, b, most) {
		tag, err := tx.Exec(ctx, `UPDATE migration_jobs SET status = 'pending', current_step = 'pending', started_at = now() AT TIME ZONE 'UTC', owner_instance_id = $2, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND status = 'queued'`, s.ID, e.instance)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 1 {
			out = append(out, s)
		}
	}
	return out, nil
}
