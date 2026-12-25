package replication

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
)

// Copy is the last good copy of a guest, as package recovery needs it. Run is ""
// when there is none yet.
type Copy struct {
	Plan, PlanName string
	Run            string
	VMID           int // of the guest it was made of
	Kind, Name     string
	Moved          bool // a copy took over
	Number         int
	Node           string
	Taken          time.Time
	Limit          time.Duration // how old it may be
	First          int           // where the numbers of its plan start
	Origin         marked.Origin
	Board          string // tells a machine from a new one with its number
	Missing        []string
}

// Mark is what the machine carries in its notes until it takes over.
func (c Copy) Mark() marked.Mark { return markOf(c.Plan, c.Run) }

// Copies returns the guests that a tenant copies from one cluster to another, by
// their number.
func Copies(ctx context.Context, db authz.Querier, tenant, source, target string) (map[int]Copy, error) {
	rows, err := db.Query(ctx, `SELECT p.id, p.name, coalesce(r.id, ''), g.vmid, g.kind, g.name, g.state = 'moved', coalesce(r.machine, 0), coalesce(r.machine_node, ''), coalesce(r.taken_at, 'epoch'), p.limit_minutes, p.first_number,
			coalesce(r.origin, '{}'), coalesce(r.origin->>'board', ''), coalesce(r.missing, '[]')
		FROM replication_guests g JOIN replication_plans p ON p.id = g.plan_id LEFT JOIN replication_runs r ON r.id = g.copy_id
		WHERE p.tenant_id = $1 AND p.source_id = $2 AND p.target_id = $3 AND g.state <> 'leaving'`, tenant, source, target)
	if err != nil {
		return nil, fmt.Errorf("read the copies: %w", err)
	}
	out := map[int]Copy{}
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Copy, err error) {
		var minutes int
		err = row.Scan(&c.Plan, &c.PlanName, &c.Run, &c.VMID, &c.Kind, &c.Name, &c.Moved, &c.Number, &c.Node, &c.Taken, &minutes, &c.First, &c.Origin, &c.Board, &c.Missing)
		c.Limit = time.Duration(minutes) * time.Minute
		out[c.VMID] = c
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the copies: %w", err)
	}
	return out, nil
}

var errReplaced = errors.New("This copy was replaced by a newer one just now. Try again")

// Hold keeps the machine of a copy from being deleted while a recovery is open.
func Hold(ctx context.Context, db *pgxpool.Pool, c Copy, recovery string) error {
	return lock(ctx, db, c, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE replication_runs SET held_by = $2 WHERE id = $1`, c.Run, recovery)
		return err
	})
}

// Give marks a guest as moved, because the machine of its copy takes over. From
// then on replication never touches that machine again.
func Give(ctx context.Context, db *pgxpool.Pool, c Copy, recovery string) error {
	return lock(ctx, db, c, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE replication_runs SET held_by = $2, machine_state = 'given' WHERE id = $1`, c.Run, recovery); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM replication_runs WHERE plan_id = $1 AND vmid = $2 AND status = 'queued'`, c.Plan, c.VMID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE replication_guests SET state = 'moved' WHERE plan_id = $1 AND vmid = $2`, c.Plan, c.VMID)
		return err
	})
}

// lock runs f while nobody can replace or delete the copy.
func lock(ctx context.Context, db *pgxpool.Pool, c Copy, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var current, there bool
		err := tx.QueryRow(ctx, `SELECT g.copy_id = $3 AND g.state = 'copying' FROM replication_guests g WHERE g.plan_id = $1 AND g.vmid = $2 FOR UPDATE`, c.Plan, c.VMID, c.Run).Scan(&current)
		if err == nil {
			err = tx.QueryRow(ctx, `SELECT machine_state = 'there' FROM replication_runs WHERE id = $1`, c.Run).Scan(&there)
		}
		switch {
		case errors.Is(err, pgx.ErrNoRows) || err == nil && (!current || !there):
			return errReplaced
		case err != nil:
			return fmt.Errorf("lock a copy: %w", err)
		}
		return f(tx)
	})
}

// State is how a copy goes that was asked for with Ask.
type State struct {
	Status string
	Taken  time.Time
	Error  string
}

// Ask has a guest copied now. It returns the run. When a copy is being made
// already, busy is true and nothing is asked for.
func Ask(ctx context.Context, k *api.Kit, plan string, vmid int, by string) (run string, busy bool, err error) {
	n, err := queue(ctx, k.DB, plan, vmid, &by)
	if err != nil {
		return "", false, err
	}
	err = k.DB.QueryRow(ctx, `SELECT id FROM replication_runs WHERE plan_id = $1 AND vmid = $2 AND status IN ('queued', 'backup', 'restore') ORDER BY created_at DESC, id DESC LIMIT 1`, plan, vmid).Scan(&run)
	if errors.Is(err, pgx.ErrNoRows) {
		if n == 0 {
			return "", false, api.Refuse(http.StatusConflict, "The guest is not copied by its plan any more")
		}
		return "", true, nil // it has ended in between
	}
	if err != nil {
		return "", false, fmt.Errorf("find the copy: %w", err)
	}
	engineOf(k).wake()
	return run, n == 0, nil
}

// StateOf returns how a run goes.
func StateOf(ctx context.Context, db authz.Querier, run string) (s State, err error) {
	err = db.QueryRow(ctx, `SELECT status, coalesce(taken_at, 'epoch'), coalesce(error, '') FROM replication_runs WHERE id = $1`, run).Scan(&s.Status, &s.Taken, &s.Error)
	return s, err
}

// Board returns the identity of a machine, which its copies keep and a new
// machine does not have. A container has none.
func Board(config map[string]any) string { return board(config) }

// Work makes the copies that are due or asked for, until ctx ends. Tests of
// other packages need it. The server starts it by itself.
func Work(ctx context.Context, k *api.Kit) { engineOf(k).loop(ctx) }

// Wake looks for something to do now.
func Wake(k *api.Kit) { engineOf(k).wake() }
