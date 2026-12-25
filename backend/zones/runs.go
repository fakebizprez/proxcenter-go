package zones

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// The kinds of a run.
const (
	applying = "apply"
	clearing = "clear" // take everything away
)

type run struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Status   string    `json:"status"` // running, waiting, interrupted, done or ended
	Stopping bool      `json:"stopping"`
	By       *string   `json:"by"`
	Created  web.Time  `json:"createdAt"`
	Finished *web.Time `json:"finishedAt"`
	Error    *string   `json:"error"`
	Steps    []step    `json:"steps,omitempty"`

	connection string
	after      map[string]result
}

// step is one thing that a run does. Each looks first at how things are, so
// doing it again is safe.
type step struct {
	Position int       `json:"position"`
	Kind     string    `json:"kind"`
	Title    string    `json:"title"`
	Changes  []string  `json:"changes"`
	Status   string    `json:"status"` // open, running, done, failed or interrupted
	Note     string    `json:"note,omitempty"`
	Error    *string   `json:"error"`
	Started  *web.Time `json:"startedAt"`
	Finished *web.Time `json:"finishedAt"`

	target target
}

const (
	isOpen     = `status IN ('running', 'waiting', 'interrupted')`
	runColumns = `id, kind, status, stopping, started_by, created_at, finished_at, error, connection_id, after FROM zone_runs `
)

var stillOpen = conflict("A run of this cluster is still open. Continue it or close it first")

func scan(row pgx.CollectableRow) (r run, err error) {
	return r, row.Scan(&r.ID, &r.Kind, &r.Status, &r.Stopping, &r.By, &r.Created, &r.Finished, &r.Error, &r.connection, &r.after)
}

func runsOf(ctx context.Context, db authz.Querier, connection string, most int) ([]run, error) {
	rows, err := db.Query(ctx, `SELECT `+runColumns+`WHERE connection_id = $1 ORDER BY created_at DESC, id LIMIT $2`, connection, most)
	if err != nil {
		return nil, fmt.Errorf("read the runs of zones: %w", err)
	}
	all, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, fmt.Errorf("read the runs of zones: %w", err)
	}
	return append([]run{}, all...), nil
}

func load(ctx context.Context, db authz.Querier, connection, id string) (run, error) {
	rows, err := db.Query(ctx, `SELECT `+runColumns+`WHERE id = $1 AND connection_id = $2`, id, connection)
	if err != nil {
		return run{}, fmt.Errorf("read a run: %w", err)
	}
	r, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, api.Refuse(http.StatusNotFound, "There is no such run")
	}
	if err != nil {
		return r, fmt.Errorf("read a run: %w", err)
	}
	rows, err = db.Query(ctx, `SELECT position, kind, title, changes, status, note, error, started_at, finished_at, target FROM zone_steps WHERE run_id = $1 ORDER BY position`, id)
	if err != nil {
		return r, fmt.Errorf("read the steps of a run: %w", err)
	}
	if r.Steps, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (s step, err error) {
		return s, row.Scan(&s.Position, &s.Kind, &s.Title, &s.Changes, &s.Status, &s.Note, &s.Error, &s.Started, &s.Finished, &s.target)
	}); err != nil {
		return r, fmt.Errorf("read the steps of a run: %w", err)
	}
	return r, nil
}

func history(r request) error {
	all, err := runsOf(r.Context(), r.DB, r.id, 100)
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, object{"data": all})
}

func showRun(r request) error {
	v, err := load(r.Context(), r.DB, r.id, r.Param("run"))
	if err != nil {
		return err
	}
	return r.JSON(http.StatusOK, object{"data": v})
}

// engine does the steps of runs, and keeps the sets up to date.
type engine struct {
	kit    *api.Kit
	holder string

	mu      sync.Mutex
	base    context.Context        // ends with the server
	locks   map[string]*sync.Mutex // one change at a time in a cluster
	workers sync.WaitGroup
}

func engineOf(k *api.Kit) *engine {
	return api.Shared(k, func() *engine {
		return &engine{kit: k, holder: lease.Name(k.Getenv), base: context.Background(), locks: map[string]*sync.Mutex{}}
	})
}

// hold waits until nobody else here changes a cluster.
func (e *engine) hold(connection string) (release func()) {
	e.mu.Lock()
	l := e.locks[connection]
	if l == nil {
		l = &sync.Mutex{}
		e.locks[connection] = l
	}
	e.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// busy reports whether a run goes on in a cluster.
func (e *engine) busy(ctx context.Context, connection string) (is bool, err error) {
	err = e.kit.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM zone_runs WHERE connection_id = $1 AND status = 'running')`, connection).Scan(&is)
	return is, err
}

const stopped = "The server stopped in the middle of it"

// watch marks the runs that nobody follows. It never goes on with one.
func (e *engine) watch(ctx context.Context) {
	e.mu.Lock()
	e.base = ctx
	e.mu.Unlock()
	lease.Every(ctx, time.Second, 30*time.Second, func(ctx context.Context) {
		if err := e.interrupted(ctx, now()); err != nil && ctx.Err() == nil {
			e.kit.Log.Error("cannot look for interrupted runs of zones", "error", err)
		}
	})
	e.workers.Wait()
}

func (e *engine) interrupted(ctx context.Context, at time.Time) error {
	return pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE zone_steps s SET status = 'interrupted', error = $1 FROM zone_runs r WHERE r.id = s.run_id AND r.status = 'running' AND r.beat < $2 AND s.status = 'running'`, stopped, at.Add(-lease.Stale)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE zone_runs SET status = 'interrupted', error = $1, holder = NULL WHERE status = 'running' AND beat < $2`, stopped, at.Add(-lease.Stale))
		return err
	})
}

const outdated = "Something has changed since you looked. Look at the changes again"

// start applies the plan that a person has seen, or takes everything away.
func (e *engine) start(r request) error {
	var in struct {
		Print  string `json:"print"`
		Switch []int  `json:"switch"` // the guests whose firewall is switched on
		Clear  bool   `json:"clear"`
	}
	d := json.NewDecoder(r.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return bad("The request is not in the right form: " + err.Error())
	}
	conn, err := r.PVE(r.id)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(r.Context(), 3*time.Minute)
	defer stop()
	p, err := e.plan(ctx, conn, in.Switch, in.Clear)
	if err != nil {
		return err
	}
	switch {
	case p.Print != in.Print:
		return conflict(outdated)
	case len(p.Problems) > 0:
		return conflict(p.Problems[0])
	case !p.Settles:
		return conflict("There is nothing to change")
	}
	id, kind := ids.CUID(), applying
	if in.Clear {
		kind = clearing
	}
	err = r.Tx(func(tx pgx.Tx) error {
		if err := alone(ctx, tx, r.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO zone_runs (id, connection_id, kind, status, after, started_by, created_at, holder, beat) VALUES ($1, $2, $3, 'running', $4, $5, $6, $7, $6)`, id, r.id, kind, p.after, r.Caller.Email, now(), e.holder); err != nil {
			return err
		}
		for i, s := range p.Steps {
			if _, err := tx.Exec(ctx, `INSERT INTO zone_steps (run_id, position, kind, title, changes, target) VALUES ($1, $2, $3, $4, $5, $6)`, id, i+1, s.Kind, s.Title, append([]string{}, s.Changes...), s.target); err != nil {
				return err
			}
		}
		// From now on something of a zone may be in Proxmox.
		for zone, after := range p.after {
			if _, err := tx.Exec(ctx, `UPDATE zones SET made = made OR $2, mode = CASE WHEN $3 THEN 'off' ELSE mode END WHERE id = $1`, zone, after.Made, in.Clear); err != nil {
				return err
			}
		}
		// The zones may have been changed while the plan was made.
		b, err := read(ctx, tx, r.id)
		if err == nil && !in.Clear && b.print() != p.of {
			err = conflict(outdated)
		}
		return err
	})
	if err != nil {
		return err
	}
	e.launch(r.id, id)
	return r.JSON(http.StatusAccepted, object{"data": object{"id": id}})
}

// launch follows a run whose row has this holder.
func (e *engine) launch(connection, id string) {
	e.mu.Lock()
	ctx := e.base
	e.mu.Unlock()
	e.workers.Go(func() {
		held, release := lease.Hold(ctx, e.kit.DB, "zone_runs", id, e.holder)
		defer release()
		if err := e.follow(held, connection, id); err != nil {
			e.kit.Log.Warn("a run of zones stopped", "run", id, "error", err)
			e.leave(ctx, id)
		}
	})
}

// leave stores that this server does not go on with a run.
func (e *engine) leave(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE zone_runs SET status = 'interrupted', error = $3, holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, id, e.holder, stopped)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE zone_steps SET status = 'interrupted', error = $2 WHERE run_id = $1 AND status = 'running'`, id, stopped)
		return err
	})
	if err != nil {
		e.kit.Log.Error("cannot store that a run of zones stopped", "run", id, "error", err)
	}
}

// follow does the steps that are left. An error means that it could not go on.
func (e *engine) follow(ctx context.Context, connection, id string) error {
	for {
		r, err := load(ctx, e.kit.DB, connection, id)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(r.Steps, func(s step) bool { return s.Status != "done" })
		if i < 0 {
			return e.finish(ctx, r)
		}
		if r.Stopping {
			return e.wait(ctx, id, "Somebody stopped it here")
		}
		s := &r.Steps[i]
		if err := e.mark(ctx, id, s, "running", ""); err != nil {
			return err
		}
		failed := e.do(ctx, connection, s)
		if err := ctx.Err(); err != nil {
			return errors.Join(err, failed)
		}
		if failed != nil {
			e.kit.Log.Warn("a step of zones failed", "run", id, "step", s.Title, "error", failed)
			if err := e.mark(ctx, id, s, "failed", failed.Error()); err != nil {
				return err
			}
			return e.wait(ctx, id, s.Title+": "+failed.Error())
		}
		if err := e.mark(ctx, id, s, "done", ""); err != nil {
			return err
		}
	}
}

func (e *engine) mark(ctx context.Context, id string, s *step, status, why string) error {
	tag, err := e.kit.DB.Exec(ctx, `UPDATE zone_steps s SET status = $4, error = nullif($5, ''), note = $6, started_at = CASE WHEN $4 = 'running' THEN $7 ELSE s.started_at END, finished_at = CASE WHEN $4 <> 'running' THEN $7::timestamp END
		FROM zone_runs r WHERE r.id = $1 AND r.holder = $2 AND r.status = 'running' AND s.run_id = r.id AND s.position = $3`, id, e.holder, s.Position, status, why, s.Note, now())
	if err == nil && tag.RowsAffected() == 0 {
		err = errors.New("this run is no longer followed here")
	}
	return err
}

func (e *engine) wait(ctx context.Context, id, why string) error {
	_, err := e.kit.DB.Exec(ctx, `UPDATE zone_runs SET status = 'waiting', stopping = false, error = $3, holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, id, e.holder, why)
	return err
}

func (e *engine) finish(ctx context.Context, r run) error {
	at := now()
	err := pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE zone_runs SET status = 'done', error = NULL, finished_at = $3, holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, r.ID, e.holder, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("this run is no longer followed here")
		}
		for zone, after := range r.after {
			if _, err := tx.Exec(ctx, `UPDATE zones SET applied = $2, made = $3, watched_since = CASE WHEN $2 <> 'watched' THEN NULL WHEN applied = 'watched' THEN watched_since ELSE $4 END WHERE id = $1`, zone, after.Mode, after.Made, at); err != nil {
				return err
			}
		}
		return forget(ctx, tx, r.connection)
	})
	if err != nil {
		return err
	}
	by := ""
	if r.By != nil {
		by = *r.By
	}
	entry := audit.Entry{Action: "zones." + r.Kind, Category: "firewall", ResourceType: "connection", ResourceID: r.connection, Tenant: e.owner(ctx, r.connection), Email: by, Details: object{"run": r.ID, "steps": len(r.Steps), "result": "done"}}
	if _, err := e.kit.Audit.Record(ctx, entry); err != nil {
		e.kit.Log.Error("cannot record a run of zones", "run", r.ID, "error", err)
	}
	return nil
}

func (e *engine) owner(ctx context.Context, connection string) string {
	owner := authz.DefaultTenant
	if err := e.kit.DB.QueryRow(ctx, `SELECT tenant_id FROM "Connection" WHERE id = $1`, connection).Scan(&owner); err != nil {
		e.kit.Log.Warn("cannot read who owns a cluster", "connection", connection, "error", err)
	}
	return owner
}

func done(r request, id string) error {
	return r.JSON(http.StatusOK, object{"data": object{"id": id}})
}

func (e *engine) goOn(r request) error {
	id := r.Param("run")
	if _, err := load(r.Context(), r.DB, r.id, id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(r.Context(), `UPDATE zone_runs SET status = 'running', stopping = false, error = NULL, holder = $2, beat = $3 WHERE id = $1 AND status IN ('waiting', 'interrupted')`, id, e.holder, now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return conflict("This run does not wait for anybody")
	}
	e.launch(r.id, id)
	return done(r, id)
}

// stop lets the step in work finish, and starts no other.
func (e *engine) stop(r request) error {
	id := r.Param("run")
	if _, err := load(r.Context(), r.DB, r.id, id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(r.Context(), `UPDATE zone_runs SET stopping = true WHERE id = $1 AND status = 'running'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return conflict("This run does not go on now")
	}
	return done(r, id)
}

// end closes a run that stands still. What it did stays, and the next plan has
// what is left.
func (e *engine) end(r request) error {
	id := r.Param("run")
	if _, err := load(r.Context(), r.DB, r.id, id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(r.Context(), `UPDATE zone_runs SET status = 'ended', finished_at = $2 WHERE id = $1 AND status IN ('waiting', 'interrupted')`, id, now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return conflict("This run does not wait for anybody")
	}
	return done(r, id)
}

// waits finds the runs that a person has to look at.
func (e *engine) waits(ctx context.Context) (map[string][]alerts.Finding, error) {
	rows, err := e.kit.DB.Query(ctx, `SELECT c.tenant_id, r.id, c.id, c.name FROM zone_runs r JOIN "Connection" c ON c.id = r.connection_id WHERE r.status IN ('waiting', 'interrupted') AND r.beat < $1 ORDER BY r.id`, now().Add(-5*time.Minute))
	if err != nil {
		return nil, fmt.Errorf("look for open runs of zones: %w", err)
	}
	out := map[string][]alerts.Finding{}
	var owner, id, cluster, name string
	if _, err = pgx.ForEachRow(rows, []any{&owner, &id, &cluster, &name}, func() error {
		out[owner] = append(out[owner], alerts.Finding{Key: id, Severity: "warn", Message: "Zones of “" + name + "” are applied only in part, and the run waits for a person", Source: name, Kind: "cluster", ID: cluster, Name: name})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("look for open runs of zones: %w", err)
	}
	return out, nil
}

// print names the zones as a person set them.
func (b book) print() string {
	var out strings.Builder
	for _, z := range b.zones {
		z.Applied, z.Made, z.Since, z.Guests = "", false, nil, slices.Clone(z.Guests)
		for i := range z.Guests {
			z.Guests[i].Found, z.Guests[i].Name, z.Guests[i].Gone = nil, "", false
		}
		raw, _ := json.Marshal(z)
		out.WriteString(strconv.Itoa(len(raw)))
		out.Write(raw)
	}
	return out.String()
}
