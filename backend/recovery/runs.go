package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/replication"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The kinds of a run.
const (
	rehearsal = "rehearsal"
	move      = "move"
	emergency = "emergency"
)

type run struct {
	ID       string    `json:"id"`
	PlanID   string    `json:"planId"`
	Kind     string    `json:"kind"`
	Status   string    `json:"status"`
	By       *string   `json:"by"`
	Created  web.Time  `json:"createdAt"`
	Finished *web.Time `json:"finishedAt"`
	Error    *string   `json:"error"`
	Ending   bool      `json:"ending"`
	Steps    []step    `json:"steps,omitempty"`

	plan plan // as it was at the start
}

const runColumns = `id, plan_id, kind, status, started_by, created_at, finished_at, error, ending, snapshot FROM site_runs `

func scan(row pgx.CollectableRow) (r run, err error) {
	var tenant struct {
		Tenant string `json:"tenant"`
	}
	var raw []byte
	if err = row.Scan(&r.ID, &r.PlanID, &r.Kind, &r.Status, &r.By, &r.Created, &r.Finished, &r.Error, &r.Ending, &raw); err != nil {
		return r, err
	}
	if err = errors.Join(json.Unmarshal(raw, &r.plan), json.Unmarshal(raw, &tenant)); err == nil {
		r.plan.Tenant = tenant.Tenant
	}
	return r, err
}

func runsOf(ctx context.Context, db authz.Querier, plan string, most int) ([]run, error) {
	rows, err := db.Query(ctx, `SELECT `+runColumns+`WHERE plan_id = $1 ORDER BY created_at DESC, id LIMIT $2`, plan, most)
	if err != nil {
		return nil, fmt.Errorf("read the runs of a plan: %w", err)
	}
	all, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, fmt.Errorf("read the runs of a plan: %w", err)
	}
	return append([]run{}, all...), nil
}

func load(ctx context.Context, db authz.Querier, id string) (run, error) {
	rows, err := db.Query(ctx, `SELECT `+runColumns+`WHERE id = $1`, id)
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
	rows, err = db.Query(ctx, `SELECT position, kind, vmid, title, status, detail, error, started_at, finished_at FROM site_steps WHERE run_id = $1 ORDER BY position`, id)
	if err != nil {
		return r, fmt.Errorf("read the steps of a run: %w", err)
	}
	if r.Steps, err = pgx.CollectRows(rows, pgx.RowToStructByPos[step]); err != nil {
		return r, fmt.Errorf("read the steps of a run: %w", err)
	}
	return r, nil
}

// mine reads the run of a request, if the caller may see or change it.
func mine(c *api.Call, may func(*api.Call, ...string) error) (run, error) {
	r, err := load(c.Context(), c.DB, c.Param("id"))
	if err != nil {
		return r, err
	}
	if r.plan.Tenant != c.Caller.Tenant {
		return r, api.Refuse(http.StatusNotFound, "There is no such run")
	}
	return r, may(c, r.plan.Source, r.plan.Target)
}

func show(c *api.Call) error {
	r, err := mine(c, replication.MaySee)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": r})
}

// engine does the steps of the runs that were started or continued here.
type engine struct {
	kit    *api.Kit
	holder string

	mu      sync.Mutex
	base    context.Context // ends with the server
	stops   map[string]context.CancelFunc
	workers sync.WaitGroup
}

func engineOf(k *api.Kit) *engine {
	return api.Shared(k, func() *engine {
		return &engine{kit: k, holder: lease.Name(k.Getenv), base: context.Background(), stops: map[string]context.CancelFunc{}}
	})
}

const stopped = "The server stopped in the middle of it"

// watch marks the runs that nobody follows. It never goes on with one.
func (e *engine) watch(ctx context.Context) {
	e.mu.Lock()
	e.base = ctx
	e.mu.Unlock()
	lease.Every(ctx, time.Second, 30*time.Second, func(ctx context.Context) {
		if err := e.interrupted(ctx, now()); err != nil && ctx.Err() == nil {
			e.kit.Log.Error("cannot look for interrupted recoveries", "error", err)
		}
	})
	e.workers.Wait()
}

func (e *engine) interrupted(ctx context.Context, at time.Time) error {
	return pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE site_steps s SET status = 'interrupted', error = $1 FROM site_runs r WHERE r.id = s.run_id AND r.status = 'running' AND r.beat < $2 AND s.status = 'running'`, stopped, at.Add(-lease.Stale)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE site_runs SET status = 'interrupted', error = $1, holder = NULL WHERE status = 'running' AND beat < $2`, stopped, at.Add(-lease.Stale))
		return err
	})
}

func (e *engine) start(c *api.Call) error {
	p, err := find(c, c.Param("id"))
	if err != nil {
		return err
	}
	if err := replication.MayChange(c, p.Source, p.Target); err != nil {
		return err
	}
	var in struct {
		Kind    string `json:"kind"`
		Confirm string `json:"confirm"`
		Pause   bool   `json:"pause"` // a rehearsal waits before it cleans up
	}
	if err := json.NewDecoder(c.R.Body).Decode(&in); err != nil {
		return bad("The request is not in the right form")
	}
	switch in.Kind {
	case rehearsal, move:
	case emergency:
		if in.Confirm != p.Name {
			return bad("The sources may still run, and two running copies of a guest destroy its data. Type the name of the plan to start the copies all the same")
		}
	default:
		return bad("Choose a rehearsal, a planned move or an emergency start")
	}
	snapshot := struct {
		plan
		Tenant string `json:"tenant"`
	}{p, p.Tenant}
	id, at := ids.CUID(), now()
	err = c.Tx(func(tx pgx.Tx) error {
		// Two plans can have a guest in common.
		if _, err := tx.Exec(c.Context(), replication.LockRecoveries); err != nil {
			return err
		}
		copies, err := replication.Copies(c.Context(), tx, p.Tenant, p.Source, p.Target)
		if err != nil {
			return err
		}
		for _, vmid := range p.guests() {
			if copy, there := copies[vmid]; !there || copy.Moved {
				return api.Refuse(http.StatusConflict, fmt.Sprintf("%d is not replicated any more, or its copy took over already. Change the plan first", vmid))
			}
		}
		var used bool
		if err := tx.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM site_runs r JOIN site_steps s ON s.run_id = r.id WHERE r.`+isOpen+` AND r.plan_id <> $1 AND r.snapshot->>'source' = $2 AND s.vmid = ANY($3))`, p.ID, p.Source, p.guests()).Scan(&used); err != nil {
			return err
		}
		if used {
			return api.Refuse(http.StatusConflict, "One of the guests is in the open run of another recovery plan")
		}
		if _, err := tx.Exec(c.Context(), `INSERT INTO site_runs (id, plan_id, kind, status, snapshot, started_by, created_at, holder, beat) VALUES ($1, $2, $3, 'running', $4, $5, $6, $7, $6)`, id, p.ID, in.Kind, snapshot, c.Caller.Email, at, e.holder); err != nil {
			return err
		}
		for i, s := range stepsOf(p, in.Kind, in.Pause, copies) {
			if _, err := tx.Exec(c.Context(), `INSERT INTO site_steps (run_id, position, kind, vmid, title, detail) VALUES ($1, $2, $3, $4, $5, $6)`, id, (i+1)*apart, s.Kind, s.VMID, s.Title, s.Detail); err != nil {
				return err
			}
		}
		return nil
	})
	if no := (*pgconn.PgError)(nil); errors.As(err, &no) && no.ConstraintName == "site_runs_open_key" {
		return stillOpen
	}
	if err != nil {
		return err
	}
	e.launch(id, false)
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"id": id}})
}

// apart leaves room between two steps for one that is added later.
const apart = 100

// launch follows a run whose row has this holder.
func (e *engine) launch(id string, once bool) {
	e.mu.Lock()
	ctx, stop := context.WithCancel(e.base)
	e.stops[id] = stop
	e.mu.Unlock()
	e.workers.Go(func() {
		defer func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			stop()
			delete(e.stops, id)
		}()
		held, release := lease.Hold(ctx, e.kit.DB, "site_runs", id, e.holder)
		defer release()
		if err := e.follow(held, id, once); err != nil {
			e.kit.Log.Warn("a recovery stopped", "run", id, "error", err)
			e.leave(ctx, id, "interrupted", stopped)
		}
	})
}

// leave stores that this server does not go on with a run.
func (e *engine) leave(ctx context.Context, id, status, why string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE site_runs SET status = $3, error = $4, holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, id, e.holder, status, why)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE site_steps SET status = 'interrupted', error = $2 WHERE run_id = $1 AND status = 'running'`, id, why)
		return err
	})
	if err != nil {
		e.kit.Log.Error("cannot store that a recovery stopped", "run", id, "error", err)
	}
}

// follow does the steps that are left, or only the next one. An error means that
// it could not go on.
func (e *engine) follow(ctx context.Context, id string, once bool) error {
	for first := true; ; first = false {
		r, err := load(ctx, e.kit.DB, id)
		if err != nil {
			return err
		}
		at := slices.IndexFunc(r.Steps, func(s step) bool { return s.Status == "open" })
		if at < 0 {
			return e.finish(ctx, r)
		}
		if once && !first {
			return e.wait(ctx, id, "")
		}
		s := &r.Steps[at]
		if s.Kind == "look" {
			if err := e.mark(ctx, id, s, "waiting", ""); err != nil {
				return err
			}
			return e.wait(ctx, id, "")
		}
		if err := e.mark(ctx, id, s, "running", ""); err != nil {
			return err
		}
		failed := e.do(ctx, r, s)
		if err := ctx.Err(); err != nil {
			return errors.Join(err, failed)
		}
		if failed == nil {
			if err := e.mark(ctx, id, s, "done", ""); err != nil {
				return err
			}
			continue
		}
		if back := (cameBack{}); errors.As(failed, &back) && s.Kind == "start" {
			// The check of the source failed after all. A person decides there.
			if err := e.mark(ctx, id, s, "open", ""); err != nil {
				return err
			}
			s = r.find("away", *s.VMID)
		}
		e.kit.Log.Warn("a step of a recovery failed", "run", id, "step", s.Title, "error", failed)
		if err := e.mark(ctx, id, s, "failed", failed.Error()); err != nil {
			return err
		}
		if r.Kind != rehearsal {
			return e.wait(ctx, id, failed.Error())
		}
		// A rehearsal cleans up, whatever happened.
		if _, err := e.kit.DB.Exec(ctx, `UPDATE site_steps SET status = 'skipped' WHERE run_id = $1 AND status IN ('open', 'waiting') AND kind <> 'remove'`, id); err != nil {
			return err
		}
	}
}

func (e *engine) mark(ctx context.Context, id string, s *step, status, why string) error {
	at := now()
	if r := []rune(why); len(r) > 1000 {
		why = string(r[:1000])
	}
	tag, err := e.kit.DB.Exec(ctx, `UPDATE site_steps s SET status = $4, error = nullif($5, ''), detail = $6, started_at = CASE WHEN $4 = 'running' THEN $7 ELSE coalesce(s.started_at, $7) END, finished_at = CASE WHEN $4 IN ('done', 'failed') THEN $7::timestamp END
		FROM site_runs r WHERE r.id = $1 AND r.holder = $2 AND r.status = 'running' AND s.run_id = r.id AND s.position = $3`, id, e.holder, s.Position, status, why, s.Detail, at)
	if err == nil && tag.RowsAffected() == 0 {
		err = errors.New("this run is no longer followed here")
	}
	return err
}

// save stores what a step knows, before it does something with it.
func (e *engine) save(ctx context.Context, r run, s *step) error {
	return e.mark(ctx, r.ID, s, "running", "")
}

func (e *engine) wait(ctx context.Context, id, why string) error {
	_, err := e.kit.DB.Exec(ctx, `UPDATE site_runs SET status = 'waiting', error = nullif($3, ''), holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, id, e.holder, why)
	return err
}

func (e *engine) finish(ctx context.Context, r run) error {
	status, why := "done", ""
	for _, s := range r.Steps {
		if s.Status != "failed" {
			continue
		}
		if s.Kind == "remove" { // a person has to look at what stays
			return e.wait(ctx, r.ID, *s.Error)
		}
		if status = "failed"; why == "" && s.Error != nil {
			why = s.Title + ": " + *s.Error
		}
	}
	if r.Ending {
		status = "ended"
	}
	if _, err := e.kit.DB.Exec(ctx, `UPDATE site_runs SET status = $3, error = nullif($4, ''), finished_at = $5, holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, r.ID, e.holder, status, why, now()); err != nil {
		return err
	}
	entry := audit.Entry{Action: "execute", Category: "recovery", ResourceType: "recovery_run", ResourceID: r.ID, ResourceName: r.plan.Name, Tenant: r.plan.Tenant, Email: text(r.By), Details: map[string]any{"kind": r.Kind, "result": status}}
	if status == "failed" {
		entry.Status, entry.Error = audit.Failure, why
	}
	if _, err := e.kit.Audit.Record(ctx, entry); err != nil {
		e.kit.Log.Error("cannot record a recovery", "run", r.ID, "error", err)
	}
	return nil
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// current is the step that a person has to decide about.
func (r run) current() *step {
	for i := range r.Steps {
		if s := &r.Steps[i]; s.Status != "done" && s.Status != "skipped" && (r.Kind != rehearsal || s.Status != "failed" || s.Kind == "remove") {
			return s
		}
	}
	return nil
}

var errElsewhere = api.Refuse(http.StatusConflict, "The run is at another step by now. Look at it again")

// take gives a run that waits to this server and lets f change its steps first.
func (e *engine) take(c *api.Call, r run, f func(tx pgx.Tx) error) error {
	return c.Tx(func(tx pgx.Tx) error {
		tag, err := tx.Exec(c.Context(), `UPDATE site_runs SET status = 'running', error = NULL, holder = $2, beat = $3 WHERE id = $1 AND status IN ('waiting', 'interrupted')`, r.ID, e.holder, now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return api.Refuse(http.StatusConflict, "This run does not wait for anybody")
		}
		if s := r.current(); s != nil { // it may have gone on since it was read
			var status string
			if err := tx.QueryRow(c.Context(), `SELECT status FROM site_steps WHERE run_id = $1 AND position = $2`, r.ID, s.Position).Scan(&status); err != nil {
				return err
			}
			if status != s.Status {
				return errElsewhere
			}
		}
		return f(tx)
	})
}

func (e *engine) goOn(c *api.Call) error {
	r, err := mine(c, replication.MayChange)
	if err != nil {
		return err
	}
	var in struct {
		Do   string `json:"do"`
		Once bool   `json:"once"` // only this step
		Step *int   `json:"step"` // the position of the step that the person sees
	}
	if err := json.NewDecoder(c.R.Body).Decode(&in); err != nil {
		return bad("The request is not in the right form")
	}
	s := r.current()
	if s == nil && in.Do != "go" && in.Do != "" {
		return api.Refuse(http.StatusConflict, "This run has no step left")
	}
	if (in.Do == "anyway" || in.Do == "leave") && in.Step == nil {
		return bad("Say which step this is for")
	}
	if in.Step != nil && s != nil && *in.Step != s.Position {
		return errElsewhere
	}
	set := func(tx pgx.Tx, status string, position int) error {
		_, err := tx.Exec(c.Context(), `UPDATE site_steps SET status = $3, error = NULL WHERE run_id = $1 AND position = $2`, r.ID, position, status)
		return err
	}
	switch in.Do {
	case "go", "":
		err = e.take(c, r, func(tx pgx.Tx) error {
			if s == nil { // it stopped after its last step, and only has to end
				return nil
			}
			if s.Kind == "look" {
				return set(tx, "done", s.Position)
			}
			return set(tx, "open", s.Position)
		})
	case "anyway":
		if s.Kind != "away" || s.Status != "failed" {
			return bad("Only the check of the source can be passed over")
		}
		s.Detail.Anyway = true
		s.Detail.Note = "It still ran on the source, and " + c.Caller.Email + " started its copy all the same."
		err = e.take(c, r, func(tx pgx.Tx) error {
			_, err := tx.Exec(c.Context(), `UPDATE site_steps SET status = 'done', detail = $3 WHERE run_id = $1 AND position = $2`, r.ID, s.Position, s.Detail)
			return err
		})
	case "leave":
		err = e.take(c, r, func(tx pgx.Tx) error { return leaveOut(c.Context(), tx, r, *s) })
	default:
		return bad("Choose what to do")
	}
	if err != nil {
		return err
	}
	e.launch(r.ID, in.Once)
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"id": r.ID}})
}

// leaveOut skips a step, and with it the rest of its guest. A source that was
// switched off for nothing gets a step that puts it back.
func leaveOut(ctx context.Context, tx pgx.Tx, r run, s step) error {
	if s.VMID == nil || s.Kind == "remove" || s.Kind == "prove" || s.Kind == "aside" || s.Kind == "back" {
		_, err := tx.Exec(ctx, `UPDATE site_steps SET status = 'skipped' WHERE run_id = $1 AND position = $2`, r.ID, s.Position)
		return err
	}
	if start := r.find("start", *s.VMID); start != nil && start.Detail.Ran {
		// The copy may run, so its source must still be put aside.
		_, err := tx.Exec(ctx, `UPDATE site_steps SET status = 'skipped' WHERE run_id = $1 AND vmid = $2 AND status <> 'done' AND kind IN ('away', 'start')`, r.ID, *s.VMID)
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE site_steps SET status = 'skipped' WHERE run_id = $1 AND vmid = $2 AND status NOT IN ('done', 'skipped') AND kind <> 'remove'`, r.ID, *s.VMID); err != nil {
		return err
	}
	return putBack(ctx, tx, r, s.Position+1, *s.VMID)
}

// putBack adds the step that starts a source again, if a move switched it off and
// its copy has not taken over.
func putBack(ctx context.Context, tx pgx.Tx, r run, position, vmid int) error {
	off := r.find("stop", vmid)
	if off == nil || !off.Detail.Seen {
		return nil
	}
	var given bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replication_runs WHERE held_by = $1 AND vmid = $2 AND machine_state = 'given')`, r.ID, vmid).Scan(&given); err != nil || given {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO site_steps (run_id, position, kind, vmid, title, detail) VALUES ($1, $2, 'back', $3, $4, '{}') ON CONFLICT DO NOTHING`, r.ID, position, vmid, "Put “"+off.Detail.Name+"” back on "+r.plan.SourceName)
	return err
}

// pause stops a run that goes on here. The step it is at counts as interrupted.
func (e *engine) pause(c *api.Call) error {
	r, err := mine(c, replication.MayChange)
	if err != nil {
		return err
	}
	e.mu.Lock()
	stop := e.stops[r.ID]
	e.mu.Unlock()
	if r.Status != "running" || stop == nil {
		return api.Refuse(http.StatusConflict, "This run does not go on here now")
	}
	e.leave(c.Context(), r.ID, "interrupted", "Paused by "+c.Caller.Email)
	stop()
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": r.ID}})
}

// end gives up a run. A rehearsal still cleans up, and a move puts back what has
// not moved.
func (e *engine) end(c *api.Call) error {
	r, err := mine(c, replication.MayChange)
	if err != nil {
		return err
	}
	err = e.take(c, r, func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `UPDATE site_runs SET ending = true WHERE id = $1`, r.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `UPDATE site_steps SET status = CASE WHEN kind IN ('remove', 'back') THEN 'open' ELSE 'skipped' END WHERE run_id = $1 AND status NOT IN ('done', 'skipped') AND NOT ($2 = 'rehearsal' AND status = 'failed' AND kind <> 'remove')`, r.ID, r.Kind); err != nil {
			return err
		}
		if r.Kind != move {
			return nil
		}
		last := 0
		for _, s := range r.Steps {
			last = max(last, s.Position)
		}
		for i, vmid := range r.plan.guests() {
			if slices.ContainsFunc(r.Steps, func(s step) bool { return s.Kind == "back" && s.VMID != nil && *s.VMID == vmid }) {
				continue
			}
			if err := putBack(c.Context(), tx, r, last+1+i, vmid); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	e.launch(r.ID, false)
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"id": r.ID}})
}

// waits finds the runs that a person has to look at.
func (e *engine) waits(ctx context.Context) (map[string][]alerts.Finding, error) {
	rows, err := e.kit.DB.Query(ctx, `SELECT p.tenant_id, r.id, p.name, r.kind, t.id, t.name FROM site_runs r JOIN site_plans p ON p.id = r.plan_id JOIN "Connection" t ON t.id = p.target_id
		WHERE r.status IN ('waiting', 'interrupted') AND r.beat < $1 ORDER BY r.id`, now().Add(-5*time.Minute))
	if err != nil {
		return nil, fmt.Errorf("look for open recoveries: %w", err)
	}
	out := map[string][]alerts.Finding{}
	var owner, id, name, kind, cluster, clusterName string
	_, err = pgx.ForEachRow(rows, []any{&owner, &id, &name, &kind, &cluster, &clusterName}, func() error {
		severity := "crit"
		if kind == rehearsal {
			severity = "warn"
		}
		out[owner] = append(out[owner], alerts.Finding{Key: id, Severity: severity, Message: "The " + words[kind] + " of “" + name + "” waits for a person", Source: clusterName, Kind: "cluster", ID: cluster, Name: clusterName})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("look for open recoveries: %w", err)
	}
	return out, nil
}

var words = map[string]string{rehearsal: "rehearsal", move: "planned move", emergency: "emergency start"}
