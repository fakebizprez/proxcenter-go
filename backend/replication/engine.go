package replication

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	tick      = 15 * time.Second
	leaseTime = 2 * time.Minute
	keepRuns  = 90 * 24 * time.Hour
)

// engine makes the copies. One server has the lease, and works on each plan in
// a goroutine of its own, one guest after another.
type engine struct {
	kit    *api.Kit
	holder string
	bell   chan struct{} // rings when somebody asked for something

	mu      sync.Mutex
	busy    map[string]bool      // plans being worked on
	again   map[string]time.Time // by run, when to try to delete its rest again
	cleaned time.Time
	workers sync.WaitGroup
}

func engineOf(k *api.Kit) *engine {
	return api.Shared(k, func() *engine {
		return &engine{kit: k, holder: lease.Name(k.Getenv), bell: make(chan struct{}, 1), busy: map[string]bool{}, again: map[string]time.Time{}}
	})
}

func (e *engine) wake() {
	select {
	case e.bell <- struct{}{}:
	default:
	}
}

func (e *engine) loop(ctx context.Context) {
	l := lease.New(e.kit.DB, e.kit.Getenv, "replication", leaseTime)
	defer l.Release()
	defer e.workers.Wait()
	for {
		mine, err := l.Take(ctx)
		if err == nil && mine {
			err = e.pass(ctx, now())
		}
		if err != nil && ctx.Err() == nil {
			e.kit.Log.Error("cannot look after the replication plans", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-e.bell:
		case <-time.After(tick):
		}
	}
}

const stopped = "The server stopped in the middle of it"

// pass looks once for something to do, and starts it.
func (e *engine) pass(ctx context.Context, at time.Time) error {
	if _, err := e.kit.DB.Exec(ctx, `UPDATE replication_runs SET status = 'interrupted', error = $1, finished_at = $2, holder = NULL WHERE status IN ('backup', 'restore') AND beat < $3`, stopped, at, at.Add(-lease.Stale)); err != nil {
		return fmt.Errorf("find interrupted copies: %w", err)
	}
	due, err := plans(ctx, e.kit.DB, `WHERE p.enabled AND NOT p.leaving AND p.next_at <= $1`, at)
	if err != nil {
		return err
	}
	for _, p := range due {
		err := pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
			if _, err := queueTx(ctx, tx, p.ID, 0, nil); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE replication_plans SET next_at = $2 WHERE id = $1`, p.ID, p.Schedule.Next(at))
			return err
		})
		if err != nil {
			return err
		}
	}
	open, err := plans(ctx, e.kit.DB, `WHERE p.leaving OR EXISTS (SELECT 1 FROM replication_guests g WHERE g.plan_id = p.id AND g.state = 'leaving') OR EXISTS (SELECT 1 FROM replication_runs r WHERE r.plan_id = p.id AND (r.status = 'queued'
		OR r.status IN ('done', 'failed', 'interrupted') AND (r.machine_state IN ('asked', 'there', 'going') OR r.archive_state IN ('asked', 'there'))
			AND EXISTS (SELECT 1 FROM replication_guests g WHERE g.plan_id = r.plan_id AND g.vmid = r.vmid AND g.copy_id IS DISTINCT FROM r.id)))`)
	if err != nil {
		return err
	}
	for _, p := range open {
		e.mu.Lock()
		free := !e.busy[p.ID]
		e.busy[p.ID] = true
		e.mu.Unlock()
		if !free {
			continue
		}
		e.workers.Go(func() {
			defer func() {
				e.mu.Lock()
				defer e.mu.Unlock()
				delete(e.busy, p.ID)
			}()
			if err := e.workOn(ctx, p.ID); err != nil && ctx.Err() == nil {
				e.kit.Log.Error("cannot work on a replication plan", "plan", p.ID, "error", err)
			}
		})
	}
	if at.Sub(e.cleaned) > 24*time.Hour {
		if _, err := e.kit.DB.Exec(ctx, `DELETE FROM replication_runs r WHERE r.finished_at < $1 AND NOT EXISTS (SELECT 1 FROM replication_guests g WHERE g.plan_id = r.plan_id AND g.vmid = r.vmid
			AND (g.copy_id = r.id OR r.machine_state NOT IN ('none', 'gone', 'given') OR r.archive_state NOT IN ('none', 'gone')))`, at.Add(-keepRuns)); err != nil {
			return fmt.Errorf("delete the old runs: %w", err)
		}
		e.cleaned = at
	}
	return nil
}

// workOn makes the copies of a plan that wait, and deletes what is no longer
// needed.
func (e *engine) workOn(ctx context.Context, id string) error {
	for {
		all, err := plans(ctx, e.kit.DB, `WHERE p.id = $1`, id) // it may have changed
		if err != nil || len(all) == 0 {
			return err
		}
		p := all[0]
		if err := e.tidy(ctx, p); err != nil {
			return err
		}
		t, err := e.next(ctx, p)
		if err != nil || t == nil {
			return err
		}
		e.follow(ctx, t)
	}
}

// try is one copy that is being made.
type try struct {
	e        *engine
	plan     plan
	id       string
	vmid     int
	kind     string
	from, to proxmox.Connection
}

// next takes the oldest copy that waits. It is nil when there is none.
func (e *engine) next(ctx context.Context, p plan) (*try, error) {
	if p.Leaving {
		return nil, nil
	}
	t := &try{e: e, plan: p}
	at := now()
	err := e.kit.DB.QueryRow(ctx, `UPDATE replication_runs r SET status = 'backup', started_at = $2, holder = $3, beat = $2 FROM replication_guests g
		WHERE r.id = (SELECT id FROM replication_runs WHERE plan_id = $1 AND status = 'queued' ORDER BY created_at, id LIMIT 1) AND r.status = 'queued' AND g.plan_id = r.plan_id AND g.vmid = r.vmid
		RETURNING r.id, r.vmid, g.kind`, p.ID, at, e.holder).Scan(&t.id, &t.vmid, &t.kind)
	if errors.Is(err, pgx.ErrNoRows) {
		// A run without its guest would wait for ever.
		_, err = e.kit.DB.Exec(ctx, `DELETE FROM replication_runs r WHERE plan_id = $1 AND status = 'queued' AND NOT EXISTS (SELECT 1 FROM replication_guests g WHERE g.plan_id = r.plan_id AND g.vmid = r.vmid)`, p.ID)
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("take the next copy: %w", err)
	}
	return t, nil
}

// follow makes a copy and stores how it ended.
func (e *engine) follow(ctx context.Context, t *try) {
	held, stop := lease.Hold(ctx, e.kit.DB, "replication_runs", t.id, e.holder)
	err := t.make(held)
	lost := held.Err() != nil
	stop()
	if err == nil {
		return
	}
	status, text := "failed", err.Error()
	if lost {
		status, text = "interrupted", stopped
	}
	e.kit.Log.Warn("a guest was not copied", "plan", t.plan.ID, "run", t.id, "vmid", t.vmid, "status", status, "error", err)
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, err := e.kit.DB.Exec(last, `UPDATE replication_runs SET status = $3, error = $4, finished_at = $5, holder = NULL WHERE id = $1 AND holder = $2 AND status IN ('backup', 'restore')`, t.id, e.holder, status, cut(text), now()); err != nil {
		e.kit.Log.Error("cannot store the end of a copy", "run", t.id, "error", err)
	}
}

func cut(text string) string {
	if r := []rune(text); len(r) > 1000 {
		return string(r[:1000])
	}
	return text
}

var errTaken = errors.New("another server works on this copy")

// store changes the row of the try, as long as it belongs to this server.
func (t *try) store(ctx context.Context, set string, args ...any) error {
	tag, err := t.e.kit.DB.Exec(ctx, `UPDATE replication_runs SET `+set+` WHERE id = $1 AND holder = $2 AND status IN ('backup', 'restore')`, append([]any{t.id, t.e.holder}, args...)...)
	if err == nil && tag.RowsAffected() == 0 {
		err = errTaken
	}
	return err
}

func (t *try) mark() marked.Mark { return markOf(t.plan.ID, t.id) }

func markOf(plan, run string) marked.Mark {
	return marked.Mark{Kind: marked.Copy, Plan: plan, Run: run}
}

func (e *engine) open(ctx context.Context, p plan, id string) (proxmox.Connection, error) {
	return e.kit.Loader.PVE(ctx, proxmox.System(p.Tenant), id)
}

// origin is what a run knows of the guest it copied.
type origin struct {
	marked.Origin
	Board string `json:"board"` // tells a machine from a new one with its number
}

func board(config object) string {
	for part := range strings.SplitSeq(loose.Text(config["smbios1"]), ",") {
		if id, ok := strings.CutPrefix(part, "uuid="); ok {
			return strings.ToLower(id)
		}
	}
	return ""
}

// make does all of it. After an error, tidy finds in the row what may be left.
func (t *try) make(ctx context.Context) (err error) {
	p := t.e.kit.Proxmox
	if t.from, err = t.e.open(ctx, t.plan, t.plan.Source); err != nil {
		return err
	}
	if t.to, err = t.e.open(ctx, t.plan, t.plan.Target); err != nil {
		return err
	}
	rows, err := proxmox.Get[[]object](ctx, p, t.from, "/cluster/resources?type=vm")
	if err != nil {
		return fmt.Errorf("The source cluster does not answer: %w", err)
	}
	at := slices.IndexFunc(rows, func(row object) bool { return loose.Text(row["vmid"]) == strconv.Itoa(t.vmid) })
	if at < 0 {
		return errors.New("The guest is not on the source cluster any more. Its copy stays")
	}
	node, name := loose.Text(rows[at]["node"]), nameOf(rows[at])
	if rows[at]["type"] != t.kind {
		return errors.New("The number belongs to a guest of another kind now. Take it out of the plan and add it again")
	}
	config, err := marked.Machine{Conn: t.from, Kind: t.kind, Node: node, Number: t.vmid}.Config(ctx, p)
	if err == nil && config == nil {
		err = errors.New("The guest is not on its node any more")
	}
	if err != nil {
		return err
	}
	from := origin{marked.OriginOf(config), board(config)}
	if err := t.sameGuest(ctx, from.Board); err != nil {
		return err
	}
	if _, err := t.e.kit.DB.Exec(ctx, `UPDATE replication_guests SET name = $3 WHERE plan_id = $1 AND vmid = $2`, t.plan.ID, t.vmid, name); err != nil {
		return err
	}

	taken := now()
	if err := t.store(ctx, `taken_at = $3, source_node = $4, storage = $5, missing = $6, origin = $7`, taken, node, t.plan.SourceStorage, marked.Missing(t.kind, config), from); err != nil {
		return err
	}
	size, archive, err := t.backUp(ctx, node)
	if err != nil {
		return err
	}
	if err := t.store(ctx, `status = 'restore', size = $3`, size); err != nil {
		return err
	}

	notes := t.mark().Notes(fmt.Sprintf("This is a copy of “%s” (%d on %s) from %s UTC. Do not start it by hand, because the original may still run. ProxCenter replaces and deletes it.",
		name, t.vmid, t.plan.SourceName, taken.Format("2006-01-02 15:04")), from.Notes)
	m := marked.Machine{Conn: t.to, Kind: t.kind, Node: t.plan.Node, Mark: t.mark()}
	task, made, err := m.Make(ctx, p, t.plan.First, marked.RestoreTask(t.kind), 0, func(number int) error {
		return t.store(ctx, `machine = $3, machine_node = $4, machine_state = 'asked'`, number, m.Node)
	}, func() (string, error) {
		return m.Restore(ctx, p, marked.Restoration{Archive: archive, Storage: t.plan.Storage, Notes: notes, Tags: t.mark().TagsWith(from.Tags)})
	})
	if err != nil {
		if !made {
			err = errors.Join(err, t.store(ctx, `machine_state = 'none'`))
		}
		return fmt.Errorf("The restore did not start: %w", err)
	}
	if err := t.store(ctx, `restore_task = $3`, task); err != nil {
		return err
	}
	if err := marked.Wait(ctx, p, t.to, m.Node, task); err != nil {
		return fmt.Errorf("The restore failed: %w", err)
	}
	if err := m.Calm(ctx, p); err != nil {
		return err
	}
	return t.adopt(ctx, m)
}

// sameGuest refuses to replace the copy of a machine by that of a new one that
// got its number.
func (t *try) sameGuest(ctx context.Context, now string) error {
	var before string
	err := t.e.kit.DB.QueryRow(ctx, `SELECT coalesce(r.origin->>'board', '') FROM replication_guests g JOIN replication_runs r ON r.id = g.copy_id WHERE g.plan_id = $1 AND g.vmid = $2`, t.plan.ID, t.vmid).Scan(&before)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (before == "" || now == "" || before == now) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("The number belongs to a new machine now. The copy of the old one stays. Take the guest out of the plan and add it again")
}

// backUp makes the backup and returns its size and its name on the target.
func (t *try) backUp(ctx context.Context, node string) (size int64, archive string, err error) {
	p := t.e.kit.Proxmox
	before, err := marked.TasksOf(ctx, p, t.from, node, "vzdump", t.vmid)
	if err != nil {
		return 0, "", err
	}
	if err := t.store(ctx, `archive_state = 'asked'`); err != nil {
		return 0, "", err
	}
	// keep-all keeps Proxmox from deleting other backups, and from refusing this
	// one when the storage limits their number.
	raw, err := p.PVE(ctx, t.from, proxmox.Request{Method: http.MethodPost, Path: "/nodes/" + proxmox.Escape(node) + "/vzdump", Body: proxmox.Form{
		{"vmid", strconv.Itoa(t.vmid)}, {"storage", t.plan.SourceStorage}, {"mode", "snapshot"}, {"compress", "zstd"}, {"prune-backups", "keep-all=1"}, {"notes-template", t.mark().Line()}}})
	task := strings.Trim(string(raw), `"`)
	if err != nil {
		if !proxmox.MaybeDone(err) {
			return 0, "", fmt.Errorf("The backup did not start: %w", errors.Join(err, t.store(ctx, `archive_state = 'none'`)))
		}
		found, look := before.New(ctx, p)
		if found == "" {
			return 0, "", fmt.Errorf("It is not known whether the backup started: %w", errors.Join(err, look))
		}
		task = found
	}
	if err := t.store(ctx, `backup_task = $3`, task); err != nil {
		return 0, "", err
	}
	if err := marked.Wait(ctx, p, t.from, node, task); err != nil {
		return 0, "", fmt.Errorf("The backup failed: %w", err)
	}
	saved, err := archiveOf(ctx, p, t.from, node, t.plan.SourceStorage, t.vmid, t.mark())
	if err != nil {
		return 0, "", err
	}
	if saved == nil {
		return 0, "", errors.New("The backup is done, but no backup on " + t.plan.SourceStorage + " carries the mark of this run")
	}
	if err := t.store(ctx, `archive = $3, archive_state = 'there'`, loose.Text(saved["volid"])); err != nil {
		return 0, "", err
	}
	for range 5 { // a shared folder may show it a moment later
		there, err := archiveOf(ctx, p, t.to, t.plan.Node, t.plan.FetchStorage, t.vmid, t.mark())
		if err != nil {
			return 0, "", fmt.Errorf("The target cluster cannot read its storage %s: %w", t.plan.FetchStorage, err)
		}
		if there != nil {
			n, _ := loose.Numeric(there["size"])
			return int64(n), loose.Text(there["volid"]), nil
		}
		select {
		case <-ctx.Done():
			return 0, "", ctx.Err()
		case <-time.After(marked.Every):
		}
	}
	return 0, "", fmt.Errorf("The backup is on %s of the source, but not on %s of the target. Both must be the same place", t.plan.SourceStorage, t.plan.FetchStorage)
}

// archiveOf finds the backup with a mark, or nil.
func archiveOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, storage string, vmid int, mark marked.Mark) (object, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, fmt.Sprintf("/nodes/%s/storage/%s/content?content=backup&vmid=%d", proxmox.Escape(node), proxmox.Escape(storage), vmid))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if mark.On(row["notes"]) && loose.Text(row["vmid"]) == strconv.Itoa(vmid) {
			return row, nil
		}
	}
	return nil, nil
}

// adopt makes the new machine the copy of its guest. The older one is deleted
// later.
func (t *try) adopt(ctx context.Context, m marked.Machine) error {
	return pgx.BeginFunc(ctx, t.e.kit.DB, func(tx pgx.Tx) error {
		var state string
		err := tx.QueryRow(ctx, `SELECT state FROM replication_guests WHERE plan_id = $1 AND vmid = $2 FOR UPDATE`, t.plan.ID, t.vmid).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && state != copying {
			return errors.New("The guest is not copied any more, so the new copy is not needed")
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE replication_runs SET status = 'done', finished_at = $3, machine_node = $4, machine_state = 'there', holder = NULL WHERE id = $1 AND holder = $2 AND status = 'restore'`, t.id, t.e.holder, now(), m.Node)
		if err == nil && tag.RowsAffected() == 0 {
			err = errTaken
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE replication_guests SET copy_id = $3 WHERE plan_id = $1 AND vmid = $2`, t.plan.ID, t.vmid, t.id)
		return err
	})
}
