package drills

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	pveguests "github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	tick      = 15 * time.Second
	leaseTime = 2 * time.Minute
	tryAgain  = 10 * time.Minute
	stoppedBy = "The server stopped in the middle of it"

	keepDrills   = 400 * 24 * time.Hour
	keepPictures = 90 * 24 * time.Hour
)

// engine does the drills, one after another.
type engine struct {
	kit    *api.Kit
	holder string
	bell   chan struct{}

	mu      sync.Mutex
	current string // the drill that runs here
	cancel  context.CancelFunc
	again   map[string]time.Time // when to try to delete a machine again
	cleaned time.Time
	sweep   sync.Mutex // one deletion at a time
}

func engineOf(k *api.Kit) *engine {
	return api.Shared(k, func() *engine {
		return &engine{kit: k, holder: lease.Name(k.Getenv), bell: make(chan struct{}, 1), again: map[string]time.Time{}}
	})
}

func (e *engine) wake() {
	select {
	case e.bell <- struct{}{}:
	default:
	}
}

func (e *engine) loop(ctx context.Context) {
	l := lease.New(e.kit.DB, e.kit.Getenv, "drills", leaseTime)
	defer l.Release()
	work := make(chan struct{}, 1) // full while a pass runs
	defer func() { work <- struct{}{} }()
	for {
		mine, err := l.Take(ctx)
		if err == nil && mine {
			select {
			case work <- struct{}{}: // a drill takes long, and the lease must not end
				go func() {
					defer func() { <-work }()
					if err := e.pass(ctx, now()); err != nil && ctx.Err() == nil {
						e.kit.Log.Error("cannot look after the restore drills", "error", err)
					}
				}()
			default:
			}
		}
		if err != nil && ctx.Err() == nil {
			e.kit.Log.Error("cannot take the lease of the restore drills", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-e.bell:
		case <-time.After(tick):
		}
	}
}

// pass plans what is due, deletes what is left, and does the drills that wait.
func (e *engine) pass(ctx context.Context, at time.Time) error {
	db := e.kit.DB
	if _, err := db.Exec(ctx, `UPDATE drills SET status = 'interrupted', error = $1, finished_at = $2, holder = NULL WHERE status = 'running' AND beat < $3`, stoppedBy, at, at.Add(-lease.Stale)); err != nil {
		return fmt.Errorf("find interrupted drills: %w", err)
	}
	due, err := plans(ctx, db, `WHERE p.enabled AND p.next_at <= $1`, at)
	if err != nil {
		return err
	}
	for _, p := range due {
		_, failed := e.fill(ctx, p, nil, at)
		var problem *string
		if failed != nil {
			text := cut(failed.Error())
			problem = &text
		}
		if _, err := db.Exec(ctx, `UPDATE drill_plans SET next_at = $2, problem = $3 WHERE id = $1`, p.ID, p.Schedule.Next(at), problem); err != nil {
			return err
		}
	}
	if err := e.tidy(ctx); err != nil {
		return err
	}
	for ctx.Err() == nil {
		d, err := e.next(ctx)
		if err != nil || d == nil {
			return err
		}
		e.follow(ctx, d)
		if err := e.tidy(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (e *engine) tidy(ctx context.Context) error {
	rows, err := e.kit.DB.Query(ctx, `SELECT id FROM drills WHERE status NOT IN ('queued', 'running') AND machine_state IN ('asked', 'there') ORDER BY created_at`)
	if err != nil {
		return fmt.Errorf("find what drills left: %w", err)
	}
	left, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("find what drills left: %w", err)
	}
	for _, id := range left {
		e.mu.Lock()
		later := time.Now().Before(e.again[id])
		e.mu.Unlock()
		if later {
			continue
		}
		if err := e.clean(ctx, id); err != nil {
			e.kit.Log.Warn("the machine of a restore drill could not be deleted", "drill", id, "error", err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	if e.cleaned.IsZero() || time.Since(e.cleaned) > 24*time.Hour {
		at := now()
		if _, err := e.kit.DB.Exec(ctx, `UPDATE drills SET picture = NULL WHERE picture IS NOT NULL AND finished_at < $1`, at.Add(-keepPictures)); err != nil {
			return fmt.Errorf("delete old pictures: %w", err)
		}
		if _, err := e.kit.DB.Exec(ctx, `DELETE FROM drills d WHERE finished_at < $1 AND machine_state IN ('none', 'gone')
			AND EXISTS (SELECT 1 FROM drills n WHERE n.connection_id = d.connection_id AND n.vmid = d.vmid AND n.created_at > d.created_at AND (d.status <> 'done' OR n.status = 'done'))`, at.Add(-keepDrills)); err != nil {
			return fmt.Errorf("delete old drills: %w", err)
		}
		e.cleaned = time.Now()
	}
	return nil
}

// try is a drill that runs.
type try struct {
	e  *engine
	id string
	place
	vmid int
	name string
	kind string
}

func (e *engine) next(ctx context.Context) (*try, error) {
	t, at := &try{e: e}, now()
	err := e.kit.DB.QueryRow(ctx, `UPDATE drills SET status = 'running', started_at = $1, beat = $1, holder = $2 WHERE status = 'queued' AND id = (SELECT id FROM drills WHERE status = 'queued' ORDER BY created_at, id LIMIT 1)
		RETURNING id, connection_id, vmid, storage, node, target_storage, first_number, settle`, at, e.holder).Scan(&t.id, &t.Connection, &t.vmid, &t.Storage, &t.Node, &t.Target, &t.First, &t.Settle)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("take the next drill: %w", err)
	}
	return t, nil
}

// follow does a drill and stores how it ended.
func (e *engine) follow(ctx context.Context, t *try) {
	held, stop := lease.Hold(ctx, e.kit.DB, "drills", t.id, e.holder)
	held, cancel := context.WithCancel(held)
	e.mu.Lock()
	e.current, e.cancel = t.id, cancel
	e.mu.Unlock()
	r, err := t.make(held)
	lost := held.Err() != nil
	e.mu.Lock()
	e.current = ""
	e.mu.Unlock()
	cancel()
	stop()

	status, text := proven, ""
	switch {
	case lost:
		status, text = interrupted, stoppedBy
	case err != nil:
		status, text = broken, err.Error()
		e.kit.Log.Warn("a restore drill failed", "drill", t.id, "vmid", t.vmid, "error", err)
	}
	last, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer done()
	tag, err := e.kit.DB.Exec(last, `UPDATE drills SET status = $3, error = nullif($4, ''), proof = nullif($5, ''), note = nullif($6, ''), picture = $7, finished_at = $8, holder = NULL WHERE id = $1 AND holder = $2 AND status = 'running'`, t.id, e.holder, status, cut(text), r.proof, r.note, r.picture, now())
	if err != nil {
		e.kit.Log.Error("cannot store the end of a restore drill", "drill", t.id, "error", err)
	}
	if err != nil || tag.RowsAffected() == 0 { // a person stopped it
		return
	}
	entry := audit.Entry{Action: "execute", Category: "backup", ResourceType: "restore_drill", ResourceID: t.id, ResourceName: t.name, Tenant: authz.DefaultTenant, Details: map[string]any{"connectionId": t.Connection, "vmid": t.vmid, "node": t.Node, "result": status}}
	if status != proven {
		entry.Status, entry.Error = audit.Failure, text
	}
	if _, err := e.kit.Audit.Record(last, entry); err != nil {
		e.kit.Log.Error("cannot record a restore drill", "drill", t.id, "error", err)
	}
}

func cut(text string) string {
	if r := []rune(text); len(r) > 1000 {
		return string(r[:1000])
	}
	return text
}

func (t *try) store(ctx context.Context, set string, args ...any) error {
	tag, err := t.e.kit.DB.Exec(ctx, `UPDATE drills SET `+set+` WHERE id = $1 AND holder = $2 AND status = 'running'`, append([]any{t.id, t.e.holder}, args...)...)
	if err == nil && tag.RowsAffected() == 0 {
		err = errors.New("this drill is no longer followed here")
	}
	return err
}

// markOf does not name the plan, because a plan can be deleted before the
// machine is.
func markOf(id string) marked.Mark {
	return marked.Mark{Kind: marked.Drill, Plan: "drills", Run: id}
}

type result struct {
	proof, note string
	picture     []byte
}

// make restores the backup and watches it run. The machine is deleted later,
// whatever happens here.
func (t *try) make(ctx context.Context) (r result, err error) {
	p := t.e.kit.Proxmox
	conn, err := t.e.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), t.Connection)
	if err != nil {
		return r, err
	}
	b, config, err := t.choose(ctx, conn)
	if err != nil {
		return r, err
	}
	t.kind = b.kind
	if err := t.store(ctx, `kind = $3, name = $4, archive = $5, backup_at = $6, missing = $7`, b.kind, t.name, b.volume, b.at, marked.Missing(b.kind, config)); err != nil {
		return r, err
	}
	if err := t.room(ctx, conn, config); err != nil {
		return r, err
	}

	m := marked.Machine{Conn: conn, Kind: b.kind, Node: t.Node, Mark: markOf(t.id)}
	notes := m.Mark.Notes(fmt.Sprintf("A temporary machine that proves the backup of “%s” (%d) from %s UTC. ProxCenter deletes it when it is done.", t.name, t.vmid, b.at.Format("2006-01-02 15:04")), "")
	task, made, err := m.Make(ctx, p, t.First, marked.RestoreTask(b.kind), 0, func(number int) error {
		return t.store(ctx, `machine = $3, machine_state = 'asked'`, number)
	}, func() (string, error) {
		return m.Restore(ctx, p, marked.Restoration{Archive: b.volume, Storage: t.Target, Name: "drill-" + strconv.Itoa(t.vmid), Notes: notes, Tags: m.Mark.Tag(), Fresh: true})
	})
	if err != nil {
		if !made {
			err = errors.Join(err, t.store(ctx, `machine_state = 'none'`))
		}
		return r, fmt.Errorf("The restore did not start: %w", err)
	}
	if err := t.store(ctx, `restore_task = $3`, task); err != nil {
		return r, err
	}
	if err := marked.Wait(ctx, p, conn, t.Node, task); err != nil {
		return r, fmt.Errorf("The restore failed: %w", err)
	}
	if err := t.store(ctx, `machine_state = 'there'`); err != nil {
		return r, err
	}
	if err := m.Calm(ctx, p); err != nil {
		return r, err
	}
	ties, err := m.Untie(ctx, p)
	if err != nil {
		return r, err
	}
	if err := m.Unplug(ctx, p); err != nil {
		return r, err
	}
	// Nothing may have put a way out back.
	now, err := m.Own(ctx, p)
	if err != nil {
		return r, err
	}
	if now == nil || len(marked.Cards(now)) > 0 || len(marked.Ties(m.Kind, now)) > 0 {
		return r, errors.New("The machine still has a network or something of its node, so it was not started")
	}
	if err := m.Start(ctx, p); err != nil {
		return r, fmt.Errorf("The machine did not start: %w", err)
	}
	if r.proof, r.note, err = m.Prove(ctx, p, time.Duration(t.Settle)*time.Second); m.Kind == "qemu" && ctx.Err() == nil {
		// The picture helps most when the machine does not work.
		shot, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		picture, failed := pveguests.Picture(shot, t.e.kit, conn, m.Node, strconv.Itoa(m.Number))
		if r.picture = picture; failed != nil {
			t.e.kit.Log.Warn("there is no picture of a restore drill", "drill", t.id, "error", failed)
		}
	}
	if len(ties) > 0 {
		r.note = strings.TrimSpace(r.note + " It ran without " + strings.Join(ties, ", ") + ", because the original uses them.")
	}
	return r, err
}

type backup struct {
	volume, kind string
	vmid         int
	at           time.Time
}

// backupsOn lists the backups of a storage, the newest first. Those that
// replication made for a copy are left out, because it deletes them soon.
func backupsOn(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, storage string, vmid int) (out []backup, err error) {
	path := "/nodes/" + proxmox.Escape(node) + "/storage/" + proxmox.Escape(storage) + "/content?content=backup"
	if vmid != 0 {
		path += "&vmid=" + strconv.Itoa(vmid)
	}
	rows, err := proxmox.Get[[]object](ctx, p, conn, path)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		n, _ := loose.Whole(row["vmid"])
		at, _ := loose.Numeric(row["ctime"])
		b := backup{volume: loose.Text(row["volid"]), kind: loose.Text(row["subtype"]), vmid: n, at: time.Unix(int64(at), 0).UTC()}
		if b.kind != "qemu" && b.kind != "lxc" {
			switch {
			case strings.Contains(b.volume, "vzdump-qemu-") || strings.Contains(b.volume, "/vm/"):
				b.kind = "qemu"
			case strings.Contains(b.volume, "vzdump-lxc-") || strings.Contains(b.volume, "/ct/"):
				b.kind = "lxc"
			}
		}
		if n == 0 || b.kind == "" || vmid != 0 && n != vmid || strings.HasPrefix(loose.Text(row["notes"]), "proxcenter-"+marked.Copy+" ") {
			continue
		}
		out = append(out, b)
	}
	slices.SortStableFunc(out, func(a, b backup) int { return b.at.Compare(a.at) })
	return out, nil
}

const mostBackups = 10 // looked at to find one of the same machine

// choose finds the newest backup of the guest and reads its configuration. A
// storage may have backups of another machine with the same number, from another
// cluster or from before.
func (t *try) choose(ctx context.Context, conn proxmox.Connection) (b backup, config object, err error) {
	p := t.e.kit.Proxmox
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/cluster/resources?type=vm")
	if err != nil {
		return b, nil, fmt.Errorf("The cluster does not answer: %w", err)
	}
	kind, board := "", ""
	for _, row := range rows {
		if loose.Text(row["vmid"]) != strconv.Itoa(t.vmid) {
			continue
		}
		kind, t.name = loose.Text(row["type"]), loose.Text(row["name"])
		now, err := (marked.Machine{Conn: conn, Kind: kind, Node: loose.Text(row["node"]), Number: t.vmid}).Config(ctx, p)
		if err != nil {
			return b, nil, fmt.Errorf("The guest cannot be read: %w", err)
		}
		if board = marked.Identity(now); board == "" {
			return b, nil, errors.New("Nothing tells this guest from another one that had its number, so nobody knows whose backups these are: a machine needs a UUID, and a container a network card with a hardware address")
		}
	}
	if err := t.store(ctx, `kind = $3, name = $4`, kind, t.name); err != nil {
		return b, nil, err
	}
	all, err := backupsOn(ctx, p, conn, t.Node, t.Storage, t.vmid)
	if err != nil {
		return b, nil, fmt.Errorf("The backups on %s cannot be read: %w", t.Storage, err)
	}
	if len(all) == 0 {
		return b, nil, errors.New("There is no backup of this guest on " + t.Storage)
	}
	if len(all) > mostBackups {
		all = all[:mostBackups]
	}
	for _, b := range all {
		if kind != "" && b.kind != kind {
			continue
		}
		text, err := proxmox.Get[string](ctx, p, conn, "/nodes/"+proxmox.Escape(t.Node)+"/vzdump/extractconfig?volume="+proxmox.Escape(b.volume))
		if err != nil {
			return b, nil, fmt.Errorf("The backup %s cannot be read: %w", b.volume, err)
		}
		config := parse(text)
		if kind != "" && !marked.Same(board, marked.Identity(config)) {
			continue
		}
		if loose.Text(config["template"]) == "1" {
			return b, nil, errors.New("It is a template, which never starts, so a drill cannot prove its backup")
		}
		t.name = cmp.Or(t.name, loose.Text(cmp.Or(config["name"], config["hostname"], any(strconv.Itoa(t.vmid)))))
		return b, config, nil
	}
	return b, nil, errors.New("The backups with this number on " + t.Storage + " are of another machine")
}

// parse reads a configuration file of Proxmox up to its first snapshot.
func parse(text string) object {
	out := object{}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(line, "[") {
			break
		}
		if key, value, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, "#") {
			out[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return out
}

// room makes sure that the node has memory for the machine, and some to spare.
func (t *try) room(ctx context.Context, conn proxmox.Connection, config object) error {
	line, _, _ := strings.Cut(strings.TrimPrefix(loose.Text(cmp.Or(config["memory"], any("512"))), "current="), ",")
	want, ok := loose.Numeric(line)
	if !ok {
		return nil
	}
	now, err := proxmox.Get[object](ctx, t.e.kit.Proxmox, conn, "/nodes/"+proxmox.Escape(t.Node)+"/status")
	if err != nil {
		return fmt.Errorf("The node %s does not answer: %w", t.Node, err)
	}
	memory, _ := now["memory"].(object)
	free, ok := loose.Numeric(memory["available"])
	if !ok {
		if free, ok = loose.Numeric(memory["free"]); !ok {
			return nil
		}
	}
	const spare = 1 << 30
	if want*(1<<20)+spare > free {
		return fmt.Errorf("The node %s has %.1f GiB of free memory. The machine needs %.1f GiB, and 1 GiB stays free for the others", t.Node, free/(1<<30), want/1024)
	}
	return nil
}

// clean deletes the machine of a drill that is over. nil means that nothing of
// it is left.
func (e *engine) clean(ctx context.Context, id string) error {
	e.sweep.Lock()
	defer e.sweep.Unlock()
	var (
		conn, node, kind, name, task, state string
		number, vmid                        int
	)
	err := e.kit.DB.QueryRow(ctx, `SELECT connection_id, node, kind, name, vmid, coalesce(restore_task, ''), coalesce(machine, 0), machine_state FROM drills WHERE id = $1 AND status NOT IN ('queued', 'running')`, id).
		Scan(&conn, &node, &kind, &name, &vmid, &task, &number, &state)
	if err != nil {
		return fmt.Errorf("read a drill: %w", err)
	}
	if state != "asked" && state != "there" {
		return nil
	}
	foreign := false
	failed := func() error {
		to, err := e.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), conn)
		if err != nil {
			return err
		}
		if task != "" && state != "there" { // that is written after its end
			if runs, err := marked.Runs(ctx, e.kit.Proxmox, to, node, task); err != nil {
				return fmt.Errorf("The task that made machine %d cannot be read: %w", number, err)
			} else if runs {
				return fmt.Errorf("Machine %d is still being restored", number)
			}
		}
		m := marked.Machine{Conn: to, Kind: kind, Node: node, Number: number, Mark: markOf(id)}
		err = m.Remove(ctx, e.kit.Proxmox, true)
		if foreign = errors.Is(err, marked.ErrForeign); foreign {
			e.kit.Log.Warn("a machine without the mark has the number of a drill and is left alone", "drill", id, "connection", conn, "vmid", number)
			return nil
		}
		return err
	}()
	e.mu.Lock()
	if delete(e.again, id); failed != nil {
		e.again[id] = time.Now().Add(tryAgain)
	}
	e.mu.Unlock()
	if failed != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := e.kit.DB.Exec(ctx, `UPDATE drills SET left_why = $2 WHERE id = $1`, id, cut(failed.Error()))
		return errors.Join(failed, err)
	}
	if _, err := e.kit.DB.Exec(ctx, `UPDATE drills SET machine_state = 'gone', left_why = NULL WHERE id = $1`, id); err != nil {
		return err
	}
	if !foreign {
		if _, err := e.kit.Audit.Record(ctx, audit.Entry{Action: "delete", Category: "backup", ResourceType: kind, ResourceID: strconv.Itoa(number), ResourceName: "drill-" + strconv.Itoa(vmid), Tenant: authz.DefaultTenant,
			Details: map[string]any{"drill": id, "connectionId": conn, "node": node, "guest": name}}); err != nil {
			e.kit.Log.Error("cannot record a deletion", "drill", id, "error", err)
		}
	}
	return nil
}
