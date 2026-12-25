// Package engine runs the migrations of machines from other platforms to
// Proxmox. Ported from legacy/frontend/src/lib/migration.
//
// A job is a row of migration_jobs. The package migrations makes it and writes
// the decisions of the operator on it, and the server named in owner_instance_id
// runs it here:
//
//   - job.go has the run: its state, log, cancellation and end
//   - node.go, volumes.go and target.go have what every way of migrating does on
//     the node of the target and through the API of Proxmox
//   - choices.go turns the choices of the operator into the new machine
//   - warm.go has a warm migration, which copies a machine that runs, and the
//     other files named warm its parts: when to copy and to cut over, the copy,
//     the sources, the conversion, the test and the clean-up
//   - the other files each have one way of migrating
//
// A run ends in one of four ways. It completes. It fails or is cancelled, and
// then undoes what it made. Or the server stops: then nothing is written or
// undone, because the commands on the node may still run, and the next start
// fails the job. A job never goes on by itself after that. Only what a warm
// migration left at its source and on the node is cleaned up then.
//
// What is undone is only what this run made. A volume counts as made once its
// storage said so. The target machine counts as made once Proxmox said that
// its creation ended well. The source is never deleted. It is powered off only where a way of migrating says so.
//
// Intended differences from Node:
//
//   - A job that was cancelled stays cancelled, whatever a step writes later.
//   - Only the snapshot that a run made is removed from the source. Node removes
//     all snapshots of the machine at the end of a live migration, also those of
//     the customer.
//   - The session of a source is not part of a command on the node, where every
//     process list shows it. It goes there as input, into a file of root.
//   - The passwords of a source are cut out of every line and error.
//   - After a lost answer, a run looks what Proxmox did before it goes on or
//     gives up.
//   - A block of the source that cannot be read ends a warm migration. Node takes
//     it for equal to the target when that one cannot be read either.
//   - A cancellation waits until converted disks are written back. Node stops in
//     the middle and keeps the half-written volume as a whole copy.
//   - The target of a warm migration is never removed once it was started.
//   - A cold migration turns its source off only after every check of the source
//     and the node. Node turns it off first, and leaves it off when a check fails.
//   - A start or a deletion counts once its task has ended well. Node takes its
//     beginning for that.
package engine

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/migrations"
)

// Engine runs the jobs of this server.
type Engine struct {
	*api.Kit
	instance string
	started  time.Time
	ctx      context.Context // the life of the server
	stop     context.CancelFunc
	numbers  numbers

	mu      sync.Mutex
	jobs    map[string]*job
	commons map[string]*common
	sources map[string]string // machines that a warm migration of this server reads, and why
	ended   bool
	running sync.WaitGroup
}

// Register adds the routes of migrations, and the work in the background: the
// jobs, the start of those that wait, and the end of those nobody runs.
func Register(k *api.Kit) {
	e := newEngine(k)
	migrations.Register(k, e)
	k.Background(e.work)
}

func newEngine(k *api.Kit) *Engine {
	e := &Engine{Kit: k, instance: k.Getenv("PROXCENTER_INSTANCE_ID"), started: time.Now(), jobs: map[string]*job{}, commons: map[string]*common{}, sources: map[string]string{}}
	if e.instance == "" {
		e.instance, _ = os.Hostname()
	}
	e.ctx, e.stop = context.WithCancel(context.Background())
	return e
}

// Instance is the name of this server on its jobs.
func (e *Engine) Instance() string { return e.instance }

const (
	firstPump = 5 * time.Second
	pumpEvery = 30 * time.Second
)

// work goes on until the server stops, and then waits for the runs, which end
// at once.
func (e *Engine) work(ctx context.Context) {
	defer func() {
		e.mu.Lock()
		e.ended = true
		e.mu.Unlock()
		e.stop()
		e.running.Wait()
	}()
	swept := e.sweep(ctx, true)
	turn := lease.New(e.DB, e.Getenv, "migration-batches", 3*pumpEvery)
	defer turn.Release()
	wait := time.NewTimer(firstPump)
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
		}
		wait.Reset(pumpEvery)
		// Again and again: a server that this one took over from was alive just now.
		swept = e.sweep(ctx, !swept) || swept
		if mine, err := turn.Take(ctx); err != nil {
			e.Log.Error("cannot take the lease of the migration batches", "error", err)
		} else if mine {
			e.pumpAll(ctx)
		}
	}
}

const (
	abandoned   = 5 * time.Minute
	interrupted = "Migration interrupted: the ProxCenter server running this job stopped (restart, upgrade or crash). It did not complete and can be retried."
)

// sweep fails the jobs that nobody runs: with own those of this server from
// before its start, and those of others that were not touched for a while. A run
// touches its row every minute, and only one server is in charge.
func (e *Engine) sweep(ctx context.Context, own bool) (ok bool) {
	e.mu.Lock()
	here := slices.AppendSeq([]string{}, maps.Keys(e.jobs))
	e.mu.Unlock()
	rows, err := e.DB.Query(ctx, `UPDATE migration_jobs SET status = 'failed', current_step = 'failed', error = $2, completed_at = now() AT TIME ZONE 'UTC', hold_idle_at = NULL, updated_at = now() AT TIME ZONE 'UTC'
		WHERE status NOT IN ('completed', 'failed', 'cancelled', 'queued') AND CASE WHEN owner_instance_id = $1 THEN $5 AND id <> ALL($6) AND coalesce(started_at, created_at) < (now() AT TIME ZONE 'UTC') - $3::interval ELSE updated_at < (now() AT TIME ZONE 'UTC') - $4::interval END RETURNING id`,
		e.instance, interrupted, time.Since(e.started), abandoned, own, here)
	var ended []string
	if err == nil {
		ended, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err != nil {
		e.Log.Error("cannot end the migrations of a server that stopped", "error", err)
		return false
	}
	if len(ended) > 0 {
		e.Log.Warn("ended migrations that a stopped server left", "jobs", len(ended))
		e.background(func() {
			for _, id := range ended {
				e.cleanAfterCrash(id)
			}
		})
	}
	return true
}

// Start runs a job of this server.
func (e *Engine) Start(r *http.Request, id string) { e.launch(id, r, "") }

// launch runs a job in the background. batch is that of the job, or "".
func (e *Engine) launch(id string, r *http.Request, batch string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended || e.jobs[id] != nil {
		return
	}
	j := newJob(e, id)
	j.request = r
	e.jobs[id] = j
	e.running.Go(func() {
		j.run(migrate)
		e.mu.Lock()
		delete(e.jobs, id)
		e.mu.Unlock()
		if batch != "" && e.ctx.Err() == nil {
			e.Pump(batch)
		}
	})
}

// background does something that the server waits for when it stops.
func (e *Engine) background(do func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ended {
		e.running.Go(do)
	}
}

// Why a machine of a source is in use.
const (
	reading  = "a copy"
	cleaning = "a clean-up"
)

// takeSource keeps others from a machine of a source. Otherwise by says who has
// it.
func (e *Engine) takeSource(machine, why string) (by string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if by := e.sources[machine]; by != "" {
		return by
	}
	e.sources[machine] = why
	return ""
}

func (e *Engine) leaveSource(machine string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.sources, machine)
}

// Cancelled tells a run of this server at once that its row says so.
func (e *Engine) Cancelled(id string) {
	e.mu.Lock()
	j := e.jobs[id]
	e.mu.Unlock()
	if j != nil {
		_ = j.look() // for what else the operator asked
		j.cancel()
	}
}

// load reads what the job is about.
func (j *job) load() error {
	var config any
	var kind, sub *string
	var row Choices
	err := j.DB.QueryRow(j.ctx, `SELECT j.tenant_id, j.source_vm_name, j.config, j.source_connection_id, j.source_vm_id, j.target_connection_id, j.target_node, j.target_storage, s.type, s.sub_type FROM migration_jobs j LEFT JOIN "Connection" s ON s.id = j.source_connection_id AND s.tenant_id = j.tenant_id WHERE j.id = $1`, j.id).
		Scan(&j.tenant, &j.name, &config, &row.Source, &row.VM, &row.Target, &row.Node, &row.Storage, &kind, &sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return errCancelled // the row was removed
	}
	if err != nil {
		return err
	}
	if j.want, err = readChoices(config); err != nil {
		return err
	}
	// An old row has less in its settings.
	w := &j.want
	w.Source, w.VM = cmp.Or(w.Source, row.Source), cmp.Or(w.VM, row.VM)
	w.Target, w.Node, w.Storage = cmp.Or(w.Target, row.Target), cmp.Or(w.Node, row.Node), cmp.Or(w.Storage, row.Storage)
	if w.VMName == "" && j.name != nil {
		w.VMName = *j.name
	}
	if j.want.SourceType == "" && kind != nil {
		if j.want.SourceType = *kind; *kind == "vmware" && sub != nil && *sub == "vcenter" {
			j.want.SourceType = "vcenter"
		}
	}
	return nil
}

// migrate does a migration in the way that fits its source.
func migrate(j *job) error {
	if err := j.load(); err != nil {
		j.failed(err)
		return err
	}
	// A warm migration must never get into another way, which would power off a
	// source that runs.
	if j.want.Type != "warm" {
		switch j.want.SourceType {
		case "vcenter", "hyperv", "nutanix":
			return runV2V(j, j.want.SourceType, nil)
		case "vmware", "":
			return runESXi(j)
		case "xcpng":
			return runXen(j)
		}
	}
	if j.want.Type == "warm" {
		switch j.want.SourceType {
		case "vcenter", "vmware", "":
			return runWarm(j, warmFromVMware)
		case "xcpng":
			return runWarm(j, warmFromXen)
		}
	}
	err := errors.New("This way of migrating is not available")
	j.failed(err)
	return err
}

// numbers are the ids of new machines that runs of this server hold while their
// machine does not exist yet, by cluster.
type numbers struct {
	mu   sync.Mutex // held while a cluster is asked, so that two runs never get one number
	held map[string]map[int]string
}

const mostProbes = 200

// reserve finds a free number. next asks the cluster for its next free one, or
// whether a number is free.
func (n *numbers) reserve(ctx context.Context, cluster, job string, next func(context.Context, int) (int, error)) (int, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	id, err := next(ctx, 0)
	if err != nil {
		return 0, err
	}
	probes := 0
	for n.held[cluster][id] != "" {
		for from := id + 1; ; id++ {
			if probes++; probes > mostProbes {
				return 0, errNoNumber(from, id+1)
			}
			free, err := next(ctx, id+1)
			if err == nil {
				id = free
				break
			}
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
		}
	}
	if n.held == nil {
		n.held = map[string]map[int]string{}
	}
	if n.held[cluster] == nil {
		n.held[cluster] = map[int]string{}
	}
	n.held[cluster][id] = job
	return id, nil
}

func (n *numbers) release(job string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, held := range n.held {
		for id, of := range held {
			if of == job {
				delete(held, id)
			}
		}
	}
}
