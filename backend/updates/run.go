package updates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// pace says how often a run looks and how long it waits. Tests are quicker.
type pace struct {
	look, task, touch                      time.Duration
	move, away, install, silent, boot, osd time.Duration
	heal, shutdown                         time.Duration
}

var usual = pace{
	look: 10 * time.Second, task: 3 * time.Second, touch: 30 * time.Second,
	move: 4 * time.Hour, away: 4 * time.Hour, install: 2 * time.Hour, silent: 10 * time.Minute, boot: 30 * time.Minute, osd: 15 * time.Minute,
	heal: time.Hour, shutdown: 10 * time.Minute,
}

const abandoned = 3 * time.Minute // without a touch, nobody runs a run

// runner has the runs of this server.
type runner struct {
	*api.Kit
	owner string
	pace  pace
	// shell sends a command to a node. Tests replace it.
	shell func(ctx context.Context, conn proxmox.Connection, node string, sure bool, command nodessh.Command) (string, error)

	cards func() []string // the addresses of the network cards of this server

	ctx  context.Context // the life of the server
	stop context.CancelFunc
	mu   sync.Mutex
	over bool
	busy sync.WaitGroup
}

func newRunner(k *api.Kit) *runner {
	r := &runner{Kit: k, owner: k.Getenv("PROXCENTER_INSTANCE_ID"), pace: usual}
	if r.owner == "" {
		r.owner, _ = os.Hostname()
	}
	r.shell, r.cards = r.overSSH, ownCards
	r.ctx, r.stop = context.WithCancel(context.Background())
	return r
}

func ownCards() (out []string) {
	cards, _ := net.Interfaces()
	for _, c := range cards {
		if c.Flags&net.FlagLoopback == 0 {
			out = append(out, strings.ToLower(c.HardwareAddr.String()))
		}
	}
	return out
}

// work marks the runs that nobody runs any more, until the server stops. Then it
// waits for its own, which end at once.
func (r *runner) work(ctx context.Context) {
	defer func() {
		r.mu.Lock()
		r.over = true
		r.mu.Unlock()
		r.stop()
		r.busy.Wait()
	}()
	// Whatever this server ran before it started is over.
	r.sweep(ctx, `owner = $1 OR touched_at < $2`)
	lease.Every(ctx, time.Minute, time.Minute, func(ctx context.Context) { r.sweep(ctx, `owner <> $1 AND touched_at < $2`) })
}

const stopped = "The server stopped while this ran. Look at the node, and then continue."

func (r *runner) sweep(ctx context.Context, which string) {
	_, err := r.DB.Exec(ctx, `UPDATE cluster_runs SET status = 'interrupted', problem = $3 WHERE status = 'running' AND (`+which+`)`, r.owner, time.Now().UTC().Add(-abandoned), stopped)
	if err != nil && ctx.Err() == nil {
		r.Log.Error("cannot look for runs that nobody runs", "error", err)
	}
}

// launch runs a run that was just marked as running by this server.
func (r *runner) launch(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over {
		return // the next start marks it as interrupted
	}
	r.busy.Go(func() {
		ctx, cancel := context.WithCancel(r.ctx)
		defer cancel()
		j := &job{runner: r, stopRun: cancel}
		if err := j.open(ctx, id); err != nil {
			r.Log.Error("cannot begin a run", "run", id, "error", err)
			r.sweepOne(id)
			return
		}
		go j.touch(ctx)
		j.finish(j.all(ctx))
	})
}

func (r *runner) sweepOne(id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 5*time.Second)
	defer cancel()
	_, _ = r.DB.Exec(ctx, `UPDATE cluster_runs SET status = 'interrupted', problem = $3 WHERE id = $1 AND owner = $2 AND status = 'running'`, id, r.owner, "The run could not begin. The log of the server has the reason.")
}

// job is a run at work.
type job struct {
	*runner
	run
	conn    proxmox.Connection
	stopRun context.CancelFunc
}

func (j *job) open(ctx context.Context, id string) error {
	rows, err := j.DB.Query(ctx, `SELECT `+columns+joined+`WHERE r.id = $1`, id)
	if err != nil {
		return err
	}
	if j.run, err = pgx.CollectExactlyOneRow(rows, scan); err != nil {
		return err
	}
	if j.Kind == backup {
		j.conn, err = j.Loader.PBS(ctx, proxmox.System(j.Tenant), j.Connection)
	} else {
		j.conn, err = j.Loader.PVE(ctx, proxmox.System(j.Tenant), j.Connection)
	}
	return err
}

var errLost = errors.New("another server took this run")

// touch shows others that this server runs the run, and stops it when it no
// longer may.
func (j *job) touch(ctx context.Context) {
	lease.Every(ctx, j.pace.touch, j.pace.touch, func(ctx context.Context) {
		tag, err := j.DB.Exec(ctx, `UPDATE cluster_runs SET touched_at = $3 WHERE id = $1 AND owner = $2 AND status = 'running'`, j.ID, j.owner, time.Now().UTC())
		if err == nil && tag.RowsAffected() == 0 {
			j.stopRun()
		}
	})
}

// save stores the state of the nodes. A run whose state cannot be stored must
// not go on, because nobody could take back what it does.
func (j *job) save(ctx context.Context) error {
	nodes, err := json.Marshal(j.Nodes)
	if err != nil {
		return err
	}
	err = j.DB.QueryRow(ctx, `UPDATE cluster_runs SET nodes = $3, touched_at = $4 WHERE id = $1 AND owner = $2 AND status = 'running' RETURNING halt`, j.ID, j.owner, nodes, time.Now().UTC()).Scan(&j.Halt)
	if errors.Is(err, pgx.ErrNoRows) {
		return errLost
	}
	if err != nil {
		return fmt.Errorf("the state of the run cannot be stored: %w", err)
	}
	return nil
}

func (j *job) say(ctx context.Context, node, text string, values ...any) {
	if len(values) > 0 {
		text = fmt.Sprintf(text, values...)
	}
	if _, err := j.DB.Exec(context.WithoutCancel(ctx), `INSERT INTO cluster_run_lines (run_id, at, node, text) VALUES ($1, $2, $3, $4)`, j.ID, time.Now().UTC(), node, text); err != nil {
		j.Log.Error("cannot write the log of a run", "run", j.ID, "error", err)
	}
}

// pause ends the work of a run without an error: somebody has to look.
type pause struct{ why string }

func (p pause) Error() string { return p.why }

// all takes the nodes in turn. It returns nil when nothing is left to do.
func (j *job) all(ctx context.Context) error {
	if j.Kind == backup {
		if j.Ending {
			return nil // it sets nothing that would have to be taken back
		}
		return j.server(ctx, j.Nodes[0])
	}
	if j.Ending {
		return j.takeBack(ctx)
	}
	for i, n := range j.Nodes {
		if n.State == finished || n.State == current {
			continue
		}
		if j.Halt {
			return errHalted
		}
		if err := j.one(ctx, n); err != nil {
			return err
		}
		left := i < len(j.Nodes)-1
		if left && !j.Halt && n.State == finished && (j.Choices.Ask == "every" || j.Choices.Ask == "first" && j.finishedNodes() == 1) {
			return pause{n.Name + " is done. Look whether all is well before the next node."}
		}
		if left && j.Halt {
			return errHalted
		}
	}
	return nil
}

var errHalted = errors.New("stopped")

func (j *job) finishedNodes() (n int) {
	for _, s := range j.Nodes {
		if s.State == finished {
			n++
		}
	}
	return n
}

// finish writes how the work ended. A run that the server left stays with what
// it had, and waits.
func (j *job) finish(err error) {
	status, problem, over := done, "", true
	var p pause
	switch {
	case j.runner.ctx.Err() != nil:
		status, problem, over = interrupted, stopped, false
	case errors.Is(err, errHalted), err == nil && j.Ending:
		status = ended
	case errors.As(err, &p):
		status, problem, over = waiting, p.why, false
	case err != nil:
		status, problem, over = failed, sentence(err.Error()), false
	}
	ctx := context.WithoutCancel(j.runner.ctx)
	// While the end is not stored, nobody can go on with the run.
	mine, err := j.close(ctx, status, problem, over)
	for err != nil {
		j.Log.Error("cannot store how a run ended", "run", j.ID, "error", err)
		select {
		case <-j.runner.ctx.Done():
			return // the next start marks it as interrupted
		case <-time.After(j.pace.look):
		}
		mine, err = j.close(ctx, status, problem, over)
	}
	if !mine {
		return // it is not ours any more
	}
	j.say(ctx, "", map[string]string{
		done: map[bool]string{true: "The server is done.", false: "All nodes are done."}[j.Kind == backup], ended: "The run has ended.", waiting: "Waiting. " + problem, failed: "Stopped. " + problem, interrupted: problem,
	}[status])
}

// close writes how a run ended. Taking back that failed goes on as that.
func (j *job) close(ctx context.Context, status, problem string, over bool) (mine bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tag, err := j.DB.Exec(ctx, `UPDATE cluster_runs SET status = $3, problem = $4, ending = ending AND $3 IN ('interrupted', 'failed'), finished_at = CASE WHEN $5 THEN $6::timestamp END, touched_at = $6::timestamp
		WHERE id = $1 AND owner = $2 AND status = 'running'`, j.ID, j.owner, status, problem, over, time.Now().UTC())
	return err == nil && tag.RowsAffected() == 1, err
}

// sentence makes an error readable as one.
func sentence(text string) string {
	if text == "" {
		return text
	}
	if text[0] >= 'a' && text[0] <= 'z' {
		text = string(text[0]-32) + text[1:]
	}
	if last := text[len(text)-1]; last != '.' && last != '!' && last != '?' {
		text += "."
	}
	return text
}

// until looks again and again whether something is so. A look that fails is
// tried again, because a cluster does not always answer while a node restarts.
func (j *job) until(ctx context.Context, limit time.Duration, late string, look func() (bool, error)) error {
	var last error
	for start := time.Now(); ; {
		so, err := look()
		var final fatal
		if errors.As(err, &final) {
			return final.error
		}
		if err == nil && so {
			return nil
		}
		last = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(start) >= limit {
			if last != nil {
				return fmt.Errorf("%s. The last look failed: %w", late, last)
			}
			return errors.New(late)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(j.pace.look):
		}
	}
}

// fatal is an error that waiting does not help against.
type fatal struct{ error }
