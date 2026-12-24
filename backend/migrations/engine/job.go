package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// level is how a line of a log is shown.
type level string

const (
	info    level = "info"
	success level = "success"
	warn    level = "warn"
	bad     level = "error"
)

// errCancelled ends a run that the operator cancelled.
var errCancelled = errors.New("Migration cancelled")

// job is one run of a migration. Its context ends only with the server: a
// command that was sent is seen through, and check and sleep notice a
// cancellation between two of them.
type job struct {
	*Engine
	ctx     context.Context
	request *http.Request // whose user the audit rows name, or nil
	id      string
	tenant  string
	name    *string // of the source, as the operator saw it
	after   bool    // it is over, and only cleaned up after
	want    Choices

	secrets []string // to keep out of what is written

	looking   sync.Mutex // so that an old look never replaces a newer one
	mu        sync.Mutex
	cancelled chan struct{} // closed by a cancellation
	signals   signals

	conn  proxmox.Connection // the target
	node  *node
	vmid  int
	made  bool // the target machine is of this run
	disks volumes
}

func newJob(e *Engine, id string) *job {
	return &job{Engine: e, ctx: e.ctx, id: id, cancelled: make(chan struct{})}
}

// cancel tells the run to stop. It may be called more than once.
func (j *job) cancel() {
	j.mu.Lock()
	defer j.mu.Unlock()
	select {
	case <-j.cancelled:
	default:
		close(j.cancelled)
	}
}

// check returns why the run must not go on, or nil.
func (j *job) check() error {
	select {
	case <-j.cancelled:
		return errCancelled
	default:
		return j.ctx.Err()
	}
}

// sleep waits, and returns early when the run must not go on.
func (j *job) sleep(d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-j.cancelled:
		return errCancelled
	case <-j.ctx.Done():
		return j.ctx.Err()
	case <-t.C:
		return nil
	}
}

// wait is sleep for what must be done after a cancellation too.
func (j *job) wait(d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-j.ctx.Done():
		return j.ctx.Err()
	case <-t.C:
		return nil
	}
}

// inTurn takes steps one after another, up to the first that fails.
func inTurn(steps ...func() error) error {
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// hide keeps a secret out of the log, the row and the audit log.
func (j *job) hide(secret string) {
	if len(secret) >= 4 {
		j.mu.Lock()
		j.secrets = append(j.secrets, secret)
		j.mu.Unlock()
	}
}

// hideSession keeps the cookie of a session out, with and without its quotes.
func (j *job) hideSession(cookie string) {
	j.hide(cookie)
	j.hide(unquoted(cookie))
}

func unquoted(cookie string) string { return strings.ReplaceAll(cookie, `"`, "") }

func (j *job) clean(text string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, s := range j.secrets {
		text = strings.ReplaceAll(text, s, "***")
	}
	return strings.ReplaceAll(text, "\x00", "")
}

const open = `status NOT IN ('completed', 'failed', 'cancelled')`

// fields are columns of the row of a job with their new values.
type fields map[string]any

// set changes the state of the job. A job that is over stays as it is, and the
// run then ends as cancelled: only the operator ends a job from outside.
func (j *job) set(status string, more fields) error {
	args, columns := []any{j.id}, ""
	add := func(name string, v any) {
		args = append(args, v)
		columns += fmt.Sprintf("%s = $%d, ", name, len(args))
	}
	if status != "" {
		add("status", status)
		if _, named := more["current_step"]; !named {
			add("current_step", status)
		}
	}
	for name, v := range more {
		add(name, v)
	}
	tag, err := j.DB.Exec(j.ctx, `UPDATE migration_jobs SET `+columns+`updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND `+open, args...)
	if err != nil {
		return fmt.Errorf("write the state of the migration: %w", err)
	}
	if tag.RowsAffected() == 0 {
		j.cancel()
		return errCancelled
	}
	return nil
}

// log adds a line to the log of the job, also when it is over. A line that
// cannot be stored does not stop the run.
func (j *job) log(l level, format string, args ...any) {
	text := format
	if len(args) > 0 {
		text = fmt.Sprintf(format, args...)
	}
	j.append(object{"level": string(l)}, text)
}

// step adds a line that begins a new part of the log.
func (j *job) step(name, title string) { j.append(object{"level": "step", "step": name}, title) }

func (j *job) append(line object, text string) {
	line["msg"], line["ts"] = j.clean(text), time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	_, err := j.DB.Exec(j.ctx, `UPDATE migration_jobs SET logs = CASE WHEN jsonb_typeof(logs) = 'array' THEN logs ELSE '[]' END || jsonb_build_array($2::jsonb || CASE WHEN $3 THEN '{}' ELSE jsonb_build_object('progress', progress) END),
		updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, j.id, line, j.after)
	if err != nil && j.ctx.Err() == nil {
		j.Log.Error("cannot write the log of a migration", "job", j.id, "line", line["msg"], "error", err)
	}
}

// signals are the decisions of the operator on the row.
type signals struct {
	Status        string     `db:"status"`
	Cutover       *time.Time `db:"cutover_requested_at"`
	PowerOff      bool       `db:"power_off"`
	Root          *string    `db:"root_choice"`
	Test          any        `db:"test_request"`
	TestStop      bool       `db:"test_stop"`
	RemovesTarget bool       `db:"cancel_removes_target"`
}

func (j *job) signal() signals {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.signals
}

const (
	signalsEvery = 2 * time.Second
	beatEvery    = time.Minute
)

// look reads the decisions of the operator.
func (j *job) look() error {
	j.looking.Lock()
	defer j.looking.Unlock()
	var s signals
	err := j.DB.QueryRow(j.ctx, `SELECT status, cutover_requested_at, force_poweroff_requested_at IS NOT NULL, root_choice, test_request, test_stop_requested_at IS NOT NULL, cancel_removes_target FROM migration_jobs WHERE id = $1`, j.id).
		Scan(&s.Status, &s.Cutover, &s.PowerOff, &s.Root, &s.Test, &s.TestStop, &s.RemovesTarget)
	if err != nil {
		return err
	}
	j.mu.Lock()
	j.signals = s
	j.mu.Unlock()
	if s.Status == "cancelled" {
		j.cancel()
	}
	return nil
}

// watch reads the decisions of the operator until done is closed, and shows
// other servers that the job is alive.
func (j *job) watch(done <-chan struct{}) {
	signals, beat := time.NewTicker(signalsEvery), time.NewTicker(beatEvery)
	defer signals.Stop()
	defer beat.Stop()
	for {
		select {
		case <-done:
			return
		case <-j.ctx.Done():
			return
		case <-signals.C:
			_ = j.look() // the next look may work
		case <-beat.C:
			_, _ = j.DB.Exec(j.ctx, `UPDATE migration_jobs SET updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND `+open, j.id)
		}
	}
}

// run does the whole migration with steps, and writes how it ended.
func (j *job) run(steps func(*job) error) {
	if _, err := j.DB.Exec(j.ctx, `UPDATE migration_jobs SET cutover_requested_at = NULL, force_poweroff_requested_at = NULL, root_choice = NULL, test_request = NULL, test_stop_requested_at = NULL, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, j.id); err != nil {
		j.Log.Error("cannot start a migration", "job", j.id, "error", err)
	}
	_ = j.look()
	done := make(chan struct{})
	var watching sync.WaitGroup
	watching.Go(func() { j.watch(done) })
	defer func() {
		close(done)
		watching.Wait()
		j.numbers.release(j.id)
	}()

	ended := false
	err := j.guard(func() error {
		err := steps(j)
		ended = true
		return err
	})
	if !ended {
		j.failed(err)
	}
	if err != nil && j.ctx.Err() == nil {
		j.Log.Warn("a migration did not complete", "job", j.id, "error", j.clean(err.Error()))
	}
}

// guard turns a crash of steps into an error, so that what they made is undone.
func (j *job) guard(steps func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			j.Log.Error("a migration crashed", "job", j.id, "panic", v, "stack", string(debug.Stack()))
			err = errors.New("Internal error of the server")
		}
	}()
	return steps()
}

// failed writes why the run ended. What it began must be undone after that,
// and with a context that has not ended. It is false when the server stops:
// then the next start writes the end.
func (j *job) failed(err error) bool {
	if j.ctx.Err() != nil {
		return false
	}
	text := j.clean(err.Error())
	if j.check() != nil {
		if _, err := j.DB.Exec(j.ctx, `UPDATE migration_jobs SET status = 'cancelled', current_step = 'cancelled', error = $2, hold_idle_at = NULL, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND status NOT IN ('completed', 'failed')`, j.id, text); err != nil {
			j.Log.Error("cannot write the end of a migration", "job", j.id, "error", err)
		}
		j.log(warn, "Migration cancelled")
		return true
	}
	if err := j.set("failed", fields{"error": text, "hold_idle_at": nil}); err != nil {
		j.Log.Error("cannot write the end of a migration", "job", j.id, "error", err)
	}
	j.log(bad, "Migration failed: %s", text)
	return true
}

// record writes an audit row about the new machine.
func (j *job) record(e audit.Entry) {
	ctx := j.ctx
	if j.request != nil {
		ctx = context.WithoutCancel(j.request.Context())
	} else {
		e.Tenant = cmp.Or(e.Tenant, j.tenant)
	}
	if _, err := j.Audit.Record(ctx, e); err != nil {
		j.Log.Error("cannot audit a migration", "job", j.id, "error", err)
	}
}

// call is a call of the server itself, for the packages that take one.
func (j *job) call() *api.Call {
	return &api.Call{Kit: j.Kit, R: (&http.Request{Header: http.Header{}}).WithContext(j.ctx)}
}

const (
	kib = 1 << 10
	mib = 1 << 20
	gib = 1 << 30
)

// fixed writes a number with some decimals, as toFixed does.
func fixed(n float64, decimals int) string { return loose.Fixed(n, decimals) }

func inGB(bytes int64) string { return fixed(float64(bytes)/gib, 1) }

// pace words how fast a copy goes, in bytes a second.
func pace(speed float64) string {
	if speed > mib {
		return fixed(speed/mib, 1) + " MB/s"
	}
	return fixed(speed/kib, 0) + " KB/s"
}

// since is how fast bytes were copied since a moment.
func since(bytes int64, start time.Time) string {
	if s := time.Since(start).Seconds(); s > 0 {
		return pace(float64(bytes) / s)
	}
	return pace(0)
}

func seconds(start time.Time) string { return fixed(time.Since(start).Seconds(), 0) }

// part is how much of the whole migration is done when bytes of the disk i of
// n are copied. A copy that runs is never shown as whole.
func part(i, n int, bytes, size int64) int {
	disk := 0.0
	if size > 0 {
		disk = min(round(float64(bytes)/float64(size)*100), 99)
	}
	return int(round(float64(i)/float64(n)*100 + disk/float64(n)))
}

func share(i, n int) int { return int(round(float64(i) / float64(n) * 100)) }

// round rounds half up, as Math.round does.
func round(n float64) float64 { return math.Floor(n + 0.5) }
