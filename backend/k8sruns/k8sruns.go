// Package k8sruns does work on Kubernetes clusters that takes longer than a
// request: charts, add-ons, new clusters, workers, versions and etcd. See
// docs/kubernetes-build.md.
//
// A run is a row of k8s_runs with steps and a log. The package of each area
// says what the steps of its kinds do. Every step first looks at what is there,
// because it may have begun before: a run that failed, was stopped or was
// interrupted can go on from there. It never does so by itself.
//
// A run ends as done, failed, stopped or undone. When the server stops, it ends
// as interrupted, at once or at the next start.
//
// The routes here show the runs of a tenant with the words of the cluster. Some
// work for a tenant happens on machines of the provider, about which it must learn
// nothing. The package of such a kind sets Kind.Row and shows its runs itself.
package k8sruns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The states of a run.
const (
	Running     = "running"
	Done        = "done"
	Failed      = "failed"
	Stopped     = "stopped"
	Interrupted = "interrupted"
	Undone      = "undone"
)

// Kind is one sort of run.
type Kind struct {
	// Do does a step. It looks at what is there before it makes anything.
	Do func(r *Run, step string) error
	// Undo takes a step back, the last one first. Without it, a run cannot be
	// undone.
	Undo func(r *Run, step string) error
	// Resumes says that a run can go on after it ended early.
	Resumes bool
	// May checks the rights to let a run go on, or to undo it. The rights to
	// start one are checked where it is started. A kind has either May or Row.
	May func(c *api.Call, v *View, undo bool) error
	// Row says that the package of the kind shows its runs itself: no route here
	// finds them. It returns the audit row for the end of a run, which goes to the
	// tenant of the run with the status that fits. It must not repeat err, which has
	// the words of Proxmox or Kubernetes. Those are in the lines of the run and in the
	// log of the server. err is nil when the run is done or undone. When the server
	// crashed, the next one asks for the row. Then r has only what is stored of the run:
	// no request, no secret and no Held.
	Row func(r *Run, status string, err error) audit.Entry
	// Hides says that the runs hide what is secret in New.Secret themselves.
	// Otherwise every text in it is kept out of the log.
	Hides bool
	// Ended hears how a run ended, after its row was written.
	Ended func(r *Run, status string)
}

// Step is a part of a run.
type Step struct{ Key, Title string }

// New is a run to start.
type New struct {
	ID                  string // chosen here when empty
	Kind, Title, Target string
	// Tenant is whose run it is, for a kind with Row. Without it, it is the
	// caller's.
	Tenant string
	// Lock names what only one run at a time may work on.
	Lock               string
	Cluster, Namespace string
	Plan               any // shown to nobody, but not encrypted
	Secret             any // encrypted, and deleted when the run is done
	Steps              []Step
}

// Engine runs what this server started.
type Engine struct {
	kit      *api.Kit
	instance string
	started  time.Time
	life     context.Context
	stop     context.CancelFunc
	kinds    map[string]Kind

	mu      sync.Mutex
	open    map[string]*Run
	ended   bool
	running sync.WaitGroup
}

// Of returns the engine of a server.
func Of(k *api.Kit) *Engine {
	return api.Shared(k, func() *Engine {
		e := &Engine{kit: k, instance: k.Getenv("PROXCENTER_INSTANCE_ID"), started: time.Now(), kinds: map[string]Kind{}, open: map[string]*Run{}}
		if e.instance == "" {
			e.instance, _ = os.Hostname()
		}
		e.life, e.stop = context.WithCancel(context.Background())
		return e
	})
}

// Add tells what the runs of a kind do. Call it while routes are registered.
func (e *Engine) Add(name string, k Kind) {
	if _, twice := e.kinds[name]; twice || k.Do == nil || (k.May == nil) == (k.Row == nil) {
		panic("k8sruns: bad kind " + name)
	}
	e.kinds[name] = k
}

var (
	beat    = 5 * time.Second
	silence = time.Minute // of a server that is gone
)

const keepDays = 90

// Work ends what a stopped server left, and waits for the runs when this one
// stops.
func (e *Engine) Work(ctx context.Context) {
	defer func() {
		e.mu.Lock()
		e.ended = true
		e.mu.Unlock()
		e.stop()
		e.running.Wait()
	}()
	e.sweep(ctx, e.started)
	tick := time.NewTicker(silence)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			e.sweep(ctx, time.Time{})
		}
	}
}

// sweep marks the runs that nobody does any more. mine is when this server
// started: its older runs are over. Those that this server still does are not
// touched, however long the database was away.
func (e *Engine) sweep(ctx context.Context, mine time.Time) {
	now := time.Now().UTC()
	at := []string{}
	e.mu.Lock()
	for id := range e.open {
		at = append(at, id)
	}
	e.mu.Unlock()
	rows, err := e.kit.DB.Query(ctx, `UPDATE k8s_runs SET status = 'interrupted', lock = NULL, finished_at = $3, error = $4
		WHERE status = 'running' AND (instance = $1 AND started_at < $2 OR seen_at < $5) AND id <> ALL($6) RETURNING id`,
		e.instance, mine.UTC(), now, interruptedText, now.Add(-silence), at)
	var left []string
	if err == nil {
		left, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err == nil && len(left) > 0 {
		e.kit.Log.Warn("a stopped server left Kubernetes runs", "runs", len(left))
		_, err = e.kit.DB.Exec(ctx, `UPDATE k8s_run_steps SET status = 'interrupted', finished_at = $2 WHERE run_id = ANY($1) AND status = 'running'`, left, now)
		for _, id := range left {
			err = cmp.Or(err, e.lost(ctx, id))
		}
	}
	if err == nil {
		_, err = e.kit.DB.Exec(ctx, `DELETE FROM k8s_runs WHERE status <> 'running' AND finished_at < $1
			AND NOT (kind = 'build' AND status NOT IN ('done', 'undone'))`, now.AddDate(0, 0, -keepDays))
	}
	if err != nil && ctx.Err() == nil {
		e.kit.Log.Error("cannot look after the Kubernetes runs", "error", err)
	}
}

// lost writes the audit row of a run that ended with its server, when its kind has Row.
func (e *Engine) lost(ctx context.Context, id string) error {
	var kind, by, name string
	r := &Run{Call: &api.Call{Kit: e.kit, R: (&http.Request{}).WithContext(ctx)}, ID: id, engine: e, ctx: ctx, through: ctx, halt: make(chan struct{})}
	err := e.kit.DB.QueryRow(ctx, `SELECT kind, undoing, coalesce(started_by, ''), coalesce(started_name, '') FROM k8s_runs WHERE id = $1`, id).Scan(&kind, &r.undo, &by, &name)
	if r.kind = e.kinds[kind]; err != nil || r.kind.Row == nil {
		return err
	}
	if _, err := r.read(); err != nil {
		return err
	}
	r.Caller = principal.Principal{UserID: by, Email: name}
	if name == byToken {
		r.Caller = principal.Principal{TokenID: by}
	}
	r.tell(ctx, Interrupted, r.row(Interrupted, errors.New(interruptedText)))
	return nil
}

const interruptedText = "The server stopped while this was at work. Look at the log, then continue it or undo it."

// ErrBusy says that another run holds the lock.
var ErrBusy = &api.Refusal{Status: http.StatusConflict, Body: web.Error{Error: "run_busy"}}

func busy(err error) error {
	var p *pgconn.PgError
	if errors.As(err, &p) && p.Code == "23505" && p.ConstraintName == "k8s_runs_lock_key" {
		return ErrBusy
	}
	return err
}

// Start stores a run and begins it. before is part of the same transaction, for
// rows that belong to the run. The caller has checked the rights.
func (e *Engine) Start(c *api.Call, n New, before func(pgx.Tx) error) (id string, err error) {
	kind, known := e.kinds[n.Kind]
	if !known {
		return "", fmt.Errorf("k8sruns: no kind %q", n.Kind)
	}
	if n.Tenant != "" && kind.Row == nil {
		return "", fmt.Errorf("k8sruns: a tenant would read the raw words of a run of the kind %q", n.Kind)
	}
	if n.ID == "" {
		n.ID = ids.UUID()
	}
	plan, err := json.Marshal(n.Plan)
	if err != nil {
		return "", err
	}
	var sealed *string
	if n.Secret != nil {
		raw, err := json.Marshal(n.Secret)
		if err != nil {
			return "", err
		}
		text, err := e.kit.Keys.Encrypt(string(raw))
		if err != nil {
			return "", err
		}
		sealed = &text
	}
	now := time.Now().UTC()
	by, name := person(c)
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `INSERT INTO k8s_runs (id, tenant_id, cluster_id, namespace, kind, title, target, works_on, lock, status, plan, secret_enc, started_by, started_name, instance, created_at, started_at, seen_at)
			VALUES ($1, $2, nullif($3, ''), nullif($4, ''), $5, $6, $7, $8, $8, 'running', $9, $10, nullif($11, ''), nullif($12, ''), $13, $14, $14, $14)`,
			n.ID, cmp.Or(n.Tenant, c.Caller.Tenant), n.Cluster, n.Namespace, n.Kind, n.Title, n.Target, n.Lock, plan, sealed, by, name, e.instance, now); err != nil {
			return err
		}
		for i, s := range n.Steps {
			if _, err := tx.Exec(c.Context(), `INSERT INTO k8s_run_steps (run_id, position, key, title) VALUES ($1, $2, $3, $4)`, n.ID, i, s.Key, s.Title); err != nil {
				return err
			}
		}
		if before != nil {
			return before(tx)
		}
		return nil
	})
	if err != nil {
		return "", busy(err)
	}
	return n.ID, e.launch(c, n.ID, kind, false)
}

const byToken = "API token" // the name of who started a run without a user

func person(c *api.Call) (id, name string) {
	if c.Caller.UserID != "" {
		return c.Caller.UserID, c.Caller.Email
	}
	return c.Caller.TokenID, byToken
}

// again lets a run go on, or undoes it.
func (e *Engine) again(c *api.Call, v *View, undo bool) error {
	kind := e.kinds[v.Kind]
	by, name := person(c)
	now := time.Now().UTC()
	tag, err := e.kit.DB.Exec(c.Context(), `UPDATE k8s_runs SET status = 'running', lock = works_on, undoing = $2, stopping = false, error = NULL, finished_at = NULL,
		started_by = nullif($3, ''), started_name = nullif($4, ''), instance = $5, started_at = $6, seen_at = $6 WHERE id = $1 AND status IN ('failed', 'stopped', 'interrupted')`,
		v.ID, undo, by, name, e.instance, now)
	if err != nil {
		return busy(err)
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "run_changed")
	}
	return e.launch(c, v.ID, kind, undo)
}

// launch does a run in the background, as the caller.
func (e *Engine) launch(c *api.Call, id string, kind Kind, undo bool) error {
	r := &Run{engine: e, ID: id, kind: kind, undo: undo, halt: make(chan struct{})}
	call := *c
	call.W = nil
	call.R = audit.Later(c.R)
	r.through = context.WithoutCancel(call.R.Context())
	r.through, r.leave = context.WithCancel(r.through)
	context.AfterFunc(e.life, r.leave)
	r.ctx, r.cancel = context.WithCancel(r.through)
	call.R = call.R.WithContext(r.ctx)
	r.Call = &call
	if err := r.load(); err != nil {
		r.leave()
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		r.leave()
		return api.Refuse(http.StatusServiceUnavailable, "The server is stopping")
	}
	e.open[id] = r
	e.running.Go(func() {
		defer r.leave()
		r.work()
		e.mu.Lock()
		delete(e.open, id)
		e.mu.Unlock()
	})
	return nil
}

// Wait returns when no run is at work, for tests.
func (e *Engine) Wait() { e.running.Wait() }

// Run is a run at work.
type Run struct {
	*api.Call // of who started it. Its context ends when the run is stopped
	ID        string
	Cluster   string // "" until there is one
	Target    string
	// Held is for what a step passes to the next one. It does not outlive the
	// server.
	Held any

	engine  *Engine
	kind    Kind
	undo    bool
	tenant  string
	plan    json.RawMessage
	kept    map[string]json.RawMessage
	secret  string
	ctx     context.Context // ends when the run is stopped
	cancel  context.CancelFunc
	through context.Context // ends only with the server
	leave   context.CancelFunc

	mu      sync.Mutex
	halt    chan struct{}
	secrets []string
}

// ErrStopped ends a run that someone stopped.
var ErrStopped = errors.New("It was stopped")

// read takes what is stored of the run, and returns its secrets as they are stored.
func (r *Run) read() (sealed *string, err error) {
	err = r.DB.QueryRow(r.through, `SELECT tenant_id, coalesce(cluster_id, ''), target, plan, kept, secret_enc FROM k8s_runs WHERE id = $1`, r.ID).Scan(&r.tenant, &r.Cluster, &r.Target, &r.plan, &r.kept, &sealed)
	return sealed, err
}

func (r *Run) load() error {
	sealed, err := r.read()
	if err != nil {
		return err
	}
	if sealed != nil {
		if r.secret, err = r.Keys.Decrypt(*sealed); err != nil {
			return fmt.Errorf("open the secrets of a run: %w", err)
		}
		var v any
		if !r.kind.Hides && json.Unmarshal([]byte(r.secret), &v) == nil {
			r.hideAll(v)
		}
	}
	return nil
}

// hideAll keeps every text in a value out of the log.
func (r *Run) hideAll(v any) {
	switch v := v.(type) {
	case string:
		r.Hide(v)
	case []any:
		for _, one := range v {
			r.hideAll(one)
		}
	case map[string]any:
		for _, one := range v {
			r.hideAll(one)
		}
	}
}

// Plan reads what the run was asked to do.
func (r *Run) Plan(to any) error { return json.Unmarshal(r.plan, to) }

// Secret reads its secrets, with numbers as json.Number where the type leaves
// that open. They are gone once the run is done.
func (r *Run) Secret(to any) error {
	if r.secret == "" {
		return errors.New("the secrets of this run are gone")
	}
	d := json.NewDecoder(strings.NewReader(r.secret))
	d.UseNumber()
	return d.Decode(to)
}

// Keep stores something the run must still know when it goes on later.
func (r *Run) Keep(key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err = r.DB.Exec(r.through, `UPDATE k8s_runs SET kept = kept || jsonb_build_object($2::text, $3::jsonb) WHERE id = $1`, r.ID, key, raw); err != nil {
		return err
	}
	if r.kept == nil {
		r.kept = map[string]json.RawMessage{}
	}
	r.kept[key] = raw
	return nil
}

// Kept reads what Keep stored, and says whether there is anything.
func (r *Run) Kept(key string, to any) bool {
	raw, ok := r.kept[key]
	return ok && json.Unmarshal(raw, to) == nil
}

// Belongs gives the run the cluster it made.
func (r *Run) Belongs(tx pgx.Tx, cluster string) error {
	_, err := tx.Exec(r.through, `UPDATE k8s_runs SET cluster_id = $2 WHERE id = $1`, r.ID, cluster)
	if err == nil {
		r.Cluster = cluster
	}
	return err
}

// Through is a context that a stop does not end, for a change that must be seen
// through once it is sent. It ends when the server stops.
func (r *Run) Through() context.Context { return r.through }

// Late is a context for what is stored after the run, even when the server
// stops.
func (r *Run) Late() context.Context { return context.WithoutCancel(r.through) }

// Check returns why the run must not go on, or nil.
func (r *Run) Check() error {
	select {
	case <-r.halt:
		return ErrStopped
	default:
		return r.through.Err()
	}
}

// Sleep waits, and returns early when the run must not go on.
func (r *Run) Sleep(d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-r.halt:
		return ErrStopped
	case <-r.through.Done():
		return r.through.Err()
	case <-t.C:
		return nil
	}
}

// Until asks again and again until ready says yes. what is in the error when
// the time is over.
func (r *Run) Until(within, every time.Duration, what string, ready func() (bool, error)) error {
	end := time.Now().Add(within)
	for {
		ok, err := ready()
		if ok || err != nil {
			return err
		}
		if err := r.Check(); err != nil {
			return err
		}
		if time.Now().After(end) {
			return fmt.Errorf("%s within %s", what, within)
		}
		if err := r.Sleep(every); err != nil {
			return err
		}
	}
}

func (r *Run) askToStop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-r.halt:
	default:
		close(r.halt)
		r.cancel()
	}
}

// Hide keeps a secret out of the log and the errors.
func (r *Run) Hide(secret string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range append(strings.Split(secret, "\n"), secret) {
		if s = strings.TrimSpace(s); len(s) >= 6 && !strings.HasPrefix(s, "-----") && !slices.Contains(r.secrets, s) {
			r.secrets = append(r.secrets, s)
		}
	}
	slices.SortFunc(r.secrets, func(a, b string) int { return len(b) - len(a) })
}

// Clean takes the secrets out of a text.
func (r *Run) Clean(text string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.secrets {
		text = strings.ReplaceAll(text, s, "***")
	}
	return strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", ""), "\uFFFD")
}

const longestLine = 4000

func (r *Run) line(level, format string, args ...any) {
	text := format
	if len(args) > 0 {
		text = fmt.Sprintf(format, args...)
	}
	if text = r.Clean(text); len(text) > longestLine {
		text = strings.ToValidUTF8(text[:longestLine], "") + "…"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.through), 10*time.Second)
	defer cancel()
	if _, err := r.DB.Exec(ctx, `INSERT INTO k8s_run_lines (run_id, number, at, level, text) SELECT $1, coalesce(max(number), 0) + 1, $2, $3, $4 FROM k8s_run_lines WHERE run_id = $1`,
		r.ID, time.Now().UTC(), level, text); err != nil {
		r.Log.Error("cannot write the log of a Kubernetes run", "run", r.ID, "error", err)
	}
}

// Say adds a line to the log.
func (r *Run) Say(format string, args ...any) { r.line("info", format, args...) }

// Warn adds a line that somebody should read.
func (r *Run) Warn(format string, args ...any) { r.line("warning", format, args...) }

type step struct {
	position    int
	key, status string
	title       string
}

func (r *Run) steps() ([]step, error) {
	rows, err := r.DB.Query(r.through, `SELECT position, key, status, title FROM k8s_run_steps WHERE run_id = $1 ORDER BY position`, r.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (s step, err error) {
		return s, row.Scan(&s.position, &s.key, &s.status, &s.title)
	})
}

func (r *Run) mark(ctx context.Context, position int, status string) error {
	column := "finished_at"
	if status == Running {
		column = "finished_at = NULL, started_at"
	}
	_, err := r.DB.Exec(ctx, `UPDATE k8s_run_steps SET status = $3, `+column+` = $4 WHERE run_id = $1 AND position = $2`, r.ID, position, status, time.Now().UTC())
	return err
}

// work does the steps, and writes how the run ended.
func (r *Run) work() {
	beating := make(chan struct{})
	go func() {
		defer close(beating)
		r.pulse()
	}()
	status, err := r.all()
	r.cancel()
	<-beating
	r.end(status, err)
}

// pulse shows that the run is alive, and hears when someone stops it through
// another server.
func (r *Run) pulse() {
	t := time.NewTicker(beat)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
		}
		var stopping bool
		if err := r.DB.QueryRow(r.ctx, `UPDATE k8s_runs SET seen_at = $2 WHERE id = $1 RETURNING stopping`, r.ID, time.Now().UTC()).Scan(&stopping); err == nil && stopping {
			r.askToStop()
		}
	}
}

func (r *Run) all() (status string, err error) {
	steps, err := r.steps()
	if err != nil {
		return Failed, err
	}
	do, end, after := r.kind.Do, Done, Done
	if r.undo {
		do, end, after = r.kind.Undo, Undone, Undone
		slices.Reverse(steps)
		r.Say("Undoing it")
	}
	for _, s := range steps {
		if s.status == after || r.undo && s.status == "waiting" {
			continue
		}
		if err := r.Check(); err != nil {
			return r.why(err), err
		}
		if err := r.mark(r.through, s.position, Running); err != nil {
			return r.why(err), err
		}
		if !r.undo {
			r.line("step", "%s", s.title)
		}
		err := r.guard(do, s.key)
		now := after
		if err != nil {
			now = r.why(err)
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.through), 10*time.Second)
		marked := r.mark(ctx, s.position, now)
		cancel()
		if err = cmp.Or(err, marked); err != nil {
			return r.why(err), err
		}
	}
	return end, nil
}

// why tells a failure from a stop and from the end of the server.
func (r *Run) why(err error) string {
	switch {
	case r.through.Err() != nil:
		return Interrupted
	case errors.Is(err, ErrStopped), errors.Is(err, context.Canceled) && errors.Is(r.Check(), ErrStopped):
		return Stopped
	}
	return Failed
}

func (r *Run) guard(do func(*Run, string) error, key string) (err error) {
	defer func() {
		if p := recover(); p != nil {
			r.Log.Error("a Kubernetes run broke off", "run", r.ID, "step", key, "panic", p, "stack", string(debug.Stack()))
			err = errors.New("Something went wrong in ProxCenter itself. The log of the server has more.")
		}
	}()
	return do(r, key)
}

// safely calls a function of the kind at the end of a run. A panic there must not end the
// server.
func (r *Run) safely(f func()) {
	defer func() {
		if p := recover(); p != nil {
			r.Log.Error("the end of a Kubernetes run broke off", "run", r.ID, "panic", p, "stack", string(debug.Stack()))
		}
	}()
	f()
}

// row returns the audit row for the end of a run of a kind with Row, or a plain one when
// the kind cannot say it.
func (r *Run) row(status string, err error) audit.Entry {
	e := audit.Entry{Action: "run_" + status, Category: "k8s", ResourceType: "k8s_run", ResourceID: r.ID}
	r.safely(func() { e = r.kind.Row(r, status, err) })
	e.Tenant = r.tenant
	return e
}

// tell writes the audit row for the end of a run. When the provider worked for a tenant,
// the row says who it was, and not from which address and with which browser.
func (r *Run) tell(ctx context.Context, status string, e audit.Entry) {
	e.Status = audit.Failure
	if status == Done || status == Undone {
		e.Status = audit.Success
	}
	if r.Caller.Tenant != r.tenant {
		ctx = context.Background() // knows no request
		e.UserID, e.Email, e.TokenID = r.Caller.UserID, r.Caller.Email, r.Caller.TokenID
	}
	if _, err := r.Audit.Record(ctx, e); err != nil {
		r.Log.Error("cannot write the audit row of a Kubernetes run", "run", r.ID, "error", err)
	}
}

func (r *Run) end(status string, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.through), 10*time.Second)
	defer cancel()
	var text *string
	switch {
	case status == Interrupted:
		s := interruptedText
		text = &s
	case status == Stopped:
		s := ErrStopped.Error() + "."
		text = &s
	case err != nil:
		s := r.Clean(Words(err))
		text = &s
	}
	if text != nil {
		r.line("error", "%s", *text)
	}
	over := status == Done || status == Undone || !r.kind.Resumes
	if _, err := r.DB.Exec(ctx, `UPDATE k8s_runs SET status = $2, error = $3, finished_at = $4, lock = NULL, secret_enc = CASE WHEN $5 THEN NULL ELSE secret_enc END WHERE id = $1`,
		r.ID, status, text, time.Now().UTC(), over); err != nil {
		r.Log.Error("cannot store the end of a Kubernetes run", "run", r.ID, "error", err)
	}
	e := audit.Entry{Action: "run_" + status, Category: "k8s", ResourceType: "k8s_run", ResourceID: r.ID, ResourceName: r.Target, Details: map[string]any{"undo": r.undo, "cluster": r.Cluster}}
	if text != nil {
		e.Error = *text
	}
	if r.kind.Row != nil {
		if text != nil {
			r.Log.Warn("a run ended early", "run", r.ID, "tenant", r.tenant, "target", r.Target, "status", status, "error", *text)
		}
		e = r.row(status, err)
	}
	r.tell(ctx, status, e)
	if r.kind.Ended != nil {
		r.safely(func() { r.kind.Ended(r, status) })
	}
}

// Words is what a user reads about an error.
func Words(err error) string {
	var refused *api.Refusal
	if errors.As(err, &refused) {
		if e, ok := refused.Body.(web.Error); ok {
			return e.Error
		}
	}
	var cluster *k8s.Error
	if errors.As(err, &cluster) && cluster.Message != "" {
		return "The cluster refused: " + cluster.Message
	}
	return err.Error()
}
