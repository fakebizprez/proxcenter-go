package backupjobs

import (
	"bytes"
	"cmp"
	"container/list"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	keptTasks   = 50_000
	maxDays     = 90
	taskLimit   = 1000   // tasks read of a node
	logBatch    = 5000   // lines read at a time
	logMaxLines = 100000 // of a log that never ends
	sameRun     = 600    // seconds between the first and the last task of a run
)

// lru keeps the values used last.
type lru[V any] struct {
	mu    sync.Mutex
	max   int
	order *list.List
	at    map[string]*list.Element
}

type kept[V any] struct {
	key   string
	value V
}

func newLRU[V any](size int) *lru[V] {
	return &lru[V]{max: size, order: list.New(), at: map[string]*list.Element{}}
}

func (l *lru[V]) get(key string) (value V, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.at[key]
	if e == nil {
		return value, false
	}
	l.order.MoveToFront(e)
	return e.Value.(kept[V]).value, true
}

func (l *lru[V]) set(key string, value V) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.at[key]; e != nil {
		l.order.Remove(e)
	}
	l.at[key] = l.order.PushFront(kept[V]{key, value})
	if l.order.Len() > l.max {
		delete(l.at, l.order.Remove(l.order.Back()).(kept[V]).key)
	}
}

// history reads what the tasks of the nodes say about earlier runs. A finished
// task never changes, so it keeps the first line and the result of each.
type history struct {
	lines *lru[string]
	logs  *lru[summary]
}

// taskRow is an entry in the list of tasks of a node.
type taskRow struct {
	UPID    string `json:"upid"`
	Node    string `json:"node"`
	Start   int64  `json:"starttime"`
	End     *int64 `json:"endtime"`
	Status  string `json:"status"`
	TokenID string `json:"tokenid"`
}

func (t taskRow) running() bool {
	return t.Status == "RUNNING" || t.Status == "" && (t.End == nil || *t.End == 0)
}

// facts are what is known of a task. command is nil when its log could not be
// read, and log is nil when it was not needed or could not be read.
type facts struct {
	task    taskRow
	command *invocation
	log     *summary
	unread  bool // the node did not give its log
}

type past struct {
	jobs                   []row
	tasks                  []facts
	unreachable, truncated []string
	since                  int64
	days                   int
}

func clampDays(s string) int {
	if n, ok := leadingInt(s); ok {
		return min(maxDays, max(1, n))
	}
	return 30
}

func (h *history) read(c *api.Call, conn proxmox.Connection, days int) (*past, error) {
	ctx := c.Context()
	p := &past{since: time.Now().Unix() - int64(days)*86400, days: days, unreachable: []string{}, truncated: []string{}}
	var (
		work   sync.WaitGroup
		failed error
	)
	work.Go(func() { p.jobs, failed = proxmox.Get[[]row](ctx, c.Proxmox, conn, "/cluster/backup") })
	nodes, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/nodes")
	work.Wait()
	if err := cmp.Or(failed, err); err != nil {
		return nil, err
	}
	var online []string
	for _, n := range nodes {
		if name := loose.Text(n["node"]); n["status"] == "online" {
			online = append(online, name)
		} else {
			p.unreachable = append(p.unreachable, name)
		}
	}
	perNode, problems := make([][]taskRow, len(online)), make([]error, len(online))
	for i, name := range online {
		work.Go(func() {
			perNode[i], problems[i] = proxmox.Get[[]taskRow](ctx, c.Proxmox, conn,
				fmt.Sprintf("/nodes/%s/tasks?typefilter=vzdump&source=all&since=%d&limit=%d", proxmox.Escape(name), p.since, taskLimit))
		})
	}
	work.Wait()
	for i, name := range online {
		if problems[i] != nil {
			p.unreachable = append(p.unreachable, name)
		}
		if len(perNode[i]) >= taskLimit {
			p.truncated = append(p.truncated, name)
		}
		for _, t := range perNode[i] {
			if t.UPID != "" {
				t.Node = cmp.Or(t.Node, name)
				p.tasks = append(p.tasks, facts{task: t})
			}
		}
	}
	slots := make(chan struct{}, 8)
	for i := range p.tasks {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			h.look(c, conn, &p.tasks[i])
		})
	}
	work.Wait()
	return p, nil
}

// look reads the first line of a task, and the rest only when the list of
// tasks does not tell how it went or which guests it had.
func (h *history) look(c *api.Call, conn proxmox.Connection, f *facts) {
	key := conn.ID + ":" + f.task.UPID
	line, known := h.lines.get(key)
	if !known {
		first, err := readLines(c, conn, f.task.Node, f.task.UPID, 0, 1)
		f.unread = err != nil
		if err != nil || len(first) == 0 || first[0].T == "" {
			return
		}
		line = first[0].T
		h.lines.set(key, line)
	}
	if f.command = parseCommand(line); f.command == nil {
		return
	}
	goesOn := f.task.running()
	if !goesOn && (f.task.Status == "OK" || strings.HasPrefix(f.task.Status, "WARNINGS")) && len(f.command.VMIDs) > 0 {
		return
	}
	if s, known := h.logs.get(key); known && !goesOn {
		f.log = &s
		return
	}
	lines, err := readLog(c, conn, f.task.Node, f.task.UPID)
	if err != nil {
		return
	}
	o := logOptions{Start: f.task.Start, Running: goesOn}
	if !goesOn {
		o.Exit = f.task.Status
	}
	s := parseLog(lines, o).summary()
	if f.log = &s; !goesOn {
		h.logs.set(key, s)
	}
}

func taskPath(node, upid string) string {
	return "/nodes/" + proxmox.Escape(node) + "/tasks/" + proxmox.Escape(upid)
}

func readLines(c *api.Call, conn proxmox.Connection, node, upid string, start, limit int) ([]logLine, error) {
	return proxmox.Get[[]logLine](c.Context(), c.Proxmox, conn, fmt.Sprintf("%s/log?start=%d&limit=%d", taskPath(node, upid), start, limit))
}

func readLog(c *api.Call, conn proxmox.Connection, node, upid string) ([]logLine, error) {
	var all []logLine
	for len(all) < logMaxLines {
		batch, err := readLines(c, conn, node, upid, len(all), logBatch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < logBatch {
			break
		}
	}
	return all[:min(len(all), logMaxLines)], nil
}

type runTask struct {
	Node   string `json:"node"`
	UPID   string `json:"upid"`
	Status string `json:"status"`
	Start  int64  `json:"start"`
	End    *int64 `json:"end"`
	VMIDs  []int  `json:"vmids"`
	NoLog  bool   `json:"logUnavailable"`
}

type detail struct {
	Step   string  `json:"step,omitempty"`
	Failed int     `json:"failed"`
	Total  int     `json:"total"`
	Reason *string `json:"reason,omitempty"`
}

// pastRun is one run of a job: a task on each node that took part.
type pastRun struct {
	ID       string    `json:"id"`
	Start    int64     `json:"start"`
	End      *int64    `json:"end"`
	Duration *int64    `json:"durationSec"`
	Origin   string    `json:"origin"`
	Status   string    `json:"status"`
	Detail   detail    `json:"statusDetail"`
	Shared   []string  `json:"sharedWith,omitempty"` // other jobs that could have started it
	Tasks    []runTask `json:"tasks"`
}

type runs struct {
	Last *pastRun  `json:"lastRun"`
	Runs []pastRun `json:"runs"`
}

type jobRuns struct {
	ID   string `json:"jobId"`
	Pool any    `json:"pool"`
	Next any    `json:"nextRun"`
	runs
	// Hidden says that there are runs which the tenant does not see, because of a guest
	// that is not in its pool, or not any more.
	Hidden bool `json:"runsHidden,omitempty"`
}

type window struct {
	Since int64 `json:"since"`
	Days  int   `json:"days"`
}

type overview struct {
	Jobs        []jobRuns `json:"jobs"`
	Manual      runs      `json:"manual"` // of no job that is known
	Unreachable []string  `json:"unreachableNodes"`
	Truncated   []string  `json:"truncatedNodes"`
	Window      window    `json:"window"`
	// Unread says that a node of the tenant did not tell everything, but not which one.
	Unread bool `json:"unread,omitempty"`
}

func (f facts) vmids() []int {
	if f.log != nil && len(f.log.guests) > 0 {
		out := make([]int, len(f.log.guests))
		for i, g := range f.log.guests {
			out[i] = g.VMID
		}
		return out
	}
	if f.command != nil {
		return f.command.VMIDs
	}
	return []int{}
}

// results are how the guests of a task fared.
func (f facts) results() []result {
	if f.log != nil && (len(f.log.guests) > 0 || f.task.running()) {
		return f.log.guests
	}
	if f.task.running() {
		return nil
	}
	state := ""
	switch {
	case f.task.Status == "OK":
		state = ok
	case strings.HasPrefix(f.task.Status, "WARNINGS"):
		state = okWarnings
	default:
		reason := &f.task.Status
		if f.log != nil && f.log.err != nil {
			reason = f.log.err
		}
		return []result{{Status: failed, Reason: reason}}
	}
	return slices.Repeat([]result{{Status: state}}, max(len(f.vmids()), 1))
}

// verdict sums up a run.
func verdict(group []facts) (string, detail) {
	var all []result
	goesOn := false
	for _, f := range group {
		all = append(all, f.results()...)
		goesOn = goesOn || f.task.running()
	}
	with := func(status string) []result {
		return slices.DeleteFunc(slices.Clone(all), func(r result) bool { return r.Status != status })
	}
	broken, post := with(failed), with(postStepFailed)
	d := detail{Failed: len(broken), Total: len(all)}
	switch {
	case goesOn:
		return running, d
	case len(broken) > 0:
		d.Reason = broken[0].Reason
		if len(broken) == len(all) {
			return failed, d
		}
		return "partial", d
	case len(post) > 0:
		d.Failed, d.Reason = len(post), post[0].Reason
		for i, r := range post {
			step := "other"
			if r.Step != nil {
				step = *r.Step
			}
			if i > 0 && step != d.Step {
				step = "other"
			}
			d.Step = step
		}
		return postStepFailed, d
	case len(with(okWarnings)) > 0:
		return "warning", d
	}
	return ok, d
}

func summarize(group []facts, shared map[string][]string) pastRun {
	r := pastRun{ID: group[0].task.UPID, Start: group[0].task.Start, Origin: "scheduled", End: new(int64(math.MinInt64))}
	for _, f := range group {
		t := runTask{Node: f.task.Node, UPID: f.task.UPID, Status: f.task.Status, Start: f.task.Start, End: f.task.End, VMIDs: f.vmids(), NoLog: f.command == nil}
		if f.task.running() {
			t.Status = running
		}
		r.Tasks = append(r.Tasks, t)
		r.Start = min(r.Start, t.Start)
		if t.End == nil || r.End == nil {
			r.End = nil
		} else {
			r.End = new(max(*r.End, *t.End))
		}
		if f.command == nil || !f.command.Quiet || f.task.TokenID != "" {
			r.Origin = "manual"
		}
		for _, id := range shared[f.task.UPID] {
			if !slices.Contains(r.Shared, id) {
				r.Shared = append(r.Shared, id)
			}
		}
	}
	if r.End != nil {
		r.Duration = new(*r.End - r.Start)
	}
	r.Status, r.Detail = verdict(group)
	return r
}

// grouped puts the tasks of a job that began together into one run. A node
// has one task in a run, so a second one begins another.
func grouped(tasks []facts) [][]facts {
	slices.SortStableFunc(tasks, func(a, b facts) int { return cmp.Compare(a.task.Start, b.task.Start) })
	var out [][]facts
	for _, f := range tasks {
		if n := len(out); n > 0 {
			g := out[n-1]
			if f.task.Start-g[0].task.Start < sameRun && !slices.ContainsFunc(g, func(o facts) bool { return o.task.Node == f.task.Node }) {
				out[n-1] = append(g, f)
				continue
			}
		}
		out = append(out, []facts{f})
	}
	return out
}

func newest(groups [][]facts, shared map[string][]string) runs {
	r := runs{Runs: []pastRun{}}
	for _, g := range groups {
		r.Runs = append(r.Runs, summarize(g, shared))
	}
	slices.SortStableFunc(r.Runs, func(a, b pastRun) int { return cmp.Compare(b.Start, a.Start) })
	if len(r.Runs) > 0 {
		r.Last = &r.Runs[0]
	}
	return r
}

// overview gives each task to the job that started it. keep drops tasks before
// that, so that nothing in the result comes from them.
func (p *past) overview(keep func(facts) bool) overview {
	type candidate struct {
		id string
		in *invocation
	}
	var jobs []candidate
	for _, j := range p.jobs {
		jobs = append(jobs, candidate{loose.Text(j["id"]), ofJob(j)})
	}
	slices.SortStableFunc(jobs, func(a, b candidate) int { return loose.Compare(a.id, b.id) })
	perJob, shared, manual := map[string][]facts{}, map[string][]string{}, [][]facts{}
	for _, f := range p.tasks {
		if keep != nil && !keep(f) {
			continue
		}
		var ids []string
		for _, j := range jobs {
			if f.command != nil && j.in.started(f.command) {
				ids = append(ids, j.id)
			}
		}
		if len(ids) == 0 {
			manual = append(manual, []facts{f})
			continue
		}
		perJob[ids[0]] = append(perJob[ids[0]], f)
		shared[f.task.UPID] = ids[1:]
	}
	o := overview{Jobs: []jobRuns{}, Manual: newest(manual, shared), Unreachable: p.unreachable, Truncated: p.truncated, Window: window{p.since, p.days}}
	for _, j := range p.jobs {
		r := jobRuns{ID: loose.Text(j["id"]), runs: newest(grouped(perJob[loose.Text(j["id"])]), shared)}
		if loose.Truthy(j["pool"]) {
			r.Pool = loose.Text(j["pool"])
		}
		if n, isNumber := j["next-run"].(float64); isNumber {
			r.Next = n
		}
		o.Jobs = append(o.Jobs, r)
	}
	return o
}

// theirs is what a tenant with virtual datacenters may know: its pools, and
// which guest is in which pool.
type theirs struct {
	pools tenant.Set
	pool  map[int]string
}

func (t theirs) owns(vmid int) bool { return t.pool[vmid] != "" && t.pools.Has(t.pool[vmid]) }

// judged reports whether the guests seen so far say whose a running task is.
// One for all guests, or for another pool, can still come to those of others.
func (t theirs) judged(in *invocation) bool {
	return in != nil && !in.All && (in.Pool == "" || t.pools.Has(in.Pool))
}

func (t theirs) task(f facts) bool {
	vmids := f.vmids()
	return (!f.task.running() || t.judged(f.command)) && len(vmids) > 0 && !slices.ContainsFunc(vmids, func(id int) bool { return !t.owns(id) })
}

// lacks reports whether a job has a run that the tenant does not see, although one of
// its guests or its pool was in it.
func (t theirs) lacks(job *invocation, tasks []facts) bool {
	return slices.ContainsFunc(tasks, func(f facts) bool {
		return f.command != nil && job.started(f.command) && !t.task(f) && (f.command.Pool != "" && t.pools.Has(f.command.Pool) || slices.ContainsFunc(f.vmids(), t.owns))
	})
}

// overview leaves out the jobs and tasks of others, the names of their jobs,
// and which nodes have trouble. Node says nothing about what it leaves out, so a job
// that ran looks like one that never did.
func (t theirs) overview(p *past, v view) overview {
	o := p.overview(t.task)
	o.Unread = slices.ContainsFunc(slices.Concat(o.Unreachable, o.Truncated), v.part.Nodes.Has) ||
		slices.ContainsFunc(p.tasks, func(f facts) bool { return f.unread && v.part.Nodes.Has(f.task.Node) })
	o.Unreachable, o.Truncated = []string{}, []string{}
	mine := []jobRuns{}
	for i, j := range o.Jobs {
		if v.owns(p.jobs[i]) {
			j.Hidden = t.lacks(ofJob(p.jobs[i]), p.tasks)
			mine = append(mine, j)
		}
	}
	o.Jobs = mine
	for _, list := range append([][]pastRun{o.Manual.Runs}, runsOf(mine)...) {
		for i := range list {
			list[i].Shared = nil
		}
	}
	return o
}

func runsOf(jobs []jobRuns) (out [][]pastRun) {
	for _, j := range jobs {
		out = append(out, j.Runs)
	}
	return out
}

func (o overview) has(node, upid string) bool {
	return slices.ContainsFunc(append(runsOf(o.Jobs), o.Manual.Runs), func(list []pastRun) bool {
		return slices.ContainsFunc(list, func(r pastRun) bool {
			return slices.ContainsFunc(r.Tasks, func(t runTask) bool { return t.Node == node && t.UPID == upid })
		})
	})
}

func theirsOf(c *api.Call, conn proxmox.Connection, v view) (theirs, error) {
	all, err := guests(c, conn)
	if err != nil {
		return theirs{}, err
	}
	t := theirs{v.pools, map[int]string{}}
	for _, r := range all {
		if id, isNumber := loose.Whole(r["vmid"]); isNumber {
			t.pool[id] = loose.Text(r["pool"])
		}
	}
	return t, nil
}

// withoutHosts replaces the names of hosts in every text, but not in the
// fields named keep, which the caller sends back.
func withoutHosts(v any, hosts []string, keep ...string) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var plain any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&plain); err != nil {
		return nil, err
	}
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			return proxmox.HideHosts(v, hosts)
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case row:
			for k := range v {
				if !slices.Contains(keep, k) {
					v[k] = walk(v[k])
				}
			}
		}
		return v
	}
	return walk(plain), nil
}

func (h *history) runs(c *api.Call) error {
	if err := c.Can("backup.job.view", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	v, err := viewOf(c, false)
	if err != nil {
		return err
	}
	p, err := h.read(c, conn, clampDays(c.R.URL.Query().Get("days")))
	if err != nil {
		return err
	}
	if !v.masked {
		return c.JSON(http.StatusOK, data{p.overview(nil)})
	}
	t, err := theirsOf(c, conn, v)
	if err != nil {
		return err
	}
	shown, err := withoutHosts(t.overview(p, v), conn.HideHosts, "node", "upid", "id", "jobId")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{shown})
}

type taskDetail struct {
	Task struct {
		Node   string `json:"node"`
		UPID   string `json:"upid"`
		Status string `json:"status"`
		Start  *int64 `json:"start"`
		End    *int64 `json:"end"`
		User   any    `json:"user"`
	} `json:"task"`
	Log   *taskLog `json:"log"`
	Total int      `json:"totalLines"`
}

var errNoTask = api.Refuse(http.StatusNotFound, "Task not found")

// task shows one task of a run, with its log split by guest.
func (h *history) task(c *api.Call) error {
	id, node, upid := c.Param("id"), c.Param("node"), c.Param("upid")
	if strings.Contains(upid, "%") {
		return api.Refuse(http.StatusBadRequest, "Malformed UPID")
	}
	if parts := strings.Split(upid, ":"); len(parts) < 6 || parts[0] != "UPID" || parts[1] != node || parts[5] != "vzdump" {
		return api.Refuse(http.StatusBadRequest, "Not a vzdump task of this node")
	}
	if err := c.Can("backup.job.view", authz.Connection(id)); err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	v, err := viewOf(c, false)
	if err != nil {
		return err
	}
	if !v.masked {
		d, err := readTask(c, conn, node, upid)
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, data{d})
	}
	t, err := theirsOf(c, conn, v)
	if err != nil {
		return err
	}
	visible := false
	days := clampDays(c.R.URL.Query().Get("days"))
	for _, n := range slices.Compact([]int{days, maxDays}) {
		p, err := h.read(c, conn, n)
		if err != nil {
			return err
		}
		if visible = t.overview(p, v).has(node, upid); visible {
			break
		}
	}
	if !visible {
		return errNoTask
	}
	d, err := readTask(c, conn, node, upid)
	if err != nil {
		return err
	}
	// The task may have gone on since the look at its history.
	if slices.ContainsFunc(d.Log.Guests, func(g *section) bool { return !t.owns(g.VMID) }) ||
		d.Task.Status == running && (d.Log.Command == nil || !t.judged(parseCommand(*d.Log.Command))) {
		return errNoTask
	}
	shown, err := withoutHosts(d, conn.HideHosts, "node", "upid")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{shown})
}

func readTask(c *api.Call, conn proxmox.Connection, node, upid string) (*taskDetail, error) {
	type clock struct {
		Zone  string   `json:"timezone"`
		UTC   *float64 `json:"time"`
		Local *float64 `json:"localtime"`
	}
	var (
		at   clock
		work sync.WaitGroup
	)
	work.Go(func() { // without it, the log gives a guess
		at, _ = proxmox.Get[clock](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/time")
	})
	status, err := proxmox.Get[struct {
		Status string  `json:"status"`
		Exit   *string `json:"exitstatus"`
		Start  *int64  `json:"starttime"`
		End    *int64  `json:"endtime"`
		User   any     `json:"user"`
	}](c.Context(), c.Proxmox, conn, taskPath(node, upid)+"/status")
	work.Wait()
	if err != nil {
		return nil, err
	}
	lines, err := readLog(c, conn, node, upid)
	if err != nil {
		return nil, err
	}
	o := logOptions{Running: status.Status == running}
	if status.Exit != nil {
		o.Exit = *status.Exit
	}
	if status.Start != nil {
		o.Start = *status.Start
		if offset, known := zoneOffset(at.Zone, o.Start); known {
			o.Offset = &offset
		}
	}
	if o.Offset == nil && at.UTC != nil && at.Local != nil {
		o.Offset = new(int64(*at.Local - *at.UTC))
	}
	d := &taskDetail{Log: parseLog(lines, o), Total: len(lines)}
	d.Task.Node, d.Task.UPID, d.Task.Status, d.Task.Start, d.Task.End, d.Task.User = node, upid, o.Exit, status.Start, status.End, status.User
	if o.Running {
		d.Task.Status = running
	}
	return d, nil
}
