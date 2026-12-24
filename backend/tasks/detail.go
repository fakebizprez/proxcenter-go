package tasks

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	linesAtOnce = 5000    // lines of a log read at once, and shown at most
	mostLines   = 100_000 // of one log
	tailLines   = 50      // read at most to follow a task
)

var upidForm = regexp.MustCompile(`^UPID:[^\s/%?#]+$`)

// ref names one task. from is the node in its UPID, which is the one that runs
// it: another node knows nothing about it.
type ref struct {
	*api.Call
	connection, node, upid string
	from, kind, vmid       string
	hexStart               string
	open                   proxmox.Connection
}

func fromPath(c *api.Call) (*ref, error) {
	r := &ref{Call: c, connection: c.Param("connectionId"), node: c.Param("node"), upid: c.Param("upid")}
	if _, err := nodessh.NodeName(r.node); err != nil || !upidForm.MatchString(r.upid) {
		return nil, api.Refuse(http.StatusBadRequest, "Invalid task")
	}
	// UPID:node:pid:pstart:starttime:type:id:user:
	parts := append(strings.Split(r.upid, ":"), make([]string, 7)...)
	r.from, r.hexStart, r.kind = parts[1], parts[4], parts[5]
	if parts[6] != "" && strings.Trim(parts[6], "0123456789") == "" {
		r.vmid = parts[6]
	}
	return r, nil
}

func (r *ref) path() string {
	return "/nodes/" + proxmox.Escape(r.node) + "/tasks/" + proxmox.Escape(r.upid)
}

// mayRead lets a caller read a task who may see its connection. A user may also
// read the tasks of a guest or node they see.
func (r *ref) mayRead() error {
	refused := r.Can(view, authz.Connection(r.connection))
	if refusal := (*api.Refusal)(nil); r.Caller.Kind != principal.Session || !errors.As(refused, &refusal) || r.from != r.node {
		return refused
	}
	grants, err := r.Grants()
	if err != nil {
		return err
	}
	if grants.Can("node.view", authz.Node(r.connection, r.node)) {
		return nil
	}
	if r.vmid == "" {
		return refused
	}
	const seeGuest = "vm.view"
	only := guestType(r.kind)
	for _, kind := range []string{"qemu", "lxc"} {
		if (only == "" || only == kind) && grants.Can(seeGuest, authz.VM(r.connection, r.node, kind, r.vmid)) {
			return nil
		}
	}
	// A migration moves the guest after its task ran, and only the cluster
	// knows its tags and pool.
	if !tenant.ScopeOf(grants, seeGuest).MayShowGuests(r.connection) {
		return refused
	}
	open, err := fleet.Open(r.Context(), r.Kit, r.connection)
	var rows []fleet.Row
	if err == nil {
		rows, err = fleet.Rows(r.Context(), r.Kit, open, "/cluster/resources?type=vm")
	}
	if err != nil {
		r.Log.Warn("cannot look up the guest of a task", "connection", r.connection, "error", err)
		return refused
	}
	guest := byNumber(rows)[r.vmid]
	if guest != nil && (only == "" || only == guest["type"]) && tenant.CanGuest(grants, seeGuest, r.connection, fleet.Text(guest["node"]), guest) {
		return nil
	}
	return refused
}

// inTenant opens the connection. A tenant with a virtual datacenter gets only
// the tasks of its own guests and those it started, such as the deletion of a
// guest that is gone.
func (r *ref) inTenant() (err error) {
	if r.open, err = r.PVE(r.connection); err != nil {
		return err
	}
	unknown := api.Refuse(http.StatusServiceUnavailable, "Unable to verify guest vDC scope")
	infra, err := r.Infra()
	if err != nil {
		r.Log.Error("cannot read the tenant", "error", err)
		return unknown
	}
	if _, masked := infra.Mask(); !masked {
		return nil
	}
	outside := api.Refuse(http.StatusForbidden, "Task outside your vDC scope")
	if r.from != r.node {
		return outside
	}
	if r.vmid != "" {
		err := infra.CheckGuests(r.Context(), r.Clusters(), tenant.GuestCheck{Connection: r.connection, Node: r.node, AnyType: true, AllowMoved: true, VMIDs: []string{r.vmid}})
		refusal := (*tenant.Refusal)(nil)
		if err == nil || !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden && refusal.Status != http.StatusNotFound {
			return err
		}
	}
	mine, err := r.started()
	if err != nil {
		r.Log.Error("cannot read who started a task", "error", err)
		return unknown
	}
	if !mine {
		return outside
	}
	return nil
}

// started reports whether the caller started the task. It reads only audit rows
// whose task ProxCenter wrote itself: others hold what a tenant sent.
func (r *ref) started() (mine bool, err error) {
	if r.Caller.Kind == principal.Token {
		err = r.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM audit_logs WHERE action = 'apitoken.write' AND api_token_id = $1 AND tenant_id = $2
			AND (details->>'upid' = $3 OR details->'upids' @> to_jsonb(ARRAY[$3::text])))`, r.Caller.TokenID, r.Caller.Tenant, r.upid).Scan(&mine)
	} else {
		err = r.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM audit_logs WHERE action = 'delete' AND resource_type IN ('qemu', 'lxc') AND tenant_id = $1
			AND details->>'upid' = $2)`, r.Caller.Tenant, r.upid).Scan(&mine)
	}
	return mine, err
}

type logLine struct {
	Number int64  `json:"n"`
	Text   string `json:"t"`
}

func logLines(data json.RawMessage) []logLine {
	rows := fleet.Objects(data)
	out := make([]logLine, len(rows))
	for i, l := range rows {
		out[i] = logLine{int64(fleet.Number(l["n"])), fleet.Text(l["t"])}
	}
	return out
}

func (r *ref) logPath(from, limit int) string {
	return fmt.Sprintf("%s/log?start=%d&limit=%d", r.path(), from, limit)
}

// log reads the whole log, or its first lines when it is very long.
func (r *ref) log() ([]logLine, error) {
	all := []logLine{}
	for len(all) < mostLines {
		data, err := r.Proxmox.PVE(r.Context(), r.open, proxmox.Request{Path: r.logPath(len(all), linesAtOnce)})
		if err != nil {
			return nil, err
		}
		next := logLines(data)
		if all = append(all, next...); len(next) < linesAtOnce {
			break
		}
	}
	return all[:min(len(all), mostLines)], nil
}

// tail reads the lines written since a line, at most the last ones, and tells
// how many lines the log has. Only a log that grew by more takes two reads.
func (r *ref) tail(from int) (lines []logLine, total int, err error) {
	read := func(start int) error {
		data, err := r.Proxmox.PVE(r.Context(), r.open, proxmox.Request{Path: r.logPath(start, tailLines), Envelope: true})
		if err != nil {
			return err
		}
		var answer struct {
			Data  json.RawMessage
			Total any
		}
		_ = json.Unmarshal(data, &answer)
		lines = logLines(answer.Data)
		total = start + len(lines)
		if n, ok := answer.Total.(float64); ok {
			total = int(n)
		}
		return nil
	}
	if err = read(from); err == nil && total > from+tailLines {
		err = read(total - tailLines)
	}
	return lines, total, err
}

var lastLine = regexp.MustCompile(`^TASK (OK|ERROR|WARNINGS)\b`)

// follow answers with the progress from the end of the log alone, for a list
// that draws a bar for each task.
func (r *ref) follow() error {
	from, _ := parseInt(r.R.URL.Query().Get("from"))
	lines, total, err := r.tail(int(min(max(from, 0), mostLines)))
	if err != nil {
		return api.Refuse(http.StatusBadGateway, "Failed to read task log: "+r.explain(err))
	}
	var age int64
	if start, err := strconv.ParseInt(r.hexStart, 16, 64); err == nil {
		age = max(0, time.Now().Unix()-start)
	}
	return r.JSON(http.StatusOK, map[string]any{
		"upid": r.upid, "total": total, "progress": moveProgress(lines, age),
		"finished": slices.ContainsFunc(lines, func(l logLine) bool { return lastLine.MatchString(l.Text) }),
	})
}

// explain is what Proxmox said. An error of ProxCenter itself goes to the log.
func (r *ref) explain(err error) string {
	status, connect := (*proxmox.StatusError)(nil), (*proxmox.ConnError)(nil)
	if errors.As(err, &status) || errors.As(err, &connect) {
		return err.Error()
	}
	r.Log.Error("cannot read a task", "connection", r.connection, "error", err)
	return "Server error"
}

type detail struct {
	UPID     string    `json:"upid"`
	Node     string    `json:"node"`
	Type     *string   `json:"type"`
	ID       *string   `json:"id"`
	User     *string   `json:"user"`
	Status   string    `json:"status"`
	Exit     *string   `json:"exitstatus"`
	Reason   *string   `json:"failureReason"`
	Start    *int64    `json:"starttime"`
	End      *int64    `json:"endtime"`
	Duration string    `json:"duration"`
	Seconds  int64     `json:"durationSec"`
	Progress float64   `json:"progress"`
	Message  string    `json:"message"`
	Speed    string    `json:"speed"`
	Left     string    `json:"eta"`
	Lines    int       `json:"totalLogLines"`
	Log      []logLine `json:"logs"`
}

func number(n int64) *int64 {
	if n == 0 {
		return nil
	}
	return &n
}

// read shows one task. Node also unlocks the guest of a finished migration
// here. A read changes nothing in Go: the unlock route does that.
func read(c *api.Call) error {
	r, err := fromPath(c)
	if err != nil {
		return err
	}
	if err := r.mayRead(); err != nil {
		return err
	}
	if err := r.inTenant(); err != nil {
		return err
	}
	query := c.R.URL.Query()
	if query.Get("tail") == "1" {
		return r.follow()
	}
	state, err := proxmox.Get[fleet.Row](c.Context(), c.Proxmox, r.open, r.path()+"/status")
	if err != nil {
		return api.Refuse(http.StatusInternalServerError, "Failed to fetch task status: "+r.explain(err))
	}
	status, exit, kind := fleet.Text(state["status"]), fleet.Text(state["exitstatus"]), fleet.Text(state["type"])
	stopped := status == "stopped"

	// Someone who only waits for the outcome needs no log, but a failure has
	// its reason there.
	lines := []logLine{}
	if query.Get("log") != "0" || stopped && exit != "OK" {
		if lines, err = r.log(); err != nil {
			c.Log.Warn("cannot read the log of a task", "connection", r.connection, "error", err)
			lines = []logLine{}
		}
	}
	now, start, end := time.Now().Unix(), int64(fleet.Number(state["starttime"])), int64(fleet.Number(state["endtime"]))
	if stopped && end == 0 && start != 0 {
		end = r.ended(start)
	}
	took := now - cmp.Or(start, now)
	if stopped || end != 0 {
		took = cmp.Or(end, now) - cmp.Or(start, now)
	}

	var reason string
	p := progress{percent: 100}
	switch {
	case stopped:
		p.message, reason = outcome(exit, lines)
	case strings.Contains(kind, "migrate"):
		p = migrationProgress(lines)
	case slices.Contains([]string{"qmmove", "move_volume", "vzmove"}, kind):
		p = moveProgress(lines, took).progress()
	default:
		p = otherProgress(lines)
	}
	d := detail{
		UPID: r.upid, Node: r.node, Type: optional(kind), ID: optional(loose.Text(state["id"])), User: optional(fleet.Text(state["user"])), Status: cmp.Or(status, "unknown"),
		Exit: optional(exit), Reason: optional(reason), Start: number(start), End: number(end), Duration: left(float64(took)), Seconds: took,
		Progress: p.percent, Message: p.message, Speed: p.speed, Left: p.eta, Lines: len(lines), Log: lines[max(0, len(lines)-linesAtOnce):],
	}
	if query.Get("summary") == "1" || query.Get("log") == "0" {
		d.Log = []logLine{}
	}
	if err := r.hideHosts(&d); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, d)
}

// outcome words how a task ended, and why if it failed.
func outcome(exit string, log []logLine) (message, reason string) {
	has := func(s string) bool {
		return slices.ContainsFunc(log, func(l logLine) bool { return strings.Contains(l.Text, s) })
	}
	switch {
	case exit == "OK":
		return "Completed successfully", ""
	case strings.Contains(exit, "received interrupt"), strings.Contains(exit, "interrupted by user"):
		return "Task stopped by user", ""
	case (strings.Contains(exit, "migration problems") || strings.Contains(exit, "migration finished with problems")) && (has("migration status: completed") || has("migration completed")):
		return "Migration completed (with cleanup warnings)", ""
	}
	reason = cmp.Or(failureReason(log), exit)
	return "Failed: " + cmp.Or(reason, "unknown error"), reason
}

// ended is when a finished task ended, or 0. Only the list of tasks tells.
func (r *ref) ended(start int64) int64 {
	rows, err := fleet.Rows(r.Context(), r.Kit, r.open, fmt.Sprintf("/nodes/%s/tasks?source=archive&since=%d&until=%d&limit=50", proxmox.Escape(r.node), start, start))
	if err != nil {
		return 0
	}
	for _, t := range readTasks(rows) {
		if t.upid == r.upid {
			return t.end
		}
	}
	return 0
}

// hideHosts takes the names of nodes from what Proxmox wrote, for a tenant that
// may not know them. The UPID and the node stay, to ask for the task again.
func (r *ref) hideHosts(d *detail) error {
	infra, err := r.Infra()
	if err != nil {
		return err
	}
	if _, masked := infra.Mask(); !masked {
		return nil
	}
	names, err := r.Loader.HiddenHosts(r.Context(), r.Caller.Tenant)
	if err != nil {
		return err
	}
	d.Message = proxmox.HideHosts(d.Message, names)
	for _, s := range []*string{d.Exit, d.Reason} {
		if s != nil {
			*s = proxmox.HideHosts(*s, names)
		}
	}
	for i := range d.Log {
		d.Log[i].Text = proxmox.HideHosts(d.Log[i].Text, names)
	}
	return nil
}

// stop ends a task. Node lets a tenant with a virtual datacenter stop those of
// others on the same cluster.
func stop(c *api.Call) error {
	r, err := fromPath(c)
	if err != nil {
		return err
	}
	if err := c.Can("node.manage", authz.Connection(r.connection)); err != nil {
		return err
	}
	if err := r.inTenant(); err != nil {
		return err
	}
	if _, err := c.Proxmox.PVE(c.Context(), r.open, proxmox.Request{Method: http.MethodDelete, Path: r.path()}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}
