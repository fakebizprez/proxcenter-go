package compliance

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/branding"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/printer"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// document is a finished report.
type document struct {
	name string
	pdf  []byte
}

var errNoFramework = api.Refuse(http.StatusBadRequest, "unknown framework")

// draft is a report that the caller may have, before anything is read.
type draft struct {
	framework framework
	conn      proxmox.Connection
	looks     branding.ReportLooks
	risks     risks
	find      func(context.Context) (kept[*evidence], error)
}

// prepare checks a request for the report of a connection.
func (a *area) prepare(c *api.Call, frameworkID, connection string) (d draft, err error) {
	if connection == "" {
		return d, errNoTarget
	}
	known := false
	if d.framework, known = findFramework(frameworks, frameworkID); !known {
		return d, errNoFramework
	}
	if err := allow(c, connection); err != nil {
		return d, err
	}
	if d.conn, err = c.PVE(connection); err != nil {
		return d, err
	}
	if d.looks, err = branding.ForReport(c); err != nil {
		return d, err
	}
	if d.risks, err = acceptedRisks(c, onConnections, connection); err != nil {
		return d, err
	}
	d.find, err = a.finder(c, d.conn, "", false)
	return d, err
}

// unread logs why a report has nothing to show. The text it returns is for the
// user, as those of the printer are.
func (a *area) unread(err error) error {
	a.Log.Error("cannot read what a report is about", "error", err)
	return errors.New("the data for the report could not be read")
}

// print makes the report. The user may read its errors.
func (a *area) print(ctx context.Context, d draft) (document, error) {
	found, err := d.find(ctx)
	if err != nil {
		return document{}, a.unread(err)
	}
	name := cmp.Or(d.conn.Name, d.conn.ID)
	return a.printPage(ctx, page{
		assessment: assess(d.risks.apply(runAll(found.value)), d.framework, d.framework.Checks), framework: d.framework,
		looks: d.looks, kind: "Connection", target: name, nodes: perNodeViews(found.value),
	})
}

func (a *area) printPage(ctx context.Context, p page) (document, error) {
	p.date = time.Now().UTC().Format(time.DateOnly)
	pdf, err := printer.Print(ctx, a.Getenv("PROXCENTER_REPORTING_URL"), p.html())
	return document{printer.FileName(p.framework.ID+"-"+p.target+"-"+p.date) + ".pdf", pdf}, err
}

// report answers with the PDF itself.
func (a *area) report(c *api.Call) error {
	d, err := a.prepare(c, c.Param("frameworkId"), c.R.URL.Query().Get("connectionId"))
	if err != nil {
		return err
	}
	made, err := a.print(c.Context(), d)
	if err != nil {
		c.Log.Error("cannot make a compliance report", "error", err)
		return api.Refuse(http.StatusServiceUnavailable, err.Error())
	}
	printer.Send(c.W, made.name, made.pdf)
	return nil
}

const (
	mostReports   = 5 // of one user, unfinished ones included
	reportKept    = 30 * time.Minute
	longestReport = 15 * time.Minute
)

// job is a report made in the background. Its user looks at it until it is
// done, and then fetches the file.
type job struct {
	ID        string `json:"id"`
	Framework string `json:"frameworkId"`
	Kind      string `json:"targetKind"` // connection or cluster
	Target    string `json:"connectionId"`
	Name      string `json:"connectionName"`
	Status    string `json:"status"` // running, done or error
	Created   int64  `json:"createdAt"`
	Finished  int64  `json:"finishedAt,omitempty"`
	Error     string `json:"error,omitempty"`
	File      string `json:"filename,omitempty"`

	tenant, user string
	pdf          []byte
}

const running = "running"

// reports are kept in memory: a restart loses them.
type reports struct {
	log  *slog.Logger
	mu   sync.Mutex
	jobs []*job // the oldest first
}

var errManyReports = &api.Refusal{Status: http.StatusTooManyRequests, Body: object{"error": "At most 5 reports can be generated at the same time.", "code": "E_TOO_MANY_REPORT_JOBS"}}

// forget drops reports that are long finished.
func (rs *reports) forget() {
	rs.jobs = slices.DeleteFunc(rs.jobs, func(j *job) bool { return j.Finished != 0 && time.Since(time.UnixMilli(j.Finished)) > reportKept })
}

// start runs make in the background and returns the new job. The oldest
// finished report of the user makes room when there are too many.
func (rs *reports) start(ctx context.Context, j job, make func(context.Context) (document, error)) (job, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.forget()
	unfinished, all := 0, 0
	oldest := -1
	for i, other := range rs.jobs {
		if other.tenant != j.tenant || other.user != j.user {
			continue
		}
		all++
		if other.Status == running {
			unfinished++
		} else if oldest < 0 {
			oldest = i
		}
	}
	if unfinished >= mostReports {
		return job{}, errManyReports
	}
	if all >= mostReports {
		rs.jobs = slices.Delete(rs.jobs, oldest, oldest+1)
	}
	j.ID, j.Status, j.Created = ids.UUID(), running, time.Now().UnixMilli()
	rs.jobs = append(rs.jobs, &j)
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), longestReport)
	stored := &j
	go func() {
		defer stop()
		made, err := guarded(rs.log, func() (document, error) { return make(ctx) })
		rs.mu.Lock()
		defer rs.mu.Unlock()
		stored.Status, stored.Finished = "done", time.Now().UnixMilli()
		if err != nil {
			stored.Status, stored.Error = "error", err.Error()
			return
		}
		stored.File, stored.pdf = made.name, made.pdf
	}()
	return *stored, nil
}

var errNoReport = api.Refuse(http.StatusNotFound, "report not found or expired")

// find returns a report of the caller. That of someone else looks like one
// that is gone. The caller must still have the right to see it.
func (rs *reports) find(c *api.Call) (job, error) {
	rs.mu.Lock()
	rs.forget()
	i := slices.IndexFunc(rs.jobs, func(j *job) bool {
		return j.ID == c.Param("jobId") && j.tenant == c.Caller.Tenant && j.user == c.Caller.UserID
	})
	var found job
	if i >= 0 {
		found = *rs.jobs[i]
	}
	rs.mu.Unlock()
	if i < 0 {
		return found, errNoReport
	}
	if found.Kind == "cluster" {
		return found, c.CanGlobally(permission)
	}
	return found, allow(c, found.Target)
}

func (a *area) startReport(c *api.Call) error {
	form, err := loose.ReadOr(c.R.Body)
	if err != nil { // null has no fields either
		form = nil
	}
	if cluster := form.String("clusterId"); cluster != "" {
		return a.startClusterReport(c, form.String("frameworkId"), cluster)
	}
	d, err := a.prepare(c, form.String("frameworkId"), form.String("connectionId"))
	if err != nil {
		return err
	}
	return a.begin(c, job{Framework: d.framework.ID, Kind: "connection", Target: d.conn.ID, Name: cmp.Or(d.conn.Name, d.conn.ID)},
		func(ctx context.Context) (document, error) { return a.print(ctx, d) })
}

func (a *area) begin(c *api.Call, j job, make func(context.Context) (document, error)) error {
	j.tenant, j.user = c.Caller.Tenant, c.Caller.UserID
	started, err := a.reports.start(c.Context(), j, make)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusAccepted, object{"data": started})
}

func (a *area) reportState(c *api.Call) error {
	found, err := a.reports.find(c)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": found})
}

func (a *area) fetchReport(c *api.Call) error {
	found, err := a.reports.find(c)
	if err != nil {
		return err
	}
	if found.Status != "done" {
		return api.Refuse(http.StatusConflict, cmp.Or(found.Error, "report not ready"))
	}
	c.W.Header().Set("Cache-Control", "no-store")
	printer.Send(c.W, found.File, found.pdf)
	return nil
}
