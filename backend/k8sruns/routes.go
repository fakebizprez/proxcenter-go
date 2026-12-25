package k8sruns

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const path = "/api/v1/k8s/runs"

// Register adds the routes that show runs, stop them, let them go on and undo
// them, and the work in the background.
func Register(k *api.Kit) {
	e := Of(k)
	k.Background(e.Work)
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "k8s", ResourceType: "k8s_run", ResourceParam: "run", Action: action}
	}
	k.Path(path, map[string]api.Route{"GET": {Do: e.list}})
	k.Path(path+"/{run}", map[string]api.Route{"GET": {Do: func(c *api.Call) error { return e.show(c, c.Param("run"), "") }}})
	k.Path(path+"/{run}/stop", map[string]api.Route{"POST": {Do: e.halt, Audit: row("run_stop")}})
	k.Path(path+"/{run}/continue", map[string]api.Route{"POST": {Do: func(c *api.Call) error { return e.Resume(c, false) }, Audit: row("run_continue")}})
	k.Path(path+"/{run}/undo", map[string]api.Route{"POST": {Do: func(c *api.Call) error { return e.Resume(c, true) }, Audit: row("run_undo")}})
	// The names API tokens know them by.
	k.Path("/api/v1/k8s/clusters/{id}/helm/operations/{opId}", map[string]api.Route{"GET": {Token: "k8s-helm-operation", Do: func(c *api.Call) error { return e.show(c, c.Param("opId"), c.Param("id")) }}})
	k.Prefer("/api/v1/k8s/clusters/provision/")
	k.Path("/api/v1/k8s/clusters/provision/{runId}", map[string]api.Route{"GET": {Token: "k8s-provision-get", Do: func(c *api.Call) error { return e.show(c, c.Param("runId"), "") }}})
	k.Path("/api/v1/k8s/clusters/provision/{runId}/logs", map[string]api.Route{"GET": {Token: "k8s-provision-logs", Do: func(c *api.Call) error { return e.show(c, c.Param("runId"), "") }}})
}

// StepView is a step as the user sees it.
type StepView struct {
	Title    string     `json:"title"`
	Status   string     `json:"status"`
	Started  *time.Time `json:"startedAt"`
	Finished *time.Time `json:"finishedAt"`
}

// Line is a line of a log.
type Line struct {
	Number int       `json:"number"`
	At     time.Time `json:"at"`
	Level  string    `json:"level"`
	Text   string    `json:"text"`
}

// View is a run as the user sees it. It never has the plan or a secret.
type View struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Target    string     `json:"target"`
	Cluster   *string    `json:"clusterId"`
	Named     *string    `json:"clusterName"`
	Namespace *string    `json:"namespace"`
	Status    string     `json:"status"`
	Undoing   bool       `json:"undoing"`
	Error     *string    `json:"error"`
	By        *string    `json:"startedBy"`
	Created   time.Time  `json:"createdAt"`
	Finished  *time.Time `json:"finishedAt"`
	CanStop   bool       `json:"canStop"`
	CanGoOn   bool       `json:"canContinue"`
	CanUndo   bool       `json:"canUndo"`
	Steps     []StepView `json:"steps,omitempty"`
	Lines     []Line     `json:"lines,omitempty"`
}

const viewColumns = `r.id, r.kind, r.title, r.target, r.cluster_id, c.name, r.namespace, r.status, r.undoing, r.error, r.started_name, r.created_at, r.finished_at`

func (e *Engine) view(row pgx.CollectableRow) (*View, error) {
	v := &View{}
	err := row.Scan(&v.ID, &v.Kind, &v.Title, &v.Target, &v.Cluster, &v.Named, &v.Namespace, &v.Status, &v.Undoing, &v.Error, &v.By, &v.Created, &v.Finished)
	over := v.Status == Failed || v.Status == Stopped || v.Status == Interrupted
	kind := e.kinds[v.Kind]
	v.CanStop = v.Status == Running
	v.CanGoOn = over && kind.Resumes && !v.Undoing
	v.CanUndo = over && kind.Undo != nil
	return v, err
}

// sees tells whether the caller may read a run: with k8s.view on its cluster or
// on the project of its namespace, or with k8s.provision before there is a
// cluster.
func (e *Engine) sees(c *api.Call, v *View, scopes map[string]*k8s.Scope) bool {
	if v.Cluster == nil {
		return c.CanGlobally(k8s.Provision) == nil
	}
	s, known := scopes[*v.Cluster]
	if !known {
		if got, err := k8s.ScopeOf(c, k8s.View, *v.Cluster); err == nil {
			s = &got
		}
		scopes[*v.Cluster] = s
	}
	return s != nil && (s.All || v.Namespace != nil && s.Has(*v.Namespace))
}

const most = 100

func (e *Engine) list(c *api.Call) error {
	rows, err := e.kit.DB.Query(c.Context(), `SELECT `+viewColumns+` FROM k8s_runs r LEFT JOIN kubernetes_clusters c ON c.id = r.cluster_id
		WHERE r.tenant_id = $1 AND ($2 = '' OR r.cluster_id = $2) ORDER BY r.created_at DESC, r.id LIMIT 500`, c.Caller.Tenant, c.R.URL.Query().Get("cluster"))
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, e.view)
	if err != nil {
		return err
	}
	out, scopes := []*View{}, map[string]*k8s.Scope{}
	for _, v := range all {
		if len(out) < most && e.sees(c, v, scopes) {
			out = append(out, v)
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

var errNoRun = api.Refuse(http.StatusNotFound, "run_not_found")

// Find returns a run that the caller may see.
func (e *Engine) Find(c *api.Call, id string) (*View, error) {
	rows, err := e.kit.DB.Query(c.Context(), `SELECT `+viewColumns+` FROM k8s_runs r LEFT JOIN kubernetes_clusters c ON c.id = r.cluster_id WHERE r.id = $1 AND r.tenant_id = $2`, id, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	v, err := pgx.CollectExactlyOneRow(rows, e.view)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !e.sees(c, v, map[string]*k8s.Scope{}) {
		return nil, errNoRun
	}
	return v, err
}

const mostLines = 2000

func (e *Engine) show(c *api.Call, id, cluster string) error {
	v, err := e.Find(c, id)
	if err != nil {
		return err
	}
	if cluster != "" && (v.Cluster == nil || *v.Cluster != cluster) {
		return errNoRun
	}
	rows, err := e.kit.DB.Query(c.Context(), `SELECT title, status, started_at, finished_at FROM k8s_run_steps WHERE run_id = $1 ORDER BY position`, id)
	if err == nil {
		v.Steps, err = pgx.CollectRows(rows, pgx.RowToStructByPos[StepView])
	}
	if err != nil {
		return err
	}
	after, _ := strconv.Atoi(c.R.URL.Query().Get("after"))
	if rows, err = e.kit.DB.Query(c.Context(), `SELECT number, at, level, text FROM (SELECT * FROM k8s_run_lines WHERE run_id = $1 AND number > $2 ORDER BY number DESC LIMIT $3) l ORDER BY number`, id, after, mostLines); err == nil {
		v.Lines, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Line])
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": v})
}

func (e *Engine) may(c *api.Call, undo bool) (*View, error) {
	v, err := e.Find(c, c.Param("run"))
	if err != nil {
		return nil, err
	}
	kind, known := e.kinds[v.Kind]
	if !known {
		return nil, api.Refuse(http.StatusConflict, "run_changed")
	}
	return v, kind.May(c, v, undo)
}

func (e *Engine) halt(c *api.Call) error {
	v, err := e.may(c, false)
	if err != nil {
		return err
	}
	if _, err := e.kit.DB.Exec(c.Context(), `UPDATE k8s_runs SET stopping = true WHERE id = $1 AND status = 'running'`, v.ID); err != nil {
		return err
	}
	e.mu.Lock()
	r := e.open[v.ID]
	e.mu.Unlock()
	if r != nil {
		r.askToStop()
	}
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"id": v.ID}})
}

// Resume lets the run that the path of a request names go on, or undoes it.
func (e *Engine) Resume(c *api.Call, undo bool) error {
	v, err := e.may(c, undo)
	if err != nil {
		return err
	}
	if undo && !v.CanUndo || !undo && !v.CanGoOn {
		return api.Refuse(http.StatusConflict, "run_changed")
	}
	if err := e.again(c, v, undo); err != nil {
		return err
	}
	return Started(c, v.ID)
}

// Started answers that a run has begun.
func Started(c *api.Call, id string) error {
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"runId": id}})
}

// Busy says whether a run holds a lock.
func (e *Engine) Busy(ctx context.Context, lock string) (id string, err error) {
	err = e.kit.DB.QueryRow(ctx, `SELECT id FROM k8s_runs WHERE lock = $1`, lock).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}
