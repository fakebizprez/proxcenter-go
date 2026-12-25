// Package updates installs the updates of a cluster node by node, and empties a
// node for work on it. docs/updates.md has the design.
//
//   - updates.go has the routes and what a run is
//   - preview.go tells what a run would meet
//   - run.go has the life of a run: its start, its log, its end
//   - node.go has the steps on one node
//   - cluster.go asks and tells the cluster
//   - server.go updates a Backup Server
package updates

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// Kinds of runs.
const (
	update  = "update"
	emptied = "empty" // only empties one node, until somebody goes on
	backup  = "backup-server"
)

// States of a run.
const (
	running     = "running"
	waiting     = "waiting" // for somebody to look
	failed      = "failed"
	interrupted = "interrupted" // the server stopped
	done        = "done"
	ended       = "ended" // by somebody, before all was done
)

// Steps of a node.
const (
	next       = "next"
	checking   = "checking"
	emptying   = "emptying"
	updating   = "updating"
	restarting = "restarting"
	empty      = "empty" // and waits for somebody
	settling   = "settling"
	returning  = "returning"
	finished   = "done"
	current    = "current" // had nothing to update
)

// choices are made at the start of a run.
type choices struct {
	Restart bool   `json:"restart"` // when a node needs it
	Off     bool   `json:"off"`     // guests that cannot leave are shut down
	Back    bool   `json:"back"`    // guests that were moved come back
	Alone   bool   `json:"alone"`   // the cluster may lose its majority during a restart
	Ask     string `json:"ask"`     // "first", "every" or "never"
}

// guest is one that a run moved or shut down.
type guest struct {
	VMID string `json:"vmid"`
	Name string `json:"name"`
	Kind string `json:"type"`
	To   string `json:"to,omitempty"`
	// ID tells it from a new one with its number.
	ID string `json:"id,omitempty"`
	// Lost says that its way back began. When it does not run then, it stopped for
	// that and did not start again.
	Lost bool `json:"lost,omitempty"`
}

// stop is a node of a run. What the run sets is written here before it is set,
// and nothing else is taken back.
type stop struct {
	Name        string  `json:"name"`
	State       string  `json:"state"`
	Maintenance bool    `json:"maintenance"`
	Noout       string  `json:"noout"` // the name of the host in Ceph
	Moved       []guest `json:"moved"`
	Off         []guest `json:"off"`
	Ceph        bool    `json:"ceph"`     // has disks in Ceph
	Booted      int64   `json:"booted"`   // when it last started, before the run restarted it
	Packages    int     `json:"packages"` // to update
	Before      string  `json:"before"`   // version
	After       string  `json:"after"`
}

type run struct {
	ID         string    `json:"id"`
	Tenant     string    `json:"-"`
	Connection string    `json:"connection"`
	Cluster    string    `json:"cluster"`
	Kind       string    `json:"kind"`
	Status     string    `json:"status"`
	Ending     bool      `json:"ending"`
	Halt       bool      `json:"halt"`
	Choices    choices   `json:"choices"`
	Nodes      []*stop   `json:"nodes"`
	Problem    string    `json:"problem"`
	By         string    `json:"by"`
	Created    time.Time `json:"created"`
	Finished   *string   `json:"finished"`
}

// Register adds the routes and the runs in the background.
func Register(k *api.Kit) {
	r := newRunner(k)
	change := func(action string, do func(*api.Call) error) map[string]api.Route {
		return map[string]api.Route{"POST": {Do: do, Audit: &audit.Route{Category: "nodes", Action: action, ResourceType: "cluster_run", ResourceParam: "id"}}}
	}
	k.Path("/api/v1/cluster-runs", map[string]api.Route{
		"GET":  {Do: list},
		"POST": {Do: r.start, Audit: &audit.Route{Category: "nodes", Action: "cluster_run.start", ResourceType: "connection", ResourceBodyField: "connection"}},
	})
	k.Path("/api/v1/cluster-runs/preview", map[string]api.Route{"GET": {Do: r.preview}})
	k.Path("/api/v1/cluster-runs/backup-server", map[string]api.Route{"GET": {Do: r.previewServer}})
	k.Path("/api/v1/cluster-runs/{id}", map[string]api.Route{"GET": {Do: read}})
	k.Path("/api/v1/cluster-runs/{id}/continue", change("cluster_run.continue", r.resume))
	k.Path("/api/v1/cluster-runs/{id}/stop", change("cluster_run.stop", halt))
	k.Path("/api/v1/cluster-runs/{id}/end", change("cluster_run.end", r.end))
	k.Background(r.work)
}

// maySee lets those in who may see every node and guest of the tenant.
func maySee(c *api.Call) error {
	for _, permission := range []string{"automation.view", "node.view", "vm.view"} {
		if err := c.CanGlobally(permission); err != nil {
			return err
		}
	}
	return c.NotIaaS()
}

func mayRun(c *api.Call, kind, connection string, off bool) error {
	if err := maySee(c); err != nil {
		return err
	}
	if kind == backup {
		for _, permission := range []string{"automation.execute", "node.manage"} {
			if err := c.Can(permission, authz.Resource{Kind: authz.KindPBS, ID: connection}); err != nil {
				return err
			}
		}
		return nil
	}
	needed := []string{"automation.execute", "node.manage", "vm.migrate"}
	if off {
		needed = append(needed, "vm.start", "vm.stop")
	}
	for _, permission := range needed {
		if err := c.Can(permission, authz.Connection(connection)); err != nil {
			return err
		}
	}
	return nil
}

const columns = `r.id, r.tenant_id, r.connection_id, c.name, r.kind, r.status, r.ending, r.halt, r.choices, r.nodes, r.problem,
	coalesce(u.name, u.email, ''), r.created_at, to_char(r.finished_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`

const joined = ` FROM cluster_runs r JOIN "Connection" c ON c.id = r.connection_id LEFT JOIN users u ON u.id = r.created_by `

func scan(row pgx.CollectableRow) (run, error) {
	var r run
	var chosen, nodes []byte
	err := row.Scan(&r.ID, &r.Tenant, &r.Connection, &r.Cluster, &r.Kind, &r.Status, &r.Ending, &r.Halt, &chosen, &nodes, &r.Problem, &r.By, &r.Created, &r.Finished)
	if err != nil {
		return r, err
	}
	return r, errors.Join(json.Unmarshal(chosen, &r.Choices), json.Unmarshal(nodes, &r.Nodes))
}

func list(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+joined+`WHERE r.tenant_id = $1 ORDER BY r.finished_at IS NOT NULL, r.created_at DESC LIMIT 50`, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("list the runs: %w", err)
	}
	runs, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return fmt.Errorf("list the runs: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]run{}, runs...)})
}

// find reads a run of the caller's tenant.
func find(c *api.Call) (run, error) {
	if err := maySee(c); err != nil {
		return run{}, err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+joined+`WHERE r.id = $1 AND r.tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return run{}, fmt.Errorf("read a run: %w", err)
	}
	r, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, api.Refuse(http.StatusNotFound, "No such run")
	}
	return r, err
}

type line struct {
	At   time.Time `json:"at"`
	Node string    `json:"node"`
	Text string    `json:"text"`
}

func read(c *api.Call) error {
	r, err := find(c)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT at, node, text FROM (SELECT * FROM cluster_run_lines WHERE run_id = $1 ORDER BY id DESC LIMIT 1000) l ORDER BY id`, r.ID)
	if err != nil {
		return fmt.Errorf("read the log of a run: %w", err)
	}
	lines, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (l line, err error) { return l, row.Scan(&l.At, &l.Node, &l.Text) })
	if err != nil {
		return fmt.Errorf("read the log of a run: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"run": r, "lines": append([]line{}, lines...)}})
}

func bad(text string) error { return api.Refuse(http.StatusBadRequest, text) }

func (r *runner) start(c *api.Call) error {
	var in struct {
		Connection string   `json:"connection"`
		Kind       string   `json:"kind"`
		Nodes      []string `json:"nodes"`
		choices
	}
	in.Ask = "first"
	if err := c.Decode(&in); err != nil {
		return bad("The request cannot be read")
	}
	if in.Connection == "" {
		return bad("Name a cluster")
	}
	if err := mayRun(c, in.Kind, in.Connection, in.Off); err != nil {
		return err
	}
	if in.Kind == backup {
		if _, err := c.PBS(in.Connection); err != nil {
			return err
		}
		return r.begin(c, in.Connection, backup, choices{Restart: in.Restart, Ask: "never"}, []*stop{{Name: theServer, State: next, Moved: []guest{}, Off: []guest{}}})
	}
	switch {
	case in.Kind != update && in.Kind != emptied:
		return bad("The kind is update, empty or backup-server")
	case !slices.Contains([]string{"first", "every", "never"}, in.Ask):
		return bad("Ask after the first node, every node or never")
	case len(in.Nodes) == 0:
		return bad("Name the nodes")
	case in.Kind == emptied && len(in.Nodes) != 1:
		return bad("One node can be emptied at a time")
	}
	conn, err := c.PVE(in.Connection)
	if err != nil {
		return err
	}
	known, err := r.look(c.Context(), conn)
	if err != nil {
		return err
	}
	stops := []*stop{}
	for i, name := range in.Nodes {
		if _, err := nodessh.NodeName(name); err != nil || known.node(name) == nil {
			return api.Refuse(http.StatusNotFound, "The cluster has no node "+name)
		}
		if slices.Contains(in.Nodes[:i], name) {
			return bad(name + " is there twice")
		}
		stops = append(stops, &stop{Name: name, State: next, Moved: []guest{}, Off: []guest{}})
	}
	return r.begin(c, in.Connection, in.Kind, in.choices, stops)
}

// begin stores a run and starts it.
func (r *runner) begin(c *api.Call, connection, kind string, how choices, stops []*stop) error {
	chosen, err := json.Marshal(how)
	if err != nil {
		return err
	}
	nodes, err := json.Marshal(stops)
	if err != nil {
		return err
	}
	id := ids.CUID()
	_, err = c.DB.Exec(c.Context(), `INSERT INTO cluster_runs (id, tenant_id, connection_id, kind, status, choices, nodes, owner, created_by, created_at, touched_at)
		VALUES ($1, $2, $3, $4, 'running', $5, $6, $7, $8, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`, id, c.Caller.Tenant, connection, kind, chosen, nodes, r.owner, c.Caller.UserID)
	var twice *pgconn.PgError
	if errors.As(err, &twice) && twice.ConstraintName == "cluster_runs_open_key" {
		return api.Refuse(http.StatusConflict, "Another run for this connection is not finished yet")
	}
	if err != nil {
		return fmt.Errorf("store a run: %w", err)
	}
	r.launch(id)
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]string{"id": id}})
}

// taken lets one request change a run, when it is in one of the states.
func (r *runner) taken(c *api.Call, set string, states ...string) error {
	one, err := find(c)
	if err != nil {
		return err
	}
	if err := mayRun(c, one.Kind, one.Connection, one.Choices.Off); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE cluster_runs SET `+set+`, owner = $2, touched_at = now() AT TIME ZONE 'UTC' WHERE id = $1 AND finished_at IS NULL AND status = ANY($3)`, one.ID, r.owner, states)
	if err != nil {
		return fmt.Errorf("change a run: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "The run is not waiting any more. Look at it again.")
	}
	return nil
}

func answer(c *api.Call) error {
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}

func (r *runner) resume(c *api.Call) error {
	if err := r.taken(c, `status = 'running', problem = '', halt = false`, waiting, failed, interrupted); err != nil {
		return err
	}
	r.launch(c.Param("id"))
	return answer(c)
}

// halt lets the node in work finish, and no other begin.
func halt(c *api.Call) error {
	one, err := find(c)
	if err != nil {
		return err
	}
	if err := mayRun(c, one.Kind, one.Connection, one.Choices.Off); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE cluster_runs SET halt = true WHERE id = $1 AND status = 'running'`, one.ID)
	if err != nil {
		return fmt.Errorf("stop a run: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "The run does not run. End it instead.")
	}
	return answer(c)
}

// end takes back what a run that stands still did to its node. With as_is it
// only closes the run.
func (r *runner) end(c *api.Call) error {
	var in struct {
		AsIs bool `json:"as_is"`
	}
	if err := c.Decode(&in); err != nil {
		return bad("The request cannot be read")
	}
	if in.AsIs {
		if err := r.taken(c, `status = 'ended', finished_at = now() AT TIME ZONE 'UTC'`, waiting, failed, interrupted); err != nil {
			return err
		}
		return answer(c)
	}
	if err := r.taken(c, `status = 'running', problem = '', ending = true`, waiting, failed, interrupted); err != nil {
		return err
	}
	r.launch(c.Param("id"))
	return answer(c)
}
