// Package migrations answers the routes about migrations of machines from other
// platforms to Proxmox. Ported from legacy/frontend/src/lib/migration and the
// routes below app/api/v1/migrations.
//
// Node still runs the migrations. A migration is a row of migration_jobs, and
// this package reads that row and writes the decisions of the operator on it,
// which the process that runs the job reads every two seconds:
//
//	queued     waits in a batch, and the batch pump of Node starts it
//	pending    claimed by a server, whose name is in owner_instance_id
//	...        the steps of the run, which only that server writes
//	completed, failed, cancelled   the end, which nothing changes any more
//
// A server that starts again fails the jobs it had running, and a job of
// another server fails when its row was not touched for twelve hours.
//
// Three routes stay in Node, because they need the memory of the process that
// runs the job. Starting and retrying a migration run it there. Cancelling must
// reach that memory at once: the steps of a cold migration write their status
// without a look at the row, so a cancellation that is only on the row can be
// overwritten before it is read, and the migration would go on.
//
// Intended differences from Node:
//
//   - A decision is written while the row is locked, after its state is checked
//     again, so that none lands on a job that ended or changed meanwhile.
//   - The jobs of a batch change together or not at all.
//   - The interval of a source is only told to someone who may migrate from it.
//   - Installing software on a node takes node.manage on it, leaves an audit
//     row, and makes sure which machine answers. So does watching the download
//     of the drivers take node.manage, because it removes a file.
//   - The password of a proxy goes to a node as input, not in the command.
//   - A check that names a source the tenant does not have says so.
//   - The first jobs of a new or resumed batch start within half a minute, when
//     the batch pump of Node looks, and not at once.
//   - Two batches made at the same moment never both take a machine.
//   - A new batch is refused when its bridge, node, type, way of copying or a
//     path or name is not in the form it must have. Node stores what it is sent.
//   - No feature needs a license.
package migrations

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const permission = "vm.migrate"

// Register adds the routes.
func Register(k *api.Kit) {
	const at = "/api/v1/migrations"
	about := func(kind, action string) *audit.Route {
		return &audit.Route{Category: "migration", ResourceType: kind, ResourceParam: "id", Action: action}
	}
	get := func(do func(*api.Call) error) api.Route { return api.Route{Do: do} }

	k.Prefer(at + "/batches/")
	k.Path(at, map[string]api.Route{"GET": get(list), "POST": {InNode: true}})
	k.Path(at+"/stats", map[string]api.Route{"GET": get(stats)})
	k.Path(at+"/network-maps", map[string]api.Route{"GET": get(networks), "PUT": {Do: saveNetworks, Audit: &audit.Route{Category: "migration", ResourceType: "network_map"}}})
	k.Path(at+"/sync-interval", map[string]api.Route{"GET": get(sourceInterval)})

	k.Path(at+"/{id}", map[string]api.Route{"GET": get(read)})
	k.Path(at+"/{id}/cutover", map[string]api.Route{"POST": {Do: cutOver, Audit: about("migration", "run")}})
	k.Path(at+"/{id}/force-poweroff", map[string]api.Route{"POST": {Do: powerOff, Audit: about("migration", "stop")}})
	k.Path(at+"/{id}/root-choice", map[string]api.Route{"POST": {Do: chooseRoot, Audit: about("migration", "update")}})
	k.Path(at+"/{id}/sync-interval", map[string]api.Route{"GET": get(interval), "PATCH": {Do: changeInterval, Audit: about("migration", "update")}})
	k.Path(at+"/{id}/copy-rate", map[string]api.Route{"GET": get(rate), "PATCH": {Do: changeRate, Audit: about("migration", "update")}})
	k.Path(at+"/{id}/test", map[string]api.Route{"GET": get(test), "POST": {Do: startTest, Audit: about("migration", "run")}, "DELETE": {Do: stopTest, Audit: about("migration", "update")}})

	k.Path(at+"/batches", map[string]api.Route{"GET": get(batches), "POST": {Do: create, Audit: &audit.Route{Category: "migration", ResourceType: "batch"}}})
	check := func(do func(*api.Call) error, why string) map[string]api.Route {
		return map[string]api.Route{"POST": {Do: do, NoAudit: why}}
	}
	k.Path(at+"/batches/space-check", check(checkSpace, "Migration preflight, read-only"))
	k.Path(at+"/batches/copy-check", check(checkCopy, "Migration preflight, read-only"))
	k.Path(at+"/batches/cold-source-check", check(checkSource, "Migration preflight, read-only: a test export lease aborted unread and a TCP probe from the nodes"))
	k.Path(at+"/preflight", check(preflight, "Migration preflight, read-only but for the installations, which write their own rows"))
	k.Path(at+"/warm-node-setup", map[string]api.Route{"POST": {Do: setUp, Audit: &audit.Route{Category: "migration", ResourceType: "warm_node_setup"}}})
	k.Path(at+"/batches/{id}", map[string]api.Route{"GET": get(batch)})
	k.Path(at+"/batches/{id}/pause", map[string]api.Route{"POST": {Do: pause, Audit: about("batch", "disable")}})
	k.Path(at+"/batches/{id}/resume", map[string]api.Route{"POST": {Do: resume, Audit: about("batch", "enable")}})
	k.Path(at+"/batches/{id}/cancel-queued", map[string]api.Route{"POST": {Do: cancelQueued, Audit: about("batch", "cancel")}})
	k.Path(at+"/batches/{id}/cutover", map[string]api.Route{"POST": {Do: cutBatchOver, Audit: about("batch", "run")}})
	k.Path(at+"/batches/{id}/sync-interval", map[string]api.Route{"POST": {Do: changeBatchInterval, Audit: about("batch", "update")}})
	k.Path(at+"/batches/{id}/copy-rate", map[string]api.Route{"GET": get(batchRate), "POST": {Do: changeBatchRate, Audit: about("batch", "update")}})
}

type object = map[string]any

func ok(c *api.Call, data any) error { return c.JSON(http.StatusOK, object{"data": data}) }

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// input reads the body. One that is not JSON counts as empty.
func input(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if errors.Is(err, loose.ErrSyntax) || errors.Is(err, loose.ErrNull) {
		return loose.Object{}, nil
	}
	return o, err
}

// Job is a migration as the API shows it, without its log.
type Job struct {
	ID            string    `json:"id" db:"id"`
	Tenant        string    `json:"tenantId" db:"tenant_id"`
	Source        string    `json:"sourceConnectionId" db:"source_connection_id"`
	VM            string    `json:"sourceVmId" db:"source_vm_id"`
	VMName        *string   `json:"sourceVmName" db:"source_vm_name"`
	Host          *string   `json:"sourceHost" db:"source_host"`
	Target        string    `json:"targetConnectionId" db:"target_connection_id"`
	Node          string    `json:"targetNode" db:"target_node"`
	Storage       string    `json:"targetStorage" db:"target_storage"`
	VMID          *int      `json:"targetVmid" db:"target_vmid"`
	Status        string    `json:"status" db:"status"`
	Step          *string   `json:"currentStep" db:"current_step"`
	Progress      int       `json:"progress" db:"progress"`
	Disks         *int      `json:"totalDisks" db:"total_disks"`
	Disk          *int      `json:"currentDisk" db:"current_disk"`
	Sent          *int64    `json:"bytesTransferred" db:"bytes_transferred"`
	Total         *int64    `json:"totalBytes" db:"total_bytes"`
	Speed         *string   `json:"transferSpeed" db:"transfer_speed"`
	Downtime      *int      `json:"projectedDowntimeSec" db:"projected_downtime_sec"`
	CutoverAsked  *web.Time `json:"cutoverRequestedAt" db:"cutover_requested_at"`
	PowerOffAsked *web.Time `json:"forcePowerOffRequestedAt" db:"force_poweroff_requested_at"`
	Idle          *web.Time `json:"holdIdleAt" db:"hold_idle_at"`
	Suggested     *int      `json:"suggestedSyncIntervalSec" db:"suggested_sync_interval_sec"`
	Measure       any       `json:"syncMeasure" db:"sync_measure"`
	Root          *string   `json:"rootChoice" db:"root_choice"`
	TestRequest   any       `json:"testRequest" db:"test_request"`
	TestStopAsked *web.Time `json:"testStopRequestedAt" db:"test_stop_requested_at"`
	TestState     any       `json:"testState" db:"test_state"`
	CancelsTarget bool      `json:"cancelRemovesTarget" db:"cancel_removes_target"`
	Copying       *web.Time `json:"copyActiveAt" db:"copy_active_at"`
	Error         *string   `json:"error" db:"error"`
	Started       *web.Time `json:"startedAt" db:"started_at"`
	Completed     *web.Time `json:"completedAt" db:"completed_at"`
	Created       web.Time  `json:"createdAt" db:"created_at"`
	Updated       web.Time  `json:"updatedAt" db:"updated_at"`
	CreatedBy     *string   `json:"createdBy" db:"created_by"`
	Owner         *string   `json:"ownerInstanceId" db:"owner_instance_id"`
	Batch         *string   `json:"batchId" db:"batch_id"`
	Order         *int      `json:"batchOrder" db:"batch_order"`
}

// withConfig is a job with the choices it was started with.
type withConfig struct {
	Job
	Config any `json:"config" db:"config"`
}

// withLog is a job with its config and log.
type withLog struct {
	withConfig
	Log any `json:"-" db:"logs"`
}

const columns = `id, tenant_id, source_connection_id, source_vm_id, source_vm_name, source_host, target_connection_id, target_node, target_storage, target_vmid, status, current_step, progress, total_disks, current_disk,
	nullif(bytes_transferred, 0) AS bytes_transferred, nullif(total_bytes, 0) AS total_bytes, transfer_speed, projected_downtime_sec, cutover_requested_at, force_poweroff_requested_at, hold_idle_at, suggested_sync_interval_sec, sync_measure,
	root_choice, test_request, test_stop_requested_at, test_state, cancel_removes_target, copy_active_at, error, started_at, completed_at, created_at, updated_at, created_by, owner_instance_id, batch_id, batch_order, config`

// config is what the job was started with. It is never nil.
func (j withConfig) config() object {
	o, _ := j.Config.(object)
	if o == nil {
		o = object{}
	}
	return o
}

func over(status string) bool {
	return status == "completed" || status == "failed" || status == "cancelled"
}

// seenBy reports whether the caller may see and steer a job: they need the right
// on its whole source, and on the node it goes to.
func (j Job) seenBy(g authz.Grants) bool {
	return g.Can(permission, authz.Connection(j.Source)) && g.Can(permission, authz.Node(j.Target, j.Node))
}

// may refuses a caller who holds the right nowhere, and returns what they hold,
// which must decide on every row.
func may(c *api.Call) (authz.Grants, error) {
	if _, err := c.Scope(permission); err != nil {
		return authz.Grants{}, err
	}
	return c.Grants()
}

var errNoJob = api.Refuse(http.StatusNotFound, "Migration job not found")

// find reads the job in the path. lock is added to the query.
func find(c *api.Call, db authz.Querier, lock string) (withLog, error) {
	g, err := may(c)
	if err != nil {
		return withLog{}, err
	}
	rows, err := db.Query(c.Context(), `SELECT `+columns+`, logs FROM migration_jobs WHERE id = $1 AND tenant_id = $2 `+lock, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return withLog{}, err
	}
	j, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[withLog])
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !j.seenBy(g) {
		return withLog{}, errNoJob
	}
	return j, err
}

// change checks the job in the path again while its row is locked, and then
// changes it. The check returns what to set, with parameters from $2 on.
func change(c *api.Call, check func(withLog) (set string, args []any, err error)) error {
	return c.Tx(func(tx pgx.Tx) error {
		j, err := find(c, tx, "FOR UPDATE")
		if err != nil {
			return err
		}
		set, args, err := check(j)
		if err != nil {
			return err
		}
		_, err = tx.Exec(c.Context(), `UPDATE migration_jobs SET `+set+`, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, append([]any{j.ID}, args...)...)
		return err
	})
}

const atMost = 50

// list shows the last migrations, or those of one machine or source.
func list(c *api.Call) error {
	g, err := may(c)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM migration_jobs WHERE tenant_id = $1 AND ($2 = '' OR source_vm_id = $2) AND ($3 = '' OR source_connection_id = $3) ORDER BY created_at DESC`,
		c.Caller.Tenant, q.Get("sourceVmId"), q.Get("sourceConnectionId"))
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := []withConfig{}
	for len(seen) < atMost && rows.Next() {
		j, err := pgx.RowToStructByName[withConfig](rows)
		if err != nil {
			return err
		}
		if j.seenBy(g) {
			seen = append(seen, j)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	return ok(c, seen)
}

// lines is a part of a log.
type lines struct {
	Logs   []any `json:"logs"`
	Offset int   `json:"logOffset"`
	Count  int   `json:"logCount"`
}

// linesAfter returns the lines of a log after the first few, which the caller
// already has, or all when there are not so many.
func linesAfter(log any, n int) lines {
	all, _ := log.([]any)
	if all == nil {
		all = []any{}
	}
	if n > len(all) {
		n = 0
	}
	return lines{all[n:], n, len(all)}
}

// offset reads a number of lines, and ok false when it is none.
func offset(s string) (n int, ok bool) {
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && len(s) <= 9
}

func read(c *api.Call) error {
	j, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	after, _ := offset(c.R.URL.Query().Get("after"))
	return ok(c, struct {
		withConfig
		lines
	}{j.withConfig, linesAfter(j.Log, after)})
}

type count struct {
	Completed  int     `json:"completed"`
	Failed     int     `json:"failed"`
	Cancelled  int     `json:"cancelled"`
	Queued     int     `json:"queued"`
	InProgress int     `json:"inProgress"`
	Sent       float64 `json:"bytesTransferred"`
}

func (n *count) add(status string, jobs int, sent float64) {
	switch status {
	case "completed":
		n.Completed += jobs
		n.Sent += sent
	case "failed":
		n.Failed += jobs
	case "cancelled":
		n.Cancelled += jobs
	case "queued":
		n.Queued += jobs
	default:
		n.InProgress += jobs
	}
}

// stats counts the migrations of the tenant, by source and by type of source. A
// tenant sees its own sources, and the provider all.
func stats(c *api.Call) error {
	g, err := may(c)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT j.source_connection_id, s.type, j.target_connection_id, j.target_node, j.status, count(*)::int, coalesce(sum(j.bytes_transferred), 0)::float8
		FROM migration_jobs j JOIN "Connection" s ON s.id = j.source_connection_id
		WHERE j.tenant_id = $1 AND s.type NOT IN ('pve', 'pbs') AND ($1 = 'default' OR s.tenant_id = $1) GROUP BY 1, 2, 3, 4, 5`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	bySource, byType := map[string]*count{}, map[string]*count{}
	var (
		j    Job
		kind string
		jobs int
		sent float64
	)
	_, err = pgx.ForEachRow(rows, []any{&j.Source, &kind, &j.Target, &j.Node, &j.Status, &jobs, &sent}, func() error {
		if !j.seenBy(g) {
			return nil
		}
		for in, key := range map[*map[string]*count]string{&bySource: j.Source, &byType: kind} {
			if (*in)[key] == nil {
				(*in)[key] = &count{}
			}
			(*in)[key].add(j.Status, jobs, sent)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return ok(c, object{"bySource": bySource, "byType": byType})
}
