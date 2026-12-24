package migrations

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Batch is a number of migrations between two clusters, some of which run at
// once. The batch pump starts the next while the status is running.
type Batch struct {
	ID        string   `json:"id" db:"id"`
	Tenant    string   `json:"tenantId" db:"tenant_id"`
	CreatedBy *string  `json:"createdBy" db:"created_by"`
	Source    string   `json:"sourceConnectionId" db:"source_connection_id"`
	Target    string   `json:"targetConnectionId" db:"target_connection_id"`
	AtOnce    int      `json:"concurrency" db:"concurrency"`
	Limit     any      `json:"copyRateLimit" db:"copy_rate_limit"`
	Status    string   `json:"status" db:"status"`
	Created   web.Time `json:"createdAt" db:"created_at"`
	Updated   web.Time `json:"updatedAt" db:"updated_at"`
}

// BatchColumns are the columns of a Batch.
const BatchColumns = `id, tenant_id, created_by, source_connection_id, target_connection_id, concurrency, copy_rate_limit, status, created_at, updated_at`

// SeenBy reports whether someone may see and steer a batch. Its machines go
// to any node, so they need the right on both clusters.
func (b Batch) SeenBy(g authz.Grants, i tenant.Infra) bool {
	return i.CheckMigration(b.Source, b.Target) == nil && g.Can(permission, authz.Connection(b.Source)) && g.Can(permission, authz.Connection(b.Target))
}

func (b Batch) open() bool { return b.Status == "running" || b.Status == "paused" }

type tally struct {
	Queued    int `json:"queued"`
	Running   int `json:"running"`
	Completed int `json:"completed"`
	Failed    int `json:"failed"`
	Cancelled int `json:"cancelled"`
}

func tallyOf(statuses []string) (n tally) {
	for _, s := range statuses {
		switch s {
		case "queued":
			n.Queued++
		case "completed":
			n.Completed++
		case "failed":
			n.Failed++
		case "cancelled":
			n.Cancelled++
		default:
			n.Running++
		}
	}
	return n
}

// batches lists the last batches that the caller may see.
func batches(c *api.Call) error {
	g, err := may(c)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	type shown struct {
		Batch
		Type     *string  `json:"sourceType" db:"source_type"`
		Total    int      `json:"total" db:"-"`
		Counts   tally    `json:"counts" db:"-"`
		Statuses []string `json:"-" db:"statuses"`
	}
	q := c.R.URL.Query()
	// The type of the source is shown although the source may belong to a tenant
	// of the provider. As in Node, those the caller may not see count as well.
	rows, err := c.DB.Query(c.Context(), `SELECT b.*, CASE WHEN s.type = 'vmware' AND s.sub_type = 'vcenter' THEN 'vcenter' ELSE s.type END AS source_type
		FROM (SELECT `+BatchColumns+`, ARRAY(SELECT status FROM migration_jobs WHERE batch_id = b.id) AS statuses FROM migration_batches b
			WHERE tenant_id = $1 AND ($2 = '' OR source_connection_id = $2)
			AND (NOT $3 OR status IN ('running', 'paused') OR EXISTS (SELECT FROM migration_jobs WHERE batch_id = b.id AND status NOT IN ('queued', 'completed', 'failed', 'cancelled')))
			ORDER BY created_at DESC LIMIT 20) b
		LEFT JOIN "Connection" s ON s.id = b.source_connection_id ORDER BY b.created_at DESC`, c.Caller.Tenant, q.Get("sourceConnectionId"), q.Get("active") == "1")
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[shown])
	if err != nil {
		return err
	}
	seen := []shown{}
	for _, b := range all {
		if b.SeenBy(g, infra) {
			b.Total, b.Counts = len(b.Statuses), tallyOf(b.Statuses)
			seen = append(seen, b)
		}
	}
	return ok(c, seen)
}

// findBatch reads the batch in the path. lock is added to the query.
func findBatch(c *api.Call, db authz.Querier, lock string) (Batch, error) {
	g, err := may(c)
	if err != nil {
		return Batch{}, err
	}
	infra, err := c.Infra()
	if err != nil {
		return Batch{}, err
	}
	rows, err := db.Query(c.Context(), `SELECT `+BatchColumns+` FROM migration_batches WHERE id = $1 AND tenant_id = $2 `+lock, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return Batch{}, err
	}
	b, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Batch])
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !b.SeenBy(g, infra) {
		return Batch{}, api.Refuse(http.StatusNotFound, "Migration batch not found")
	}
	return b, err
}

const jobsOf = ` FROM migration_jobs WHERE batch_id = $1 AND tenant_id = $2 ORDER BY batch_order, created_at `

// batch shows a batch with its jobs. The caller may send how many lines of each
// log it already has.
func batch(c *api.Call) error {
	b, err := findBatch(c, c.DB, "")
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+`, logs`+jobsOf, b.ID, c.Caller.Tenant)
	if err != nil {
		return err
	}
	jobs, err := pgx.CollectRows(rows, pgx.RowToStructByName[withLog])
	if err != nil {
		return err
	}
	after := make([]int, len(jobs))
	if sent := strings.Split(c.R.URL.Query().Get("logsAfter"), ","); len(sent) == len(jobs) {
		for i, s := range sent {
			n, ok := offset(s)
			if !ok || s == "" {
				clear(after)
				break
			}
			after[i] = n
		}
	}
	setting, _, err := sourceIntervalOf(c.Context(), c.DB, c.Caller.Tenant, b.Source)
	if err != nil {
		return err
	}
	type member struct {
		Job
		lines
		Cutover  string `json:"cutoverMode"`
		Interval int    `json:"syncIntervalSec,omitempty"`
	}
	shown, statuses := make([]member, len(jobs)), make([]string, len(jobs))
	for i, j := range jobs {
		statuses[i] = j.Status
		shown[i] = member{Job: j.Job, lines: linesAfter(j.Log, after[i]), Cutover: "auto"}
		if j.config()["cutoverMode"] == "manual" {
			shown[i].Cutover, shown[i].Interval = "manual", intervalOf(j.config()["syncIntervalSec"])
			if shown[i].Interval == 0 {
				shown[i].Interval = setting
			}
		}
	}
	return ok(c, struct {
		Batch
		Counts tally    `json:"counts"`
		Jobs   []member `json:"jobs"`
	}{b, tallyOf(statuses), shown})
}

// changeBatch checks the batch in the path while its row is locked, so that the
// batch pump starts nothing meanwhile, and runs f.
func changeBatch(c *api.Call, f func(pgx.Tx, Batch) error) error {
	return c.Tx(func(tx pgx.Tx) error {
		b, err := findBatch(c, tx, "FOR UPDATE")
		if err != nil {
			return err
		}
		return f(tx, b)
	})
}

func setStatus(c *api.Call, tx pgx.Tx, b Batch, status string) error {
	_, err := tx.Exec(c.Context(), `UPDATE migration_batches SET status = $2, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, b.ID, status)
	return err
}

// pause starts no more jobs. Those that run go on.
func pause(c *api.Call) error {
	err := changeBatch(c, func(tx pgx.Tx, b Batch) error {
		if b.Status != "running" {
			return api.Refuse(http.StatusConflict, "Cannot pause a "+b.Status+" batch")
		}
		return setStatus(c, tx, b, "paused")
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "paused"})
}

// resume lets a paused batch go on, and starts its next jobs.
func (r routes) resume(c *api.Call) error {
	id := ""
	err := changeBatch(c, func(tx pgx.Tx, b Batch) error {
		id = b.ID
		if b.Status != "paused" {
			return api.Refuse(http.StatusConflict, "Cannot resume a "+b.Status+" batch")
		}
		return setStatus(c, tx, b, "running")
	})
	if err != nil {
		return err
	}
	r.Pump(id)
	return ok(c, object{"status": "running"})
}

// cancelQueued ends a batch: the jobs that wait are cancelled, and those that run
// go on.
func cancelQueued(c *api.Call) error {
	var cancelled int64
	err := changeBatch(c, func(tx pgx.Tx, b Batch) error {
		if !b.open() {
			return api.Refuse(http.StatusConflict, "Cannot cancel the queue of a "+b.Status+" batch")
		}
		done, err := tx.Exec(c.Context(), `UPDATE migration_jobs SET status = 'cancelled', current_step = 'cancelled', completed_at = now() AT TIME ZONE 'UTC', updated_at = now() AT TIME ZONE 'UTC' WHERE batch_id = $1 AND status = 'queued'`, b.ID)
		if err != nil {
			return err
		}
		cancelled = done.RowsAffected()
		return setStatus(c, tx, b, "cancelled")
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "cancelled", "cancelled": cancelled})
}

// skipped is a job that a change of its batch left alone.
type skipped struct {
	Job    string  `json:"jobId"`
	Name   *string `json:"sourceVmName"`
	Status string  `json:"status"`
	Error  string  `json:"error,omitempty"`
}

type touched struct {
	Job  string  `json:"jobId"`
	Name *string `json:"sourceVmName"`
}

const mostChosen = 500

// some changes the jobs of a batch that are named in the request, or all. check
// says what to set on a job, or why it is left alone. The audit row names both.
func some(c *api.Call, action, operation, changed string, ids any, set string, args []any, details object, check func(withConfig) (ok bool, why string)) error {
	done, left := []string{}, []skipped{}
	err := changeBatch(c, func(tx pgx.Tx, b Batch) error {
		rows, err := tx.Query(c.Context(), `SELECT `+columns+jobsOf+`FOR UPDATE`, b.ID, c.Caller.Tenant)
		if err != nil {
			return err
		}
		jobs, err := pgx.CollectRows(rows, pgx.RowToStructByName[withConfig])
		if err != nil {
			return err
		}
		chosen, err := chosenOf(ids, jobs)
		if err != nil {
			return err
		}
		named := []touched{}
		for _, j := range chosen {
			if fits, why := check(j); !fits {
				left = append(left, skipped{j.ID, j.VMName, j.Status, why})
				continue
			}
			if _, err := tx.Exec(c.Context(), `UPDATE migration_jobs SET `+set+`, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, append([]any{j.ID}, args...)...); err != nil {
				return err
			}
			done, named = append(done, j.ID), append(named, touched{j.ID, j.VMName})
		}
		details["operation"], details[changed], details["skipped"] = operation, named, left
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Category: "migration", Action: action, ResourceType: "batch", ResourceID: b.ID, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	return ok(c, object{changed: done, "skipped": left})
}

// chosenOf returns the jobs with these ids, or all without any.
func chosenOf(ids any, jobs []withConfig) ([]withConfig, error) {
	if ids == nil {
		return jobs, nil
	}
	list, _ := ids.([]any)
	if len(list) == 0 || len(list) > mostChosen || slices.ContainsFunc(list, func(v any) bool { s, _ := v.(string); return s == "" }) {
		return nil, bad("jobIds must list between 1 and 500 migration ids")
	}
	wanted := map[any]bool{}
	for _, id := range list {
		if !slices.ContainsFunc(jobs, func(j withConfig) bool { return j.ID == id }) {
			return nil, bad("jobIds must list migrations of this batch")
		}
		wanted[id] = true
	}
	return slices.DeleteFunc(jobs, func(j withConfig) bool { return !wanted[j.ID] }), nil
}

// cutBatchOver asks the warm migrations of a batch that are ready to switch now.
func cutBatchOver(c *api.Call) error {
	body, err := input(c)
	if err != nil {
		return err
	}
	return some(c, "run", "cutover", "requested", body["jobIds"], `cutover_requested_at = now() AT TIME ZONE 'UTC'`, nil, object{}, func(j withConfig) (bool, string) {
		if j.ready() && j.tested() {
			return false, testBlocks
		}
		return j.ready(), ""
	})
}

func changeBatchInterval(c *api.Call) error {
	if _, err := findBatch(c, c.DB, ""); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	n, err := wantedInterval(body)
	if err != nil {
		return err
	}
	return some(c, "update", "sync-interval", "updated", body["jobIds"], setInterval, []any{n}, object{"syncIntervalSec": body["syncIntervalSec"]}, func(j withConfig) (bool, string) { return j.waits(), "" })
}

// batchRate shows the limit that the jobs of a batch share.
func batchRate(c *api.Call) error {
	b, err := findBatch(c, c.DB, "")
	if err != nil {
		return err
	}
	limit, _ := limitOf(b.Limit)
	_, host, err := perHost(c, b.Source)
	if err != nil {
		return err
	}
	return ok(c, object{"copyRateLimit": limit, "perHostMbps": host, "editable": b.open()})
}

func changeBatchRate(c *api.Call) error {
	if _, err := findBatch(c, c.DB, ""); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	limit, err := wantedLimit(body)
	if err != nil {
		return err
	}
	err = changeBatch(c, func(tx pgx.Tx, b Batch) error {
		if !b.open() {
			return api.Refuse(http.StatusConflict, "Only a running or paused batch has a copy rate cap to change")
		}
		if _, err := tx.Exec(c.Context(), `UPDATE migration_batches SET copy_rate_limit = $2, updated_at = now() AT TIME ZONE 'UTC' WHERE id = $1`, b.ID, limit); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Category: "migration", Action: "update", ResourceType: "batch", ResourceID: b.ID, Details: object{"operation": "copy-rate", "copyRateLimit": limit}})
		return err
	})
	if err != nil {
		return err
	}
	return ok(c, object{"copyRateLimit": limit})
}
