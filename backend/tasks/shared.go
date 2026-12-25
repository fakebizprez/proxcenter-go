// Package tasks shows the tasks of the clusters and the migrations from other
// platforms.
package tasks

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Background((&keeper{kit: k}).run)
	k.Path("/api/v1/task-history/settings", map[string]api.Route{
		"GET": {Do: showKeeping},
		"PUT": {Do: setKeeping, Audit: &audit.Route{Category: "settings", Action: "update", ResourceType: "task-history"}},
	})
	k.Path("/api/v1/tasks/running", map[string]api.Route{"GET": {Do: running}})
	k.Path("/api/v1/events", map[string]api.Route{"GET": {Do: events}})
	k.Path("/api/v1/events/archive", map[string]api.Route{"GET": {Do: archive}})
	k.Path("/api/v1/tasks/{connectionId}/{node}/{upid}", map[string]api.Route{
		"GET":    {Do: read, Token: "task-status"},
		"DELETE": {Do: stop, Audit: &audit.Route{Category: "nodes", ResourceType: "task", ResourceParam: "upid"}},
	})
	k.Path("/api/v1/tasks/shared", map[string]api.Route{"GET": {Do: listShared}})
	k.Path("/api/v1/tasks/shared/{id}", map[string]api.Route{"GET": {Do: readShared}})
}

// sharedFor is how long a migration stays in the list after it ended.
const sharedFor = 30 * time.Minute

// job is a migration from another platform.
type job struct {
	ID          string    `json:"id" db:"id"`
	Kind        string    `json:"kind" db:"-"`
	Label       string    `json:"label" db:"-"`
	VMName      *string   `json:"sourceVmName" db:"source_vm_name"`
	Source      string    `json:"sourceConnectionId" db:"source_connection_id"`
	VM          string    `json:"sourceVmId" db:"source_vm_id"`
	Batch       *string   `json:"batchId" db:"batch_id"`
	Node        string    `json:"targetNode" db:"target_node"`
	VMID        *int      `json:"targetVmid" db:"target_vmid"`
	Status      string    `json:"status" db:"status"`
	Step        *string   `json:"currentStep" db:"current_step"`
	Progress    int       `json:"progress" db:"progress"`
	Disks       *int      `json:"totalDisks" db:"total_disks"`
	Disk        *int      `json:"currentDisk" db:"current_disk"`
	Sent        *int64    `json:"bytesTransferred" db:"bytes_transferred"`
	Total       *int64    `json:"totalBytes" db:"total_bytes"`
	Speed       *string   `json:"transferSpeed" db:"transfer_speed"`
	Error       *string   `json:"error" db:"error"`
	Downtime    *int      `json:"projectedDowntimeSec" db:"projected_downtime_sec"`
	Cutover     any       `json:"cutoverMode" db:"cutover"`
	Method      any       `json:"migrationType" db:"method"`
	Convert     *bool     `json:"convertGuest" db:"convert_guest"`
	Mine        bool      `json:"isMine" db:"mine"`
	CreatedBy   string    `json:"createdByName" db:"created_by_name"`
	Created     web.Time  `json:"createdAt" db:"created_at"`
	Started     *web.Time `json:"startedAt" db:"started_at"`
	Completed   *web.Time `json:"completedAt" db:"completed_at"`
	Target      string    `json:"-" db:"target_connection_id"`
	SourceType  *string   `json:"-" db:"source_type"`
	Updated     time.Time `json:"-" db:"updated_at"`
	StillListed bool      `json:"-" db:"listed"`
}

// A job of a batch counts once it has started: a big batch has many that wait.
const jobs = `SELECT * FROM (SELECT j.id, source_vm_name, source_connection_id, source_vm_id, batch_id, target_node, target_vmid, status, current_step, progress, total_disks, current_disk,
		bytes_transferred, total_bytes, transfer_speed, error, projected_downtime_sec, config->'cutoverMode' AS cutover, config->'migrationType' AS method,
		CASE jsonb_typeof(config->'convertGuest') WHEN 'boolean' THEN (config->>'convertGuest')::boolean END AS convert_guest,
		coalesce(j.created_by = $1, false) AS mine, coalesce(nullif(u.name, ''), nullif(u.email, ''), 'Unknown') AS created_by_name,
		j.created_at, started_at, completed_at, j.updated_at, target_connection_id, nullif(config->>'sourceType', '') AS source_type,
		(batch_id IS NULL OR started_at IS NOT NULL) AND (status NOT IN ('completed', 'failed', 'cancelled') OR j.updated_at >= $2) AS listed
	FROM migration_jobs j LEFT JOIN users u ON u.id = j.created_by WHERE $3 = 'default' OR j.tenant_id = $3) job `

// sharedJobs reads the jobs a tenant may see, and drops those the caller has no
// right to.
func sharedJobs(c *api.Call, where string, more ...any) ([]job, error) {
	scope, err := c.Scope("tasks.view")
	if err != nil {
		return nil, err
	}
	grants, err := c.Grants()
	if err != nil {
		return nil, err
	}
	reach, err := c.Tenants.ConnectionIDs(c.Context(), c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	rows, err := c.DB.Query(c.Context(), jobs+where, append([]any{c.Caller.UserID, time.Now().UTC().Add(-sharedFor), c.Caller.Tenant}, more...)...)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[job])
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(j job) bool {
		return c.Caller.Tenant != authz.DefaultTenant && !reach.Has(j.Target) || !scope.All() && !j.seenWith(grants)
	})
	for i := range all {
		all[i].Kind, all[i].Label = "migration", all[i].label()
	}
	return all, nil
}

func (j job) seenWith(g authz.Grants) bool {
	return g.Can("tasks.view", authz.Node(j.Target, j.Node)) ||
		j.VMID != nil && g.Can("tasks.view", authz.VM(j.Target, j.Node, "qemu", strconv.Itoa(*j.VMID)))
}

var platforms = map[string]string{
	"esxi": "ESXi", "esxi-direct": "ESXi", "vmware": "ESXi", "vcenter": "vCenter", "hyperv": "Hyper-V", "nutanix": "Nutanix", "xcpng": "XCP-ng",
}

func (j job) label() string {
	name := j.VM
	if j.VMName != nil && *j.VMName != "" {
		name = *j.VMName
	} else if name == "" && j.VMID != nil {
		name = strconv.Itoa(*j.VMID)
	}
	return name + " (" + platform(j.SourceType) + " -> Proxmox)"
}

// platform names where a migration comes from.
func platform(kind *string) string {
	if kind == nil {
		return "External"
	}
	return cmp.Or(platforms[*kind], *kind)
}

func listShared(c *api.Call) error {
	found, err := sharedJobs(c, `WHERE listed ORDER BY updated_at DESC`)
	if err != nil {
		return err
	}
	// Not in the query, where jobs the caller may not see would take the room.
	return c.JSON(http.StatusOK, map[string][]job{"data": found[:min(100, len(found))]})
}

func readShared(c *api.Call) error {
	found, err := sharedJobs(c, `WHERE id = $4`, c.Param("id"))
	if err != nil {
		return err
	}
	// The list ends after a while, but the history shows every job.
	if len(found) == 0 || !found[0].StillListed && c.R.URL.Query().Get("history") != "1" {
		return api.Refuse(http.StatusNotFound, "Not found")
	}
	var logs any
	if err := c.DB.QueryRow(c.Context(), `SELECT coalesce(logs, '[]') FROM migration_jobs WHERE id = $1`, c.Param("id")).Scan(&logs); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		job
		Logs any `json:"logs"`
	}{found[0], logs}})
}
