package tasks

import (
	"cmp"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// RegisterCenter adds the list of the task center. The closed orchestrator
// adds rolling updates, balancing, drained hosts and Site Recovery to it. As in
// Node without an orchestrator, only the migrations from other platforms are
// here, which are in our own database.
//
// Intended difference from Node: someone with a grant on some objects gets the
// migrations that land there, and not all of them.
func RegisterCenter(k *api.Kit) {
	k.Path("/api/v1/orchestrator/jobs", map[string]api.Route{"GET": {Do: center}})
}

// work is a line of the task center.
type work struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Status   string    `json:"status"`
	Progress int       `json:"progress"`
	Started  web.Time  `json:"startedAt"`
	Ended    *web.Time `json:"endedAt,omitempty"`
	Created  web.Time  `json:"createdAt"`
	Detail   string    `json:"detail"`
	Target   string    `json:"target"`
	Metadata migration `json:"metadata"`
}

// migration is what the page needs to open a migration again or to cancel it.
type migration struct {
	Connection  string  `json:"connectionId" db:"target_connection_id"`
	Source      string  `json:"sourceConnectionId" db:"source_connection_id"`
	Batch       *string `json:"batchId" db:"batch_id"`
	VMName      *string `json:"sourceVmName" db:"source_vm_name"`
	Host        *string `json:"sourceHost" db:"source_host"`
	Node        string  `json:"targetNode" db:"target_node"`
	VMID        *int    `json:"targetVmid" db:"target_vmid"`
	Step        *string `json:"currentStep" db:"current_step"`
	Route       string  `json:"route" db:"-"`
	Status      string  `json:"migrationStatus" db:"status"`
	Method      any     `json:"migrationType" db:"method"`
	Cutover     any     `json:"cutoverMode" db:"cutover"`
	Downtime    *int    `json:"projectedDowntimeSec" db:"projected_downtime_sec"`
	Disks       *int    `json:"totalDisks" db:"total_disks"`
	Disk        *int    `json:"currentDisk" db:"current_disk"`
	Speed       *string `json:"transferSpeed" db:"transfer_speed"`
	Error       *string `json:"error" db:"error"`
	Cancellable bool    `json:"cancellable" db:"unfinished"`

	ID         string    `json:"-" db:"id"`
	VM         string    `json:"-" db:"source_vm_id"`
	SourceType *string   `json:"-" db:"source_type"`
	Progress   int       `json:"-" db:"progress"`
	Started    *web.Time `json:"-" db:"started_at"`
	Completed  *web.Time `json:"-" db:"completed_at"`
	Created    web.Time  `json:"-" db:"created_at"`
}

const migrations = `SELECT target_connection_id, source_connection_id, batch_id, source_vm_name, source_host, target_node, target_vmid, current_step, status,
		config->'migrationType' AS method, config->'cutoverMode' AS cutover, projected_downtime_sec, total_disks, current_disk, transfer_speed, error,
		status NOT IN ('completed', 'failed', 'cancelled') AS unfinished, id, source_vm_id, nullif(config->>'sourceType', '') AS source_type, progress, started_at, completed_at, created_at
	FROM migration_jobs WHERE ($1 OR target_connection_id = ANY($2)) AND ($3 = '' OR tenant_id = $3) ORDER BY created_at DESC, id`

// latest is how many migrations are listed, on top of those not finished.
const latest = 50

func center(c *api.Call) error {
	scope, err := c.Scope("tasks.view")
	if err != nil {
		return err
	}
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return err
	}
	reach, err := c.Tenants.ConnectionIDs(c.Context(), c.Caller.Tenant)
	if err != nil {
		return err
	}
	// An IaaS tenant shares the cluster with others, so it gets only the
	// migrations of its own. It is told the name of the cluster, and never the
	// address of the provider's API.
	owner := ""
	_, shares := infra.Mask()
	if shares {
		reach, _ = infra.Connections()
		owner = c.Caller.Tenant
	}
	hosts, err := targets(c, reach, shares)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), migrations, infra.Kind == tenant.Provider, reach.Sorted(), owner)
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByName[migration])
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	if !scope.All() {
		grants, err := c.Grants()
		if err != nil {
			return err
		}
		found = slices.DeleteFunc(found, func(m migration) bool { return !m.seenWith(grants) })
	}

	all := []work{}
	for i, m := range found {
		if i < latest || m.Cancellable {
			all = append(all, m.work(hosts))
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": choose(all, c.R.URL.Query().Get), "stats": count(all)})
}

func (m migration) seenWith(g authz.Grants) bool {
	return job{Target: m.Connection, Node: m.Node, VMID: m.VMID}.seenWith(g)
}

// targets returns what each connection is called in the list, by id and name.
func targets(c *api.Call, ids tenant.Set, byName bool) (map[string]string, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, "baseUrl" FROM "Connection" WHERE id = ANY($1)`, ids.Sorted())
	if err != nil {
		return nil, fmt.Errorf("list connections: %w", err)
	}
	called := map[string]string{}
	var id, name, address string
	_, err = pgx.ForEachRow(rows, []any{&id, &name, &address}, func() error {
		called[id] = name
		if !byName {
			called[id] = proxmox.Hostname(address)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list connections: %w", err)
	}
	return called, nil
}

func (m migration) work(hosts map[string]string) work {
	name := m.VM
	if m.VMName != nil && *m.VMName != "" {
		name = *m.VMName
	}
	m.Route = platform(m.SourceType) + " → " + m.Node
	if m.VMID != nil && *m.VMID != 0 {
		m.Route += " (VMID " + strconv.Itoa(*m.VMID) + ")"
	}
	w := work{ID: m.ID, Name: "Migration - " + name, Type: "migration", Status: "running", Progress: m.Progress, Started: m.Created, Ended: m.Completed, Created: m.Created, Detail: m.Route, Target: hosts[m.Connection]}
	if m.Started != nil {
		w.Started = *m.Started
	}
	if m.Cancellable && m.Step != nil && *m.Step != "" {
		w.Detail += " • " + *m.Step
	}
	if w.Target == "" {
		id := []rune(m.Connection)
		w.Target = "Deleted connection (" + string(id[:min(8, len(id))]) + ")"
	}
	switch m.Status {
	case "completed":
		w.Status = "success"
	case "failed", "cancelled":
		w.Status = m.Status
	case "pending", "queued":
		w.Status = "pending"
	}
	w.Metadata = m
	return w
}

var startsWithNumber = regexp.MustCompile(`^\s*([+-]?[0-9]+)`)

// choose applies the filters of the page. What has not finished comes first,
// and the limit is only for the rest.
func choose(all []work, query func(string) string) []work {
	kind, status := cmp.Or(query("type"), "all"), cmp.Or(query("status"), "all")
	going, over := []work{}, []work{}
	for _, w := range all {
		switch {
		case kind != "all" && kind != w.Type, status != "all" && status != w.Status:
		case w.Metadata.Cancellable:
			going = append(going, w)
		default:
			over = append(over, w)
		}
	}
	newest := func(a, b work) int { return b.Started.Compare(a.Started.Time) }
	slices.SortStableFunc(going, newest)
	slices.SortStableFunc(over, newest)
	limit := latest
	if asked := query("limit"); asked != "" {
		limit = 0 // no limit
		if m := startsWithNumber.FindStringSubmatch(asked); m != nil {
			limit, _ = strconv.Atoi(m[1])
		}
	}
	if limit > 0 {
		over = over[:min(limit, len(over))]
	}
	return append(going, over...)
}

func count(all []work) map[string]int {
	n := map[string]int{"total": len(all), "running": 0, "pending": 0, "success": 0, "failed": 0, "paused": 0}
	for _, w := range all {
		if w.Status == "cancelled" {
			n["failed"]++
		} else {
			n[w.Status]++
		}
	}
	return n
}
