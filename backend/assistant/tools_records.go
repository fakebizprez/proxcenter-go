package assistant

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// needs refuses who holds a permission nowhere.
func (q *question) needs(permission, what string) (tenant.RoleScope, error) {
	s, err := q.Scope(permission)
	if err != nil {
		return s, outOfScope("You do not have the permission to view %s.", what)
	}
	return s, nil
}

func (q *question) instant(t *time.Time) any {
	if t == nil {
		return nil
	}
	return q.clock(*t)
}

var underway = []string{"pending", "preflight", "creating_vm", "transferring", "configuring"}

// listMigrations lists the guests that are being brought in from elsewhere.
func listMigrations(q *question, a args) (*result, error) {
	if _, err := q.needs("vm.migrate", "migrations"); err != nil {
		return nil, err
	}
	state, err := a.choice("state", "all", "all", "running", "failed", "completed")
	if err != nil {
		return nil, err
	}
	limit := a.number("limit", 20, 1, 50)
	wanted := map[string][]string{"all": nil, "running": underway}[state]
	if state == "failed" || state == "completed" {
		wanted = []string{state}
	}
	rows, err := q.DB.Query(q.Context(), `SELECT source_vm_name, source_host, target_connection_id, target_node, target_storage, target_vmid, status, current_step, progress,
		bytes_transferred, total_bytes, transfer_speed, error, started_at, completed_at
		FROM migration_jobs WHERE tenant_id = $1 AND ($2::text[] IS NULL OR status = ANY($2)) ORDER BY created_at DESC LIMIT 200`, q.Caller.Tenant, wanted)
	if err != nil {
		return nil, err
	}
	type job struct {
		Guest, Host         *string
		Conn, Node, Storage string
		VMID                *int
		Status              string
		Step                *string
		Progress            int
		Moved, Total        *int64
		Speed, Error        *string
		Started, Ended      *time.Time
	}
	jobs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[job])
	if err != nil {
		return nil, err
	}
	// A job names the node it goes to, which must be one the caller sees, and
	// the right to migrate must reach it.
	jobs = keep(jobs, func(j job) bool {
		return q.seen.cluster(j.Conn) != nil && (!q.seen.restricted || q.seen.host(j.Conn, j.Node) != nil) && q.Can("vm.migrate", authz.Node(j.Conn, j.Node)) == nil
	})
	count := func(states ...string) int {
		return len(keep(jobs, func(j job) bool { return slices.Contains(states, j.Status) }))
	}
	size := func(n *int64) any {
		if n == nil {
			return nil
		}
		return loose.Round(float64(*n)/1e8, 0) / 10
	}
	return answer(o("total", len(jobs), "running", count(underway...), "failed", count("failed"), "completed", count("completed"), "cancelled", count("cancelled"),
		"jobs", list(cut(jobs, limit), func(j job) object {
			var why any = missing{}
			if j.Error != nil && *j.Error != "" {
				why = head(*j.Error, 240)
			}
			return o("guest", orNull(j.Guest), "sourceHost", orNull(j.Host), "targetCluster", q.seen.cluster(j.Conn).name, "targetNode", j.Node, "targetStorage", j.Storage, "targetVmid", orNull(j.VMID),
				"status", j.Status, "step", orNull(j.Step), "progressPct", j.Progress, "transferredGb", size(j.Moved), "totalGb", size(j.Total), "speed", orNull(j.Speed),
				"started", q.instant(j.Started), "completed", q.instant(j.Ended), "error", why)
		}))), nil
}

// getVDCQuotas says what is left of the virtual datacenters of the tenant. The
// use is the one last counted: counting takes Proxmox a while.
func getVDCQuotas(q *question, _ args) (*result, error) {
	if _, err := q.needs("vm.view", "vDCs"); err != nil {
		return nil, err
	}
	g, err := q.Grants()
	if err != nil {
		return nil, err
	}
	all, err := vdc.List(q.Context(), q.DB, `v.tenant_id = $1`, q.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	all = keep(all, func(d vdc.Details) bool {
		return tenant.ShowsVDC(g.ScopesFor("vm.view"), d.Connection, d.Pool, d.Nodes)
	})
	if len(all) == 0 {
		return answer(o("vdcs", []any{}, "note", "No virtual datacenter is visible to you.")), nil
	}
	in := func(mb float64) float64 { return loose.Round(mb/102.4, 0) / 10 }
	same := func(n float64) float64 { return n }
	rows := list(all, func(d vdc.Details) object {
		var quota, usage map[string]any
		_ = json.Unmarshal(d.Quota, &quota)
		_ = json.Unmarshal(d.Usage, &usage)
		line := func(what string, unit func(float64) float64) object {
			used := unit(numberOr(usage["used"+what], 0))
			most, limited := number(quota["max"+what])
			if limited = limited && most != 0; !limited {
				zero := any(nil)
				if quota["max"+what] != nil && what != "RamMb" && what != "StorageMb" {
					zero = 0
				}
				return o("used", used, "limit", zero, "usedPct", nil, "left", nil)
			}
			most = unit(most)
			return o("used", used, "limit", most, "usedPct", one(used/most*100), "left", max(0, most-used))
		}
		var asOf any
		if s, _ := usage["lastSyncedAt"].(string); s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				asOf = q.clock(t)
			}
		}
		// Node looks for the name of the cluster where it is not.
		return o("name", d.Name, "cluster", nil, "enabled", d.Enabled, "usageAsOf", asOf, "vcpus", line("Vcpus", same), "ramGb", line("RamMb", in), "storageGb", line("StorageMb", in),
			"vms", line("Vms", same), "snapshots", line("Snapshots", same), "backups", line("Backups", same))
	})
	return answer(o("vdcs", rows, "note", "A null limit means no quota on that resource.")), nil
}

func getHealthTrend(q *question, a args) (*result, error) {
	if q.seen.restricted {
		return nil, outOfScope("The health score covers the whole infrastructure and is only shown to users who see all of it.")
	}
	days := a.number("days", 30, 2, 180)
	rows, err := q.DB.Query(q.Context(), `SELECT date, score, cpu_pct, ram_pct, storage_pct FROM health_score_history WHERE tenant_id = $1 AND date >= $2 ORDER BY date`,
		q.Caller.Tenant, time.Now().UTC().AddDate(0, 0, -days).Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	type day struct {
		Date              string
		Score             int
		CPU, RAM, Storage *float64
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[day])
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return answer(o("days", days, "points", 0, "note", "No health score has been recorded for this period yet.")), nil
	}
	round := func(v *float64) any {
		if v == nil {
			return nil
		}
		return one(*v)
	}
	from, to, lowest := all[0], all[len(all)-1], all[0]
	for _, d := range all {
		if d.Score < lowest.Score {
			lowest = d
		}
	}
	var grown any
	if from.Storage != nil && to.Storage != nil {
		grown = one(*to.Storage - *from.Storage)
	}
	return answer(o("days", days, "points", len(all), "from", from.Date, "to", to.Date, "scoreChange", to.Score-from.Score, "storageChangePoints", grown,
		"lowest", o("date", lowest.Date, "score", lowest.Score, "cpuPct", orNull(lowest.CPU), "ramPct", orNull(lowest.RAM), "storagePct", orNull(lowest.Storage)),
		"daily", list(all[max(0, len(all)-31):], func(d day) object {
			return o("date", d.Date, "score", d.Score, "cpuPct", round(d.CPU), "ramPct", round(d.RAM), "storagePct", round(d.Storage))
		}))), nil
}

// The closed orchestrator has the tasks, the changes, DRS, Site Recovery and the
// scan for vulnerabilities. Without it these tools say what Node says when it
// does not answer, after the same checks.

func away(reason string) *result { return answer(o("available", false, "reason", reason)) }

// filters checks the names a question about the past was narrowed with.
func (q *question) filters(a args) error {
	if ref := a.text("guest"); ref != "" {
		_, err := q.seen.findGuest(ref)
		return err
	}
	if ref := a.text("node"); ref != "" {
		_, _, err := q.seen.findHost(ref, a.text("cluster"))
		return err
	}
	_, err := q.seen.clusterOf(a.text("cluster"))
	return err
}

func listTasks(q *question, a args) (*result, error) {
	if _, err := a.choice("status", "failed", "failed", "running", "all"); err != nil {
		return nil, err
	}
	if _, err := a.choice("family", "all", "all", "backup", "migration", "power", "snapshot", "ha", "other"); err != nil {
		return nil, err
	}
	if err := q.filters(a); err != nil {
		return nil, err
	}
	if len(q.seen.clusters) == 0 { // nothing to ask about
		return answer(o("hours", a.number("hours", 24, 1, 720), "total", 0, "truncatedHistory", false, "byStatus", o("ok", 0, "failed", 0, "warnings", 0, "running", 0), "tasks", []any{})), nil
	}
	return away("The task history is not reachable right now."), nil
}

func listChanges(q *question, a args) (*result, error) {
	if err := q.filters(a); err != nil {
		return nil, err
	}
	return away("The change journal is not reachable right now."), nil
}

func (q *question) mayAutomate(what string) error {
	if q.CanGlobally("automation.view") != nil {
		return outOfScope("You do not have the permission to view %s.", what)
	}
	return nil
}

func getDRSStatus(q *question, a args) (*result, error) {
	if err := q.mayAutomate("DRS"); err != nil {
		return nil, err
	}
	if _, err := q.seen.clusterOf(a.text("cluster")); err != nil {
		return nil, err
	}
	return away("The DRS service is not reachable right now."), nil
}

func getSiteRecovery(q *question, a args) (*result, error) {
	if err := q.mayAutomate("Site Recovery"); err != nil {
		return nil, err
	}
	if _, err := q.seen.clusterOf(a.text("cluster")); err != nil {
		return nil, err
	}
	return away("The Site Recovery service is not reachable right now."), nil
}

func getCVEExposure(q *question, a args) (*result, error) {
	c, err := q.seen.findCluster(a.text("cluster"))
	if err != nil {
		return nil, err
	}
	if err := q.needHosts(c.id); err != nil {
		return nil, err
	}
	// The same cluster again is no second scan.
	if q.spend("scan of "+c.id, 1) && !q.spend("scan", 1) {
		return nil, outOfScope("One CVE scan per question: answer with the cluster already scanned, or ask again about the other one.")
	}
	return answer(o("cluster", c.name, "available", false, "reason", "The CVE scan did not answer in time. The CVE page shows the full scan.")), nil
}

const mostGPUs = 40

// getGPUs lists the graphics cards. How loaded they are only the orchestrator
// knows, so nothing is measured here.
func getGPUs(q *question, a args) (*result, error) {
	in, model := strings.ToLower(a.text("cluster")), strings.ToLower(a.text("model"))
	freeOnly, pressedOnly := a.values["free_only"] == true, a.values["pressure_only"] == true
	var report gpu.Report
	_, noHosts := q.Scope("node.view")
	_, noGuests := q.Scope("vm.view")
	if noHosts == nil || noGuests == nil { // or there is nothing to see
		var err error
		if report, err = gpu.Visible(q.Call); err != nil {
			return nil, err
		}
	}
	name := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	type sort struct {
		model, name        string
		total, free, inUse int
		clusters           []string
	}
	var models []*sort
	var rows []object
	for _, d := range report.Cards {
		if !d.IsGPU() {
			continue
		}
		key := "name:" + name(d.Name)
		if d.Vendor != nil && d.Device != nil {
			key = *d.Vendor + ":" + *d.Device
		}
		at := slices.IndexFunc(models, func(m *sort) bool { return m.model == key })
		if at < 0 {
			at = len(models)
			title := "?"
			if d.Name != nil {
				title = *d.Name
			}
			models = append(models, &sort{model: key, name: title})
		}
		m := models[at]
		m.total++
		running := false
		for _, u := range d.Users {
			running = running || name(u.Status) == "running"
		}
		status := "free"
		switch {
		case d.Splits():
			status = "vgpu"
		case running:
			status = "in_use"
		case len(d.Users) > 0:
			status = "allocated"
		}
		if len(d.Users) == 0 {
			m.free++
		}
		if running {
			m.inUse++
		}
		if !slices.Contains(m.clusters, d.ConnectionName) {
			m.clusters = append(m.clusters, d.ConnectionName)
		}
		if in != "" && !is(d.ConnectionName, in) || model != "" && !strings.Contains(strings.ToLower(name(d.VendorName)+" "+name(d.Name)), model) || freeOnly && status != "free" || pressedOnly {
			continue
		}
		holders := []object{}
		for _, u := range d.Users {
			if !u.Hidden {
				holders = append(holders, o("name", orNull(u.Name), "vmid", orNull(u.VMID), "status", orNull(u.Status), "template", when(u.Template, true), "vgpuProfile", maybe(u.Mdev)))
			}
		}
		title := name(d.Name)
		if d.Name == nil {
			if title = "?"; d.VendorName != nil {
				title = *d.VendorName
			}
		}
		var parts, memory, possible any = missing{}, missing{}, missing{}
		if d.Splits() {
			shares := []object{}
			for _, u := range report.Uses {
				if u.CardKey == d.Key && u.Mdev != nil && !u.Hidden && name(u.VMID) != "" {
					shares = append(shares, o("vm", orNull(u.Name), "vmid", *u.VMID, "status", orNull(u.Status), "profile", *u.Mdev))
				}
			}
			parts, memory, possible = shares, nil, "host not read: add the node to the GPU load settings"
		}
		rows = append(rows, o("cluster", d.ConnectionName, "node", d.Node, "model", title, "pci", d.ID, "status", status, "vms", holders,
			"hiddenVms", when(len(holders) < len(d.Users), len(d.Users)-len(holders)), "passthroughReady", d.Isolated, "vgpus", parts, "vgpuMemory", memory, "profilesStillPossible", possible, "measured", false))
	}
	slices.SortStableFunc(models, func(a, b *sort) int {
		if a.total != b.total {
			return b.total - a.total
		}
		return loose.Compare(a.name, b.name)
	})
	unread := []string{}
	for _, c := range report.Connections {
		if c.Error != nil && q.seen.cluster(c.ID) != nil {
			unread = append(unread, c.Name)
		}
	}
	return answer(o("totals", report.Capacity, "byModel", list(models, func(m *sort) object {
		slices.SortFunc(m.clusters, loose.Compare)
		return o("model", m.name, "total", m.total, "free", m.free, "inUse", m.inUse, "clusters", m.clusters)
	}), "gpus", cut(append([]object{}, rows...), mostGPUs), "truncated", when(len(rows) > mostGPUs, len(rows)-mostGPUs), "loadMeasured", false, "unreadableClusters", when(len(unread) > 0, unread))), nil
}
