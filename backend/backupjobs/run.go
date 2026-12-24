package backupjobs

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// dispatch is one vzdump to start, and the guests it takes.
type dispatch struct {
	node      string
	selection proxmox.Form
	vmids     []int // nil when the node finds out itself
}

// plan splits a job over the nodes. Proxmox cannot run a job by its id, and
// vzdump only finds the guests of its own node. missing are the guests that
// are on no node that is online.
func plan(j row, at map[int]string, online []string, members []int) (out []dispatch, missing []int) {
	missing = []int{}
	all := proxmox.Form{{"all", "1"}}
	if loose.Truthy(j["exclude"]) {
		all.Add("exclude", pveform.Text(j["exclude"]))
	}
	var wanted []int
	switch hasList := j["vmid"] != nil && j["vmid"] != ""; {
	case loose.Truthy(j["node"]):
		d := dispatch{node: pveform.Text(j["node"])}
		switch {
		case loose.Truthy(j["all"]):
			d.selection = all
		case hasList:
			d.selection, d.vmids = proxmox.Form{{"vmid", pveform.Text(j["vmid"])}}, numbers(j["vmid"])
		case loose.Truthy(j["pool"]):
			d.selection = proxmox.Form{{"pool", pveform.Text(j["pool"])}}
		}
		return []dispatch{d}, missing
	case loose.Truthy(j["all"]):
		for _, node := range online {
			out = append(out, dispatch{node: node, selection: all})
		}
		return out, missing
	case hasList:
		wanted = numbers(j["vmid"])
	case loose.Truthy(j["pool"]):
		wanted = members
	}
	for _, id := range wanted {
		node := at[id]
		if node == "" || !slices.Contains(online, node) {
			missing = append(missing, id)
			continue
		}
		i := slices.IndexFunc(out, func(d dispatch) bool { return d.node == node })
		if i < 0 {
			i = len(out)
			out = append(out, dispatch{node: node})
		}
		out[i].vmids = append(out[i].vmids, id)
	}
	for i := range out {
		out[i].selection = proxmox.Form{{"vmid", commas(out[i].vmids)}}
	}
	return out, missing
}

func commas(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ",")
}

// replayed are the options of a job for a run by hand, which then leaves the
// same command in its log as a scheduled one.
func replayed(j row) proxmox.Form {
	var f proxmox.Form
	for _, name := range pveform.Keys(j) {
		if v := j[name]; v != nil && v != "" && !notReplayed[name] {
			values := []string{option(name, v)}
			if name == "exclude-path" {
				values = strings.Split(values[0], "\n")
			}
			for _, value := range values {
				f.Add(name, value)
			}
		}
	}
	return f
}

// reached counts the guests of a run, and at least one, so that a selection
// nobody can resolve still counts.
func reached(all []dispatch, members []int) int {
	seen := map[int]bool{}
	for _, d := range all {
		ids := d.vmids
		if ids == nil {
			ids = members
		}
		for _, id := range ids {
			seen[id] = true
		}
	}
	return max(len(seen), 1)
}

// run starts a job now.
func run(c *api.Call) error {
	const permission = "backup.job.run"
	l, err := may(c, permission)
	if err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	if c.R.URL.Query().Get("action") != "run" {
		return api.Refuse(http.StatusBadRequest, "Invalid action")
	}
	j, v, err := job(c, conn, l, permission)
	if err != nil {
		return err
	}
	ctx := c.Context()
	nodes, err := proxmox.Get[[]row](ctx, c.Proxmox, conn, "/nodes")
	if err != nil {
		return err
	}
	var online []string
	for _, n := range nodes {
		if n["status"] == "online" {
			online = append(online, loose.Text(n["node"]))
		}
	}
	pinned := loose.Truthy(j["node"])
	var members []int
	if loose.Truthy(j["pool"]) && (!pinned || v.masked) { // the quota needs them too
		if members, err = poolMembers(c, conn, pveform.Text(j["pool"])); err != nil {
			return err
		}
	}
	at := map[int]string{}
	if !pinned {
		all, err := guests(c, conn)
		if err != nil {
			return err
		}
		for _, r := range all {
			if id, ok := loose.Whole(r["vmid"]); ok {
				at[id] = loose.Text(r["node"])
			}
		}
	}
	parts, missing := plan(j, at, online, members)
	if len(parts) == 0 {
		if len(missing) > 0 {
			return api.Refuse(http.StatusBadRequest, "Selected guests are not on an online node")
		}
		return api.Refuse(http.StatusBadRequest, "No node available")
	}
	if v.masked {
		if err := checkQuota(c, conn, j, reached(parts, members)); err != nil {
			return err
		}
	}

	type task struct {
		Node string          `json:"node"`
		UPID json.RawMessage `json:"upid"`
	}
	type problem struct {
		Node  string `json:"node"`
		Error string `json:"error"`
	}
	tasks, problems, said := []task{}, []problem{}, []string{}
	options := replayed(j)
	for _, d := range parts {
		upid, err := c.Proxmox.PVE(ctx, conn, proxmox.Request{Method: "POST", Path: "/nodes/" + proxmox.Escape(d.node) + "/vzdump", Body: slices.Concat(options, d.selection)})
		if err != nil {
			problems = append(problems, problem{d.node, err.Error()})
			said = append(said, d.node+": "+err.Error())
			continue
		}
		tasks = append(tasks, task{d.node, upid})
	}
	if len(tasks) == 0 {
		return api.Refuse(http.StatusBadGateway, proxmox.HideHosts(strings.Join(said, "; "), conn.HideHosts))
	}
	return c.JSON(http.StatusOK, answer{row{"tasks": tasks, "errors": problems, "unresolved": missing}, fmt.Sprintf("Backup job started on %d node(s)", len(tasks))})
}

func poolMembers(c *api.Call, conn proxmox.Connection, pool string) ([]int, error) {
	p, err := proxmox.Get[struct{ Members []row }](c.Context(), c.Proxmox, conn, "/pools/"+proxmox.Escape(pool))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, m := range p.Members {
		if id, ok := loose.Whole(m["vmid"]); ok {
			out = append(out, id)
		}
	}
	return out, nil
}

// checkQuota refuses a run that would leave the virtual datacenter with more
// backups than it may have. It counts what is on its backup servers, so a
// backup that goes elsewhere is free. A scheduled run is never refused.
func checkQuota(c *api.Call, conn proxmox.Connection, j row, adding int) error {
	ctx, id, pool := c.Context(), c.Param("id"), pveform.Text(j["pool"])
	var (
		vdc     string
		allowed *int
		counts  bool
	)
	err := c.DB.QueryRow(ctx, `SELECT v.id, q.max_backups, EXISTS (SELECT FROM vdc_pbs_pve_storages s JOIN vdc_pbs_namespaces n ON n.id = s.vdc_pbs_namespace_id
			WHERE n.vdc_id = v.id AND s.pve_connection_id = $2 AND s.pve_storage_name = $4)
		FROM vdcs v LEFT JOIN vdc_quotas q ON q.vdc_id = v.id WHERE v.tenant_id = $1 AND v.connection_id = $2 AND v.enabled AND v.pve_pool_name = $3`,
		c.Caller.Tenant, id, pool, loose.Text(j["storage"])).Scan(&vdc, &allowed, &counts)
	if err != nil {
		return fmt.Errorf("read the backup quota of a vDC: %w", err)
	}
	if allowed == nil || loose.Truthy(j["storage"]) && !counts {
		return nil
	}
	unknown := func(err error) error {
		c.Log.Warn("cannot count the backups of a vDC", "vdc", vdc, "error", err)
		return &api.Refusal{Status: http.StatusServiceUnavailable, Body: map[string]string{
			"error": "The quota of this virtual datacenter cannot be verified right now. Please retry in a moment.", "code": "VDC_QUOTA_UNVERIFIABLE"}}
	}
	members, err := poolMembers(c, conn, pool)
	if err != nil {
		return unknown(err)
	}
	has, err := countBackups(c, vdc, members)
	if err != nil {
		return unknown(err)
	}
	if has+adding > *allowed {
		return &api.Refusal{Status: http.StatusConflict, Body: row{"error": "Quota exceeded",
			"violations": []string{fmt.Sprintf("Backups: %d/%d used, +%d requested exceeds quota", has, *allowed, adding)}}}
	}
	return nil
}

// countBackups counts the backups of guests in the namespaces of a vDC. It
// fails when one of them cannot be read, because the count would be too low.
func countBackups(c *api.Call, vdc string, vmids []int) (int, error) {
	if len(vmids) == 0 {
		return 0, nil
	}
	type place struct{ Server, Datastore, Namespace string }
	rows, _ := c.DB.Query(c.Context(), `SELECT pbs_connection_id, datastore, namespace FROM vdc_pbs_namespaces WHERE vdc_id = $1`, vdc)
	places, err := pgx.CollectRows(rows, pgx.RowToStructByPos[place])
	if err != nil {
		return 0, err
	}
	names := tenant.Set{}
	for _, id := range vmids {
		names[strconv.Itoa(id)] = struct{}{}
	}
	found, problems := make([]int, len(places)), make([]error, len(places))
	var work sync.WaitGroup
	for i, p := range places {
		work.Go(func() {
			server, err := c.Loader.PBSUnchecked(c.Context(), p.Server) // the vDC is bound to it
			if err != nil {
				problems[i] = err
				return
			}
			path := "/admin/datastore/" + proxmox.Escape(p.Datastore) + "/snapshots"
			if p.Namespace != "" {
				path += "?ns=" + proxmox.Escape(p.Namespace)
			}
			raw, err := c.Proxmox.PBS(c.Context(), server, proxmox.Request{Path: path})
			var backups []row
			if err == nil {
				err = json.Unmarshal(rawOr(raw, "[]"), &backups)
			}
			problems[i] = err
			for _, b := range backups {
				if names.Has(loose.Text(b["backup-id"])) {
					found[i]++
				}
			}
		})
	}
	work.Wait()
	sum := 0
	for i := range places {
		if problems[i] != nil {
			return 0, problems[i]
		}
		sum += found[i]
	}
	return sum, nil
}
