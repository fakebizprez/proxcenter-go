// Package coverage finds the guests that no backup job covers. Ported from
// legacy/frontend/src/lib/backups/coverage.ts and its route.
package coverage

import (
	"cmp"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the route.
func Register(k *api.Kit) {
	k.Path("/api/v1/backups/coverage", map[string]api.Route{"GET": {Do: show}})
}

type row = map[string]any

// guest is a guest without a backup, and why.
type guest struct {
	Conn       string   `json:"connId"`
	ConnName   string   `json:"connectionName"`
	Node       string   `json:"node"`
	NodeStatus string   `json:"nodeStatus,omitempty"`
	VMID       string   `json:"vmid"`
	Type       string   `json:"type"`
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	Template   bool     `json:"template"`
	Tags       []string `json:"tags"`
	Pool       *string  `json:"pool"`
	Reason     string   `json:"reason"`
	Jobs       []string `json:"jobIds"`
	Created    *float64 `json:"createdAt"` // in seconds, nil when unknown
}

// rules are the settings of the check. They are among the alert thresholds.
type rules struct {
	Grace float64 `json:"graceHours"` // how long a new guest may be without a backup
	Tag   string  `json:"excludeTag"` // marks a guest that needs none
}

const longestGrace = 8760 // hours, a year

var tagForm = regexp.MustCompile(`^[a-z0-9_][a-z0-9_+.-]*$`)

func readRules(saved any) rules {
	r := rules{Grace: 24, Tag: "no-backup"}
	all, _ := saved.(row)
	if v, there := all["backup_coverage_grace_hours"]; there {
		if n, ok := loose.Numeric(v); v == nil {
			r.Grace = 0 // Number(null)
		} else if ok && !math.IsInf(n, 0) {
			r.Grace = min(longestGrace, max(0, math.Trunc(n)))
		}
	}
	if text, ok := all["backup_coverage_exclude_tag"].(string); ok {
		if tag := strings.ToLower(strings.TrimSpace(text)); tag == "" || tagForm.MatchString(tag) {
			r.Tag = tag
		}
	}
	return r
}

func yes(v any) bool { return v == true || v == 1.0 || v == "1" }

func names(list any, id string) bool {
	text, _ := list.(string)
	return slices.Contains(strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || strings.ContainsRune(" \t\r\n\f\v", r) }), id)
}

// selects reports how a job treats a guest: "selected", "excluded",
// "other_node", or "" when it says nothing about it. As in Proxmox, a pool goes
// before a list of guests, and that before all guests.
func selects(job row, g guest) string {
	here := "selected"
	if loose.Truthy(job["node"]) && job["node"] != g.Node {
		here = "other_node"
	}
	switch {
	case loose.Truthy(job["pool"]):
		if g.Pool != nil && job["pool"] == *g.Pool {
			return here
		}
	case loose.Truthy(job["vmid"]):
		if names(job["vmid"], g.VMID) {
			return here
		}
	case yes(job["all"]):
		if names(job["exclude"], g.VMID) {
			return "excluded"
		}
		return here
	}
	return ""
}

// check returns why a guest has no backup and the jobs behind that. A guest that
// has one gives no reason, and the jobs that make it.
func check(g guest, jobs []row) (reason string, behind []string) {
	by := map[string][]string{}
	running := false
	for _, job := range jobs {
		how, id := selects(job, g), loose.Text(job["id"])
		if job["enabled"] != nil && !yes(job["enabled"]) {
			if how == "selected" {
				by["disabled_job"] = append(by["disabled_job"], id)
			}
			continue
		}
		running = true
		by[how] = append(by[how], id)
	}
	if len(by["selected"]) > 0 {
		return "", by["selected"]
	}
	for _, reason := range []string{"excluded", "other_node", "disabled_job"} {
		if len(by[reason]) > 0 {
			return reason, by[reason]
		}
	}
	if running {
		return "not_selected", []string{}
	}
	return "no_job", []string{}
}

type summary struct {
	Total     int            `json:"total"` // without templates
	Covered   int            `json:"covered"`
	Uncovered int            `json:"uncovered"`
	Ignored   map[string]int `json:"ignored"`
}

type connection struct{ ID, Name string }

// cluster is what one cluster answered.
type cluster struct {
	connection
	conn   proxmox.Connection
	guests []guest
	jobs   []row
	err    error
}

type failure struct {
	Conn  string `json:"connId"`
	Name  string `json:"connectionName"`
	Error string `json:"error"`
}

// show answers GET backups/coverage.
func show(c *api.Call) error {
	scope, err := c.Scope("vm.view")
	if err != nil {
		return err
	}
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return err
	}
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' ORDER BY "createdAt" DESC, id`)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connection])
	if err != nil {
		return err
	}
	ids, every := infra.Connections()
	only := c.R.URL.Query().Get("connId")
	all = slices.DeleteFunc(all, func(conn connection) bool {
		return !every && !ids.Has(conn.ID) || only != "" && only != "*" && conn.ID != only || !scope.MayShowGuests(conn.ID)
	})
	saved, _, err := settings.Get(c.Context(), c.DB, "alert_thresholds", c.Caller.Tenant)
	if err != nil {
		return err
	}
	hosts, err := c.Loader.HiddenHosts(c.Context(), c.Caller.Tenant)
	if err != nil {
		return err
	}

	set, now := readRules(saved), time.Now()
	mask, masked := infra.Mask()
	clusters := make([]cluster, len(all))
	var wg sync.WaitGroup
	for i := range all {
		wg.Go(func() {
			cl := read(c, all[i], hosts)
			cl.guests = slices.DeleteFunc(cl.guests, func(g guest) bool {
				pool := ""
				if g.Pool != nil {
					pool = *g.Pool
				}
				return masked && !mask.On(cl.ID).Pools.Has(pool) || !tenant.CanGuest(grants, "vm.view", cl.ID, g.Node, row{"type": g.Type, "vmid": g.VMID, "tags": g.Tags, "pool": pool})
			})
			clusters[i] = cl
		})
	}
	wg.Wait()

	sum := summary{Ignored: map[string]int{"template": 0, "tag": 0, "grace": 0}}
	found, failed := []guest{}, []failure{}
	for _, cl := range clusters {
		if cl.err != nil {
			failed = append(failed, failure{cl.ID, cl.Name, cl.err.Error()})
			continue
		}
		var without []guest
		for _, g := range cl.guests {
			if g.Template {
				sum.Ignored["template"]++
				continue
			}
			sum.Total++
			if g.Reason, g.Jobs = check(g, cl.jobs); g.Reason == "" {
				sum.Covered++
			} else if set.Tag != "" && slices.ContainsFunc(g.Tags, func(t string) bool { return strings.ToLower(t) == set.Tag }) {
				sum.Ignored["tag"]++
			} else {
				without = append(without, g)
			}
		}
		if set.Grace > 0 && len(without) > 0 {
			addCreated(c.Context(), c.Proxmox, cl.conn, without)
		}
		for _, g := range without {
			if g.Created != nil && float64(now.UnixMilli())-*g.Created*1000 < set.Grace*3600*1000 {
				sum.Ignored["grace"]++
				continue
			}
			if masked { // the jobs are the provider's
				g.Jobs = []string{}
			}
			sum.Uncovered++
			found = append(found, g)
		}
	}
	slices.SortStableFunc(found, func(a, b guest) int {
		return cmp.Or(loose.Compare(a.ConnName, b.ConnName), cmp.Compare(vmid(a), vmid(b)))
	})
	return c.JSON(http.StatusOK, row{"data": row{"guests": found, "summary": sum, "settings": set, "errors": failed, "generatedAt": web.Time{Time: now}}})
}

func vmid(g guest) int { n, _ := strconv.Atoi(g.VMID); return n }

func read(c *api.Call, of connection, hosts []string) cluster {
	cl := cluster{connection: of}
	// The server reads the cluster. What the caller sees is decided afterwards.
	if cl.conn, cl.err = c.Loader.PVE(c.Context(), proxmox.System(authz.DefaultTenant), of.ID); cl.err != nil {
		return cl
	}
	cl.conn.HideHosts = hosts
	var resources, nodes []row
	var noGuests, noJobs error
	var wg sync.WaitGroup
	wg.Go(func() { resources, noGuests = list(c.Context(), c.Proxmox, cl.conn, "/cluster/resources?type=vm") })
	wg.Go(func() { cl.jobs, noJobs = list(c.Context(), c.Proxmox, cl.conn, "/cluster/backup") })
	wg.Go(func() { nodes, _ = list(c.Context(), c.Proxmox, cl.conn, "/nodes") }) // only tells which are up
	wg.Wait()
	// Without its jobs, every guest of the cluster would seem to have no backup.
	if cl.err = cmp.Or(noGuests, noJobs); cl.err != nil {
		return cl
	}
	status := map[string]string{}
	for _, n := range nodes {
		if loose.Truthy(n["node"]) {
			status[loose.Text(n["node"])] = cmp.Or(loose.Text(n["status"]), "unknown")
		}
	}
	for _, r := range resources {
		kind, _ := r["type"].(string)
		if _, ok := r["vmid"]; !ok || kind != "qemu" && kind != "lxc" {
			continue
		}
		g := guest{Conn: of.ID, ConnName: of.Name, Node: loose.Text(r["node"]), VMID: loose.Text(r["vmid"]), Type: kind,
			Status: cmp.Or(loose.Text(r["status"]), "unknown"), Template: r["template"] == true || r["template"] == 1.0, Tags: append([]string{}, tenant.Tags(r["tags"])...)}
		g.NodeStatus = status[g.Node]
		g.Name = cmp.Or(loose.Text(r["name"]), kind+"/"+g.VMID)
		if pool := loose.Text(r["pool"]); pool != "" {
			g.Pool = &pool
		}
		cl.guests = append(cl.guests, g)
	}
	return cl
}

// list reads a list from a cluster. An object that is not there counts as empty.
func list(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, path string) ([]row, error) {
	raw, err := client.PVE(ctx, conn, proxmox.Request{Path: path})
	if err != nil || raw == nil {
		return nil, err
	}
	var items []any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	out := make([]row, len(items))
	for i, item := range items {
		out[i], _ = item.(row)
	}
	return out, nil
}

// atOnce is how many requests one cluster gets at a time, because it has few
// workers to answer them.
const atOnce = 16

var createdForm = regexp.MustCompile(`(?:^|,)\s*ctime=([0-9]+)`)

// addCreated finds when guests were made: in the settings of a virtual machine,
// or else in the recent tasks. What is not found stays unknown, and such a guest
// does not count as new.
func addCreated(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, guests []guest) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for i := range guests {
		g := &guests[i]
		if g.Type != "qemu" {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			config, _ := proxmox.Get[row](ctx, client, conn, "/nodes/"+proxmox.Escape(g.Node)+"/qemu/"+proxmox.Escape(g.VMID)+"/config")
			meta, _ := config["meta"].(string)
			if m := createdForm.FindStringSubmatch(meta); m != nil {
				if n, err := strconv.ParseFloat(m[1], 64); err == nil && n > 0 {
					g.Created = &n
				}
			}
		})
	}
	wg.Wait()
	if !slices.ContainsFunc(guests, func(g guest) bool { return g.Created == nil }) {
		return
	}
	tasks, _ := list(ctx, client, conn, "/cluster/tasks")
	made := map[string]float64{}
	for _, t := range tasks {
		kind, _ := t["type"].(string)
		if start, ok := loose.Numeric(t["starttime"]); ok && slices.Contains([]string{"qmcreate", "vzcreate", "qmrestore", "vzrestore"}, kind) {
			id := loose.Text(t["id"])
			made[id] = max(made[id], start)
		}
	}
	for i := range guests {
		if at := made[guests[i].VMID]; guests[i].Created == nil && at > 0 {
			guests[i].Created = &at
		}
	}
}

// Reason says why no job backs up a guest: no_job, not_selected, excluded,
// other_node or disabled_job. It is "" when one does.
func Reason(node, vmid string, pool *string, jobs []map[string]any) string {
	reason, _ := Jobs(node, vmid, pool, jobs)
	return reason
}

// Jobs is Reason with the ids of the jobs behind it, or of those that back up the
// guest.
func Jobs(node, vmid string, pool *string, jobs []map[string]any) (reason string, ids []string) {
	return check(guest{Node: node, VMID: vmid, Pool: pool}, jobs)
}

// OptOutTag reads the tag of guests that need no backup from the alert
// thresholds. It is "" when there is none.
func OptOutTag(thresholds any) string { return readRules(thresholds).Tag }
