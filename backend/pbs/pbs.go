// Package pbs answers the routes about Proxmox Backup Servers: their state,
// jobs and backups. Ported from legacy/frontend/src/app/api/v1/pbs.
package pbs

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const root = "/api/v1/pbs/{id}"

type row = map[string]any

// data is the usual form of an answer.
type data struct {
	Data any `json:"data"`
}

// Register adds the routes.
func Register(k *api.Kit) {
	a := areaOf(k)
	get := func(path string, do func(*api.Call) error) {
		k.Path(root+path, map[string]api.Route{"GET": {Do: do}})
	}
	server := func(action string) *audit.Route {
		return &audit.Route{Category: "backups", ResourceType: "pbs", ResourceParam: "id", Action: action}
	}
	for path, r := range reads {
		if path != "/notes" && path != "/repositories" {
			get(path, r.answer)
		}
	}
	k.Path(root+"/notes", map[string]api.Route{"GET": {Do: reads["/notes"].answer}, "PUT": {Do: writeNotes, Audit: server("")}})
	k.Path(root+"/repositories", map[string]api.Route{"GET": {Do: reads["/repositories"].answer}, "POST": {Do: changeRepository, Audit: server("")}})
	k.Path(root+"/updates/refresh", map[string]api.Route{"POST": {Do: refreshPackages, Audit: server("sync")}})
	k.Path(root+"/services/{service}/{action}", map[string]api.Route{"POST": {Do: controlService,
		Audit: &audit.Route{Category: "backups", ResourceType: "service", ResourceParam: "service", Action: "execute"}}})
	get("/info", info)
	get("/notifications/endpoints", notificationEndpoints)
	get("/syslog", syslog)
	get("/tasks", tasks)
	get("/tasks/{upid}/log", taskLog)

	get("/status", status)
	get("/datastores", datastores)
	get("/rrd", serverGraph)
	get("/datastores/{store}/rrd", storeGraph)
	get("/backups/trends", trends)
	get("/pve-storages", storagesOf)
	k.Path("/api/v1/pbs-storages", map[string]api.Route{"GET": {Do: storages}})
	k.Path("/api/v1/public/backups", map[string]api.Route{"GET": {Do: a.freshness, Token: "public-backups"}})

	get("/jobs", jobs)
	for kind, j := range jobKinds {
		of := &audit.Route{Category: "backups", ResourceType: kind + "_job", ResourceParam: "jobId"}
		run := *of
		run.Action = "run"
		action := ""
		if kind == "sync" {
			action = "sync"
		}
		if j.run != nil {
			k.Path(root+"/jobs/"+kind+"/{jobId}/run", map[string]api.Route{"POST": {Do: j.start, Token: "pbs-job-" + kind + "-run", Audit: &run}})
		}
		if j.path == "" {
			continue // garbage collection has no settings of its own
		}
		k.Path(root+"/jobs/"+kind, map[string]api.Route{"POST": {Do: j.add, Token: "pbs-job-" + kind + "-create", Audit: server(action)}})
		k.Path(root+"/jobs/"+kind+"/{jobId}", map[string]api.Route{
			"PUT":    {Do: j.change, Token: "pbs-job-" + kind + "-update", Audit: of},
			"DELETE": {Do: j.remove, Token: "pbs-job-" + kind + "-delete", Audit: of},
		})
	}

	backup := &audit.Route{Category: "backups", ResourceType: "backup", ResourceParam: "backupId"}
	k.Path(root+"/backups", map[string]api.Route{"GET": {Do: a.list, Token: "pbs-backups"}})
	k.Path(root+"/backups/{backupId}", map[string]api.Route{"DELETE": {Do: a.remove, Token: "pbs-backup-delete", Audit: backup}})
	k.Path(root+"/backups/{backupId}/verify", map[string]api.Route{"POST": {Do: verify, Token: "pbs-backup-verify", Audit: backup}})
	get("/backups/{backupId}/content", content)
	get("/backups/{backupId}/download", download)
}

// area is what the routes share.
type area struct{ kept *cache }

func areaOf(k *api.Kit) *area { return api.Shared(k, func() *area { return &area{kept: newCache()} }) }

// server is a Backup Server the caller may use.
type server struct {
	*api.Kit
	ctx  context.Context
	conn proxmox.Connection
	// allowed is where the tenant of the caller has its backups, nil for a
	// caller who may see the whole server.
	allowed []tenant.Namespace
}

func on(id string) authz.Resource { return authz.Resource{Kind: authz.KindPBS, ID: id} }

// open returns the server for what concerns all of it. A tenant that only has a
// namespace there may not have it.
func open(c *api.Call, permission string) (server, error) {
	id := c.Param("id")
	if err := c.Can(permission, on(id)); err != nil {
		return server{}, err
	}
	conn, err := c.PBS(id)
	return server{Kit: c.Kit, ctx: c.Context(), conn: conn}, err
}

// openPart returns the server for what concerns backups, also for a tenant that
// only has a namespace there. The caller must keep to allowed.
func openPart(c *api.Call, permission string) (server, error) {
	id := c.Param("id")
	if err := c.Can(permission, on(id)); err != nil {
		return server{}, err
	}
	infra, err := c.Infra()
	if err != nil {
		return server{}, err
	}
	allowed, all, err := infra.CheckBackupServer(id)
	if err != nil {
		return server{}, err
	}
	s := server{Kit: c.Kit, ctx: c.Context()}
	if all {
		s.conn, err = c.PBS(id)
		return s, err
	}
	s.allowed = allowed
	s.conn, err = c.Loader.PBSUnchecked(c.Context(), id)
	return s, err
}

// shown returns where the caller looks: the namespaces of the vDC they chose, or
// of all. all is true for a caller who sees the whole server.
func (s server) shown(c *api.Call) (places []tenant.Namespace, all bool, err error) {
	if s.allowed == nil {
		return nil, true, nil
	}
	chosen := tenant.Chosen(c.R)
	if chosen == "" || c.Caller.UserID == "" { // a token has no view of its own
		return s.allowed, false, nil
	}
	narrow, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), chosen)
	if err != nil {
		return nil, false, err
	}
	places = []tenant.Namespace{}
	if narrow.VDC != nil {
		for _, n := range narrow.VDC.Backups[s.conn.ID] {
			if slices.Contains(s.allowed, n) {
				places = append(places, n)
			}
		}
	}
	return places, false, nil
}

func stores(places []tenant.Namespace) tenant.Set {
	set := tenant.Set{}
	for _, p := range places {
		set[p.Datastore] = struct{}{}
	}
	return set
}

// call sends a request and decodes the answer. ok is false when it has no data.
func (s server) call(r proxmox.Request) (v any, ok bool, err error) {
	raw, err := s.Proxmox.PBS(s.ctx, s.conn, r)
	if err != nil || raw == nil {
		return nil, false, err
	}
	err = json.Unmarshal(raw, &v)
	return v, true, err
}

func (s server) get(path string) (any, error) {
	v, _, err := s.call(proxmox.Request{Path: path})
	return v, err
}

// rows reads a list. Another kind of answer counts as an empty one.
func (s server) rows(path string, slow bool) ([]row, error) {
	v, _, err := s.call(proxmox.Request{Path: path, Slow: slow})
	return objects(v), err
}

// objects returns the objects of a list. Anything else in it has none of the
// fields a route looks for.
func objects(v any) []row {
	list, _ := v.([]any)
	out := make([]row, len(list))
	for i, item := range list {
		out[i], _ = item.(row)
	}
	return out
}

func listOf(v any) []any {
	if list, ok := v.([]any); ok && list != nil {
		return list
	}
	return []any{}
}

// datastore is where the routes of a datastore begin.
func datastore(name string) string { return "/admin/datastore/" + proxmox.Escape(name) }

func inNamespace(ns string) string {
	if ns == "" {
		return ""
	}
	return "?ns=" + proxmox.Escape(ns)
}

// storeName returns the name of a datastore in a list.
func storeName(r row) string { return loose.Text(or(r["store"], r["name"], "")) }

// or returns the first value JavaScript takes for true, or the last.
func or(values ...any) any {
	for _, v := range values[:len(values)-1] {
		if loose.Truthy(v) {
			return v
		}
	}
	return values[len(values)-1]
}

func number(v any) float64 { n, _ := v.(float64); return n }

// each does the work for every item at the same time and keeps the order.
func each[T, R any](items []T, do func(T) R) []R {
	out := make([]R, len(items))
	var wg sync.WaitGroup
	for i, item := range items {
		wg.Go(func() { out[i] = do(item) })
	}
	wg.Wait()
	return out
}

// copyFields copies the fields that are there, under other names.
func copyFields(to, from row, names ...string) {
	for i := 0; i < len(names); i += 2 {
		if v, ok := from[names[i+1]]; ok {
			to[names[i]] = v
		}
	}
}

// isoTime writes a time in seconds as JavaScript does, or nil when there is none.
func isoTime(v any) any {
	seconds, ok := loose.Numeric(v)
	if !ok || seconds == 0 {
		return nil
	}
	return time.UnixMilli(int64(seconds * 1000)).UTC().Format("2006-01-02T15:04:05.000Z")
}

// zone is the time zone of the server, for texts and the start of a day.
func zone(k *api.Kit) *time.Location {
	if name := k.Getenv("TZ"); name != "" {
		if at, err := time.LoadLocation(name); err == nil {
			return at
		}
	}
	return time.Local
}

// nameForm is what a Backup Server accepts as the name of a job, a service or a
// datastore.
var nameForm = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

func checkName(what, name string) error {
	if !nameForm.MatchString(name) {
		return api.Refuse(http.StatusBadRequest, "Invalid "+what)
	}
	return nil
}

var forbiddenForm = regexp.MustCompile(`(?i)\bPBS 403\b|permission|privilege`)

// notSupported reports whether an error says that this version of the server has
// no such path.
func notSupported(err error) bool {
	text := strings.ToLower(err.Error())
	for _, sign := range []string{"404", "501", "not implemented", "no such", "not found"} {
		if strings.Contains(text, sign) {
			return true
		}
	}
	return false
}
