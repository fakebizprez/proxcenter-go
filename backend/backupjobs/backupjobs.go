// Package backupjobs has the routes about the backup jobs of a Proxmox VE
// cluster: the jobs, running one now, and what earlier runs did.
//
// A tenant with virtual datacenters sees and changes only the jobs that back up
// one of its pools, and only with storages and nodes of its own. A user who
// holds the permission for some storages has only the jobs that write there, and
// may only name guests they can back up themselves.
//
// Intended differences from Node:
//
//   - A storage, node or pool is checked in the form it is sent. Node checks
//     only a text, so a list with one name in it passes unchecked.
//   - Whether a job is missing is read from what Proxmox answers, not from the
//     address of the request.
//   - The history is read each time. Node keeps it for up to 30 seconds. What
//     is known of finished tasks is kept by both.
package backupjobs

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const base = "/api/v1/connections/{id}/backup-jobs"
	row := func(param string) *audit.Route {
		return &audit.Route{Category: "backups", ResourceType: "backup_job", ResourceParam: param}
	}
	k.Path(base, map[string]api.Route{
		"GET": {Do: listJobs, Token: "backup-jobs-list"},
		"POST": {Do: create, Token: "backup-job-create", Audit: row("id"), Once: &once.Route{Right: "backup.job.create", Makes: func(r *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: "backup job", Name: named(body, "comment"), Connection: r.PathValue("id")}
		}}},
	})
	k.Path(base+"/{jobId}", map[string]api.Route{
		"GET":    {Do: read, Token: "backup-job-get"},
		"POST":   {Do: run, Token: "backup-job-run", Audit: row("jobId")},
		"PUT":    {Do: change, Token: "backup-job-update", Audit: row("jobId")},
		"DELETE": {Do: remove, Token: "backup-job-delete", Audit: row("jobId")},
	})
	k.Path(base+"/{jobId}/guests", map[string]api.Route{"POST": {Do: addGuest, Token: "backup-job-guests", Audit: row("jobId")}})
	h := &history{lines: newLRU[string](keptTasks), logs: newLRU[summary](keptTasks)}
	k.Path(base+"/runs", map[string]api.Route{"GET": {Do: h.runs}})
	k.Path(base+"/runs/{node}/{upid}", map[string]api.Route{"GET": {Do: h.task}})
}

type row = map[string]any

type data struct {
	Data any `json:"data"`
}

type answer struct {
	Data    any    `json:"data"`
	Message string `json:"message"`
}

func forbidden(message string) error { return api.Refuse(http.StatusForbidden, message) }

// limit is where a user holds a permission: everywhere on the connection, or
// only on some storages.
type limit struct {
	some     bool
	storages tenant.Set
}

func (l limit) allows(storage string) bool { return !l.some || l.storages.Has(storage) }

// limitOf reads the grants of the caller. A token has none for storages.
func limitOf(c *api.Call, permission string) (limit, error) {
	if c.Caller.Kind == principal.Token {
		return limit{}, nil
	}
	g, err := c.Grants()
	if err != nil {
		return limit{}, err
	}
	if g.IsSuperAdmin() {
		return limit{}, nil
	}
	var names []string
	for _, s := range g.ScopesFor(permission) {
		if s.Type == "global" || s.Type == "connection" && s.Target == c.Param("id") {
			return limit{}, nil
		}
		if name, ours := strings.CutPrefix(s.Target, c.Param("id")+":"); s.Type == "storage" && ours {
			names = append(names, name)
		}
	}
	return limit{true, tenant.NewSet(names...)}, nil
}

// may checks a permission for the connection. A user who holds it only for
// some storages passes with that limit, which the caller must then apply.
func may(c *api.Call, permission string) (limit, error) {
	denied := c.Can(permission, authz.Connection(c.Param("id")))
	if denied == nil {
		return limit{}, nil
	}
	l, err := limitOf(c, permission)
	if err != nil {
		return limit{}, err
	}
	if !l.some || len(l.storages) == 0 {
		return limit{}, denied
	}
	return l, nil
}

// view is what a tenant with virtual datacenters may use of the cluster. For
// everyone else it is not masked, and the rest means nothing.
type view struct {
	masked bool
	pools  tenant.Set      // of the vDC the user looks at
	part   *tenant.Cluster // of all vDCs, or only of the one the user looks at
}

func viewOf(c *api.Call, all bool) (view, error) {
	now, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return view{}, err
	}
	scope, masked := now.Mask()
	if !masked {
		return view{}, nil
	}
	v := view{masked: true, part: scope.On(c.Param("id"))}
	v.pools = v.part.Pools
	if all {
		infra, err := c.Infra()
		if err != nil {
			return view{}, err
		}
		if scope, masked = infra.Mask(); !masked {
			return view{}, errors.New("the kind of the tenant changed")
		}
		v.part = scope.On(c.Param("id"))
	}
	return v, nil
}

// owns reports whether a job is the tenant's. One without a pool never is,
// because its guests can be anyone's.
func (v view) owns(job row) bool {
	pool, _ := job["pool"].(string)
	return !v.masked || pool != "" && v.pools.Has(pool)
}

var errNoJob = api.Refuse(http.StatusNotFound, "Job not found")

// job loads the job of the request, if the caller may know about it.
func job(c *api.Call, conn proxmox.Connection, l limit, permission string) (row, view, error) {
	v, err := viewOf(c, true)
	if err != nil {
		return nil, view{}, err
	}
	j, err := proxmox.Get[row](c.Context(), c.Proxmox, conn, jobPath(c))
	if absent(err) {
		return nil, view{}, errNoJob
	}
	if err != nil {
		return nil, view{}, err
	}
	if !v.owns(j) {
		return nil, view{}, errNoJob
	}
	audit.Called(c.Context(), loose.Text(j["comment"]))
	if storage, _ := j["storage"].(string); !l.allows(storage) {
		return nil, view{}, forbidden("Permission denied: " + permission)
	}
	return j, v, nil
}

func jobPath(c *api.Call) string { return "/cluster/backup/" + proxmox.Escape(c.Param("jobId")) }

// absent reports whether Proxmox answered that something does not exist.
func absent(err error) bool {
	var refused *proxmox.StatusError
	if !errors.As(err, &refused) {
		return false
	}
	_, said, _ := strings.Cut(refused.Message, ": ")
	return refused.Status == http.StatusNotFound || strings.Contains(strings.ToLower(said), "not found")
}

// open checks a permission, and loads the connection and the job.
func open(c *api.Call, permission string) (proxmox.Connection, row, view, error) {
	l, err := may(c, permission)
	if err != nil {
		return proxmox.Connection{}, nil, view{}, err
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return proxmox.Connection{}, nil, view{}, err
	}
	j, v, err := job(c, conn, l, permission)
	return conn, j, v, err
}

func read(c *api.Call) error {
	_, j, _, err := open(c, "backup.job.view")
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{j})
}

func remove(c *api.Call) error {
	conn, _, _, err := open(c, "backup.job.delete")
	if err != nil {
		return err
	}
	if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "DELETE", Path: jobPath(c)}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]string{"message": "Backup job deleted successfully"})
}

// guests lists the guests of a cluster.
func guests(c *api.Call, conn proxmox.Connection) ([]row, error) {
	return proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
}

// checkGuests refuses a user who only holds storages a job for guests they
// could not back up themselves: the storage would show them the data. named is
// false when the job does not name its guests.
func checkGuests(c *api.Call, conn proxmox.Connection, named bool, vmids []string) error {
	all, err := guests(c, conn)
	if err != nil {
		return err
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	deny := func(detail string) error {
		return &api.Refusal{Status: http.StatusForbidden, Body: map[string]string{"error": "Permission denied: vm.backup", "detail": detail}}
	}
	if !named || len(vmids) == 0 {
		return deny("A storage-scoped grant only covers jobs that name their guests one by one")
	}
	for _, id := range vmids {
		// An unknown guest gets the same answer, so nobody can look for ids.
		if !slices.ContainsFunc(all, func(r row) bool {
			return (r["type"] == "qemu" || r["type"] == "lxc") && loose.Text(r["vmid"]) == id &&
				tenant.CanGuest(g, "vm.backup", c.Param("id"), loose.Text(r["node"]), r)
		}) {
			return deny("The job names a guest you cannot back up")
		}
	}
	return nil
}

func rawOr(raw json.RawMessage, other string) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(other)
	}
	return raw
}
