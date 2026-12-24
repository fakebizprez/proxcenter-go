// Package filerestore restores files of a backup into a running guest, through
// its agent or over SSH. Ported from legacy/frontend/src/lib/guestFileRestore.
//
// Intended differences from Node:
//
//   - A caller sees only jobs of connections where they may see backups, and a
//     tenant only reaches the guests of its virtual datacenters.
//   - A GET changes nothing. A task in the background closes the jobs that a
//     restart cut off, and deletes old ones.
//   - A restore with an empty file works. In Node it stops the whole server.
package filerestore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

type area struct {
	jobs   *jobs
	lookup func(ctx context.Context, host string) ([]string, error)
}

func newArea() *area {
	return &area{jobs: &jobs{stops: map[string]context.CancelFunc{}}, lookup: net.DefaultResolver.LookupHost}
}

// data is the usual form of an answer.
type data struct {
	Data any `json:"data"`
}

const root = "/api/v1/guest-file-restore"

// Register adds the routes.
func Register(k *api.Kit) {
	a := newArea()
	k.Path(root+"/jobs", map[string]api.Route{
		"GET":  {Do: a.list, Token: "gfr-jobs-list"},
		"POST": {Do: a.start, Token: "gfr-job-create", Audit: &audit.Route{Category: "backups", ResourceType: "job"}},
	})
	k.Path(root+"/jobs/{id}", map[string]api.Route{"GET": {Do: a.read}})
	k.Path(root+"/jobs/{id}/cancel", map[string]api.Route{"POST": {Do: a.cancel, Token: "gfr-job-cancel",
		Audit: &audit.Route{Category: "backups", ResourceType: "job", ResourceParam: "id", Action: "cancel"}}})
	k.Path(root+"/probe", map[string]api.Route{"POST": {Do: a.test, Token: "gfr-probe",
		NoAudit: "tests the connection to a guest and changes nothing there"}})
	k.Background(func(ctx context.Context) { a.keepTidy(ctx, k) })
}

// list answers with the newest jobs.
func (a *area) list(c *api.Call) error {
	q, err := readQuery(c)
	if err != nil {
		return err
	}
	var scope tenant.RoleScope
	if q.Connection != nil {
		err = c.Can("backup.view", authz.Connection(*q.Connection))
	} else {
		scope, err = c.Scope("backup.view")
	}
	if err != nil {
		return err
	}
	s, err := settings.LoadGuestRestore(c.Context(), c.DB)
	if err != nil {
		return err
	}
	at := now()
	old := at.AddDate(0, 0, -s.KeepDays)
	rows, err := c.DB.Query(c.Context(), `SELECT `+recordColumns+` FROM guest_file_restore_jobs
		WHERE tenant_id = $1 AND ($2::text IS NULL OR connection_id = $2) AND ($3::bigint IS NULL OR vmid = $3) ORDER BY created_at DESC`, c.Caller.Tenant, q.Connection, q.VMID)
	if err != nil {
		return err
	}
	defer rows.Close()
	// As for one job: a grant on a guest alone does not show the jobs of the
	// other guests there.
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	shows := func(connection string) bool {
		return q.Connection != nil || scope.ShowsConnection(connection) && (c.Caller.Kind == principal.Token || grants.Can("backup.view", authz.Connection(connection)))
	}
	out := []record{}
	for len(out) < q.Limit && rows.Next() {
		j, err := scanRecord(rows)
		if err != nil {
			return err
		}
		lost := a.lost(j, at)
		if (j.over() || lost) && j.Created.Before(old) || !shows(j.Connection) {
			continue
		}
		if lost {
			j.interrupt(at)
		}
		out = append(out, j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

func (a *area) read(c *api.Call) error {
	j, err := find(c.Context(), c.Kit, c.Caller.Tenant, c.Param("id"))
	if err != nil {
		return err
	}
	if err := c.Can("backup.view", authz.Connection(j.Connection)); err != nil {
		return err
	}
	if at := now(); a.lost(j, at) {
		j.interrupt(at)
	}
	return c.JSON(http.StatusOK, data{j})
}

func (a *area) cancel(c *api.Call) error {
	j, err := find(c.Context(), c.Kit, c.Caller.Tenant, c.Param("id"))
	if err != nil {
		return err
	}
	on := guest{j.Connection, j.Node, j.Type, j.VMID}
	if err := c.Can("backup.restore", on.on()); err != nil {
		return err
	}
	if j.over() {
		return api.Refuse(http.StatusBadRequest, "Cannot cancel a "+j.Status+" job")
	}
	if a.jobs.cancel(j.ID) {
		return c.JSON(http.StatusOK, data{j}) // it ends itself
	}
	// It is not here: a restart cut it off.
	at := now()
	rows, err := c.DB.Query(c.Context(), `UPDATE guest_file_restore_jobs SET status = 'cancelled', current_path = NULL, completed_at = $2, updated_at = $2, log = $3::text::jsonb
		WHERE id = $1 AND status IN `+open+` RETURNING `+recordColumns, j.ID, at, string(withLine(j.Log, "warn", "Cancelled by the operator", at)))
	if err != nil {
		return err
	}
	j, err = pgx.CollectExactlyOneRow(rows, scanRecord)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusBadRequest, "Cannot cancel a job that has ended")
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{j})
}

// checkMethod refuses a way that is switched off or cannot work.
func checkMethod(r request, s settings.GuestRestore) error {
	switch {
	case r.Method == "agent" && !s.Agent:
		return api.Refuse(http.StatusForbidden, "The guest agent method is disabled in the settings")
	case r.Method == "agent" && r.Guest.Type != "qemu":
		return api.Refuse(http.StatusBadRequest, "The guest agent method is only available for virtual machines")
	case r.Method == "ssh" && !s.SSH:
		return api.Refuse(http.StatusForbidden, "The SSH method is disabled in the settings")
	}
	return nil
}

func noLogin(r request) error {
	if r.Method == "ssh" && r.SSH == nil {
		return api.Refuse(http.StatusBadRequest, "SSH credentials are required")
	}
	return nil
}

// openGuest loads the connection of a guest, once the caller may restore to it.
// others are the other connections of the request, for a token.
func openGuest(c *api.Call, g guest, others ...string) (proxmox.Connection, error) {
	conn, err := c.PVE(g.Connection)
	if errors.Is(err, proxmox.ErrNotFound) {
		return conn, api.Refuse(http.StatusNotFound, "Connection not found")
	}
	if err != nil {
		return conn, err
	}
	for _, id := range append([]string{g.Connection}, others...) {
		if c.Caller.Kind == principal.Token && !c.Caller.Connections.Has(id) {
			return conn, &api.Refusal{Status: http.StatusForbidden, Body: row{"error": "Connection not in token scope", "connection": id}}
		}
	}
	return conn, c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{
		Connection: g.Connection, Type: g.Type, Node: g.Node, VMIDs: []string{loose.Text(float64(g.VMID))},
	})
}

// anyHost reports whether the caller may restore to any SSH host.
func anyHost(c *api.Call) (bool, error) {
	if c.Caller.Kind != principal.Session || c.Caller.Tenant != authz.DefaultTenant {
		return false, nil
	}
	g, err := c.Grants()
	return err == nil && g.IsSuperAdmin(), err
}

// openLogin checks the SSH host of a request. opaque is set for a caller who must
// not learn why a connection failed.
func (a *area) openLogin(c *api.Call, conn proxmox.Connection, r *request) (opaque bool, err error) {
	free, err := anyHost(c)
	if err != nil || free || r.SSH == nil {
		return !free, err
	}
	r.SSH.Host, err = a.checkHost(c, conn, r.Guest, r.SSH.Host)
	return true, err
}

func (a *area) test(c *api.Call) error {
	r, err := readTest(c)
	if err != nil {
		return err
	}
	if err := c.Can("backup.restore", r.Guest.on()); err != nil {
		return err
	}
	s, err := settings.LoadGuestRestore(c.Context(), c.DB)
	if err != nil {
		return err
	}
	if err := checkMethod(r, s); err != nil {
		return err
	}
	conn, err := openGuest(c, r.Guest)
	if err != nil {
		return err
	}
	if err := noLogin(r); err != nil {
		return err
	}
	if r.Method == "agent" {
		infra, err := c.Infra()
		if err != nil {
			return err
		}
		found, err := testAgent(c.Context(), machine{c.Proxmox, conn, r.Guest, infra.Kind == tenant.IaaS})
		if err != nil {
			found = row{"ok": false, "error": err.Error()}
		}
		return c.JSON(http.StatusOK, found)
	}
	opaque, err := a.openLogin(c, conn, &r)
	if err != nil {
		return err
	}
	found, err := testSSH(c.Context(), *r.SSH, time.Duration(s.ConnectSeconds)*time.Second)
	if err != nil {
		class, message := sshFailure(err)
		c.Log.Warn("a test of SSH to a guest failed", "vmid", r.Guest.VMID, "kind", class, "error", err)
		if opaque && tellsOfPorts(class) {
			class, message = "error", notConnected
		}
		found = row{"ok": false, "error": message, "errorClass": class}
	}
	return c.JSON(http.StatusOK, found)
}

// start checks a job, stores it and answers. The job goes on after that.
func (a *area) start(c *api.Call) error {
	r, err := readJob(c)
	if err != nil {
		return err
	}
	s, err := settings.LoadGuestRestore(c.Context(), c.DB)
	if err != nil {
		return err
	}
	if err := checkMethod(r, s); err != nil {
		return err
	}
	if err := noLogin(r); err != nil {
		return err
	}
	if err := c.Can("backup.restore", r.Guest.on()); err != nil {
		return err
	}
	from, err := openSource(c, r.Source)
	if err != nil {
		return err
	}
	conn, err := openGuest(c, r.Guest, r.Source.Connection+r.Source.Server) // one of them is empty
	if err != nil {
		return err
	}
	opaque, err := a.openLogin(c, conn, &r)
	if err != nil {
		return err
	}
	if r.Conflict == "" {
		r.Conflict = s.Conflict
	}
	name := nameOf(c, conn, r.Guest)
	j := &job{Kit: c.Kit, jobs: a.jobs, id: ids.CUID(), request: r, backup: from, conn: conn, settings: s, opaque: opaque,
		progress: progress{status: "queued", total: totalOf(r.Items)}, log: []line{}}
	// The job is known before its row can be seen, so that a cancellation always
	// finds it.
	ctx, stop := context.WithCancel(context.Background()) // it outlives the request
	a.jobs.add(j.id, stop)
	begun := false
	defer func() {
		if !begun {
			a.jobs.remove(j.id)
			stop()
		}
	}()
	if err := j.store(c, name); err != nil {
		return err
	}
	shown := r.Guest.Type + "/" + loose.Text(float64(r.Guest.VMID))
	if name != nil {
		shown = *name
	}
	j.who = audit.Entry{Action: "restore", Category: "backups", ResourceType: "guest_file_restore_job", ResourceID: j.id, ResourceName: shown,
		UserID: c.Caller.UserID, Email: c.Caller.Email, TokenID: c.Caller.TokenID, Tenant: c.Caller.Tenant, IP: c.Audit.ClientIP(c.R), UserAgent: c.R.UserAgent()}
	begin := j.who
	begin.Details = map[string]any{"operation": "restore_files_to_guest", "phase": "start", "source": r.Source.label(), "target": r.Guest,
		"method": r.Method, "items": len(r.Items), "destination": r.To, "conflict": r.Conflict}
	if _, err := c.Audit.Record(c.Context(), begin); err != nil {
		// Nothing has started, and a job nobody can account for must not.
		_, _ = c.DB.Exec(c.Context(), `DELETE FROM guest_file_restore_jobs WHERE id = $1`, j.id)
		return err
	}
	begun = true
	go func() {
		defer stop()
		j.run(ctx)
	}()
	return c.JSON(http.StatusAccepted, data{row{"id": j.id}})
}

// totalOf returns the size of all items, nil when one is not known.
func totalOf(items []item) *int64 {
	total := int64(0)
	for _, it := range items {
		if it.Folder || it.Size == nil {
			return nil
		}
		total += *it.Size
	}
	return &total
}

// nameOf returns the name of the guest, nil when it cannot be read.
func nameOf(c *api.Call, conn proxmox.Connection, g guest) *string {
	v, _ := ask(c.Context(), c.Proxmox, conn, proxmox.Request{Path: g.path() + "/config", Timeout: 10 * time.Second})
	config, _ := v.(row)
	field := "name"
	if g.Type == "lxc" {
		field = "hostname"
	}
	if name, _ := config[field].(string); name != "" {
		return &name
	}
	return nil
}

// store adds the row of a new job.
func (j *job) store(c *api.Call, name *string) error {
	source, err1 := json.Marshal(j.request.Source)
	items, err2 := json.Marshal(j.request.Items)
	to, err3 := json.Marshal(j.request.To)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	g, text := j.request.Guest, func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	_, err := c.DB.Exec(c.Context(), `INSERT INTO guest_file_restore_jobs (id, tenant_id, connection_id, node, vmid, guest_type, guest_name, source, items, method, destination, conflict, status, bytes_total,
			created_by_id, created_by_email, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb, $9::text::jsonb, $10, $11::text::jsonb, $12, 'queued', $13, $14, $15, $16, $16)`,
		j.id, c.Caller.Tenant, g.Connection, g.Node, g.VMID, g.Type, name, string(source), string(items), j.request.Method, string(to), j.request.Conflict, j.total,
		text(c.Caller.UserID), text(c.Caller.Email), now())
	return err
}
