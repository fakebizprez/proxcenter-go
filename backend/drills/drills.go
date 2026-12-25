// Package drills proves backups: it restores one into a temporary machine
// without a network, starts it, writes down whether it runs, and deletes the
// machine. docs/restore-drills.md has the design.
package drills

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
	"github.com/fakebizprez/proxcenter-go/backend/when"
)

const (
	path      = "/api/v1/drills"
	plansPath = "/api/v1/drill-plans"
)

// Register adds the routes and the job that does the drills.
func Register(k *api.Kit) {
	e := engineOf(k)
	logged := func(kind, action string) *audit.Route {
		return &audit.Route{Category: "backup", ResourceType: kind, ResourceParam: "id", ResourceNameBodyField: "name", Action: action}
	}
	k.Path(path, map[string]api.Route{"GET": {Do: list}, "POST": {Do: e.start, Audit: &audit.Route{Category: "backup", ResourceType: "restore_drill", ResourceBodyField: "vmid", Action: "execute"}}})
	k.Path(path+"/guests", map[string]api.Route{"GET": {Do: guests}})
	k.Path(path+"/{id}/screenshot", map[string]api.Route{"GET": {Do: screenshot}})
	k.Path(path+"/{id}/stop", map[string]api.Route{"POST": {Do: e.stop, Audit: logged("restore_drill", "cancel")}})
	k.Path(path+"/{id}/remove", map[string]api.Route{"POST": {Do: e.remove, Audit: logged("restore_drill", "delete")}})
	k.Path(plansPath, map[string]api.Route{"GET": {Do: listPlans}, "POST": {Do: createPlan, Audit: logged("restore_drill_plan", "create")}})
	k.Path(plansPath+"/{id}", map[string]api.Route{"PUT": {Do: changePlan, Audit: logged("restore_drill_plan", "update")}, "DELETE": {Do: removePlan, Audit: logged("restore_drill_plan", "delete")}})
	k.Path(plansPath+"/{id}/run", map[string]api.Route{"POST": {Do: e.runPlan, Audit: logged("restore_drill_plan", "execute")}})
	k.Background(e.loop)
	alerts.Also(k, "restore-drills", e.failed)
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

type object = map[string]any

// maySee lets in who may see all drills.
func maySee(c *api.Call) error { return c.ProviderAdmin("backup.view") }

// mayRun lets in who may restore onto a node.
func mayRun(c *api.Call, connection, node string) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	if err := c.Can("backup.view", authz.Connection(connection)); err != nil {
		return err
	}
	for _, permission := range []string{"vm.backup", "backup.restore"} {
		if err := c.Can(permission, authz.Node(connection, node)); err != nil {
			return err
		}
	}
	return nil
}

// The states of a drill.
const (
	queued      = "queued"
	running     = "running"
	proven      = "done"
	broken      = "failed"
	interrupted = "interrupted"
	halted      = "stopped" // by a person
)

type drill struct {
	ID         string    `json:"id" db:"id"`
	Plan       *string   `json:"planId" db:"plan_id"`
	Connection string    `json:"connection" db:"connection_id"`
	VMID       int       `json:"vmid" db:"vmid"`
	Kind       string    `json:"type" db:"kind"`
	Name       string    `json:"name" db:"name"`
	Storage    string    `json:"storage" db:"storage"`
	Node       string    `json:"node" db:"node"`
	Target     string    `json:"targetStorage" db:"target_storage"`
	Status     string    `json:"status" db:"status"`
	Archive    *string   `json:"archive" db:"archive"`
	BackupAt   *web.Time `json:"backupAt" db:"backup_at"`
	Machine    *int      `json:"machine" db:"machine"`
	Left       *string   `json:"left" db:"left_why"` // why the machine is still there
	Missing    []string  `json:"missing" db:"missing"`
	Proof      *string   `json:"proof" db:"proof"`
	Note       *string   `json:"note" db:"note"`
	Picture    bool      `json:"picture" db:"has_picture"`
	Error      *string   `json:"error" db:"error"`
	By         *string   `json:"by" db:"started_by"`
	Created    web.Time  `json:"createdAt" db:"created_at"`
	Started    *web.Time `json:"startedAt" db:"started_at"`
	Finished   *web.Time `json:"finishedAt" db:"finished_at"`
}

const drillColumns = `d.id, d.plan_id, d.connection_id, d.vmid, d.kind, d.name, d.storage, d.node, d.target_storage, d.status, d.archive, d.backup_at, d.machine, d.left_why, coalesce(d.missing, '[]') AS missing,
	d.proof, d.note, d.picture IS NOT NULL AS has_picture, d.error, d.started_by, d.created_at, d.started_at, d.finished_at`

func drillsOf(ctx context.Context, db authz.Querier, sql string, args ...any) ([]drill, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("read the restore drills: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[drill])
	if err != nil {
		return nil, fmt.Errorf("read the restore drills: %w", err)
	}
	return append([]drill{}, all...), nil
}

func find(c *api.Call) (drill, error) {
	all, err := drillsOf(c.Context(), c.DB, `SELECT `+drillColumns+` FROM drills d WHERE d.id = $1`, c.Param("id"))
	if err == nil && len(all) == 0 {
		err = api.Refuse(http.StatusNotFound, "There is no such drill")
	}
	if err != nil {
		return drill{}, err
	}
	return all[0], nil
}

func list(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	q := c.R.URL.Query()
	vmid, _ := loose.Whole(q.Get("vmid"))
	all, err := drillsOf(c.Context(), c.DB, `SELECT `+drillColumns+` FROM drills d WHERE ($1 = '' OR d.connection_id = $1) AND ($2 = 0 OR d.vmid = $2) ORDER BY d.created_at DESC, d.id DESC LIMIT 200`, q.Get("connection"), vmid)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all})
}

func screenshot(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	var picture []byte
	err := c.DB.QueryRow(c.Context(), `SELECT picture FROM drills WHERE id = $1`, c.Param("id")).Scan(&picture)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && picture == nil {
		return api.Refuse(http.StatusNotFound, "There is no picture of this drill")
	}
	if err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "image/jpeg")
	c.W.Header().Set("Cache-Control", "private, max-age=86400")
	c.W.WriteHeader(http.StatusOK)
	_, _ = c.W.Write(picture)
	return nil
}

// guest is a guest of a cluster with what its drills showed.
type guest struct {
	Connection     string    `json:"connection"`
	ConnectionName string    `json:"connectionName"`
	VMID           int       `json:"vmid"`
	Kind           string    `json:"type"`
	Name           string    `json:"name"`
	Gone           bool      `json:"gone"`     // only its drills are left
	Proven         *web.Time `json:"provenAt"` // the last drill that worked
	ProvenBackup   *web.Time `json:"provenBackupAt"`
	Last           *drill    `json:"last"`
}

type silent struct {
	Connection string `json:"connection"`
	Name       string `json:"name"`
	Error      string `json:"error"`
}

func guests(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	only := c.R.URL.Query().Get("connection")
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' AND tenant_id = 'default' AND ($1 = '' OR id = $1) ORDER BY name, id`, only)
	if err != nil {
		return err
	}
	type cluster struct{ ID, Name string }
	clusters, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cluster])
	if err != nil {
		return err
	}
	type key struct {
		connection string
		vmid       int
	}
	last, good := map[key]*drill{}, map[key]*drill{}
	for into, where := range map[*map[key]*drill]string{&last: ``, &good: `WHERE d.status = 'done'`} {
		all, err := drillsOf(c.Context(), c.DB, `SELECT DISTINCT ON (d.connection_id, d.vmid) `+drillColumns+` FROM drills d `+where+` ORDER BY d.connection_id, d.vmid, d.created_at DESC, d.id DESC`)
		if err != nil {
			return err
		}
		for _, d := range all {
			(*into)[key{d.Connection, d.VMID}] = &d
		}
	}
	found := make([][]guest, len(clusters))
	away := make([]error, len(clusters))
	var work sync.WaitGroup
	for i, cl := range clusters {
		work.Go(func() {
			ctx, cancel := context.WithTimeout(c.Context(), 30*time.Second)
			defer cancel()
			conn, err := c.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), cl.ID)
			var rows []object
			if err == nil {
				rows, err = proxmox.Get[[]object](ctx, c.Proxmox, conn, "/cluster/resources?type=vm")
			}
			away[i] = err
			for _, row := range rows {
				vmid, ok := loose.Whole(row["vmid"])
				kind := loose.Text(row["type"])
				if !ok || kind != "qemu" && kind != "lxc" || row["template"] == 1.0 || strings.Contains(loose.Text(row["tags"]), "proxcenter-") {
					continue
				}
				found[i] = append(found[i], guest{Connection: cl.ID, ConnectionName: cl.Name, VMID: vmid, Kind: kind, Name: loose.Text(row["name"])})
			}
		})
	}
	work.Wait()
	out, quiet := []guest{}, []silent{}
	for i, cl := range clusters {
		if away[i] != nil {
			quiet = append(quiet, silent{cl.ID, cl.Name, away[i].Error()})
		}
		seen := map[int]bool{}
		for _, g := range found[i] {
			seen[g.VMID] = true
		}
		for at, d := range last {
			if at.connection == cl.ID && !seen[at.vmid] {
				found[i] = append(found[i], guest{Connection: cl.ID, ConnectionName: cl.Name, VMID: at.vmid, Kind: d.Kind, Name: d.Name, Gone: away[i] == nil})
			}
		}
		slices.SortFunc(found[i], func(a, b guest) int { return cmp.Compare(a.VMID, b.VMID) })
		for _, g := range found[i] {
			at := key{cl.ID, g.VMID}
			if g.Last = last[at]; good[at] != nil {
				g.Proven, g.ProvenBackup = good[at].Finished, good[at].BackupAt
			}
			out = append(out, g)
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"guests": out, "silent": quiet}})
}

// place is where a drill happens.
type place struct {
	Connection string `json:"connection" db:"connection_id"`
	Storage    string `json:"storage" db:"storage"` // that has the backups
	Node       string `json:"node" db:"node"`
	Target     string `json:"targetStorage" db:"target_storage"`
	First      int    `json:"firstNumber" db:"first_number"`
	Settle     int    `json:"settleSeconds" db:"settle"`
}

// read checks a place and asks its node whether it can do a drill. The rights
// are checked first.
func (p *place) read(c *api.Call) error {
	p.First, p.Settle = cmp.Or(p.First, 95000), cmp.Or(p.Settle, 90)
	_, err1 := nodessh.NodeName(p.Node)
	_, err2 := nodessh.StorageName(p.Storage)
	_, err3 := nodessh.StorageName(p.Target)
	switch {
	case p.Connection == "":
		return bad("Choose a cluster")
	case err1 != nil:
		return bad("The node is not valid")
	case err2 != nil || err3 != nil:
		return bad("A storage is missing or not valid")
	case p.First < 100 || p.First > 999_000_000:
		return bad("The first number of the temporary machines is not valid")
	case p.Settle < 10 || p.Settle > 3600:
		return bad("A machine has to run 10 seconds to an hour before it counts as running")
	}
	if err := mayRun(c, p.Connection, p.Node); err != nil {
		return err
	}
	conn, err := c.PVE(p.Connection)
	if err != nil {
		return err
	}
	storages, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(p.Node)+"/storage?enabled=1")
	if err != nil {
		return api.Refuse(http.StatusBadGateway, "The node "+p.Node+" does not answer: "+err.Error())
	}
	holds := func(name string, contents ...string) bool {
		return slices.ContainsFunc(storages, func(s object) bool {
			have := strings.Split(loose.Text(s["content"]), ",")
			return s["storage"] == name && slices.ContainsFunc(contents, func(want string) bool { return slices.Contains(have, want) })
		})
	}
	if !holds(p.Storage, "backup") {
		return bad("The storage " + p.Storage + " on " + p.Node + " has no backups")
	}
	if !holds(p.Target, "images", "rootdir") {
		return bad("The storage " + p.Target + " on " + p.Node + " does not take disks")
	}
	return nil
}

func decode(c *api.Call, into any) error {
	d := json.NewDecoder(c.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return bad("The request is not in the right form: " + err.Error())
	}
	return nil
}

func (e *engine) start(c *api.Call) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	var in struct {
		place
		VMID int `json:"vmid"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	if in.VMID < 100 {
		return bad("Choose a guest")
	}
	if err := in.read(c); err != nil {
		return err
	}
	var id string
	err := c.Tx(func(tx pgx.Tx) (err error) {
		id, err = queue(c.Context(), tx, in.place, in.VMID, nil, &c.Caller.Email, now())
		return err
	})
	if err != nil {
		return err
	}
	if id == "" {
		return api.Refuse(http.StatusConflict, "A drill of this guest waits or runs already")
	}
	e.wake()
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"id": id}})
}

// queue adds a drill. The id is "" when the guest has an open one.
func queue(ctx context.Context, tx pgx.Tx, p place, vmid int, plan, by *string, at time.Time) (string, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('drills'))`); err != nil {
		return "", err
	}
	id := ids.CUID()
	tag, err := tx.Exec(ctx, `INSERT INTO drills (id, plan_id, connection_id, vmid, storage, node, target_storage, first_number, settle, status, started_by, created_at)
		SELECT $1::text, $2::text, $3::text, $4::int, $5::text, $6::text, $7::text, $8::int, $9::int, 'queued', $10::text, $11::timestamp WHERE NOT EXISTS (SELECT 1 FROM drills WHERE connection_id = $3 AND vmid = $4 AND status IN ('queued', 'running'))`,
		id, plan, p.Connection, vmid, p.Storage, p.Node, p.Target, p.First, p.Settle, by, at)
	if err != nil {
		return "", fmt.Errorf("queue a drill: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return "", nil
	}
	return id, nil
}

func (e *engine) stop(c *api.Call) error {
	d, err := find(c)
	if err != nil {
		return err
	}
	if err := mayRun(c, d.Connection, d.Node); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE drills SET status = 'stopped', error = $2, finished_at = $3, holder = NULL WHERE id = $1 AND (status = 'queued' OR status = 'running' AND holder = $4)`, d.ID, "Stopped by "+c.Caller.Email, now(), e.holder)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "This drill does not run here now")
	}
	e.mu.Lock()
	if e.current == d.ID {
		e.cancel()
	}
	e.mu.Unlock()
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": d.ID}})
}

// remove tries at once to delete the machine that a drill left.
func (e *engine) remove(c *api.Call) error {
	d, err := find(c)
	if err != nil {
		return err
	}
	if err := mayRun(c, d.Connection, d.Node); err != nil {
		return err
	}
	if d.Status == queued || d.Status == running {
		return api.Refuse(http.StatusConflict, "This drill still runs")
	}
	if err := e.clean(c.Context(), d.ID); err != nil {
		return api.Refuse(http.StatusConflict, err.Error())
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": d.ID}})
}

type plan struct {
	ID             string `json:"id" db:"id"`
	Name           string `json:"name" db:"name"`
	ConnectionName string `json:"connectionName" db:"connection_name"`
	place
	Guests   []int         `json:"guests" db:"guests"`  // nil for all with a backup
	AtOnce   int           `json:"atOnce" db:"at_once"` // how many each time, 0 for all
	Schedule when.Schedule `json:"schedule" db:"schedule"`
	Enabled  bool          `json:"enabled" db:"enabled"`
	Next     *web.Time     `json:"nextAt" db:"next_at"`
	Problem  *string       `json:"problem" db:"problem"` // why the last start found nothing
}

func plans(ctx context.Context, db authz.Querier, where string, args ...any) ([]plan, error) {
	rows, err := db.Query(ctx, `SELECT p.id, p.name, c.name AS connection_name, p.connection_id, p.storage, p.node, p.target_storage, p.first_number, p.settle, p.guests, p.at_once, p.schedule, p.enabled, p.next_at, p.problem
		FROM drill_plans p JOIN "Connection" c ON c.id = p.connection_id `+where+` ORDER BY p.name, p.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the plans of drills: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[plan])
	if err != nil {
		return nil, fmt.Errorf("read the plans of drills: %w", err)
	}
	return append([]plan{}, all...), nil
}

func listPlans(c *api.Call) error {
	if err := maySee(c); err != nil {
		return err
	}
	all, err := plans(c.Context(), c.DB, ``)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all})
}

func findPlan(c *api.Call) (plan, error) {
	all, err := plans(c.Context(), c.DB, `WHERE p.id = $1`, c.Param("id"))
	if err == nil && len(all) == 0 {
		err = api.Refuse(http.StatusNotFound, "There is no such plan")
	}
	if err != nil {
		return plan{}, err
	}
	return all[0], mayRun(c, all[0].Connection, all[0].Node)
}

func readPlan(c *api.Call) (p plan, err error) {
	var in struct {
		Name string `json:"name"`
		place
		Guests   []int         `json:"guests"`
		AtOnce   int           `json:"atOnce"`
		Schedule when.Schedule `json:"schedule"`
		Enabled  bool          `json:"enabled"`
	}
	if err := decode(c, &in); err != nil {
		return p, err
	}
	p = plan{Name: strings.TrimSpace(in.Name), place: in.place, Guests: in.Guests, AtOnce: in.AtOnce, Schedule: in.Schedule, Enabled: in.Enabled}
	switch {
	case p.Name == "" || utf8.RuneCountInString(p.Name) > 100:
		return p, bad("The plan needs a name of 100 characters at most")
	case p.Guests != nil && len(p.Guests) == 0:
		return p, bad("Choose guests, or all of them")
	case len(p.Guests) > 1000 || slices.ContainsFunc(p.Guests, func(n int) bool { return n < 100 }):
		return p, bad("A guest is not valid")
	case p.AtOnce < 0 || p.AtOnce > 1000:
		return p, bad("The number of guests each time is not valid")
	}
	if err := p.Schedule.Check(); err != nil {
		return p, bad(err.Error())
	}
	return p, p.read(c)
}

func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return api.Refuse(http.StatusConflict, "There is a plan with this name already")
	}
	return err
}

func createPlan(c *api.Call) error {
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	p, err := readPlan(c)
	if err != nil {
		return err
	}
	id, at := ids.CUID(), now()
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO drill_plans (id, name, connection_id, storage, node, target_storage, first_number, settle, guests, at_once, schedule, enabled, next_at, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15)`, id, p.Name, p.Connection, p.Storage, p.Node, p.Target, p.First, p.Settle, p.Guests, p.AtOnce, p.Schedule, p.Enabled, p.Schedule.Next(at), c.Caller.Email, at); err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": id}})
}

func changePlan(c *api.Call) error {
	old, err := findPlan(c)
	if err != nil {
		return err
	}
	p, err := readPlan(c)
	if err != nil {
		return err
	}
	at := now()
	if _, err := c.DB.Exec(c.Context(), `UPDATE drill_plans SET name = $2, connection_id = $3, storage = $4, node = $5, target_storage = $6, first_number = $7, settle = $8, guests = $9, at_once = $10, schedule = $11, enabled = $12, next_at = $13, problem = NULL, updated_at = $14 WHERE id = $1`,
		old.ID, p.Name, p.Connection, p.Storage, p.Node, p.Target, p.First, p.Settle, p.Guests, p.AtOnce, p.Schedule, p.Enabled, p.Schedule.Next(at), at); err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": old.ID}})
}

func removePlan(c *api.Call) error {
	p, err := findPlan(c)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `DELETE FROM drills WHERE plan_id = $1 AND status = 'queued'`, p.ID); err != nil {
			return err
		}
		_, err := tx.Exec(c.Context(), `DELETE FROM drill_plans WHERE id = $1`, p.ID)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": p.ID}})
}

func (e *engine) runPlan(c *api.Call) error {
	p, err := findPlan(c)
	if err != nil {
		return err
	}
	n, err := e.fill(c.Context(), p, &c.Caller.Email, now())
	if err != nil {
		return api.Refuse(http.StatusBadGateway, err.Error())
	}
	if n == 0 {
		return api.Refuse(http.StatusConflict, "There is nothing to do: no guest of the plan has a backup there, or their drills wait already")
	}
	e.wake()
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"queued": n}})
}

// fill queues the drills of a plan. Guests whose last proof is oldest come first.
func (e *engine) fill(ctx context.Context, p plan, by *string, at time.Time) (int, error) {
	conn, err := e.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), p.Connection)
	if err != nil {
		return 0, err
	}
	backups, err := backupsOn(ctx, e.kit.Proxmox, conn, p.Node, p.Storage, 0)
	if err != nil {
		return 0, fmt.Errorf("The backups on %s cannot be read: %w", p.Storage, err)
	}
	rows, err := proxmox.Get[[]object](ctx, e.kit.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return 0, fmt.Errorf("The guests cannot be read: %w", err)
	}
	templates := map[int]bool{} // which never start
	for _, row := range rows {
		if n, _ := loose.Whole(row["vmid"]); row["template"] == 1.0 {
			templates[n] = true
		}
	}
	var vmids []int
	for _, b := range backups {
		if templates[b.vmid] {
			continue
		}
		if (p.Guests == nil || slices.Contains(p.Guests, b.vmid)) && !slices.Contains(vmids, b.vmid) {
			vmids = append(vmids, b.vmid)
		}
	}
	for _, vmid := range p.Guests { // one without a backup fails, and that is worth knowing
		if !slices.Contains(vmids, vmid) {
			vmids = append(vmids, vmid)
		}
	}
	ordered, err := e.kit.DB.Query(ctx, `SELECT vmid FROM unnest($1::int[]) vmid ORDER BY (SELECT max(finished_at) FROM drills d WHERE d.connection_id = $2 AND d.vmid = vmid.vmid AND d.status IN ('done', 'failed')) NULLS FIRST, vmid`, vmids, p.Connection)
	if err != nil {
		return 0, err
	}
	if vmids, err = pgx.CollectRows(ordered, pgx.RowTo[int]); err != nil {
		return 0, err
	}
	if p.AtOnce > 0 && len(vmids) > p.AtOnce {
		vmids = vmids[:p.AtOnce]
	}
	n := 0
	err = pgx.BeginFunc(ctx, e.kit.DB, func(tx pgx.Tx) error {
		for i, vmid := range vmids {
			id, err := queue(ctx, tx, p.place, vmid, &p.ID, by, at.Add(time.Duration(i)*time.Millisecond))
			if err != nil {
				return err
			}
			if id != "" {
				n++
			}
		}
		return nil
	})
	return n, err
}

// failed finds the guests whose last drill did not work, and the plans that
// could not start.
func (e *engine) failed(ctx context.Context) (map[string][]alerts.Finding, error) {
	all, err := drillsOf(ctx, e.kit.DB, `SELECT * FROM (SELECT DISTINCT ON (d.connection_id, d.vmid) `+drillColumns+` FROM drills d WHERE d.status IN ('done', 'failed') ORDER BY d.connection_id, d.vmid, d.created_at DESC, d.id DESC) l
		WHERE status = 'failed' AND finished_at > $1`, now().Add(-90*24*time.Hour))
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	var id, name, problem string
	rows, err := e.kit.DB.Query(ctx, `SELECT id, name FROM "Connection" WHERE type = 'pve'`)
	if err == nil {
		_, err = pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil })
	}
	if err != nil {
		return nil, fmt.Errorf("read the clusters: %w", err)
	}
	var out []alerts.Finding
	for _, d := range all {
		severity := "warn"
		if d.Machine != nil { // the backup itself did not come back
			severity = "crit"
		}
		name, why := cmp.Or(d.Name, strconv.Itoa(d.VMID)), ""
		if d.Error != nil {
			why, _, _ = strings.Cut(*d.Error, "\n")
		}
		out = append(out, alerts.Finding{Key: d.Connection + ":" + strconv.Itoa(d.VMID), Severity: severity, Message: "The restore drill of " + name + " failed: " + why, Source: names[d.Connection], Kind: cmp.Or(d.Kind, "qemu"), ID: strconv.Itoa(d.VMID), Name: name})
	}
	rows, err = e.kit.DB.Query(ctx, `SELECT p.id, p.name, p.problem, p.connection_id FROM drill_plans p WHERE p.enabled AND p.problem IS NOT NULL`)
	if err == nil {
		var conn string
		_, err = pgx.ForEachRow(rows, []any{&id, &name, &problem, &conn}, func() error {
			out = append(out, alerts.Finding{Key: "plan:" + id, Severity: "warn", Message: "The restore drills of the plan “" + name + "” did not start: " + problem, Source: names[conn], Kind: "cluster", ID: conn, Name: names[conn]})
			return nil
		})
	}
	if err != nil {
		return nil, fmt.Errorf("read the plans of drills: %w", err)
	}
	return map[string][]alerts.Finding{authz.DefaultTenant: out}, nil
}
