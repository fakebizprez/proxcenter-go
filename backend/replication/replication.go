// Package replication keeps copies of guests on another cluster: it backs a
// guest up to a storage that both clusters reach, and restores it there into a
// machine that is off and carries a mark. docs/replication.md has the design.
package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
	"github.com/fakebizprez/proxcenter-go/backend/when"
)

const path = "/api/v1/replication/plans"

// Register adds the routes and the job that makes the copies.
func Register(k *api.Kit) {
	e := engineOf(k)
	logged := func(action string) *audit.Route {
		return &audit.Route{Category: "replication", ResourceType: "replication_plan", ResourceParam: "id", ResourceNameBodyField: "name", Action: action}
	}
	k.Path(path, map[string]api.Route{"GET": {Do: list}, "POST": {Do: create, Audit: logged("create")}})
	k.Path(path+"/{id}", map[string]api.Route{"PUT": {Do: change, Audit: logged("update")}, "DELETE": {Do: e.remove, Audit: logged("delete")}})
	k.Path(path+"/{id}/run", map[string]api.Route{"POST": {Do: e.start, Audit: logged("execute")}})
	k.Path(path+"/{id}/runs", map[string]api.Route{"GET": {Do: history}})
	k.Path(path+"/{id}/guests/{vmid}/resume", map[string]api.Route{"POST": {Do: e.resume, Audit: logged("update")}})
	k.Background(func(ctx context.Context) { e.loop(ctx) })
	alerts.Also(k, "replication", e.late)
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// MaySee lets in who may see plans between two clusters.
func MaySee(c *api.Call, clusters ...string) error {
	return may(c, "automation.view", "connection.view", clusters)
}

// MayChange lets in who may change or run them.
func MayChange(c *api.Call, clusters ...string) error {
	return may(c, "automation.manage", "vm.migrate", clusters)
}

func may(c *api.Call, over, on string, clusters []string) error {
	if err := c.CanGlobally(over); err != nil {
		return err
	}
	if err := c.NotIaaS(); err != nil {
		return err
	}
	for _, id := range clusters {
		if err := c.Can(on, authz.Connection(id)); err != nil {
			return err
		}
	}
	infra, err := c.Infra()
	if err != nil || len(clusters) == 0 {
		return err
	}
	return infra.CheckMigration(clusters...)
}

type plan struct {
	ID            string        `json:"id" db:"id"`
	Tenant        string        `json:"-" db:"tenant_id"`
	Name          string        `json:"name" db:"name"`
	Source        string        `json:"source" db:"source_id"`
	SourceName    string        `json:"sourceName" db:"source_name"`
	SourceStorage string        `json:"sourceStorage" db:"source_storage"` // where its backups go
	Target        string        `json:"target" db:"target_id"`
	TargetName    string        `json:"targetName" db:"target_name"`
	Node          string        `json:"node" db:"target_node"`
	Storage       string        `json:"storage" db:"target_storage"` // where the disks go
	FetchStorage  string        `json:"fetchStorage" db:"fetch_storage"`
	First         int           `json:"firstNumber" db:"first_number"`
	Keep          int           `json:"keep" db:"keep"`
	Limit         int           `json:"limitMinutes" db:"limit_minutes"`
	Schedule      when.Schedule `json:"schedule" db:"schedule"`
	Enabled       bool          `json:"enabled" db:"enabled"`
	Leaving       bool          `json:"leaving" db:"leaving"`
	Next          *web.Time     `json:"nextAt" db:"next_at"`
	Guests        []guest       `json:"guests" db:"-"`
	// Left are machines and backups that could not be deleted yet, and why.
	Left []string `json:"left" db:"-"`
}

// The states of a guest.
const (
	copying = "copying"
	moved   = "moved"   // its copy took over
	leaving = "leaving" // its copies are being deleted
)

type guest struct {
	VMID  int      `json:"vmid"`
	Kind  string   `json:"type"`
	Name  string   `json:"name"`
	State string   `json:"state"`
	Since web.Time `json:"since"`
	// Copy is the last good one.
	Copy *copied `json:"copy"`
	// Last is the newest run.
	Last *run `json:"last"`
}

type copied struct {
	Run     string   `json:"run"`
	Machine int      `json:"machine"`
	Node    string   `json:"node"`
	Taken   web.Time `json:"taken"`
	Late    bool     `json:"late"` // older than the limit
	Missing []string `json:"missing"`
}

type run struct {
	ID       string    `json:"id"`
	VMID     int       `json:"vmid"`
	Status   string    `json:"status"`
	By       *string   `json:"by"` // nil for the schedule
	Created  web.Time  `json:"createdAt"`
	Started  *web.Time `json:"startedAt"`
	Finished *web.Time `json:"finishedAt"`
	Machine  *int      `json:"machine"`
	Size     *int64    `json:"size"`
	Error    *string   `json:"error"`
}

const planColumns = `p.id, p.tenant_id, p.name, p.source_id, s.name AS source_name, p.source_storage, p.target_id, t.name AS target_name, p.target_node, p.target_storage, p.fetch_storage,
	p.first_number, p.keep, p.limit_minutes, p.schedule, p.enabled, p.leaving, p.next_at`

const planTables = ` FROM replication_plans p JOIN "Connection" s ON s.id = p.source_id JOIN "Connection" t ON t.id = p.target_id `

func plans(ctx context.Context, db authz.Querier, where string, args ...any) ([]plan, error) {
	rows, err := db.Query(ctx, `SELECT `+planColumns+planTables+where+` ORDER BY p.name, p.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the replication plans: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[plan])
	if err != nil {
		return nil, fmt.Errorf("read the replication plans: %w", err)
	}
	return all, nil
}

// find reads a plan of the caller's tenant.
func find(c *api.Call) (plan, error) {
	all, err := plans(c.Context(), c.DB, `WHERE p.id = $1 AND p.tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err == nil && len(all) == 0 {
		err = api.Refuse(http.StatusNotFound, "There is no such plan")
	}
	if err != nil {
		return plan{}, err
	}
	return all[0], nil
}

func list(c *api.Call) error {
	if err := MaySee(c); err != nil {
		return err
	}
	all, err := plans(c.Context(), c.DB, `WHERE p.tenant_id = $1`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	out := []plan{}
	for _, p := range all {
		switch err := MaySee(c, p.Source, p.Target); {
		case refused(err):
			continue
		case err != nil:
			return err
		}
		if err := p.fill(c.Context(), c.DB, now()); err != nil {
			return err
		}
		out = append(out, p)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

func refused(err error) bool {
	var no *api.Refusal
	var out *tenant.Refusal
	return errors.As(err, &no) && no.Status == http.StatusForbidden || errors.As(err, &out) && out.Status == http.StatusForbidden
}

// fill adds the guests with their copies.
func (p *plan) fill(ctx context.Context, db authz.Querier, at time.Time) error {
	p.Guests, p.Left = []guest{}, []string{}
	rows, err := db.Query(ctx, `SELECT g.vmid, g.kind, g.name, g.state, g.since, c.id, c.machine, c.machine_node, c.taken_at, c.missing,
			l.id, l.status, l.started_by, l.created_at, l.started_at, l.finished_at, l.machine, l.size, l.error
		FROM replication_guests g LEFT JOIN replication_runs c ON c.id = g.copy_id
		LEFT JOIN LATERAL (SELECT * FROM replication_runs r WHERE r.plan_id = g.plan_id AND r.vmid = g.vmid ORDER BY r.created_at DESC, r.id DESC LIMIT 1) l ON true
		WHERE g.plan_id = $1 ORDER BY g.vmid`, p.ID)
	if err != nil {
		return fmt.Errorf("read the guests of a plan: %w", err)
	}
	p.Guests, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (guest, error) {
		var (
			g                  guest
			copyID, copyNode   *string
			copyNumber         *int
			taken              *web.Time
			missing            []string
			id, status, by, no *string
			created            *web.Time
			started, finished  *web.Time
			number             *int
			size               *int64
		)
		err := row.Scan(&g.VMID, &g.Kind, &g.Name, &g.State, &g.Since, &copyID, &copyNumber, &copyNode, &taken, &missing, &id, &status, &by, &created, &started, &finished, &number, &size, &no)
		if copyID != nil && copyNumber != nil && copyNode != nil && taken != nil {
			g.Copy = &copied{*copyID, *copyNumber, *copyNode, *taken, at.Sub(taken.Time) > p.limit(), append([]string{}, missing...)}
		}
		if id != nil {
			g.Last = &run{*id, g.VMID, *status, by, *created, started, finished, number, size, no}
		}
		return g, err
	})
	if err != nil {
		return fmt.Errorf("read the guests of a plan: %w", err)
	}
	rows, err = db.Query(ctx, `SELECT DISTINCT r.left_why FROM replication_runs r WHERE r.plan_id = $1 AND r.left_why IS NOT NULL ORDER BY 1`, p.ID)
	if err != nil {
		return fmt.Errorf("read what a plan left: %w", err)
	}
	if p.Left, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fmt.Errorf("read what a plan left: %w", err)
	}
	if p.Left == nil {
		p.Left = []string{}
	}
	return nil
}

func (p plan) limit() time.Duration { return time.Duration(p.Limit) * time.Minute }

func history(c *api.Call) error {
	p, err := find(c)
	if err != nil {
		return err
	}
	if err := MaySee(c, p.Source, p.Target); err != nil {
		return err
	}
	vmid, _ := loose.Whole(c.R.URL.Query().Get("vmid"))
	rows, err := c.DB.Query(c.Context(), `SELECT id, vmid, status, started_by, created_at, started_at, finished_at, machine, size, error FROM replication_runs
		WHERE plan_id = $1 AND ($2 = 0 OR vmid = $2) ORDER BY created_at DESC, id DESC LIMIT 200`, p.ID, vmid)
	if err != nil {
		return fmt.Errorf("read the runs of a plan: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[run])
	if err != nil {
		return fmt.Errorf("read the runs of a plan: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]run{}, all...)})
}

// wanted is what a request asks for.
type wanted struct {
	Name          string        `json:"name"`
	Source        string        `json:"source"`
	SourceStorage string        `json:"sourceStorage"`
	Target        string        `json:"target"`
	Node          string        `json:"node"`
	Storage       string        `json:"storage"`
	FetchStorage  string        `json:"fetchStorage"`
	First         int           `json:"firstNumber"`
	Keep          int           `json:"keep"`
	Limit         int           `json:"limitMinutes"`
	Schedule      when.Schedule `json:"schedule"`
	Enabled       bool          `json:"enabled"`
	Guests        []int         `json:"guests"`
	// Drop deletes the copies of guests that are no longer in the plan. Without
	// it they stay, and nobody looks after them.
	Drop bool `json:"drop"`
}

func read(c *api.Call) (w wanted, err error) {
	d := json.NewDecoder(c.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil {
		return w, bad("The request is not in the right form: " + err.Error())
	}
	w.Name = strings.TrimSpace(w.Name)
	if w.First == 0 {
		w.First = 90000
	}
	if w.Keep == 0 {
		w.Keep = 1
	}
	_, err1 := nodessh.NodeName(w.Node)
	switch {
	case w.Name == "" || utf8.RuneCountInString(w.Name) > 100:
		return w, bad("The plan needs a name of 100 characters at most")
	case w.Source == "" || w.Target == "":
		return w, bad("The plan needs two clusters")
	case w.Source == w.Target:
		return w, bad("A copy goes to another cluster. Inside one, Proxmox has its own replication")
	case err1 != nil:
		return w, bad("The node is not valid")
	case w.First < 100 || w.First > 999_000_000:
		return w, bad("The first number of the copies is not valid")
	case w.Keep < 1 || w.Keep > 30:
		return w, bad("A plan keeps 1 to 30 backups of each guest")
	case w.Limit < 15 || w.Limit > 60*24*31:
		return w, bad("A copy may be 15 minutes to 31 days old")
	case len(w.Guests) > 500:
		return w, bad("A plan has 500 guests at most")
	}
	for _, storage := range []string{w.SourceStorage, w.Storage, w.FetchStorage} {
		if _, err := nodessh.StorageName(storage); err != nil {
			return w, bad("A storage is missing or not valid")
		}
	}
	if err := w.Schedule.Check(); err != nil {
		return w, bad(err.Error())
	}
	slices.Sort(w.Guests)
	w.Guests = slices.Compact(w.Guests)
	return w, nil
}

// check asks both clusters whether the plan can work, and finds the guests.
func (w wanted) check(c *api.Call, known map[int]guest) (map[int]guest, error) {
	from, err := c.PVE(w.Source)
	if err != nil {
		return nil, err
	}
	to, err := c.PVE(w.Target)
	if err != nil {
		return nil, err
	}
	var kept []int
	for _, vmid := range w.Guests {
		if _, there := known[vmid]; there {
			kept = append(kept, vmid)
		}
	}
	out := map[int]guest{}
	for _, vmid := range kept { // the cluster may be away, or the guest gone
		out[vmid] = known[vmid]
	}
	if len(kept) < len(w.Guests) {
		rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, from, "/cluster/resources?type=vm")
		if err != nil {
			return nil, api.Refuse(http.StatusBadGateway, "The source cluster does not answer: "+err.Error())
		}
		for _, row := range rows {
			vmid, _ := loose.Whole(row["vmid"])
			if _, there := out[vmid]; there || !slices.Contains(w.Guests, vmid) {
				continue
			}
			if row["template"] == 1.0 || row["template"] == true {
				return nil, bad(fmt.Sprintf("%d is a template. Templates are not copied", vmid))
			}
			out[vmid] = guest{VMID: vmid, Kind: loose.Text(row["type"]), Name: nameOf(row)}
		}
		for _, vmid := range w.Guests {
			if _, there := out[vmid]; !there {
				return nil, bad(fmt.Sprintf("The source cluster has no guest %d", vmid))
			}
		}
	}
	storages, err := proxmox.Get[[]object](c.Context(), c.Proxmox, to, "/nodes/"+proxmox.Escape(w.Node)+"/storage?enabled=1")
	if err != nil {
		return nil, api.Refuse(http.StatusBadGateway, "The node "+w.Node+" of the target cluster does not answer: "+err.Error())
	}
	holds := func(name string, contents ...string) bool {
		return slices.ContainsFunc(storages, func(s object) bool {
			have := strings.Split(loose.Text(s["content"]), ",")
			return s["storage"] == name && !slices.ContainsFunc(contents, func(want string) bool { return !slices.Contains(have, want) })
		})
	}
	var disks []string
	for _, g := range out {
		if want := map[string]string{"qemu": "images", "lxc": "rootdir"}[g.Kind]; !slices.Contains(disks, want) {
			disks = append(disks, want)
		}
	}
	if !holds(w.Storage, disks...) {
		return nil, bad("The storage " + w.Storage + " on " + w.Node + " does not take the disks of these guests")
	}
	if !holds(w.FetchStorage, "backup") {
		return nil, bad("The storage " + w.FetchStorage + " on " + w.Node + " has no backups")
	}
	return out, nil
}

type object = map[string]any

func nameOf(row object) string {
	if name := loose.Text(row["name"]); row["name"] != nil && name != "" {
		return name
	}
	return loose.Text(row["type"]) + "/" + loose.Text(row["vmid"])
}

// taken says why a plan or a guest could not be stored.
func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		if e.ConstraintName == "replication_plans_tenant_id_name_key" {
			return api.Refuse(http.StatusConflict, "There is a plan with this name already")
		}
		return api.Refuse(http.StatusConflict, "One of the guests is copied to this cluster by another plan already")
	}
	return err
}

func create(c *api.Call) error {
	if err := MayChange(c); err != nil {
		return err
	}
	w, err := read(c)
	if err != nil {
		return err
	}
	if err := MayChange(c, w.Source, w.Target); err != nil {
		return err
	}
	found, err := w.check(c, nil)
	if err != nil {
		return err
	}
	id, at := ids.CUID(), now()
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `INSERT INTO replication_plans (id, tenant_id, name, source_id, source_storage, target_id, target_node, target_storage, fetch_storage, first_number, keep, limit_minutes, schedule, enabled, next_at, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $17)`,
			id, c.Caller.Tenant, w.Name, w.Source, w.SourceStorage, w.Target, w.Node, w.Storage, w.FetchStorage, w.First, w.Keep, w.Limit, w.Schedule, w.Enabled, w.Schedule.Next(at), c.Caller.Email, at); err != nil {
			return err
		}
		return addGuests(c.Context(), tx, id, w, found, at)
	})
	if err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": id}})
}

func addGuests(ctx context.Context, tx pgx.Tx, id string, w wanted, found map[int]guest, at time.Time) error {
	for _, vmid := range w.Guests {
		if _, err := tx.Exec(ctx, `INSERT INTO replication_guests (plan_id, vmid, source_id, target_id, kind, name, since) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (plan_id, vmid) DO NOTHING`,
			id, vmid, w.Source, w.Target, found[vmid].Kind, found[vmid].Name, at); err != nil {
			return err
		}
	}
	return nil
}

func change(c *api.Call) error {
	p, err := find(c)
	if err != nil {
		return err
	}
	if err := MayChange(c, p.Source, p.Target); err != nil {
		return err
	}
	w, err := read(c)
	if err != nil {
		return err
	}
	if p.Leaving {
		return api.Refuse(http.StatusConflict, "This plan is being deleted")
	}
	if w.Source != p.Source || w.Target != p.Target {
		return bad("A plan keeps its two clusters. Make a new plan for others")
	}
	if err := p.fill(c.Context(), c.DB, now()); err != nil {
		return err
	}
	known, gone := map[int]guest{}, []int{}
	for _, g := range p.Guests {
		if known[g.VMID] = g; !slices.Contains(w.Guests, g.VMID) {
			gone = append(gone, g.VMID)
		} else if g.State == leaving {
			return api.Refuse(http.StatusConflict, fmt.Sprintf("The copies of %d are still being deleted. Add it again after that", g.VMID))
		}
	}
	found, err := w.check(c, known)
	if err != nil {
		return err
	}
	at := now()
	next := w.Schedule.Next(at)
	if p.Enabled && w.Enabled && p.Next != nil && same(p.Schedule, w.Schedule) {
		next = p.Next.Time
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `UPDATE replication_plans SET name = $2, source_storage = $3, target_node = $4, target_storage = $5, fetch_storage = $6, first_number = $7, keep = $8, limit_minutes = $9, schedule = $10, enabled = $11, next_at = $12, updated_at = $13 WHERE id = $1`,
			p.ID, w.Name, w.SourceStorage, w.Node, w.Storage, w.FetchStorage, w.First, w.Keep, w.Limit, w.Schedule, w.Enabled, next, at); err != nil {
			return err
		}
		if err := inRecovery(c.Context(), tx, p.ID, gone); err != nil {
			return err
		}
		if w.Drop {
			// A machine that took over is no copy any more, so only the backups of a
			// guest that moved go.
			if _, err := tx.Exec(c.Context(), `UPDATE replication_guests SET state = 'leaving' WHERE plan_id = $1 AND vmid = ANY($2)`, p.ID, gone); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM replication_guests WHERE plan_id = $1 AND vmid = ANY($2) AND state <> 'leaving'`, p.ID, gone); err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM replication_runs WHERE plan_id = $1 AND status = 'queued' AND (vmid = ANY($2) OR NOT $3 AND started_by IS NULL)`, p.ID, gone, w.Enabled); err != nil {
			return err
		}
		if !w.Drop { // nobody would clean up after a copy that is being made
			if err := idle(c.Context(), tx, p.ID, gone); err != nil {
				return err
			}
			// What stays belongs to nobody now. A guest that comes back starts anew,
			// and must not replace it.
			if _, err := tx.Exec(c.Context(), `UPDATE replication_runs SET machine_state = CASE machine_state WHEN 'there' THEN 'given' ELSE machine_state END,
				archive_state = CASE archive_state WHEN 'there' THEN 'given' ELSE archive_state END WHERE plan_id = $1 AND vmid = ANY($2) AND status = 'done'`, p.ID, gone); err != nil {
				return err
			}
		}
		return addGuests(c.Context(), tx, p.ID, w, found, at)
	})
	if err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": p.ID}})
}

func same(a, b when.Schedule) bool {
	return a.Every == b.Every && a.At == b.At && a.Zone == b.Zone && slices.Equal(a.Days, b.Days)
}

// LockRecoveries lets no recovery start until the transaction ends, or no guest
// leave its plan while one starts.
const LockRecoveries = `SELECT pg_advisory_xact_lock(hashtext('site_runs'))`

// inRecovery refuses to give up copies that an open recovery uses, and the mark
// of a guest that moved while another plan has a copy of it too: that copy could
// start then beside the one that took over.
func inRecovery(ctx context.Context, db pgx.Tx, plan string, vmids []int) error {
	if _, err := db.Exec(ctx, LockRecoveries); err != nil {
		return fmt.Errorf("look for recoveries: %w", err)
	}
	var used bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replication_runs r WHERE r.plan_id = $1 AND r.vmid = ANY($2) AND `+held+`)
		OR EXISTS (SELECT 1 FROM replication_guests g JOIN site_runs h ON h.snapshot->>'source' = g.source_id AND h.snapshot->>'target' = g.target_id JOIN site_steps s ON s.run_id = h.id AND s.vmid = g.vmid
			WHERE g.plan_id = $1 AND g.vmid = ANY($2) AND h.status IN ('running', 'waiting', 'interrupted'))`, plan, vmids).Scan(&used); err != nil {
		return fmt.Errorf("look for recoveries: %w", err)
	}
	if used {
		return api.Refuse(http.StatusConflict, "A recovery is using the copies. Finish it first")
	}
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replication_guests g JOIN replication_guests o ON o.source_id = g.source_id AND o.vmid = g.vmid AND o.plan_id <> g.plan_id
		WHERE g.plan_id = $1 AND g.vmid = ANY($2) AND g.state = 'moved')`, plan, vmids).Scan(&used); err != nil {
		return fmt.Errorf("look for other plans: %w", err)
	}
	if used { // without its name, because the caller may not see that plan
		return api.Refuse(http.StatusConflict, "A copy of this plan took over, and another plan copies the same guest. It has to leave that plan first")
	}
	return nil
}

// held is true for a run whose machine an open recovery uses.
const held = `EXISTS (SELECT 1 FROM site_runs h WHERE h.id = r.held_by AND h.status IN ('running', 'waiting', 'interrupted'))`

// remove deletes a plan. With copies=1 it stays until its copies and backups are
// gone.
func (e *engine) remove(c *api.Call) error {
	p, err := find(c)
	if err != nil {
		return err
	}
	if err := MayChange(c, p.Source, p.Target); err != nil {
		return err
	}
	if c.R.URL.Query().Get("copies") == "1" {
		err = c.Tx(func(tx pgx.Tx) error {
			if err := p.free(c.Context(), tx, "deleted"); err != nil {
				return err
			}
			if _, err := tx.Exec(c.Context(), `UPDATE replication_plans SET leaving = true, enabled = false, next_at = NULL, updated_at = $2 WHERE id = $1`, p.ID, now()); err != nil {
				return err
			}
			if _, err := tx.Exec(c.Context(), `DELETE FROM replication_runs WHERE plan_id = $1 AND status = 'queued'`, p.ID); err != nil {
				return err
			}
			_, err := tx.Exec(c.Context(), `UPDATE replication_guests SET state = 'leaving' WHERE plan_id = $1`, p.ID)
			return err
		})
		if err != nil {
			return err
		}
		e.wake()
		return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"leaving": true}})
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := p.free(c.Context(), tx, "deleted"); err != nil {
			return err
		}
		if err := idle(c.Context(), tx, p.ID, nil); err != nil {
			return err
		}
		_, err := tx.Exec(c.Context(), `DELETE FROM replication_plans WHERE id = $1`, p.ID)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"leaving": false}})
}

// free refuses while a recovery uses a copy or a recovery plan names a guest.
func (p plan) free(ctx context.Context, tx pgx.Tx, what string) error {
	rows, err := tx.Query(ctx, `SELECT vmid FROM replication_guests WHERE plan_id = $1 FOR UPDATE`, p.ID)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return err
	}
	return inRecovery(ctx, tx, p.ID, all)
}

// idle refuses while a copy of one of the guests is being made. nil stands for
// all of the plan.
func idle(ctx context.Context, db authz.Querier, plan string, vmids []int) error {
	var busy bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replication_runs WHERE plan_id = $1 AND ($2::int[] IS NULL OR vmid = ANY($2)) AND status IN ('backup', 'restore'))`, plan, vmids).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return api.Refuse(http.StatusConflict, "A copy is being made. Wait until it has ended, or delete the copies too")
	}
	return nil
}

// start makes copies now, of one guest or of all.
func (e *engine) start(c *api.Call) error {
	p, err := find(c)
	if err != nil {
		return err
	}
	if err := MayChange(c, p.Source, p.Target); err != nil {
		return err
	}
	var in struct {
		VMID int `json:"vmid"`
	}
	if c.R.ContentLength != 0 {
		if err := json.NewDecoder(c.R.Body).Decode(&in); err != nil {
			return bad("The request is not in the right form")
		}
	}
	if p.Leaving {
		return api.Refuse(http.StatusConflict, "This plan is being deleted")
	}
	n, err := queue(c.Context(), c.DB, p.ID, in.VMID, &c.Caller.Email)
	if err != nil {
		return err
	}
	if n == 0 {
		return api.Refuse(http.StatusConflict, "There is nothing to copy: the guests are being copied already, or took over on the other cluster")
	}
	e.wake()
	return c.JSON(http.StatusAccepted, map[string]any{"data": map[string]any{"queued": n}})
}

// queue adds runs for the guests of a plan that have none open. vmid 0 means all.
func queue(ctx context.Context, db *pgxpool.Pool, plan string, vmid int, by *string) (n int, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error { n, err = queueTx(ctx, tx, plan, vmid, by); return err })
	return n, err
}

func queueTx(ctx context.Context, tx pgx.Tx, plan string, vmid int, by *string) (int, error) {
	// Two requests at once must not both find nothing open.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM replication_plans WHERE id = $1 FOR UPDATE`, plan); err != nil {
		return 0, fmt.Errorf("lock a plan: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT vmid FROM replication_guests g WHERE plan_id = $1 AND ($2 = 0 OR vmid = $2) AND state = 'copying'
		AND NOT EXISTS (SELECT 1 FROM replication_runs r WHERE r.plan_id = g.plan_id AND r.vmid = g.vmid AND r.status IN ('queued', 'backup', 'restore')) ORDER BY vmid`, plan, vmid)
	if err != nil {
		return 0, fmt.Errorf("find the guests to copy: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return 0, fmt.Errorf("find the guests to copy: %w", err)
	}
	at := now()
	for i, vmid := range all {
		if _, err := tx.Exec(ctx, `INSERT INTO replication_runs (id, plan_id, vmid, status, started_by, created_at) VALUES ($1, $2, $3, 'queued', $4, $5)`, ids.CUID(), plan, vmid, by, at.Add(time.Duration(i)*time.Millisecond)); err != nil {
			return 0, fmt.Errorf("queue a copy: %w", err)
		}
	}
	return len(all), nil
}

// resume copies a guest again whose copy took over once.
func (e *engine) resume(c *api.Call) error {
	p, err := find(c)
	if err != nil {
		return err
	}
	if err := MayChange(c, p.Source, p.Target); err != nil {
		return err
	}
	vmid, _ := loose.Whole(c.Param("vmid"))
	tag, err := c.DB.Exec(c.Context(), `UPDATE replication_guests SET state = 'copying', copy_id = NULL, since = $3 WHERE plan_id = $1 AND vmid = $2 AND state = 'moved'
		AND NOT EXISTS (SELECT 1 FROM site_runs r, site_steps s WHERE s.run_id = r.id AND s.vmid = $2 AND r.status IN ('running', 'waiting', 'interrupted') AND r.snapshot->>'source' = $4 AND r.snapshot->>'target' = $5)`, p.ID, vmid, now(), p.Source, p.Target)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "This guest has not moved, or its recovery is still open")
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"vmid": vmid}})
}

// late finds the guests without a copy that is new enough.
func (e *engine) late(ctx context.Context) (map[string][]alerts.Finding, error) {
	rows, err := e.kit.DB.Query(ctx, `SELECT p.tenant_id, p.id, p.name, s.name, t.name, g.vmid, g.kind, g.name, r.taken_at
		`+planTables+` JOIN replication_guests g ON g.plan_id = p.id LEFT JOIN replication_runs r ON r.id = g.copy_id
		WHERE p.enabled AND NOT p.leaving AND g.state = 'copying' AND coalesce(r.taken_at, g.since) < $1::timestamp - p.limit_minutes * interval '1 minute' ORDER BY p.id, g.vmid`, now())
	if err != nil {
		return nil, fmt.Errorf("look for old copies: %w", err)
	}
	out := map[string][]alerts.Finding{}
	var (
		owner, id, name, source, target, kind, guest string
		vmid                                         int
		copied                                       *time.Time
	)
	_, err = pgx.ForEachRow(rows, []any{&owner, &id, &name, &source, &target, &vmid, &kind, &guest, &copied}, func() error {
		text := "The copy of " + guest + " on " + target + " is older than the plan “" + name + "” allows"
		if copied == nil {
			text = guest + " has no copy on " + target + " yet, although the plan “" + name + "” wants one"
		}
		out[owner] = append(out[owner], alerts.Finding{Key: fmt.Sprintf("%s:%d", id, vmid), Severity: "warn", Message: text, Source: source, Kind: kind, ID: fmt.Sprint(vmid), Name: guest})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("look for old copies: %w", err)
	}
	return out, nil
}
