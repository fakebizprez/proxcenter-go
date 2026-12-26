// Package recovery starts the copies of replication on the other cluster: as a
// rehearsal with clones, as a planned move, or in an emergency. A person starts
// each run, and its steps are in the database. docs/site-recovery.md has the
// design.
package recovery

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
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/replication"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	path     = "/api/v1/recovery/plans"
	runsPath = "/api/v1/recovery/runs"
)

// Register adds the routes and the job that finds runs nobody follows.
func Register(k *api.Kit) {
	e := engineOf(k)
	plan := func(action string) *audit.Route {
		return &audit.Route{Category: "recovery", ResourceType: "recovery_plan", ResourceParam: "id", ResourceNameBodyField: "name", Action: action}
	}
	run := func(action string) *audit.Route {
		return &audit.Route{Category: "recovery", ResourceType: "recovery_run", ResourceParam: "id", Action: action}
	}
	k.Path(path, map[string]api.Route{"GET": {Do: list}, "POST": {Do: create, Audit: plan("create")}})
	k.Path(path+"/{id}", map[string]api.Route{"PUT": {Do: change, Audit: plan("update")}, "DELETE": {Do: remove, Audit: plan("delete")}})
	k.Path(path+"/{id}/check", map[string]api.Route{"GET": {Do: check}})
	k.Path(path+"/{id}/runs", map[string]api.Route{"GET": {Do: history}, "POST": {Do: e.start, Audit: plan("execute")}})
	k.Path(runsPath+"/{id}", map[string]api.Route{"GET": {Do: show}})
	k.Path(runsPath+"/{id}/continue", map[string]api.Route{"POST": {Do: e.goOn, Audit: run("continue")}})
	k.Path(runsPath+"/{id}/pause", map[string]api.Route{"POST": {Do: e.pause, Audit: run("pause")}})
	k.Path(runsPath+"/{id}/end", map[string]api.Route{"POST": {Do: e.end, Audit: run("cancel")}})
	k.Background(e.watch)
	alerts.Also(k, "recovery", e.waits)
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

type object = map[string]any

// group is some guests that start together.
type group struct {
	Name   string `json:"name"`
	Wait   int    `json:"wait"` // seconds before the next group
	Guests []int  `json:"guests"`
}

// wire says which bridge of the target takes the place of one of the source.
type wire struct {
	From string `json:"from"`
	To   string `json:"to"`
	Tag  int    `json:"tag,omitempty"` // the VLAN there, 0 for the same
}

type plan struct {
	ID         string  `json:"id" db:"id"`
	Tenant     string  `json:"-" db:"tenant_id"`
	Name       string  `json:"name" db:"name"`
	Source     string  `json:"source" db:"source_id"`
	SourceName string  `json:"sourceName" db:"source_name"`
	Target     string  `json:"target" db:"target_id"`
	TargetName string  `json:"targetName" db:"target_name"`
	Groups     []group `json:"groups" db:"groups"`
	Networks   []wire  `json:"networks" db:"networks"`
	Isolated   string  `json:"isolated" db:"isolated"` // the bridge of a rehearsal, "" for no network
	Settle     int     `json:"settleSeconds" db:"settle"`
	Shutdown   int     `json:"shutdownSeconds" db:"shutdown"`
	// Runs are the last ones, the newest first.
	Runs []run `json:"runs" db:"-"`
}

func (p plan) guests() (out []int) {
	for _, g := range p.Groups {
		out = append(out, g.Guests...)
	}
	return out
}

const planColumns = `p.id, p.tenant_id, p.name, p.source_id, s.name AS source_name, p.target_id, t.name AS target_name, p.groups, p.networks, p.isolated, p.settle, p.shutdown
	FROM site_plans p JOIN "Connection" s ON s.id = p.source_id JOIN "Connection" t ON t.id = p.target_id `

func plans(ctx context.Context, db authz.Querier, where string, args ...any) ([]plan, error) {
	rows, err := db.Query(ctx, `SELECT `+planColumns+where+` ORDER BY p.name, p.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("read the recovery plans: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[plan])
	if err != nil {
		return nil, fmt.Errorf("read the recovery plans: %w", err)
	}
	return all, nil
}

func find(c *api.Call, id string) (plan, error) {
	all, err := plans(c.Context(), c.DB, `WHERE p.id = $1 AND p.tenant_id = $2`, id, c.Caller.Tenant)
	if err == nil && len(all) == 0 {
		err = api.Refuse(http.StatusNotFound, "There is no such plan")
	}
	if err != nil {
		return plan{}, err
	}
	return all[0], nil
}

func refused(err error) bool {
	var no *api.Refusal
	var out *tenant.Refusal
	return errors.As(err, &no) && no.Status == http.StatusForbidden || errors.As(err, &out) && out.Status == http.StatusForbidden
}

func list(c *api.Call) error {
	if err := replication.MaySee(c); err != nil {
		return err
	}
	all, err := plans(c.Context(), c.DB, `WHERE p.tenant_id = $1`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	out := []plan{}
	for _, p := range all {
		switch err := replication.MaySee(c, p.Source, p.Target); {
		case refused(err):
			continue
		case err != nil:
			return err
		}
		if p.Runs, err = runsOf(c.Context(), c.DB, p.ID, 5); err != nil {
			return err
		}
		out = append(out, p)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

func history(c *api.Call) error {
	p, err := find(c, c.Param("id"))
	if err != nil {
		return err
	}
	if err := replication.MaySee(c, p.Source, p.Target); err != nil {
		return err
	}
	all, err := runsOf(c.Context(), c.DB, p.ID, 100)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": all})
}

// read reads a plan from a request. The rights are checked before the clusters
// are asked.
func read(c *api.Call) (p plan, err error) {
	d := json.NewDecoder(c.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, bad("The request is not in the right form: " + err.Error())
	}
	p.Name = strings.TrimSpace(p.Name)
	p.Settle, p.Shutdown = cmp.Or(p.Settle, 60), cmp.Or(p.Shutdown, 180)
	switch {
	case p.Name == "" || utf8.RuneCountInString(p.Name) > 100:
		return p, bad("The plan needs a name of 100 characters at most")
	case p.Source == "" || p.Target == "" || p.Source == p.Target:
		return p, bad("The plan needs two clusters")
	case p.Settle < 5 || p.Settle > 3600:
		return p, bad("A guest has to run 5 seconds to an hour before it counts as running")
	case p.Shutdown < 10 || p.Shutdown > 3600:
		return p, bad("A guest gets 10 seconds to an hour to shut down")
	case len(p.Groups) == 0 || len(p.Groups) > 50:
		return p, bad("The plan needs a group with guests")
	}
	seen := map[int]bool{}
	for i, g := range p.Groups {
		if g.Name = strings.TrimSpace(g.Name); g.Name == "" {
			g.Name = "Group " + strconv.Itoa(i+1)
		}
		if p.Groups[i] = g; len(g.Guests) == 0 {
			return p, bad("The group “" + g.Name + "” has no guests")
		}
		if g.Wait < 0 || g.Wait > 3600 {
			return p, bad("The plan can wait an hour at most after a group")
		}
		for _, vmid := range g.Guests {
			if seen[vmid] {
				return p, bad(fmt.Sprintf("%d is in the plan twice", vmid))
			}
			seen[vmid] = true
		}
	}
	from := map[string]bool{}
	for _, w := range p.Networks {
		_, err1 := nodessh.BridgeName(w.From)
		_, err2 := nodessh.BridgeName(w.To)
		if err1 != nil || err2 != nil || w.Tag < 0 || w.Tag > 4094 || from[w.From] {
			return p, bad("A network is not valid, or is there twice")
		}
		from[w.From] = true
	}
	if p.Networks == nil {
		p.Networks = []wire{}
	}
	if p.Isolated != "" {
		if _, err := nodessh.BridgeName(p.Isolated); err != nil {
			return p, bad("The bridge of the rehearsal is not valid")
		}
	}
	if err := replication.MayChange(c, p.Source, p.Target); err != nil {
		return p, err
	}
	p.Tenant = c.Caller.Tenant
	copies, err := replication.Copies(c.Context(), c.DB, p.Tenant, p.Source, p.Target)
	if err != nil {
		return p, err
	}
	for _, vmid := range p.guests() {
		if _, there := copies[vmid]; !there {
			return p, bad(fmt.Sprintf("%d is not replicated to that cluster. Put it into a replication plan first", vmid))
		}
	}
	return p, nil
}

func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return api.Refuse(http.StatusConflict, "There is a plan with this name already")
	}
	return err
}

func create(c *api.Call) error {
	if err := replication.MayChange(c); err != nil {
		return err
	}
	p, err := read(c)
	if err != nil {
		return err
	}
	id := ids.CUID()
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO site_plans (id, tenant_id, name, source_id, target_id, groups, networks, isolated, settle, shutdown, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)`,
		id, p.Tenant, p.Name, p.Source, p.Target, p.Groups, p.Networks, p.Isolated, p.Settle, p.Shutdown, c.Caller.Email, now()); err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": id}})
}

const isOpen = `status IN ('running', 'waiting', 'interrupted')`

var stillOpen = api.Refuse(http.StatusConflict, "A run of this plan is still open. Finish it first")

func change(c *api.Call) error {
	old, err := find(c, c.Param("id"))
	if err != nil {
		return err
	}
	if err := replication.MayChange(c, old.Source, old.Target); err != nil {
		return err
	}
	p, err := read(c)
	if err != nil {
		return err
	}
	if p.Source != old.Source || p.Target != old.Target {
		return bad("A plan keeps its two clusters. Make a new plan for others")
	}
	tag, err := c.DB.Exec(c.Context(), `UPDATE site_plans p SET name = $2, groups = $3, networks = $4, isolated = $5, settle = $6, shutdown = $7, updated_at = $8 WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM site_runs WHERE plan_id = p.id AND `+isOpen+`)`,
		old.ID, p.Name, p.Groups, p.Networks, p.Isolated, p.Settle, p.Shutdown, now())
	if err != nil {
		return taken(err)
	}
	if tag.RowsAffected() == 0 {
		return stillOpen
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": old.ID}})
}

func remove(c *api.Call) error {
	p, err := find(c, c.Param("id"))
	if err != nil {
		return err
	}
	if err := replication.MayChange(c, p.Source, p.Target); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM site_plans p WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM site_runs WHERE plan_id = p.id AND `+isOpen+`)`, p.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return stillOpen
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"id": p.ID}})
}

// readiness is what a person has to know before a run.
type readiness struct {
	// Source is "silent" when the source cluster does not answer, so that nobody
	// knows what still runs there.
	Source string  `json:"source"`
	Guests []ready `json:"guests"`
}

type ready struct {
	VMID     int       `json:"vmid"`
	Name     string    `json:"name"`
	Taken    *web.Time `json:"taken"` // of the copy, nil without one
	Late     bool      `json:"late"`
	Runs     bool      `json:"runs"` // on the source, as far as it answers
	Problems []string  `json:"problems"`
}

func check(c *api.Call) error {
	p, err := find(c, c.Param("id"))
	if err != nil {
		return err
	}
	if err := replication.MaySee(c, p.Source, p.Target); err != nil {
		return err
	}
	copies, err := replication.Copies(c.Context(), c.DB, p.Tenant, p.Source, p.Target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Context(), time.Minute)
	defer cancel()
	out := readiness{Source: "answers", Guests: []ready{}}
	running, err := runningOn(ctx, c.Kit, p)
	if err != nil {
		c.Log.Warn("the source of a recovery plan does not answer", "plan", p.ID, "error", err)
		out.Source = "silent"
	}
	to, away := open(ctx, c.Kit, p, p.Target)
	bridges := map[string]map[string]bool{} // by node
	var work sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, vmid := range p.guests() {
		copy, there := copies[vmid]
		r := ready{VMID: vmid, Name: cmp.Or(copy.Name, strconv.Itoa(vmid)), Runs: running[vmid], Problems: []string{}}
		switch {
		case !there:
			r.Problems = append(r.Problems, "It is in no replication plan any more.")
		case copy.Moved:
			r.Problems = append(r.Problems, "Its copy took over already.")
		case copy.Run == "":
			r.Problems = append(r.Problems, "It has no copy yet.")
		default:
			taken := web.Time{Time: copy.Taken}
			r.Taken, r.Late = &taken, time.Since(copy.Taken) > copy.Limit
			r.Problems = append(r.Problems, copy.Missing...)
			if _, known := bridges[copy.Node]; !known && away == nil {
				bridges[copy.Node], _ = bridgesOf(ctx, c.Proxmox, to, copy.Node)
			}
		}
		out.Guests = append(out.Guests, r)
	}
	if away != nil {
		return away
	}
	for i := range out.Guests {
		r, copy := &out.Guests[i], copies[out.Guests[i].VMID]
		if r.Taken == nil {
			continue
		}
		work.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			m := marked.Machine{Conn: to, Kind: copy.Kind, Node: copy.Node, Number: copy.Number, Mark: copy.Mark()}
			config, err := m.Own(ctx, c.Proxmox)
			switch {
			case err != nil:
				r.Problems = append(r.Problems, "Its copy cannot be used: "+err.Error()+".")
			case config == nil:
				r.Problems = append(r.Problems, fmt.Sprintf("Its copy (%d) is gone.", copy.Number))
			default:
				stays, err := public(ctx, c.Kit, m, config)
				if err != nil {
					r.Problems = append(r.Problems, "Nobody could check whether it has a public address: "+err.Error()+".")
				}
				rest := without(config, stays)
				r.Problems = append(append(r.Problems, p.lacks(rest, bridges[copy.Node])...), p.loses(config, stays)...)
				if copy.Kind == "lxc" && marked.Identity(rest) == "" {
					r.Problems = append(r.Problems, errOnlyCard.Error()+".")
				}
				held, err := p.walled(ctx, c.Proxmox, m, rest)
				if err != nil {
					r.Problems = append(r.Problems, "Its wall could not be read: "+err.Error()+".")
				}
				r.Problems = append(r.Problems, held...)
			}
		})
	}
	work.Wait()
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

// lacks names the bridges that a machine would need on the target.
func (p plan) lacks(config object, there map[string]bool) (out []string) {
	if there == nil { // it could not be read
		return nil
	}
	for _, key := range marked.Cards(config) {
		bridge := marked.Bridge(config[key])
		if to, _ := p.wired(bridge); to != "" {
			bridge = to
		}
		if text := "The target has no bridge " + bridge + "."; !there[bridge] && !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}

// wired returns the bridge of the target for one of the source, or "", and the
// VLAN as marked.Rewire takes it.
func (p plan) wired(bridge string) (string, int) {
	for _, w := range p.Networks {
		if w.From == bridge {
			return w.To, cmp.Or(w.Tag, -1)
		}
	}
	return "", -1
}

// bridgesOf lists what a network card can be connected to on a node.
func bridgesOf(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node string) (map[string]bool, error) {
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/nodes/"+proxmox.Escape(node)+"/network?type=include_sdn")
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, row := range rows {
		out[loose.Text(row["iface"])] = true
	}
	return out, nil
}

// isolated makes sure that a bridge of a node leads nowhere: it is a Linux bridge
// without ports, and the node has no address on it that could pass packets on.
func isolated(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, node, bridge string) error {
	rows, err := proxmox.Get[[]object](ctx, p, conn, "/nodes/"+proxmox.Escape(node)+"/network")
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row["iface"] != bridge {
			continue
		}
		if row["type"] != "bridge" || strings.TrimSpace(loose.Text(cmp.Or(row["bridge_ports"], any("")))) != "" {
			return errors.New("The bridge " + bridge + " is not isolated, because it has ports. Choose a Linux bridge without ports, or no network")
		}
		for _, key := range []string{"address", "cidr", "address6", "cidr6"} {
			if loose.Truthy(row[key]) {
				return errors.New("The bridge " + bridge + " is not isolated, because the node has an address on it and may pass packets on. Choose a bridge without one, or no network")
			}
		}
		return nil
	}
	return errors.New("The node " + node + " has no bridge " + bridge)
}

func open(ctx context.Context, k *api.Kit, p plan, id string) (proxmox.Connection, error) {
	return k.Loader.PVE(ctx, proxmox.System(p.Tenant), id)
}

// runningOn returns which guests of the plan run on the source.
func runningOn(ctx context.Context, k *api.Kit, p plan) (map[int]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	from, err := open(ctx, k, p, p.Source)
	if err != nil {
		return nil, err
	}
	rows, err := proxmox.Get[[]object](ctx, k.Proxmox, from, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, row := range rows {
		if vmid, _ := loose.Whole(row["vmid"]); row["status"] == "running" && slices.Contains(p.guests(), vmid) {
			out[vmid] = true
		}
	}
	return out, nil
}
