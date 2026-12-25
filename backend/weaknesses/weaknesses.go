// Package weaknesses compares the packages of nodes with Debian's list of
// known weaknesses. docs/weaknesses.md has the design.
package weaknesses

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	view   = "node.view"
	manage = "node.manage"

	enabledKey = "weaknesses.enabled"
	leaseTime  = 45 * time.Minute
	longest    = 30 * time.Minute // for one check, less than the lease
	tick       = time.Hour
	fresh      = 24 * time.Hour
	atOnce     = 4 // nodes that are asked
)

// area is the check of a server and what it is doing.
type area struct {
	*api.Kit
	// shell runs nodessh.PackagesCommand on a node.
	shell func(ctx context.Context, conn proxmox.Connection, node string) (string, error)
	list  string // address of Debian's list
	wake  chan struct{}

	mu       sync.Mutex
	asked    map[string]bool // clusters somebody wants checked at once
	checking bool
	problem  string // of the last check as a whole
}

func newArea(k *api.Kit) *area {
	a := &area{Kit: k, list: cmp.Or(k.Getenv("PROXCENTER_DEBIAN_TRACKER"), trackerURL), wake: make(chan struct{}, 1), asked: map[string]bool{}}
	a.shell = a.overSSH
	return a
}

// Register adds the routes and the daily check.
func Register(k *api.Kit) {
	a := newArea(k)
	const path = "/api/v1/weaknesses"
	k.Path(path, map[string]api.Route{"GET": {Do: a.show}})
	k.Path(path+"/node", map[string]api.Route{"GET": {Do: a.node}})
	k.Path(path+"/check", map[string]api.Route{"POST": {Do: a.ask, Audit: &audit.Route{Category: "nodes", Action: "weaknesses.check", ResourceType: "connection", ResourceBodyField: "connection"}}})
	k.Path(path+"/settings", map[string]api.Route{"PUT": {Do: a.save, Audit: &audit.Route{Category: "settings", Action: "update", ResourceType: "weaknesses"}}})
	k.Background(a.run)
}

func (a *area) run(ctx context.Context) {
	l := lease.New(a.DB, a.Getenv, "weaknesses", leaseTime)
	defer l.Release()
	t := time.NewTimer(3 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-t.C:
			t.Reset(tick)
		}
		mine, err := l.Take(ctx)
		if err == nil && mine {
			err = a.pass(ctx, time.Now().UTC())
		}
		if err != nil && ctx.Err() == nil {
			a.Log.Error("cannot look for weaknesses of nodes", "error", err)
		}
	}
}

func (a *area) enabled(ctx context.Context) (bool, error) {
	var on bool
	err := a.DB.QueryRow(ctx, `SELECT value::text <> 'false' FROM settings WHERE key = $1 AND tenant_id = 'default'`, enabledKey).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	return on, err
}

// pass checks the clusters somebody asked for, and those whose last check is a
// day old.
func (a *area) pass(ctx context.Context, now time.Time) error {
	a.mu.Lock()
	asked := []string{}
	for id := range a.asked {
		asked = append(asked, id)
	}
	clear(a.asked)
	a.mu.Unlock()
	if on, err := a.enabled(ctx); err != nil || !on {
		return err
	}
	rows, err := a.DB.Query(ctx, `SELECT c.id FROM "Connection" c WHERE c.type = 'pve' AND (c.id = ANY($1) OR NOT EXISTS (SELECT 1 FROM weakness_nodes w WHERE w.connection_id = c.id AND w.at > $2)) ORDER BY c.id`, asked, now.Add(-fresh))
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	due, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	if len(due) == 0 {
		return nil
	}
	state := func(checking bool, problem string) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.checking, a.problem = checking, problem
	}
	state(true, "")
	ctx, stop := context.WithTimeout(ctx, longest)
	defer stop()
	err = a.check(ctx, due, now)
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	state(false, problem)
	return err
}

// machine is a node that is checked.
type machine struct {
	connection, name string
	conn             proxmox.Connection
	online           bool
	listed           listed
	problem          string
}

// check asks the nodes for their packages first, so that only what they have
// is kept from Debian's list.
func (a *area) check(ctx context.Context, clusters []string, now time.Time) error {
	var all []*machine
	for _, id := range clusters {
		conn, err := a.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
		if err != nil {
			a.Log.Warn("a cluster is not checked for weaknesses", "connection", id, "error", err)
			continue
		}
		nodes, err := proxmox.Get[[]tenant.Row](ctx, a.Proxmox, conn, "/nodes")
		if err != nil {
			a.Log.Warn("a cluster is not checked for weaknesses", "connection", id, "error", err)
			continue
		}
		for _, n := range nodes {
			all = append(all, &machine{connection: id, name: loose.Text(n["node"]), conn: conn, online: n["status"] == "online"})
		}
	}
	var work sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for _, m := range all {
		if !m.online {
			m.problem = "The node is off."
			continue
		}
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			output, err := a.shell(ctx, m.conn, m.name)
			if err != nil {
				m.problem = "The node cannot be asked over SSH: " + err.Error()
				return
			}
			if m.listed, err = readPackages(output); err != nil {
				m.problem = "The node did not list its packages."
			} else if !strings.EqualFold(m.listed.host, m.name) {
				m.listed, m.problem = listed{}, "Another machine answers at the SSH address of this node: "+m.listed.host+"."
			}
		})
	}
	work.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, m := range all {
		for name := range m.listed.sources {
			wanted[name] = true
		}
	}
	var list map[string]map[string]entry
	if len(wanted) > 0 {
		var err error
		if list, err = download(ctx, a.list, wanted); err != nil {
			return err // the results of before stay
		}
	}
	for _, id := range clusters {
		if !slices.ContainsFunc(all, func(m *machine) bool { return m.connection == id }) {
			continue // it did not answer
		}
		if err := a.store(ctx, id, all, list, now); err != nil {
			return fmt.Errorf("store the weaknesses: %w", err)
		}
	}
	return nil
}

func (a *area) store(ctx context.Context, cluster string, all []*machine, list map[string]map[string]entry, now time.Time) error {
	return pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		names := []string{}
		for _, m := range all {
			if m.connection != cluster {
				continue
			}
			names = append(names, m.name)
			found, unjudged := judge(m.listed.release, m.listed.sources, list)
			slices.SortFunc(found, func(a, b weakness) int {
				return cmp.Or(cmp.Compare(rank(a), rank(b)), -strings.Compare(a.ID, b.ID), strings.Compare(a.Source, b.Source))
			})
			raw, err := json.Marshal(append([]weakness{}, found...))
			if err != nil {
				return err
			}
			// A node that did not answer keeps what was found before.
			if _, err := tx.Exec(ctx, `INSERT INTO weakness_nodes AS w (connection_id, node, at, release, packages, unjudged, problem, found) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
				ON CONFLICT (connection_id, node) DO UPDATE SET at = $3, problem = $7, release = CASE WHEN $7 = '' THEN $4 ELSE w.release END, packages = CASE WHEN $7 = '' THEN $5 ELSE w.packages END,
					unjudged = CASE WHEN $7 = '' THEN $6 ELSE w.unjudged END, found = CASE WHEN $7 = '' THEN $8 ELSE w.found END`,
				m.connection, m.name, now, m.listed.release, m.listed.packages, unjudged, m.problem, raw); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `DELETE FROM weakness_nodes WHERE connection_id = $1 AND node <> ALL($2)`, cluster, names)
		return err
	})
}

// rank puts first what can be fixed, and then what is urgent.
func rank(w weakness) int {
	n := map[string]int{"high": 0, "medium": 1, "": 2, "low": 3}[w.Urgency]
	if w.Fixed == "" {
		n += 10
	}
	return n
}

func (a *area) overSSH(ctx context.Context, conn proxmox.Connection, node string) (string, error) {
	at, err := a.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return "", errors.New("its address is not known")
	}
	r, err := a.SSH.Run(ctx, conn.ID, at.Target, nodessh.Command{Op: nodessh.OpPackages, Line: nodessh.PackagesCommand, AsAccount: true, Timeout: time.Minute})
	if err != nil {
		return "", err
	}
	if !r.Success {
		return "", errors.New(cmp.Or(r.Error, "the command failed"))
	}
	return r.Output, nil
}

type node struct {
	Connection string   `json:"connection"`
	Cluster    string   `json:"cluster"`
	Node       string   `json:"node"`
	At         web.Time `json:"at"`
	Release    string   `json:"release"`
	Packages   int      `json:"packages"`
	Unjudged   int      `json:"unjudged"`
	Problem    string   `json:"problem"`
	Fixable    int      `json:"fixable"`
	Unfixed    int      `json:"unfixed"`
}

const nodeColumns = `node, connection_id, at, release, packages, unjudged, problem,
	(SELECT count(*) FROM jsonb_array_elements(found) f WHERE f->>'fixed' <> ''), (SELECT count(*) FROM jsonb_array_elements(found) f WHERE f->>'fixed' = '')`

func (n *node) fields() []any {
	return []any{&n.Node, &n.Connection, &n.At, &n.Release, &n.Packages, &n.Unjudged, &n.Problem, &n.Fixable, &n.Unfixed}
}

// show lists the nodes with their numbers.
func (a *area) show(c *api.Call) error {
	clusters, err := c.WholeClusters(view)
	if err != nil {
		return err
	}
	ids := []string{}
	for id := range clusters {
		ids = append(ids, id)
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+nodeColumns+` FROM weakness_nodes WHERE connection_id = ANY($1)`, ids)
	if err != nil {
		return fmt.Errorf("read the weaknesses: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n node, err error) {
		err = row.Scan(n.fields()...)
		n.Cluster = clusters[n.Connection]
		return n, err
	})
	if err != nil {
		return fmt.Errorf("read the weaknesses: %w", err)
	}
	slices.SortFunc(all, func(a, b node) int {
		return cmp.Or(loose.CompareNatural(a.Cluster, b.Cluster), cmp.Compare(a.Connection, b.Connection), loose.CompareNatural(a.Node, b.Node))
	})
	on, err := a.enabled(c.Context())
	if err != nil {
		return err
	}
	a.mu.Lock()
	checking, problem := a.checking || len(a.asked) > 0, a.problem
	a.mu.Unlock()
	return c.JSON(http.StatusOK, map[string]any{"data": append([]node{}, all...), "enabled": on, "checking": checking, "problem": problem, "canConfigure": c.ProviderAdmin("admin.settings") == nil})
}

// node lists the weaknesses of one node.
func (a *area) node(c *api.Call) error {
	clusters, err := c.WholeClusters(view)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	name, there := clusters[q.Get("connection")]
	if !there {
		return api.Refuse(http.StatusNotFound, "No such node")
	}
	var (
		n     node
		found json.RawMessage
	)
	err = c.DB.QueryRow(c.Context(), `SELECT `+nodeColumns+`, found FROM weakness_nodes WHERE connection_id = $1 AND node = $2`, q.Get("connection"), q.Get("node")).Scan(append(n.fields(), &found)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusNotFound, "This node was not checked yet")
	}
	if err != nil {
		return fmt.Errorf("read the weaknesses of a node: %w", err)
	}
	n.Cluster = name
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"node": n, "found": found}})
}

// ask has a cluster checked at once.
func (a *area) ask(c *api.Call) error {
	var in struct {
		Connection string `json:"connection"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	clusters, err := c.WholeClusters(manage)
	if err != nil {
		return err
	}
	if _, there := clusters[in.Connection]; !there {
		return api.Refuse(http.StatusNotFound, "No such cluster")
	}
	on, err := a.enabled(c.Context())
	if err != nil {
		return err
	}
	if !on {
		return api.Refuse(http.StatusConflict, "The check for weaknesses is switched off")
	}
	a.mu.Lock()
	a.asked[in.Connection] = true
	a.mu.Unlock()
	select {
	case a.wake <- struct{}{}:
	default: // it is awake already
	}
	return c.JSON(http.StatusAccepted, map[string]bool{"success": true})
}

func (a *area) save(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	if in.Enabled == nil {
		return api.Refuse(http.StatusBadRequest, "Say whether the check is on")
	}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ($1, 'default', $2, now() AT TIME ZONE 'UTC')
		ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, enabledKey, *in.Enabled); err != nil {
		return fmt.Errorf("save the check for weaknesses: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}
