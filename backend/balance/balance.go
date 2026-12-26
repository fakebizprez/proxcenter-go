// Package balance recommends moves of guests between the nodes of a cluster. It
// changes nothing. docs/balancing.md has the design.
package balance

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loadlog"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	readings = 3 // of a node, before it counts
	patience = 40 * time.Second
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Path("/api/v1/balance", map[string]api.Route{"GET": {Do: all}})
	k.Path("/api/v1/balance/{id}/empty", map[string]api.Route{"GET": {Do: emptied}})
}

// may lets those in who may see every node and guest of the tenant, because a
// plan names them.
func may(c *api.Call) error {
	for _, permission := range []string{"automation.view", "node.view", "vm.view"} {
		if err := c.CanGlobally(permission); err != nil {
			return err
		}
	}
	return c.NotIaaS()
}

type nodeView struct {
	Name   string  `json:"name"`
	CPU    float64 `json:"cpu"`
	Memory float64 `json:"memory"`
	Guests int     `json:"guests"` // that run
	Open   bool    `json:"open"`   // online and not in maintenance
}

type clusterView struct {
	ID      string     `json:"connection"`
	Name    string     `json:"name"`
	Problem string     `json:"problem,omitempty"` // why there is no plan
	Nodes   []nodeView `json:"nodes"`
	Moves   []Move     `json:"moves"`
}

func all(c *api.Call) error {
	if err := may(c); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	ids, every := infra.Connections()
	rows, err := c.DB.Query(c.Context(), `SELECT id, name FROM "Connection" WHERE type = 'pve' AND ($1 OR id = ANY($2)) ORDER BY name, id`, every, ids.Sorted())
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (v clusterView, err error) { return v, row.Scan(&v.ID, &v.Name) })
	if err != nil {
		return fmt.Errorf("list the clusters: %w", err)
	}
	ctx, cancel := context.WithTimeout(c.Context(), patience)
	defer cancel()
	var work sync.WaitGroup
	for i := range found {
		work.Go(func() { found[i].fill(ctx, c) })
	}
	work.Wait()
	if err := c.Context().Err(); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": append([]clusterView{}, found...)})
}

func (v *clusterView) fill(ctx context.Context, c *api.Call) {
	v.Nodes, v.Moves = []nodeView{}, []Move{}
	s, err := of(ctx, c, v.ID)
	if err != nil {
		c.Log.Warn("a cluster is left out of the balancing", "connection", v.ID, "error", err)
		v.Problem = "The cluster does not answer."
		return
	}
	v.Nodes = s.view()
	switch {
	case len(slices.DeleteFunc(slices.Clone(s.nodes), func(n node) bool { return !n.open })) < 2:
		v.Problem = "There are not two nodes to balance."
	case !s.known:
		v.Problem = "The load of the nodes is not known yet. It takes about 15 minutes after the first start."
	default:
		if v.Moves, err = recommend(s.nodes, s.guests, s.ask(ctx, c.Kit)); err != nil {
			c.Log.Warn("a cluster is left out of the balancing", "connection", v.ID, "error", err)
			v.Moves, v.Problem = []Move{}, "The cluster did not answer all questions."
		}
	}
}

func emptied(c *api.Call) error {
	if err := may(c); err != nil {
		return err
	}
	name := c.R.URL.Query().Get("node")
	ctx, cancel := context.WithTimeout(c.Context(), 2*time.Minute)
	defer cancel()
	s, err := of(ctx, c, c.Param("id"))
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(s.nodes, func(n node) bool { return n.name == name }) {
		return api.Refuse(http.StatusNotFound, "No such node")
	}
	moves, left, err := empty(s.nodes, s.guests, name, s.ask(ctx, c.Kit))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"nodes": s.view(), "moves": moves, "stuck": left}})
}

// state is who is where in a cluster, and how busy.
type state struct {
	conn   proxmox.Connection
	nodes  []node
	guests []guest // that run
	known  bool    // the load of each open node is recorded
}

func (s state) view() []nodeView {
	out := []nodeView{}
	for _, n := range s.nodes {
		v := nodeView{Name: n.name, CPU: n.share(0), Memory: n.share(1), Open: n.open}
		for _, g := range s.guests {
			if g.node == n.name {
				v.Guests++
			}
		}
		out = append(out, v)
	}
	return out
}

// of reads a cluster of the caller's tenant.
func of(ctx context.Context, c *api.Call, id string) (state, error) {
	conn, err := c.PVE(id)
	if err != nil {
		return state{}, err
	}
	return read(ctx, c.Kit, conn)
}

// Leaving says where the running guests of a node could go, and which of them
// cannot leave. The caller checks the rights.
func Leaving(ctx context.Context, k *api.Kit, conn proxmox.Connection, node string) ([]Move, []Stuck, error) {
	s, err := read(ctx, k, conn)
	if err != nil {
		return nil, nil, err
	}
	return empty(s.nodes, s.guests, node, s.ask(ctx, k))
}

func read(ctx context.Context, k *api.Kit, conn proxmox.Connection) (state, error) {
	s := state{conn: conn, known: true}
	rows, err := proxmox.Get[[]tenant.Row](ctx, k.Proxmox, conn, "/cluster/resources")
	if err != nil {
		return s, err
	}
	loads, err := loadlog.Average(ctx, k, conn.ID, time.Now().UTC().Truncate(time.Hour).Add(-2*time.Hour))
	if err != nil {
		return s, err
	}
	number := func(row tenant.Row, key string) float64 { n, _ := row[key].(float64); return n }
	for _, row := range rows {
		cores := number(row, "maxcpu")
		now := [2]float64{number(row, "cpu") * cores, number(row, "mem")}
		switch row["type"] {
		case "node":
			n := node{name: loose.Text(row["node"]), size: [2]float64{cores, number(row, "maxmem")}, used: now, open: row["status"] == "online" && row["hastate"] != "maintenance"}
			if l := loads[[2]string{loadlog.Node, n.name}]; l.Readings >= readings {
				n.used = [2]float64{l.CPU * cores, l.Memory}
			} else if n.open {
				s.known = false
			}
			s.nodes = append(s.nodes, n)
		case "qemu", "lxc":
			if row["status"] != "running" {
				continue
			}
			g := guest{kind: loose.Text(row["type"]), vmid: loose.Text(row["vmid"]), name: loose.Text(row["name"]), node: loose.Text(row["node"]), used: now}
			if l, ok := loads[[2]string{loadlog.Guest, g.vmid}]; ok {
				g.used = [2]float64{l.CPU * cores, l.Memory}
			}
			s.guests = append(s.guests, g)
		}
	}
	slices.SortFunc(s.nodes, func(a, b node) int { return strings.Compare(a.name, b.name) })
	return s, nil
}

// ask returns a function that asks Proxmox about a move, once for each guest and
// node. Proxmox does not look at networks, so those of public addresses are asked for
// here.
func (s state) ask(ctx context.Context, k *api.Kit) asker {
	type said struct {
		row tenant.Row
		err error
	}
	known := map[string]said{}
	return func(g guest, to string) (answer, error) {
		path := "/nodes/" + proxmox.Escape(g.node) + "/" + g.kind + "/" + g.vmid + "/migrate"
		key := path
		if g.kind == "lxc" {
			key += " " + to
		}
		v, ok := known[key]
		if !ok {
			ask := path
			if g.kind == "lxc" {
				ask += "?target=" + proxmox.Escape(to)
			}
			v.row, v.err = proxmox.Get[tenant.Row](ctx, k.Proxmox, s.conn, ask)
			known[key] = v
		}
		if ctx.Err() != nil {
			return answer{}, ctx.Err()
		}
		if v.err != nil {
			k.Log.Warn("cannot ask about a move", "vmid", g.vmid, "error", v.err)
			return answer{refused: "Proxmox could not check the move."}, nil
		}
		said := judge(v.row, g, to)
		if said.refused != "" {
			return said, nil
		}
		vmid, _ := strconv.Atoi(g.vmid)
		switch card, err := held.Lacks(ctx, k, s.conn, g.kind, g.node, vmid, to); {
		case ctx.Err() != nil:
			return answer{}, ctx.Err()
		case err != nil:
			k.Log.Warn("cannot see whether a node has the network of a public address", "vmid", g.vmid, "node", to, "error", err)
			return answer{refused: "Nobody could check whether " + to + " has its network."}, nil
		case card != nil:
			return answer{refused: "The node " + to + " does not have the network of its public address."}, nil
		}
		return said, nil
	}
}

// judge reads Proxmox's check of a move. Its fields have two spellings.
func judge(row tenant.Row, g guest, to string) answer {
	either := func(a, b string) any {
		if row[a] != nil {
			return row[a]
		}
		return row[b]
	}
	for _, key := range []string{"local_resources", "mapped-resources"} {
		if tied, _ := row[key].([]any); len(tied) > 0 {
			return answer{refused: "It uses devices of its node: " + join(tied) + "."}
		}
	}
	refusals, _ := either("not_allowed_nodes", "not-allowed-nodes").(map[string]any)
	if why, no := refusals[to]; no {
		detail, _ := why.(map[string]any)
		if stores, _ := detail["unavailable_storages"].([]any); len(stores) > 0 {
			return answer{refused: "The storage " + join(stores) + " is not on " + to + "."}
		}
		if blocks, _ := detail["blocking-ha-resources"].([]any); len(blocks) > 0 {
			return answer{refused: "A rule of high availability keeps it away from " + to + "."}
		}
		return answer{refused: "Proxmox does not allow it on " + to + "."}
	}
	allowed, listed := either("allowed_nodes", "allowed-nodes").([]any)
	if listed && !slices.ContainsFunc(allowed, func(v any) bool { return loose.Text(v) == to }) {
		return answer{refused: "Proxmox does not allow it on " + to + "."}
	}
	disks, _ := row["local_disks"].([]any)
	if slices.ContainsFunc(disks, func(v any) bool { d, _ := v.(map[string]any); return d["cdrom"] == 1.0 || d["cdrom"] == true }) {
		return answer{refused: "An image from a local storage is in its drive. Take it out first."}
	}
	if len(disks) > 0 {
		return answer{note: "Its local disks are copied to the other node, which can take long."}
	}
	if with, _ := row["dependent-ha-resources"].([]any); len(with) > 0 {
		return answer{note: "High availability moves with it: " + join(with) + "."}
	}
	if g.kind == "lxc" {
		return answer{note: "The container restarts."}
	}
	return answer{}
}

func join(all []any) string {
	var out []string
	for _, v := range all {
		if one, ok := v.(map[string]any); ok { // some versions tell more
			v = one["sid"]
		}
		out = append(out, loose.Text(v))
	}
	return strings.Join(out, ", ")
}
