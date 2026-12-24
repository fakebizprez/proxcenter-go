package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// unreadFor is how long a client may take to read an event. One that does not
// read, such as a sleeping laptop, is cut off.
const unreadFor = 30 * time.Second

// events writes server-sent events.
type events struct {
	mu  sync.Mutex
	w   http.ResponseWriter
	out *http.ResponseController
}

func newEvents(w http.ResponseWriter) *events {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no") // for nginx
	h.Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	return &events{w: w, out: http.NewResponseController(w)}
}

func (e *events) send(name string, data any) error {
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	// Not every writer has a deadline, such as the one of a test.
	if err := e.out.SetWriteDeadline(time.Now().Add(unreadFor)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if _, err := fmt.Fprintf(e.w, "event: %s\ndata: %s\n\n", name, body); err != nil {
		return err
	}
	return e.out.Flush()
}

// What the stream leaves out, because the tree does not show it.
var (
	nodeDetails  = []string{"loadavg", "iowait", "swapUsed", "swapTotal", "rootfsUsed", "rootfsTotal", "cores", "pveVersion", "kernel", "ips"}
	guestDetails = []string{"netin", "netout", "diskread", "diskwrite", "cores", "memhost"}
)

// stream sends each cluster and server when it is read, so that a page can show
// the fast ones first.
func (i *Inventory) stream(c *api.Call) error {
	v, err := newViewer(c, "vm.view", true)
	if err != nil {
		return err
	}
	from, err := v.connections(i, true)
	if err != nil {
		return err
	}
	clusters := slices.Concat(from.clusters, from.storageOnly)
	cached := how(c) == normal && i.allReady(clusters, from.servers)
	var (
		ctx      = c.Context()
		trees    = make([]Row, len(clusters))
		storages = make([]Row, len(clusters))
		read     = func(at int, s Source) {
			cluster, _, ok := i.Cluster(ctx, s, how(c), Want{Ceph: !v.masked(), Storages: from.storages[s.ID], Retry: true})
			if !ok {
				return
			}
			if at < len(from.clusters) {
				if row, visible := v.row(s, cluster, cluster.ceph.now()); visible {
					trees[at] = without(row, nodeDetails, guestDetails)
				}
			}
			if from.storages[s.ID] {
				if tree, visible := v.storages(cluster.storageTree(s)); visible {
					storages[at] = tree
				}
			}
		}
		stats   Stats
		mu      sync.Mutex
		servers = func(send func(ServerView)) {
			scope, masked := v.infra.Mask()
			fleet.Each(from.servers, func(_ int, s Source) {
				server, _, ok := i.Server(ctx, s, how(c), false)
				if !ok {
					return
				}
				view, visible := server.view(s, ""), true
				if masked {
					view, visible = i.narrow(ctx, view, scope.Backups[s.ID])
				}
				if visible {
					send(view)
				}
			})
		}
		out *events
		// A client that left also ends ctx, so the errors need no care.
		send = func(name string, data any) { _ = out.send(name, data) }
		init = func(clusters int) {
			out = newEvents(c.W)
			send("init", map[string]any{"totalPve": clusters, "totalPbs": len(from.servers), "totalExt": len(from.others), "cached": cached})
		}
		addServer = func(s ServerView) {
			mu.Lock()
			stats.server(s)
			mu.Unlock()
			send("pbs", s)
		}
	)
	if cached {
		fleet.Each(clusters, read)
		trees = slices.DeleteFunc(trees, func(r Row) bool { return r == nil })
		init(len(trees))
		for _, row := range trees {
			stats.cluster(row)
			send("cluster", row)
		}
		servers(addServer)
		for _, tree := range storages {
			if tree != nil {
				send("storage", tree)
			}
		}
		if len(from.others) > 0 {
			send("external", other(from.others))
		}
	} else {
		init(len(from.clusters))
		if len(from.others) > 0 {
			send("external", other(from.others))
		}
		var both sync.WaitGroup
		both.Go(func() {
			fleet.Each(clusters, func(at int, s Source) {
				read(at, s)
				if trees[at] != nil {
					mu.Lock()
					stats.cluster(trees[at])
					mu.Unlock()
					send("cluster", trees[at])
				}
				if storages[at] != nil {
					send("storage", storages[at])
				}
			})
		})
		both.Go(func() { servers(addServer) })
		both.Wait()
	}
	send("done", map[string]any{"stats": stats})
	return nil
}

func (i *Inventory) allReady(clusters, servers []Source) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, s := range clusters {
		if c := i.clusters[s.ID]; c == nil || !c.ready() {
			return false
		}
	}
	for _, s := range servers {
		if b := i.servers[s.ID]; b == nil || !b.ready() {
			return false
		}
	}
	return true
}

// storageTree lists the storages of a cluster: on each node those only it
// reaches, and the shared ones once.
func (c *Cluster) storageTree(s Source) Row {
	config := map[string]Row{}
	for _, r := range c.configs.now() {
		config[fleet.Text(r["storage"])] = r
	}
	byName := func(a, b Row) int { return loose.Compare(fleet.Text(a["storage"]), fleet.Text(b["storage"])) }
	first := func(row Row, keys ...string) float64 {
		for _, key := range keys {
			if n := fleet.Number(row[key]); n != 0 {
				return n
			}
		}
		return 0
	}
	percent := func(used, total float64) float64 {
		if total <= 0 {
			return 0
		}
		return loose.Round(used/total*100, 0)
	}
	shared, seen, onNode := []Row{}, map[string]Row{}, map[string][]Row{}
	for _, r := range c.stores {
		name, node := fleet.Text(r["storage"]), fleet.Text(r["node"])
		if name == "" || node == "" {
			continue
		}
		settings := config[name]
		kind := "unknown"
		for _, v := range []any{r["plugintype"], settings["type"]} {
			if t := fleet.Text(v); t != "" {
				kind = t
			}
		}
		from := fleet.Text(settings["content"])
		if from == "" {
			from = fleet.Text(r["content"])
		}
		content := []string{}
		for part := range strings.SplitSeq(from, ",") {
			if part = strings.TrimSpace(part); part != "" {
				content = append(content, part)
			}
		}
		status := "inactive"
		if r["status"] == "available" {
			status = "active"
		}
		used, total := first(r, "used", "disk"), first(r, "maxdisk", "total")
		item := Row{
			"storage": name, "node": node, "type": kind, "shared": settings["shared"] == 1.0 || settings["shared"] == true, "content": content, "used": used, "total": total,
			"usedPct": percent(used, fleet.Number(r["maxdisk"])), "status": status, "enabled": status == "active" || r["enabled"] != 0.0,
		}
		give(item, "path", settings, "path")
		switch at := seen[name]; {
		case !fleet.IsShared(kind, item["shared"]):
			onNode[node] = append(onNode[node], item)
		case at == nil:
			item["node"] = ""
			seen[name], shared = item, append(shared, item)
		default:
			used, total = max(used, at["used"].(float64)), max(total, at["total"].(float64))
			at["used"], at["total"], at["usedPct"] = used, total, percent(used, total)
		}
	}
	nodes := make([]Row, len(c.nodes))
	for at, n := range c.nodes {
		own := append([]Row{}, onNode[n["node"].(string)]...)
		slices.SortStableFunc(own, byName)
		nodes[at] = Row{"node": n["node"], "status": n["status"], "storages": own}
	}
	slices.SortStableFunc(shared, byName)
	return Row{"connId": s.ID, "connName": s.Name, "isCluster": len(nodes) > 1, "nodes": nodes, "sharedStorages": shared}
}

// storages narrows a storage tree. A virtual datacenter shows its own nodes and
// their local storages.
func (v *viewer) storages(tree Row) (Row, bool) {
	if scope, masked := v.infra.Mask(); masked {
		mine := scope.On(tree["connId"].(string))
		if len(mine.Nodes) == 0 || len(mine.Storages) == 0 {
			return nil, false
		}
		nodes := []Row{}
		for _, n := range tree["nodes"].([]Row) {
			if mine.Nodes.Has(n["node"].(string)) {
				n["storages"] = slices.DeleteFunc(n["storages"].([]Row), func(s Row) bool { return s["shared"] == true || !mine.Storages.Has(s["storage"].(string)) })
				nodes = append(nodes, n)
			}
		}
		tree["nodes"], tree["sharedStorages"] = nodes, []Row{}
	}
	return v.scope.FilterStorages(tree)
}
