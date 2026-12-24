package nodes

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// listAge is how long a node list is kept. A cluster with a dead node takes
// seconds to answer.
const listAge = 30 * time.Second

type nodeList struct {
	at        time.Time
	nodes     []Row
	connected string // the node the address of the connection leads to
}

// nodeLists keeps the last list of each connection as Proxmox gave it. Who may
// see what is decided for every request.
type nodeLists struct {
	mu   sync.Mutex
	kept map[string]nodeList
}

func (l *nodeLists) show(c *api.Call) error {
	id := c.Param("id")
	scope, err := c.Scope("node.view")
	if err != nil {
		return err
	}
	infra, err := c.Tenants.CallerInfra(c.Context(), c.TenantCaller(), tenant.Chosen(c.R))
	if err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	r := &request{Call: c, conn: conn, id: id}
	var hosting tenant.Set
	if _, all := scope.Nodes(id, nil); !all && scope.ByGuest() {
		if hosting, _, err = r.guestNodes("node.view"); err != nil {
			return err
		}
	}
	shown, all := scope.Nodes(id, hosting)

	found, err := l.read(r)
	if err != nil {
		return err
	}
	hosts, err := sshHosts(r)
	if err != nil {
		c.Log.Warn("cannot read the SSH addresses of a cluster", "connection", id, "error", err)
	}
	mask, masked := infra.Mask()
	mine := mask.On(id).Nodes
	out := []Row{}
	for _, n := range found.nodes {
		name := nodeName(n)
		if !all && !shown.Has(name) || masked && !mine.Has(name) {
			continue
		}
		row := Row{"sshAddress": nil, "sshPort": nil, "hostId": nil}
		for k, v := range n {
			row[k] = v
		}
		if h, ok := hosts[name]; ok {
			row["sshPort"], row["hostId"] = h.port, h.id
			if h.address != nil && *h.address != "" {
				row["sshAddress"] = h.address
			}
		}
		if masked {
			row = tenant.ViewNode(row)
		}
		out = append(out, row)
	}
	var connected *string
	if found.connected != "" && !masked && (all || shown.Has(found.connected)) {
		connected = &found.connected
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out, "connectedNode": connected})
}

func nodeName(n Row) string {
	name, _ := or(n["node"], n["name"], "").(string)
	return name
}

func (l *nodeLists) read(r *request) (nodeList, error) {
	key := strings.Join([]string{r.id, r.conn.BaseURL, string(r.conn.Token)}, "\n")
	l.mu.Lock()
	found, ok := l.kept[key]
	l.mu.Unlock()
	if ok && time.Since(found.at) < listAge {
		return found, nil
	}
	found, err := readNodes(r)
	if err == nil {
		err = r.Context().Err() // what was still being read is missing
	}
	if err != nil {
		return found, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, old := range l.kept {
		if time.Since(old.at) >= listAge {
			delete(l.kept, k)
		}
	}
	l.kept[key] = found
	return found, nil
}

// readNodes asks a cluster for its nodes and each node for its address and use
// of memory, and stores the addresses.
func readNodes(r *request) (nodeList, error) {
	var (
		work      sync.WaitGroup
		resources any // these have the state of high availability
	)
	work.Go(func() { resources, _ = r.get("/cluster/resources?type=node") })
	all, err := r.get("/nodes")
	work.Wait()
	if err != nil {
		return nodeList{}, err
	}
	state := map[string]any{}
	for _, n := range rows(resources) {
		if name, ok := n["node"].(string); ok && loose.Truthy(n["hastate"]) {
			state[name] = n["hastate"]
		}
	}

	nodes := rows(all)
	addresses := make([]proxmox.NodeIP, len(nodes))
	each(nodes, func(i int, n Row) {
		name := nodeName(n)
		if name == "" {
			return
		}
		on := &request{r.Call, r.conn, r.id, name}
		var (
			both          sync.WaitGroup
			cards, status any
		)
		both.Go(func() { cards, _ = on.get(on.at("/network")) })
		if n["status"] == "online" {
			status, _ = on.get(on.at("/status"))
		}
		both.Wait()

		_, readable := cards.([]any)
		ip, verified := proxmox.ManagementIP(rows(cards))
		addresses[i] = proxmox.NodeIP{Node: name, IP: ip, Verified: verified}
		n["bridges"] = nil
		if readable {
			bridges := map[string][]any{"native": {}, "ovs": {}}
			for _, card := range rows(cards) {
				switch card["type"] {
				case "bridge":
					bridges["native"] = append(bridges["native"], card["iface"])
				case "OVSBridge":
					bridges["ovs"] = append(bridges["ovs"], card["iface"])
				}
			}
			n["bridges"], n["_bridges"] = bridges, bridges
		}
		s, _ := status.(Row)
		memory, _ := s["memory"].(Row)
		// Unlike the list, this leaves out the caches of the kernel.
		if total, ok := loose.Numeric(memory["total"]); ok && total > 0 {
			used, _ := loose.Numeric(memory["used"])
			n["mem"], n["maxmem"] = used, total
		}
		n["pveversion"], n["hastate"] = version(s), state[name]
	})

	stored, err := r.Proxmox.StoreNodeIPs(r.Context(), r.id, named(addresses))
	if err != nil {
		r.Log.Warn("cannot store the addresses of the nodes", "connection", r.id, "error", err)
		stored = addresses
	}
	out := nodeList{at: time.Now(), nodes: nodes}
	host := proxmox.Hostname(r.conn.BaseURL)
	for _, n := range nodes {
		for _, a := range stored {
			if a.Node == "" || a.Node != nodeName(n) {
				continue
			}
			n["ip"], n["ipVerified"] = nil, a.Verified
			if a.IP != "" {
				n["ip"] = a.IP
			}
			if out.connected == "" && host != "" && a.IP == host {
				out.connected = a.Node
			}
		}
	}
	return out, nil
}

func named(all []proxmox.NodeIP) []proxmox.NodeIP {
	out := make([]proxmox.NodeIP, 0, len(all))
	for _, a := range all {
		if a.Node != "" {
			out = append(out, a)
		}
	}
	return out
}

// version reads the version in the status of a node: "pve-manager/9.1.2/abc".
func version(status Row) any {
	raw, _ := status["pveversion"].(string)
	if raw == "" {
		return nil
	}
	if parts := strings.Split(raw, "/"); len(parts) >= 2 {
		return parts[1]
	}
	return raw
}

type sshHost struct {
	id      string
	address *string
	port    *int
}

func sshHosts(r *request) (map[string]sshHost, error) {
	rows, err := r.DB.Query(r.Context(), `SELECT node, id, "sshAddress", "sshPort" FROM "ManagedHost" WHERE "connectionId" = $1`, r.id)
	if err != nil {
		return nil, err
	}
	out := map[string]sshHost{}
	var (
		name string
		h    sshHost
	)
	_, err = pgx.ForEachRow(rows, []any{&name, &h.id, &h.address, &h.port}, func() error {
		out[name] = h
		return nil
	})
	return out, err
}

// atOnce is how many requests go to a cluster at the same time.
const atOnce = 16

// each runs f for every item, a few at a time.
func each[T any](items []T, f func(int, T)) {
	var (
		work sync.WaitGroup
		slot = make(chan struct{}, atOnce)
	)
	for i, item := range items {
		slot <- struct{}{}
		work.Go(func() {
			defer func() { <-slot }()
			f(i, item)
		})
	}
	work.Wait()
}
