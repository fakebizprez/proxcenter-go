// Package sflow reads and sets the traffic samples (sFlow) that Open vSwitch
// on the nodes sends to a collector. All of it goes over SSH.
//
// The closed orchestrator is that collector. Node also tells it which nodes to
// expect and which port belongs to which guest. Here nobody listens yet, so a
// node says about its ports what it says in Node without an orchestrator.
package sflow

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// Register adds the routes, and starts setting nodes up again that lost their
// samples.
func Register(k *api.Kit) {
	a := &agents{kept: map[string]reading{}}
	k.Background(func(ctx context.Context) {
		lease.Every(ctx, restoreEvery, restoreEvery, func(ctx context.Context) { restore(ctx, k) })
	})
	k.Path("/api/v1/orchestrator/sflow/agents", map[string]api.Route{
		"GET":  {Do: a.list},
		"POST": {Do: a.setUp, Audit: &audit.Route{Category: "nodes", ResourceType: "agent"}},
	})
}

// host is a node that can be reached over SSH.
type host struct {
	Connection, Name string // of the connection
	Tenant           string
	Node             string
	IP               string // the address of the node, which its samples come from
	SSH, OwnIP       string
	Port             int
}

func (h host) target() nodessh.Target {
	return nodessh.Target{Host: cmp.Or(h.SSH, h.OwnIP), Port: h.Port}
}

// hosts lists the nodes of the tenant's connections with SSH.
func hosts(ctx context.Context, k *api.Kit, tenant string) ([]host, error) {
	const valid = `CASE WHEN %[1]s BETWEEN 1 AND 65535 THEN %[1]s END`
	rows, err := k.DB.Query(ctx, `SELECT c.id, c.name, c.tenant_id, h.node, coalesce(nullif(h.ip, ''), nullif(trim(h."sshAddress"), '')), coalesce(trim(h."sshAddress"), ''), coalesce(h.ip, ''),
			coalesce(`+fmt.Sprintf(valid, `h."sshPort"`)+`, `+fmt.Sprintf(valid, `c."sshPort"`)+`, 22)
		FROM "Connection" c JOIN "ManagedHost" h ON h."connectionId" = c.id
		WHERE c.tenant_id = $1 AND c.type = 'pve' AND c."sshEnabled" AND h.enabled AND coalesce(nullif(h.ip, ''), nullif(trim(h."sshAddress"), '')) IS NOT NULL
		ORDER BY c."createdAt", c.id, h.node`, tenant)
	if err != nil {
		return nil, fmt.Errorf("list the nodes with SSH: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[host])
	if err != nil {
		return nil, fmt.Errorf("list the nodes with SSH: %w", err)
	}
	return found, nil
}

// connections returns the ids of the tenant's connections with SSH, and which
// of them have a password or a key.
func connections(ctx context.Context, k *api.Kit, tenant string) (all, open []string, err error) {
	rows, err := k.DB.Query(ctx, `SELECT id, coalesce("sshKeyEnc", '') || coalesce("sshPassEnc", '') <> '' FROM "Connection" WHERE tenant_id = $1 AND type = 'pve' AND "sshEnabled"`, tenant)
	if err != nil {
		return nil, nil, fmt.Errorf("list the connections with SSH: %w", err)
	}
	var (
		id  string
		way bool
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &way}, func() error {
		all = append(all, id)
		if way {
			open = append(open, id)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("list the connections with SSH: %w", err)
	}
	return all, open, nil
}

// status is what a node says about its samples.
type status struct {
	Node       string   `json:"node"`
	IP         string   `json:"ip"`
	Connection string   `json:"connectionId"`
	Name       string   `json:"connectionName"`
	Online     bool     `json:"online"`
	HasOVS     bool     `json:"hasOvs"`
	Version    string   `json:"ovsVersion"`
	Configured bool     `json:"sflowConfigured"`
	Target     string   `json:"sflowTarget"`
	Sampling   int      `json:"sflowSampling"`
	Polling    int      `json:"sflowPolling"`
	Bridges    []string `json:"bridges"`
	PortMap    string   `json:"portMapError"`
}

// keptFor is how long the answers of the nodes are served again. Each reading
// runs several commands on every node.
const keptFor = 30 * time.Second

type reading struct {
	nodes []status
	at    time.Time
}

type agents struct {
	mu      sync.Mutex
	kept    map[string]reading // by tenant
	changes int
}

func (a *agents) list(c *api.Call) error {
	if _, err := c.Scope("connection.view"); err != nil {
		return err
	}
	a.mu.Lock()
	known, changes := a.kept[c.Caller.Tenant], a.changes
	a.mu.Unlock()
	if time.Since(known.at) >= keptFor {
		nodes, err := readAll(c)
		if err != nil {
			return err
		}
		known = reading{nodes, time.Now()}
		a.mu.Lock()
		if changes == a.changes { // or a node was set up in the meantime
			a.kept[c.Caller.Tenant] = known
		}
		a.mu.Unlock()
	}
	// What is kept is for the whole tenant, and each caller sees a part.
	grants, err := c.Grants()
	if err != nil {
		return err
	}
	seen := []status{}
	for _, n := range known.nodes {
		if grants.Can("connection.view", authz.Connection(n.Connection)) {
			seen = append(seen, n)
		}
	}
	return c.JSON(http.StatusOK, map[string][]status{"data": seen})
}

// forget makes the next reading ask the nodes of a tenant again.
func (a *agents) forget(tenant string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.changes++
	delete(a.kept, tenant)
}

func readAll(c *api.Call) ([]status, error) {
	all, err := hosts(c.Context(), c.Kit, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	_, open, err := connections(c.Context(), c.Kit, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	all = slices.DeleteFunc(all, func(h host) bool { return !slices.Contains(open, h.Connection) })
	found := make([]status, len(all))
	var wait sync.WaitGroup
	for start := 0; start < len(all); {
		end := start + 1
		for end < len(all) && all[end].Connection == all[start].Connection {
			end++
		}
		cluster, results := all[start:end], found[start:end]
		wait.Go(func() {
			guests := hasGuests(c.Context(), c.SSH, cluster)
			for i, h := range cluster {
				wait.Go(func() { results[i] = probe(c.Context(), c.SSH, h, guests) })
			}
		})
		start = end
	}
	wait.Wait()
	return found, c.Context().Err()
}

var (
	listBridges  = nodessh.AsRoot("ovs-vsctl list-br") + " 2>/dev/null || true"
	findBridges  = "which ovs-vsctl 2>/dev/null && " + nodessh.AsRoot("ovs-vsctl list-br")
	showVersion  = nodessh.AsRoot("ovs-vsctl --version") + " 2>/dev/null | head -1 || true"
	showSettings = nodessh.AsRoot("ovs-vsctl list sflow") + " 2>/dev/null | grep -E 'targets|agent|sampling|polling' || true"
	// The files under /etc/pve/nodes are those of the whole cluster.
	showGuests = nodessh.AsRoot(`grep -H "^net" /etc/pve/nodes/*/qemu-server/*.conf /etc/pve/nodes/*/lxc/*.conf`) + " 2>/dev/null || true"

	guestLine    = regexp.MustCompile(`/[0-9]+\.conf:.*`)
	macAddress   = regexp.MustCompile(`[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}`)
	version      = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)
	targetLine   = regexp.MustCompile(`targets\s*:\s*\["?([^"\]]+)`)
	samplingLine = regexp.MustCompile(`sampling\s*:\s*([0-9]+)`)
	pollingLine  = regexp.MustCompile(`polling\s*:\s*([0-9]+)`)
)

// ask runs a command that only reads. A node that cannot be reached says
// nothing.
func ask(ctx context.Context, ssh *nodessh.Runner, h host, c nodessh.Command) (string, error) {
	r, err := ssh.Run(ctx, h.Connection, h.target(), c)
	if err != nil || !r.Success {
		return "", err
	}
	return strings.TrimSpace(r.Output), nil
}

// hasGuests reports whether a cluster has guests with a network card. The first
// node that answers speaks for all.
func hasGuests(ctx context.Context, ssh *nodessh.Runner, cluster []host) bool {
	for _, h := range cluster {
		said, _ := ask(ctx, ssh, h, nodessh.Command{Op: nodessh.OpGuestMACs, Line: showGuests})
		if slices.ContainsFunc(guestLine.FindAllString(said, -1), macAddress.MatchString) {
			return true
		}
	}
	return false
}

func lines(s string) []string {
	return slices.DeleteFunc(strings.Split(s, "\n"), func(line string) bool { return line == "" })
}

func probe(ctx context.Context, ssh *nodessh.Runner, h host, guests bool) status {
	s := status{Node: h.Node, IP: h.IP, Connection: h.Connection, Name: h.Name, Online: true, Bridges: []string{}}
	offline := func() status { s.Online = false; return s }
	look := func(line string) (string, error) {
		return ask(ctx, ssh, h, nodessh.Command{Op: nodessh.OpSFlowProbe, Line: line})
	}
	bridges, err := look(listBridges)
	if err != nil {
		return offline()
	}
	s.Bridges = append(s.Bridges, lines(bridges)...)
	s.HasOVS = bridges != ""
	if !s.HasOVS {
		// The program may be out of the usual path, or have no bridges.
		said, err := look(findBridges)
		if err != nil {
			return offline()
		}
		if found := lines(said); len(found) > 0 && strings.Contains(found[0], "ovs-vsctl") {
			s.HasOVS, s.Bridges = true, append(s.Bridges, found[1:]...)
		}
	}
	if !s.HasOVS {
		return s
	}

	var (
		wait  sync.WaitGroup
		said  [3]string
		fails [3]error
	)
	wait.Go(func() { said[0], fails[0] = look(showVersion) })
	wait.Go(func() { said[1], fails[1] = look(showSettings) })
	wait.Go(func() {
		said[2], fails[2] = ask(ctx, ssh, h, nodessh.Command{Op: nodessh.OpSFlowProbe, Line: "ip -o link 2>/dev/null", AsAccount: true})
	})
	wait.Wait()
	if fails != [3]error{} {
		return offline()
	}
	s.Version = version.FindString(said[0])
	if strings.Contains(said[1], "targets") {
		s.Configured = true
		if m := targetLine.FindStringSubmatch(said[1]); m != nil {
			s.Target = m[1]
		}
		number := func(line *regexp.Regexp) int {
			if m := line.FindStringSubmatch(said[1]); m != nil {
				n, _ := strconv.Atoi(m[1])
				return n
			}
			return 0
		}
		s.Sampling, s.Polling = number(samplingLine), number(pollingLine)
	}
	switch {
	// A tenant chooses both addresses of its nodes, so nothing tells whose
	// samples come from a node that is reached at another address.
	case h.Tenant != authz.DefaultTenant && h.target().Host != h.IP:
		s.PortMap = "port map not pushed: this node is reached on an SSH address that is not its own"
	case said[2] != "" || guests:
		s.PortMap = "Orchestrator unavailable"
	}
	return s
}
