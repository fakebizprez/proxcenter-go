package migrations

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// mayMove checks the right to migrate between two connections and to every
// node. source may be empty for what only touches the target.
func mayMove(c *api.Call, source, target string, nodes ...string) error {
	if source != "" {
		if err := c.Can(permission, authz.Connection(source)); err != nil {
			return err
		}
	}
	for _, node := range nodes {
		if err := c.Can(permission, authz.Node(target, node)); err != nil {
			return err
		}
	}
	return nil
}

// owns refuses a tenant that may not migrate between these connections, in
// words that do not say whether they exist.
func owns(c *api.Call, connections ...string) error {
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if infra.CheckMigration(connections...) != nil {
		return errNoConnection
	}
	return nil
}

var errNoConnection = api.Refuse(http.StatusNotFound, "Connection not found")

// kindOf returns the type of a connection of the tenant.
func kindOf(c *api.Call, connection string) (kind string, err error) {
	err = c.DB.QueryRow(c.Context(), `SELECT type FROM "Connection" WHERE id = $1 AND tenant_id = $2`, connection, c.Caller.Tenant).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) {
		err = errNoConnection
	}
	return kind, err
}

// node is a node of the target cluster with its SSH address.
type node struct {
	*api.Call
	name string
	conn proxmox.Connection
	at   nodessh.Target
	op   nodessh.Op
}

func (n node) ssh() nodessh.Connection {
	return nodessh.Connection{ID: n.conn.ID, BaseURL: n.conn.BaseURL, BehindProxy: n.conn.BehindProxy}
}

// runNode finds a node where a migration that runs in this product itself looks
// for it: at its stored address, or else at that of the connection. A check
// must look at the machine the migration will use.
func runNode(c *api.Call, conn proxmox.Connection, name string) (node, error) {
	var address string
	var own, shared int
	err := c.DB.QueryRow(c.Context(), `SELECT coalesce(nullif(trim(m."sshAddress"), ''), m.ip, ''), coalesce(m."sshPort", 0), coalesce(c."sshPort", 0)
		FROM "Connection" c LEFT JOIN "ManagedHost" m ON m."connectionId" = c.id AND m.node = $2 AND m.enabled WHERE c.id = $1`, conn.ID, name).Scan(&address, &own, &shared)
	if err != nil {
		return node{}, fmt.Errorf("find the address of a node: %w", err)
	}
	port := func(n int) int {
		if n < 1 || n > 65535 {
			return 0
		}
		return n
	}
	at := nodessh.Target{Host: cmp.Or(address, proxmox.Hostname(conn.BaseURL)), Port: cmp.Or(port(own), port(shared), 22)}
	return node{c, name, conn, at, nodessh.OpMigrateWarm}, nil
}

// toolNode finds a node as the rest of the product does, for the tools of
// migrations that virt-v2v runs.
func toolNode(c *api.Call, conn proxmox.Connection, name string) (node, error) {
	n := node{c, name, conn, nodessh.Target{}, nodessh.OpMigrateV2V}
	at, err := c.SSHNodes.Endpoint(c.Context(), n.ssh(), name)
	n.at = at.Target
	return n, err
}

// run sends a command that only looks. Zero means the usual time.
func (n node) run(ctx context.Context, line string, within time.Duration) (nodessh.Result, error) {
	return n.SSH.Run(ctx, n.conn.ID, n.at, nodessh.Command{Op: n.op, Line: line, Timeout: within})
}

// said is why a command failed.
func said(r nodessh.Result, otherwise string) string { return cmp.Or(r.Error, r.Output, otherwise) }

// both does two things at the same time and returns the first error.
func both(f, g func() error) error {
	var wg sync.WaitGroup
	var second error
	wg.Go(func() { second = g() })
	err := f()
	wg.Wait()
	return cmp.Or(err, second)
}

// each does something for every item, a few at a time. What fails or is not
// done when ctx ends gives nil.
func each[T, R any](ctx context.Context, items []T, limit int, do func(context.Context, T) (R, error)) []*R {
	out := make([]*R, len(items))
	free := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, item := range items {
		free <- struct{}{}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-free }()
			if r, err := do(ctx, item); err == nil {
				out[i] = &r
			}
		})
	}
	wg.Wait()
	return out
}

// told returns the words of a failed source, and passes on what is wrong with
// this server.
func told(err error) (string, error) {
	if e := (*hypervisors.Error)(nil); errors.As(err, &e) {
		return e.Message, nil
	}
	return "", err
}

// openSource opens a source of one type that the caller may view. known is
// false when the connection has another type.
func openSource(c *api.Call, id, kind string) (s hypervisors.Source, known bool, err error) {
	s, err = hypervisors.Open(c.Context(), c.DB, c.Keys, c.Caller.Tenant, id, kind)
	if errors.Is(err, hypervisors.ErrNoSource) {
		return s, false, nil
	}
	return s, err == nil, err
}

// A probe opens a connection from a node with bash alone, so that nothing has to
// be installed there. Hosts come from a hypervisor. The inner shell reads them
// again after quoting, so only what hypervisors.Address allows gets here.
const probeTime = 5 // seconds

func portProbe(host string, port int, label string) string {
	return probe("bash -c "+nodessh.Quote(fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", host, port))+" 2>/dev/null", label+"=open", label+"=closed")
}

// nameProbe looks up a name on the node. It is "" for an IP address.
func nameProbe(host, label string) string {
	if isIP(host) {
		return ""
	}
	return probe("getent hosts "+nodessh.Quote(host)+" >/dev/null", label+"=ok", label+"=fail") + "; "
}

func probe(command, yes, no string) string {
	return fmt.Sprintf(`if timeout %d %s; then echo "%s"; else echo "%s"; fi`, probeTime, command, yes, no)
}

var digitsAndDots = regexp.MustCompile(`^[0-9.]+$`)

func isIP(host string) bool { return digitsAndDots.MatchString(host) || strings.Contains(host, ":") }

// prints reports whether a line is in an output.
func prints(output, line string) bool {
	return slices.Contains(strings.Split(strings.ReplaceAll(output, "\r", "\n"), "\n"), line)
}

// room is the free space of a storage against what must fit.
type room struct {
	Storage   string  `json:"storage"`
	Type      string  `json:"type,omitempty"`
	Available float64 `json:"availableBytes"`
	Required  float64 `json:"requiredBytes"`
	Enough    bool    `json:"sufficient"`
	Error     string  `json:"error,omitempty"`
}

type storageStatus struct {
	Available any `json:"avail"`
	Type      any `json:"type"`
	Shared    any `json:"shared"`
}

// holds compares free space with a need and a tenth more, as the migrations do.
func (s storageStatus) holds(need float64) (available float64, enough bool) {
	if n, ok := loose.Numeric(s.Available); ok && n > 0 {
		available = n
	}
	return available, available >= need*1.1
}

func readStorage(c *api.Call, conn proxmox.Connection, node, storage string) (storageStatus, error) {
	return proxmox.Get[storageStatus](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/status")
}

// roomOn reads the free space of a storage. One that cannot be read has none.
func roomOn(c *api.Call, conn proxmox.Connection, node, storage string, need float64) room {
	s, err := readStorage(c, conn, node, storage)
	if err != nil {
		return room{Storage: storage, Required: need, Error: err.Error()}
	}
	r := room{Storage: storage, Required: need}
	r.Type, _ = s.Type.(string)
	r.Available, r.Enough = s.holds(need)
	return r
}

func gib(bytes float64) string { return loose.Fixed(bytes/(1<<30), 1) }
