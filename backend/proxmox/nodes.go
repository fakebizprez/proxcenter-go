package proxmox

import (
	"context"
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// NodeIP is the address of a node. Verified means it was read from the
// management interface. Otherwise it is a guess, which failover tries last.
type NodeIP struct {
	Node     string
	IP       string // empty when unknown
	Verified bool
}

// Interface is one entry of /nodes/{node}/network.
type Interface = map[string]any

func text(i Interface, key string) string {
	s, _ := i[key].(string)
	return s
}

var bridgeName = regexp.MustCompile(`^vmbr\d+$`)

// ManagementIP picks the management address of a node from its interfaces.
//
// Proxmox leaves the bridges out when the token may not see them. What is left
// can be a storage network that cannot be reached from here, so such an
// address is only a guess.
func ManagementIP(interfaces []Interface) (ip string, verified bool) {
	find := func(match func(Interface) bool) string {
		for _, i := range interfaces {
			if a := text(i, "address"); a != "" && !strings.HasPrefix(a, "127.") && match(i) {
				return a
			}
		}
		return ""
	}
	if ip = find(func(i Interface) bool { return !falsy(i["gateway"]) || !falsy(i["gateway6"]) }); ip != "" {
		return ip, true
	}
	if ip = find(func(i Interface) bool { return i["iface"] == "vmbr0" }); ip != "" {
		return ip, true
	}
	if ip = find(func(i Interface) bool {
		return i["type"] == "bridge" || i["type"] == "OVSBridge" || bridgeName.MatchString(text(i, "iface"))
	}); ip != "" {
		return ip, false
	}
	return find(func(Interface) bool { return true }), false
}

func falsy(v any) bool { return v == nil || v == "" || v == false || v == 0.0 }

// NodeAddresses lists every address of a node worth searching for.
func NodeAddresses(interfaces []Interface) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, i := range interfaces {
		for _, key := range []string{"address", "address6"} {
			ip, _, _ := strings.Cut(text(i, key), "/")
			if isSearchableIP(ip) && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

// storedNodeIPs are the addresses failover may try, verified ones first.
func (c *Client) storedNodeIPs(ctx context.Context, connection string) ([]string, error) {
	rows, err := c.db.Query(ctx, `SELECT ip FROM "ManagedHost"
		WHERE "connectionId" = $1 AND enabled AND ip <> '' ORDER BY "ipVerified" DESC, node`, connection)
	if err != nil {
		return nil, fmt.Errorf("read node addresses: %w", err)
	}
	ips, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read node addresses: %w", err)
	}
	return ips, nil
}

// DiscoverNodeIPs asks a cluster for the addresses of its nodes and stores
// them for failover under connection. It returns the addresses on file,
// verified ones first, or none when it fails.
func (c *Client) DiscoverNodeIPs(ctx context.Context, conn Connection, connection string) []string {
	nodes, err := Get[[]map[string]any](ctx, c, conn, "/nodes")
	if err != nil {
		c.log.Error("cannot discover node addresses", "connection", connection, "error", err)
		return nil
	}
	// The only place that gives the address of a node that is down. It is the
	// cluster link, so it is a guess. It can fail on a server that stands alone.
	cluster := map[string]string{}
	status, _ := Get[[]map[string]any](ctx, c, conn, "/cluster/status")
	for _, entry := range status {
		if entry["type"] == "node" {
			cluster[text(entry, "name")] = text(entry, "ip")
		}
	}
	var found []NodeIP
	for _, n := range nodes {
		name := text(n, "node")
		if name == "" {
			name = text(n, "name")
		}
		if name != "" {
			found = append(found, NodeIP{Node: name})
		}
	}
	var wait sync.WaitGroup
	for i := range found {
		wait.Go(func() {
			n := &found[i]
			interfaces, _ := Get[[]Interface](ctx, c, conn, "/nodes/"+Escape(n.Node)+"/network")
			if n.IP, n.Verified = ManagementIP(interfaces); n.IP == "" {
				n.IP = cluster[n.Node]
			}
		})
	}
	wait.Wait()
	if len(orderedIPs(found)) == 0 {
		return nil
	}
	stored, err := c.StoreNodeIPs(ctx, connection, found)
	if err != nil {
		c.log.Error("cannot store node addresses", "connection", connection, "error", err)
		return orderedIPs(found)
	}
	return orderedIPs(stored)
}

func orderedIPs(nodes []NodeIP) []string {
	var verified, guessed []string
	for _, n := range nodes {
		switch {
		case n.IP == "":
		case n.Verified:
			verified = append(verified, n.IP)
		default:
			guessed = append(guessed, n.IP)
		}
	}
	return append(verified, guessed...)
}

// merge decides what to keep for a node. A guess never replaces a verified
// address, and a node that did not answer keeps the one it has.
func merge(stored, found NodeIP) NodeIP {
	if found.IP == "" || !found.Verified && stored.IP != "" && stored.Verified {
		return stored
	}
	return found
}

// StoreNodeIPs writes what a discovery found, drops the nodes that left the
// cluster, and returns what is on file. The rows belong to the owner of the
// connection.
func (c *Client) StoreNodeIPs(ctx context.Context, connection string, found []NodeIP) ([]NodeIP, error) {
	if len(found) == 0 {
		return nil, nil
	}
	out := make([]NodeIP, 0, len(found))
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		tenant := "default"
		err := tx.QueryRow(ctx, `SELECT tenant_id FROM "Connection" WHERE id = $1`, connection).Scan(&tenant)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT node, coalesce(ip, ''), "ipVerified" FROM "ManagedHost" WHERE "connectionId" = $1 ORDER BY node FOR UPDATE`, connection)
		if err != nil {
			return err
		}
		stored := map[string]NodeIP{}
		var n NodeIP
		if _, err := pgx.ForEachRow(rows, []any{&n.Node, &n.IP, &n.Verified}, func() error {
			stored[n.Node] = n
			return nil
		}); err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Millisecond)
		names := make([]string, 0, len(found))
		for _, f := range found {
			before, known := stored[f.Node]
			if !known {
				before = NodeIP{Node: f.Node, Verified: true} // the default of the column
			}
			keep := merge(before, f)
			out, names = append(out, keep), append(names, f.Node)
			if known && keep == before {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO "ManagedHost" (id, tenant_id, "connectionId", node, ip, "ipVerified", "createdAt", "updatedAt")
				VALUES ($1, $2, $3, $4, nullif($5, ''), $6, $7, $7)
				ON CONFLICT ("connectionId", node) DO UPDATE SET ip = excluded.ip, "ipVerified" = excluded."ipVerified", "updatedAt" = excluded."updatedAt"`,
				newID(), tenant, connection, f.Node, keep.IP, keep.Verified, now); err != nil {
				return err
			}
			stored[f.Node] = keep
		}
		_, err = tx.Exec(ctx, `DELETE FROM "ManagedHost" WHERE "connectionId" = $1 AND node <> ALL($2)`, connection, names)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store node addresses: %w", err)
	}
	return out, nil
}

// newID looks like the ids Prisma makes: "c" and 24 lower case characters.
func newID() string {
	id := strings.ToLower(rand.Text()) // 26 characters
	return "c" + id[:24]
}

// NodesOn returns the nodes of a cluster, and whether each is on.
func NodesOn(ctx context.Context, p *Client, conn Connection) (map[string]bool, error) {
	all, err := Get[[]struct{ Node, Status string }](ctx, p, conn, "/nodes")
	out := map[string]bool{}
	for _, n := range all {
		out[n.Node] = n.Status == "online"
	}
	return out, err
}
