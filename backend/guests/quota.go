package guests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// snapshots holds the snapshot quota of the virtual datacenters. Requests for
// one pool wait for each other, and a snapshot that was asked for counts until
// Proxmox lists it, so requests that arrive together cannot pass the quota.
type snapshots struct {
	mu    sync.Mutex
	pools map[string]*pool
}

type pool struct {
	turn  chan struct{} // holds one token: whoever takes it has the pool
	asked []asked       // read and written only by whoever has the pool
}

// asked is a snapshot whose task may still run.
type asked struct {
	guest guest
	name  string
	task  string // "" when Proxmox did not answer
	at    time.Time
}

// unknownFor is how long a snapshot counts when its task is not known.
const unknownFor = 10 * time.Minute

func (s *snapshots) pool(key string) *pool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pools == nil {
		s.pools = map[string]*pool{}
	}
	p := s.pools[key]
	if p == nil {
		p = &pool{turn: make(chan struct{}, 1)}
		s.pools[key] = p
	}
	return p
}

// virtual is a virtual datacenter and its snapshot quota.
type virtual struct {
	Pool  string
	Nodes []string
	Max   *int
}

// datacenterOf returns the virtual datacenter whose quota a guest counts for,
// or nil when none applies. Node takes any one of the tenant's on the cluster.
func datacenterOf(c *api.Call, g guest) (*virtual, error) {
	if c.Caller.Tenant == authz.DefaultTenant {
		return nil, nil
	}
	rows, err := c.DB.Query(c.Context(), `SELECT v.pve_pool_name, ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id), q.max_snapshots
		FROM vdcs v LEFT JOIN vdc_quotas q ON q.vdc_id = v.id
		WHERE v.tenant_id = $1 AND v.connection_id = $2 AND v.enabled ORDER BY v.created_at, v.id`, c.Caller.Tenant, g.conn)
	if err != nil {
		return nil, err
	}
	owned, err := pgx.CollectRows(rows, pgx.RowToStructByPos[virtual])
	if err != nil || len(owned) == 0 {
		return nil, err
	}
	of := &owned[0]
	if len(owned) > 1 {
		guests, err := c.Clusters().Guests(c.Context(), g.conn)
		if err != nil {
			return nil, unverifiable
		}
		of = nil
		for _, row := range guests {
			if row.Type == g.kind && fmt.Sprint(row.VMID) == g.vmid {
				if at := slices.IndexFunc(owned, func(d virtual) bool { return d.Pool == row.Pool }); at >= 0 {
					of = &owned[at]
				}
			}
		}
		if of == nil {
			return nil, unverifiable
		}
	}
	if len(of.Nodes) > 0 && !slices.Contains(of.Nodes, g.node) {
		return nil, api.Refuse(http.StatusForbidden, "This node is not authorized for your vDC")
	}
	return of, nil
}

var unverifiable = &api.Refusal{Status: http.StatusServiceUnavailable, Body: map[string]any{
	"error": "The quota of this virtual datacenter cannot be verified right now. Please retry in a moment.", "code": "VDC_QUOTA_UNVERIFIABLE",
}}

// admit starts a snapshot unless the quota is used up.
func (s *snapshots) admit(c *api.Call, g guest, conn proxmox.Connection, name string, start func() (json.RawMessage, error)) error {
	of, err := datacenterOf(c, g)
	if err != nil {
		return err
	}
	if of == nil || of.Max == nil {
		_, err := start()
		return err
	}
	p := s.pool(g.conn + ":" + of.Pool)
	select {
	case p.turn <- struct{}{}:
		defer func() { <-p.turn }()
	case <-c.Context().Done():
		return c.Context().Err()
	}
	used, err := p.count(c.Context(), c.Proxmox, conn, g.conn, of.Pool)
	if err != nil {
		c.Log.Error("cannot count the snapshots of a virtual datacenter", "connection", g.conn, "pool", of.Pool, "error", err)
		return unverifiable
	}
	if used+1 > *of.Max {
		return &api.Refusal{Status: http.StatusConflict, Body: map[string]any{
			"error": "Quota exceeded", "violations": []string{fmt.Sprintf("Snapshots: %d/%d used, cannot create additional snapshot", used, *of.Max)},
		}}
	}
	upid, err := start()
	var refused *proxmox.StatusError
	if err == nil || !errors.As(err, &refused) { // without an answer it may have started
		p.asked = append(p.asked, asked{g, name, taskID(upid), time.Now()})
	}
	return err
}

// count returns how many snapshots the guests of the pool have, with those that
// were asked for and are not listed yet.
func (p *pool) count(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, connection, name string) (int, error) {
	found, err := proxmox.Get[*struct {
		Members []object `json:"members"`
	}](ctx, client, conn, "/pools/"+proxmox.Escape(name))
	if err != nil {
		return 0, err
	}
	if found == nil {
		return 0, errors.New("the cluster returned no pool")
	}
	var guests []guest
	for _, m := range found.Members {
		if kind := loose.Text(m["type"]); kind == "qemu" || kind == "lxc" {
			guests = append(guests, guest{connection, kind, loose.Text(m["node"]), loose.Text(m["vmid"])})
		}
	}
	// This comes before the lists: a task that ends later still counts, and the
	// lists show what the others left.
	over := map[asked]bool{}
	for _, a := range p.asked {
		over[a] = ended(ctx, client, conn, a)
	}
	lists, err := all(guests, func(g guest) ([]object, error) {
		return proxmox.Get[[]object](ctx, client, conn, g.path("/snapshot"))
	})
	if err != nil {
		return 0, err
	}
	used, listed := 0, map[string]bool{}
	for i, list := range lists {
		for _, s := range list {
			if s["name"] != "current" {
				used++
				listed[guests[i].kind+guests[i].vmid+":"+loose.Text(s["name"])] = true
			}
		}
	}
	p.asked = slices.DeleteFunc(p.asked, func(a asked) bool {
		return listed[a.guest.kind+a.guest.vmid+":"+a.name] || over[a]
	})
	return used + len(p.asked), nil
}

// ended reports whether the task of a snapshot is known to be over, so that a
// snapshot that is not listed will not come any more.
func ended(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, a asked) bool {
	if a.task == "" {
		return time.Since(a.at) > unknownFor
	}
	now, err := proxmox.Get[object](ctx, client, conn, "/nodes/"+proxmox.Escape(a.guest.node)+"/tasks/"+proxmox.Escape(a.task)+"/status")
	var refused *proxmox.StatusError
	if errors.As(err, &refused) {
		return refused.Status >= 400 && refused.Status < 500
	}
	return err == nil && now["status"] == "stopped"
}
