package netguard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// The firewall of a network keeps tenants apart. Proxmox takes its switch only
// for a network that runs, and a network that waits can come to life with an apply
// of anybody. So the database holds the networks that still need it, and the guard
// turns it on right after each apply. Once a minute it does so for what somebody
// applied in Proxmox.
const (
	catchUpEvery = time.Minute
	catchUpLease = 3 * time.Minute
	refusalKept  = 10 * time.Minute // for whoever made the network and still waits for the apply
)

// refusal is why the firewall of a network could not be turned on.
type refusal struct {
	err error
	at  time.Time
}

// bare is a network that does not have its firewall yet.
type bare struct{ ID, Name string }

// NeedsFirewall writes down that a network must get its firewall, in the
// transaction that writes down the network.
func NeedsFirewall(ctx context.Context, tx pgx.Tx, vnetID string) error {
	_, err := tx.Exec(ctx, `INSERT INTO vnet_firewall_waits (vnet_id) VALUES ($1) ON CONFLICT DO NOTHING`, vnetID)
	return err
}

// HasFirewall takes that back, for a network that has it or shall have none.
func HasFirewall(ctx context.Context, tx pgx.Tx, vnetID string) error {
	_, err := tx.Exec(ctx, `DELETE FROM vnet_firewall_waits WHERE vnet_id = $1`, vnetID)
	return err
}

// bare lists the networks of a cluster that do not have their firewall yet, also
// those of other connections to it.
func (g *Guard) bare(ctx context.Context, conn proxmox.Connection) ([]bare, error) {
	rows, _ := g.kit.DB.Query(ctx, `SELECT n.id, n.pve_name FROM vnet_firewall_waits w JOIN vdc_vnets n ON n.id = w.vnet_id JOIN vdcs v ON v.id = n.vdc_id JOIN "Connection" c ON c.id = v.connection_id
		WHERE c.id = $1 OR c."baseUrl" = (SELECT "baseUrl" FROM "Connection" WHERE id = $1) ORDER BY n.pve_name, n.id`, conn.ID)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[bare])
	if err != nil {
		return nil, fmt.Errorf("look up networks without their firewall: %w", err)
	}
	return all, nil
}

func (g *Guard) protect(ctx context.Context, conn proxmox.Connection, n bare) error {
	_, err := g.Send(ctx, conn, "PUT", "/cluster/sdn/vnets/"+proxmox.Escape(n.Name)+"/firewall/options", proxmox.Form{{"enable", "1"}})
	if err != nil && !unknownPath(err) { // a version without this firewall never gets it
		return err
	}
	return errors.Join(err, pgx.BeginFunc(ctx, g.kit.DB, func(tx pgx.Tx) error { return HasFirewall(ctx, tx, n.ID) }))
}

// protectAll turns on the firewalls that wait, of the networks that run. What
// Proxmox refuses stays, and is remembered for whoever made the network.
func (g *Guard) protectAll(ctx context.Context, conn proxmox.Connection, runs func(name string) bool) {
	all, err := g.bare(ctx, conn)
	if err != nil {
		g.kit.Log.Error("cannot turn on the firewalls of networks", "connection", conn.ID, "error", err)
		return
	}
	s := g.at(conn)
	for _, n := range all {
		if !runs(n.Name) {
			continue
		}
		if err := g.protect(ctx, conn, n); s.refuse(n.ID, err) {
			g.kit.Log.Warn("a network has no firewall yet", "connection", conn.ID, "vnet", n.Name, "error", err)
		}
	}
}

// refuse remembers how a try ended, and reports whether that is new.
func (s *site) refuse(vnetID string, err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(s.refused, func(_ string, r refusal) bool { return now.Sub(r.at) > refusalKept })
	before := s.refused[vnetID].err
	if err == nil {
		delete(s.refused, vnetID)
		return false
	}
	if s.refused == nil {
		s.refused = map[string]refusal{}
	}
	s.refused[vnetID] = refusal{err, now}
	return before == nil || before.Error() != err.Error()
}

// Firewall says how the firewall of a network was turned on after its apply. It
// turns it on now when no apply did, and leaves alone one that needs nothing.
func (g *Guard) Firewall(ctx context.Context, conn proxmox.Connection, vnetID string) error {
	s := g.at(conn)
	s.mu.Lock()
	err := s.refused[vnetID].err
	delete(s.refused, vnetID)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	all, err := g.bare(ctx, conn)
	if err != nil {
		return err
	}
	for _, n := range all {
		if n.ID == vnetID {
			return g.protect(ctx, conn, n)
		}
	}
	return nil
}

// CatchUp turns on the firewalls of networks that run without them, because
// somebody applied them in Proxmox or because the switch failed before.
func (g *Guard) CatchUp(ctx context.Context) {
	rows, _ := g.kit.DB.Query(ctx, `SELECT DISTINCT v.connection_id FROM vnet_firewall_waits w JOIN vdc_vnets n ON n.id = w.vnet_id JOIN vdcs v ON v.id = n.vdc_id ORDER BY 1`)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		if ctx.Err() == nil {
			g.kit.Log.Error("cannot look for networks without their firewall", "error", err)
		}
		return
	}
	for _, id := range ids {
		if err := g.catchUp(ctx, id); err != nil && ctx.Err() == nil {
			g.kit.Log.Warn("cannot tell whether networks run without their firewall", "connection", id, "error", err)
		}
	}
}

func (g *Guard) catchUp(ctx context.Context, connection string) error {
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	conn, err := g.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), connection)
	if err != nil {
		return err
	}
	found, err := proxmox.Get[[]object](ctx, g.kit.Proxmox, conn, "/cluster/sdn/vnets?running=1")
	if err != nil {
		return err
	}
	running := map[string]bool{}
	for _, v := range found {
		running[loose.Text(v[VNet])] = true
	}
	g.protectAll(ctx, conn, func(name string) bool { return running[name] })
	return nil
}

// keepUp does CatchUp again and again, on one server at a time.
func (g *Guard) keepUp(ctx context.Context) {
	l := lease.New(g.kit.DB, g.kit.Getenv, "network-firewalls", catchUpLease)
	defer l.Release()
	lease.Every(ctx, catchUpEvery, catchUpEvery, func(ctx context.Context) {
		mine, err := l.Take(ctx)
		if err != nil && ctx.Err() == nil {
			g.kit.Log.Error("cannot look for networks without their firewall", "error", err)
		}
		if mine {
			g.CatchUp(ctx)
		}
	})
}
