package netguard

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const lookTime = 30 * time.Second // for a cluster that is paused, once a minute

// Register adds the alert about paused clusters, and the job for firewalls.
func Register(k *api.Kit) {
	alerts.Also(k, source, Of(k).findings)
	k.Background(Of(k).keepUp)
}

const source = "network-guard"

// recall takes the clusters over that were paused when another server was in charge. Only
// its alerts still say so.
func (g *Guard) recall(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.recalled {
		return nil
	}
	rows, err := g.kit.DB.Query(ctx, `SELECT DISTINCT entity_id FROM frontend_alerts WHERE source_type = $1 AND status IN ('active', 'acknowledged') AND entity_id IS NOT NULL`, source)
	if err != nil {
		return fmt.Errorf("read which clusters were paused: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read which clusters were paused: %w", err)
	}
	for _, id := range ids {
		if _, already := g.paused[id]; !already {
			g.paused[id] = time.Now().UTC()
		}
	}
	g.recalled = true
	return nil
}

// findings looks again at the clusters that are paused, by the tenant that owns
// them. A cluster that cannot say what waits stays paused.
func (g *Guard) findings(ctx context.Context) (map[string][]alerts.Finding, error) {
	if err := g.recall(ctx); err != nil {
		return nil, err
	}
	g.mu.Lock()
	ids := slices.Collect(maps.Keys(g.paused))
	g.mu.Unlock()
	out := map[string][]alerts.Finding{}
	if len(ids) == 0 {
		return out, nil
	}
	type cluster struct{ ID, Name, Owner string }
	rows, err := g.kit.DB.Query(ctx, `SELECT id, name, tenant_id FROM "Connection" WHERE type = 'pve' AND id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return nil, fmt.Errorf("look up paused clusters: %w", err)
	}
	clusters, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cluster])
	if err != nil {
		return nil, fmt.Errorf("look up paused clusters: %w", err)
	}
	g.forget(slices.DeleteFunc(ids, func(id string) bool {
		return slices.ContainsFunc(clusters, func(c cluster) bool { return c.ID == id })
	}))
	for _, c := range clusters {
		if !g.still(ctx, c.ID) {
			continue
		}
		out[c.Owner] = append(out[c.Owner], alerts.Finding{Key: c.ID, Severity: "warn", Message: "Network changes of tenants are paused on cluster " + c.Name, Source: c.Name, Kind: "cluster", ID: c.ID, Name: c.Name})
	}
	return out, nil
}

// still reports whether a paused cluster is so.
func (g *Guard) still(ctx context.Context, connection string) bool {
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	conn, err := g.kit.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), connection)
	var l Look
	if err == nil {
		l, err = g.Look(ctx, conn)
	}
	if err != nil {
		g.kit.Log.Warn("a paused cluster does not say what waits", "connection", connection, "error", err)
	}
	return err != nil || l.Paused()
}

// forget drops connections that are not there any more.
func (g *Guard) forget(ids []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, id := range ids {
		delete(g.paused, id)
	}
}
