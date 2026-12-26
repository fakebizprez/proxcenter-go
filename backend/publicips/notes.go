package publicips

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// This file remembers what people should know about a guest without an address of its
// own, such as a copy. A note is an alert until the guest is right or gone.

// What a note is about.
const (
	aboutCard  = "card"  // a public card is still there that belongs to another guest
	aboutWay   = "way"   // the private card gave up its way out, and nobody knows it any more
	aboutStart = "start" // the guest was to be started, and was not
)

const longestTold = 30 * 24 * time.Hour // a note that nobody heeded

// note stores what people should know about a guest. pool is its resource pool: the tenant
// of a virtual datacenter hears it, and otherwise the provider.
func note(ctx context.Context, k *api.Kit, g walls.Guest, name, pool, about, message string) error {
	ctx = context.WithoutCancel(ctx)
	var tenant string
	err := k.DB.QueryRow(ctx, `SELECT coalesce((SELECT tenant_id FROM vdcs WHERE connection_id = $1 AND pve_pool_name = nullif($2, '') LIMIT 1), '`+authz.DefaultTenant+`')`, g.Conn.ID, pool).Scan(&tenant)
	if err == nil && tenant != authz.DefaultTenant {
		var hosts []string
		hosts, err = k.Loader.HiddenHosts(ctx, tenant)
		message = proxmox.HideHosts(message, hosts)
	}
	if err == nil {
		_, err = k.DB.Exec(ctx, `INSERT INTO public_ip_notes (connection_id, vmid, about, kind, name, tenant_id, message, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (connection_id, vmid, about) DO UPDATE SET kind = excluded.kind, name = excluded.name, tenant_id = excluded.tenant_id, message = excluded.message, created_at = excluded.created_at`,
			g.Conn.ID, g.VMID, about, g.Kind, name, tenant, message, now())
	}
	if err != nil {
		return fmt.Errorf("store what people should know about a guest: %w", err)
	}
	return nil
}

// notice is such a note as the tenant reads it.
type notice struct {
	Type    string `json:"type"`
	VMID    int    `json:"vmid"`
	Name    string `json:"name"`
	About   string `json:"about"`
	Message string `json:"message"`
}

// notices are the notes for the tenant of a virtual datacenter about the guests on its
// cluster. It has one virtual datacenter there at most.
func notices(ctx context.Context, db authz.Querier, v vdc.Place) ([]notice, error) {
	rows, err := db.Query(ctx, `SELECT kind, vmid, name, about, message FROM public_ip_notes WHERE connection_id = $1 AND tenant_id = $2 ORDER BY vmid, about`, v.Connection, v.Tenant)
	if err != nil {
		return nil, fmt.Errorf("read what people should know: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[notice])
	if err != nil {
		return nil, fmt.Errorf("read what people should know: %w", err)
	}
	return append([]notice{}, all...), nil
}

func called(vmid int, name string) string {
	if name == "" {
		return strconv.Itoa(vmid)
	}
	return name + " (" + strconv.Itoa(vmid) + ")"
}

// NotStarted tells people that a restored guest was to be started and was not.
func NotStarted(ctx context.Context, k *api.Kit, g walls.Guest, why error) {
	var name, pool string
	if row, err := engineOf(k).listed(ctx, g.Conn, g.Kind, g.VMID); err == nil {
		name, pool = word(row["name"]), word(row["pool"])
	}
	if err := note(ctx, k, g, name, pool, aboutStart, fmt.Sprintf("The restored guest %s was not started: %s", called(g.VMID, name), firewall.Said(why))); err != nil {
		k.Log.Error("nobody hears that a restored guest was not started", "connection", g.Conn.ID, "vmid", g.VMID, "error", err)
	}
}

type told struct {
	Connection string
	VMID       int
	About      string
	Kind       string
	Created    time.Time
}

// heeded deletes the notes about guests that are right by now, or gone.
func (j *job) heeded(ctx context.Context) error {
	rows, err := j.DB.Query(ctx, `SELECT connection_id, vmid, about, kind, created_at FROM public_ip_notes ORDER BY connection_id, vmid`)
	if err != nil {
		return fmt.Errorf("read what people should know: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[told])
	if err != nil {
		return fmt.Errorf("read what people should know: %w", err)
	}
	for _, n := range all {
		over := now().Sub(n.Created) > longestTold
		if !over {
			if over, err = j.isHeeded(ctx, n); err != nil {
				j.Log.Warn("cannot see whether a guest is right by now", "connection", n.Connection, "vmid", n.VMID, "error", err)
				continue
			}
		}
		if over {
			if _, err := j.DB.Exec(ctx, `DELETE FROM public_ip_notes WHERE connection_id = $1 AND vmid = $2 AND about = $3 AND created_at = $4`, n.Connection, n.VMID, n.About, n.Created); err != nil {
				return fmt.Errorf("forget what people should know: %w", err)
			}
		}
	}
	return nil
}

func (j *job) isHeeded(ctx context.Context, n told) (bool, error) {
	conn, err := connection(ctx, j.Kit, n.Connection)
	if err != nil {
		return false, err
	}
	w := &work{engine: engineOf(j.Kit), conn: conn, plug: plug{Connection: n.Connection, Kind: n.Kind, VMID: n.VMID}}
	if w.Node, err = guests.Locate(ctx, j.Proxmox, conn, n.Kind, strconv.Itoa(n.VMID)); err != nil {
		return false, err
	}
	if w.Node == "" {
		return true, nil
	}
	if err := w.see(ctx); err != nil {
		return false, err
	}
	switch n.About {
	case aboutStart:
		return w.runs != nil, nil
	case aboutCard:
		stray, err := held.Stray(ctx, j.DB, n.Connection, n.Kind, n.VMID, w.next)
		return len(stray) == 0, err
	}
	return w.hasWay() || w.asksForLease(), nil
}

// hasWay reports whether a card of the guest has a gateway.
func (w *work) hasWay() bool {
	return slices.ContainsFunc(marked.Cards(w.next), func(card string) bool {
		return marked.Option(loose.Text(w.next[w.addressKey(card)]), "gw") != ""
	})
}
