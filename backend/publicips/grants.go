package publicips

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// This file says how many addresses a virtual datacenter may have, and how a pool is
// shown to the provider.

const mostGranted = 1 << (32 - widest)

type grant struct {
	VDC        string `json:"vdcId"`
	VDCName    string `json:"vdcName"`
	Tenant     string `json:"tenantId"`
	TenantName string `json:"tenantName"`
	Most       int    `json:"most"`
	Used       int    `json:"used"`
}

// counted is what counts for a limit: also an address that rests, and that of a balancer.
// Otherwise a virtual datacenter could take and give back until the whole pool rests.
// $1 is the time.
const counted = `busy AND (given_back_at IS NULL OR rest_until > $1)`

func grantsOf(ctx context.Context, db authz.Querier, pool string) ([]grant, error) {
	rows, err := db.Query(ctx, `SELECT v.id, v.name, t.id, t.name, g.most, (SELECT count(*) FROM public_ips i WHERE i.pool_id = g.pool_id AND i.vdc_id = g.vdc_id AND `+counted+`)
		FROM public_ip_grants g JOIN vdcs v ON v.id = g.vdc_id JOIN tenants t ON t.id = v.tenant_id WHERE g.pool_id = $2 ORDER BY v.name, v.id`, now(), pool)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[grant])
	if all == nil {
		all = []grant{}
	}
	return all, err
}

// holding is an address that nobody else gets.
type holding struct {
	ID, VDC, MAC string
	Rests        *time.Time // until when, once it was given back
}

// holdings returns the addresses in the range of a pool that nobody else gets. The index
// lets one be busy a little after its rest, so those are left out. One that a guest still
// has a card for is held, whatever became of it otherwise.
func (p *pool) holdings(ctx context.Context, db authz.Querier) (map[netip.Addr]holding, error) {
	const plugged = `EXISTS (SELECT FROM public_ip_cards c WHERE c.ip_id = i.id)`
	rows, err := db.Query(ctx, `SELECT address, id, vdc_id, mac, CASE WHEN given_back_at IS NOT NULL AND NOT `+plugged+` THEN rest_until END FROM public_ips i
		WHERE (`+counted+` OR `+plugged+`) AND address::inet BETWEEN $2::text::inet AND $3::text::inet`, now(), p.First.String(), p.Last.String())
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]holding{}
	var (
		text string
		h    holding
	)
	_, err = pgx.ForEachRow(rows, []any{&text, &h.ID, &h.VDC, &h.MAC, &h.Rests}, func() error {
		a, err := netip.ParseAddr(text)
		out[a] = h
		return err
	})
	return out, err
}

// free goes through the addresses that nobody has, the lowest first.
func (p *pool) free(taken map[netip.Addr]holding) func(yield func(netip.Addr) bool) {
	closed := p.closed()
	return func(yield func(netip.Addr) bool) {
		for a := p.First; p.has(a); a = a.Next() {
			if _, is := taken[a]; !is && !closed[a] && !p.isEnd(a) && !yield(a) {
				return
			}
		}
	}
}

// show is a pool as the provider sees it.
func (p *pool) show(ctx context.Context, db authz.Querier) (object, error) {
	taken, err := p.holdings(ctx, db)
	if err != nil {
		return nil, err
	}
	free := 0
	for range p.free(taken) {
		free++
	}
	out := p.details()
	maps.Copy(out, object{"id": p.ID, "name": p.Name, "used": len(taken), "free": free, "missingOn": p.MissingOn, "problem": p.Problem, "lookedAt": shown(p.LookedAt), "paused": !p.fresh(), "updatedAt": shown(&p.Updated)})
	return out, nil
}

func listPools(c *api.Call) error {
	all, err := pools(c.Context(), c.DB, `ORDER BY p.name`)
	if err != nil {
		return err
	}
	out := []object{}
	for _, p := range all {
		row, err := p.show(c.Context(), c.DB)
		if err != nil {
			return err
		}
		out = append(out, row)
	}
	return c.JSON(http.StatusOK, data{out})
}

func showPool(c *api.Call) error { return answerPool(c, http.StatusOK, c.Param("id")) }

func answerPool(c *api.Call, status int, id string) error {
	p, err := poolByID(c.Context(), c.DB, id, "")
	if err != nil {
		return err
	}
	out, err := p.show(c.Context(), c.DB)
	if err != nil {
		return err
	}
	if out["grants"], err = grantsOf(c.Context(), c.DB, p.ID); err != nil {
		return err
	}
	out["found"], out["strays"] = p.Found, p.Strays
	return c.JSON(status, data{out})
}

func putGrant(c *api.Call) error {
	var in struct {
		Most *int `json:"most"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	if in.Most == nil || *in.Most < 0 || *in.Most > mostGranted {
		return wrong("most", "Say how many addresses the virtual datacenter may have")
	}
	id, vdc := c.Param("id"), c.Param("vdcId")
	if err := c.Tx(func(tx pgx.Tx) error {
		// As everywhere, the virtual datacenter is locked before the pool.
		var name, on string
		if err := tx.QueryRow(c.Context(), `SELECT name, connection_id FROM vdcs WHERE id = $1 FOR KEY SHARE`, vdc).Scan(&name, &on); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		p, err := poolByID(c.Context(), tx, id, " FOR KEY SHARE")
		if err != nil {
			return err
		}
		if on != p.Connection {
			return refuse(http.StatusNotFound, "NOT_FOUND", "There is no such virtual datacenter on the cluster of the pool")
		}
		if _, err := tx.Exec(c.Context(), `INSERT INTO public_ip_grants (pool_id, vdc_id, most, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)
			ON CONFLICT (pool_id, vdc_id) DO UPDATE SET most = excluded.most, updated_at = excluded.updated_at`, p.ID, vdc, *in.Most, now()); err != nil {
			return err
		}
		return changed(c, tx, "grant", p, object{"vdcId": vdc, "vdc": name, "most": *in.Most})
	}); err != nil {
		return err
	}
	return answerPool(c, http.StatusOK, id)
}

// removeGrant takes the right to use a pool away from a virtual datacenter that has no
// address of it. A limit of 0 stops one that has some.
func removeGrant(c *api.Call) error {
	id, vdc := c.Param("id"), c.Param("vdcId")
	if err := c.Tx(func(tx pgx.Tx) error {
		p, err := poolByID(c.Context(), tx, id, " FOR UPDATE")
		if err != nil {
			return err
		}
		taken, err := takenOf(c.Context(), tx, p.ID, vdc)
		if err != nil {
			return err
		}
		if len(taken) > 0 {
			return inUse("The virtual datacenter still has addresses of this pool", taken)
		}
		tag, err := tx.Exec(c.Context(), `DELETE FROM public_ip_grants WHERE pool_id = $1 AND vdc_id = $2`, p.ID, vdc)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return refuse(http.StatusNotFound, "NOT_FOUND", "This virtual datacenter cannot use the pool")
		}
		return changed(c, tx, "revoke", p, object{"vdcId": vdc})
	}); err != nil {
		return err
	}
	return answerPool(c, http.StatusOK, id)
}
