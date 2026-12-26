package publicips

import (
	"context"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const mostTold = 1000

// tenure is a time in which somebody had an address, as the provider sees it. The names
// are those of then, because the virtual datacenter and its tenant may be gone.
type tenure struct {
	ID          string    `json:"id"`
	Address     string    `json:"address"`
	PoolName    string    `json:"poolName"`
	VDC         string    `json:"vdcId"`
	VDCName     string    `json:"vdcName"`
	Tenant      string    `json:"tenantId"`
	TenantName  string    `json:"tenantName"`
	Holder      *string   `json:"holder"` // a part of ProxCenter that has it, such as a balancer
	Note        string    `json:"note"`
	State       string    `json:"state"`
	TakenAt     web.Time  `json:"takenAt"`
	TakenBy     *string   `json:"takenBy"`
	GivenBackAt *web.Time `json:"givenBackAt"`
	GivenBackBy *string   `json:"givenBackBy"`
	Rests       *web.Time `json:"restsUntil"`
	Cards       []seat    `json:"cards" db:"-"`
}

// seat is a guest that has a card for an address, as it was seen last. The tenant of a
// balancer does not get to know its machines.
type seat struct {
	place
	Name     string   `json:"name"`
	State    string   `json:"state"`
	Problems []string `json:"problems"`
}

// seated adds the cards of the addresses.
func seated(ctx context.Context, db authz.Querier, all []tenure) error {
	at := map[string]int{}
	for i := range all {
		at[all[i].ID], all[i].Cards = i, []seat{}
	}
	cards, err := plugs(ctx, db, `WHERE c.ip_id = ANY($2) ORDER BY c.created_at, c.id`, slices.Collect(maps.Keys(at)))
	if err != nil {
		return err
	}
	for _, p := range cards {
		v := seat{place{p.Kind, p.Node, p.VMID, p.Card}, p.Name, p.State, []string{}}
		if p.Problem != "" {
			v.Problems = append(v.Problems, p.Problem)
		}
		for _, alert := range p.Alerts {
			v.Problems = append(v.Problems, misfit{VMID: p.VMID, Name: p.Name, Owned: p.Owned, Address: p.Address.String(), VDC: p.VDCName}.says(alert))
		}
		t := &all[at[p.IP]]
		t.Cards = append(t.Cards, v)
	}
	return nil
}

// whoHadIt says who has the addresses of a pool. With an address it tells its whole
// history, the last holder first and whatever pool it was in then. With a time it says
// who had it at that moment, which is what a report of abuse asks for. It says when there
// are more than it tells, because the one that somebody looks for may be among those.
func whoHadIt(c *api.Call) error {
	p, err := poolByID(c.Context(), c.DB, c.Param("id"), "")
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	ip, when := "", (*time.Time)(nil)
	if text := q.Get("ip"); text != "" {
		a, err := netip.ParseAddr(text)
		if err != nil {
			return wrong("ip", "Name an address such as 203.0.113.10")
		}
		ip = a.String()
	}
	if text := q.Get("at"); text != "" {
		t, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return wrong("at", "Name a time such as 2026-12-26T10:00:00Z")
		}
		t = t.UTC()
		when = &t
	}
	rows, err := c.DB.Query(c.Context(), `SELECT i.id, i.address, i.pool_name, i.vdc_id, i.vdc_name, i.tenant_id, i.tenant_name, nullif(i.owner_kind, ''), i.note, `+stateOf+`, i.taken_at, coalesce(t.email, i.taken_by), i.given_back_at, coalesce(g.email, i.given_back_by), i.rest_until
		FROM public_ips i LEFT JOIN users t ON t.id = i.taken_by LEFT JOIN users g ON g.id = i.given_back_by
		WHERE ($2 = i.address OR $2 = '' AND i.pool_id = $3) AND ($4::timestamp IS NOT NULL OR $2 <> '' OR i.busy AND (i.given_back_at IS NULL OR i.rest_until > $1))
			AND ($4::timestamp IS NULL OR i.taken_at <= $4 AND (i.given_back_at IS NULL OR i.given_back_at > $4))
		ORDER BY i.address::inet, i.taken_at DESC, i.id LIMIT $5`, now(), ip, p.ID, when, mostTold+1)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[tenure])
	if err != nil {
		return err
	}
	if all == nil {
		all = []tenure{}
	}
	more := len(all) > mostTold
	all = all[:min(len(all), mostTold)]
	if err := seated(c.Context(), c.DB, all); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": all, "more": more})
}
