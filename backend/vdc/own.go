package vdc

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Place is what a permission check needs to know about a vDC.
type Place struct {
	ID, Name, Tenant, Connection, Pool string
	Nodes                              []string
	Gone                               bool // deleted, known from its usage samples
	Off                                bool // switched off by the provider
}

const (
	livePlace = `SELECT id, name, tenant_id, connection_id, pve_pool_name, ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id), false, enabled IS NOT TRUE FROM vdcs v WHERE id = $1`
	gonePlace = `SELECT vdc_id, vdc_name, tenant_id, connection_id, pve_pool_name, '{}'::text[], true, false FROM vdc_usage_history WHERE vdc_id = $1 ORDER BY sampled_at DESC LIMIT 1`
)

var errNoVDC = api.Refuse(http.StatusNotFound, "vDC not found")

// ByID finds a vDC, also one that was deleted: then it is as the last usage sample
// has it, or what it cost when there is none. It checks no right.
func ByID(ctx context.Context, db authz.Querier, id string) (Place, error) {
	for _, q := range []string{livePlace, gonePlace} {
		rows, err := db.Query(ctx, q, id)
		if err != nil {
			return Place{}, err
		}
		found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Place])
		if err != nil {
			return Place{}, err
		}
		if len(found) > 0 {
			return found[0], nil
		}
	}
	return costly(ctx, db, id)
}

// costly finds a deleted vDC without usage samples by what a meter counted, or by a
// month that is closed. Its tenant still sees what it cost.
func costly(ctx context.Context, db authz.Querier, id string) (Place, error) {
	p := Place{ID: id, Gone: true}
	for _, q := range []string{
		`SELECT vdc_name, tenant_id, connection_id, pve_pool_name FROM meter_hours WHERE vdc_id = $1 ORDER BY hour DESC LIMIT 1`,
		`SELECT vdc_name, tenant_id, connection_id, pve_pool_name FROM cost_months WHERE vdc_id = $1 ORDER BY month DESC LIMIT 1`,
	} {
		if err := db.QueryRow(ctx, q, id).Scan(&p.Name, &p.Tenant, &p.Connection, &p.Pool); !errors.Is(err, pgx.ErrNoRows) {
			return p, err
		}
	}
	return Place{}, errNoVDC
}

// Own returns the vDC of the request, when it belongs to the caller's tenant
// and one of the caller's grants reaches it. Node takes a grant on any object
// for some routes, and every grant when it cannot look them up.
func Own(c *api.Call) (Place, error) { return own(c, false) }

func own(c *api.Call, alsoGone bool) (Place, error) {
	if _, err := c.Scope("vm.view"); err != nil {
		return Place{}, err
	}
	p, err := ByID(c.Context(), c.DB, c.Param("id"))
	if err == nil && p.Gone && !alsoGone {
		err = errNoVDC
	}
	if err != nil {
		return Place{}, err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return p, err
	}
	hidden := api.Refuse(http.StatusForbidden, "vDC not accessible")
	if p.Tenant != c.Caller.Tenant {
		return p, hidden
	}
	if c.Caller.Kind == principal.Session {
		g, err := c.Grants()
		if err != nil {
			return p, err
		}
		if !tenant.ShowsVDC(g.ScopesFor("vm.view"), p.Connection, p.Pool, p.Nodes) {
			return p, hidden
		}
	}
	return p, nil
}

// May returns a vDC on which the caller holds a permission: over the whole tenant,
// on its connection or on its pool. A right on one node or guest is not enough. One of
// another tenant gets the answer of one that does not exist, and so does one that was
// deleted. A vDC that the provider switched off is not there for its tenant either, by
// session or by token. The provider may work on every vDC, and Off tells it.
func May(c *api.Call, permission, id string) (Place, error) { return may(c, permission, id, false) }

// In lets who holds a permission on the vDC of the path into a route. What a cluster says
// in an error goes through Quiet.
func In(permission string, do func(*api.Call, Place) error) func(*api.Call) error {
	return func(c *api.Call) error {
		p, err := May(c, permission, c.Param("id"))
		if err != nil {
			return err
		}
		return c.Quiet(do(c, p))
	}
}

// MayAlsoGone is May for what outlives a vDC, such as its costs. It also finds one that
// was deleted, with the tenant, the connection and the pool it had last, and one that is
// switched off, because that goes on costing.
func MayAlsoGone(c *api.Call, permission, id string) (Place, error) {
	return may(c, permission, id, true)
}

func may(c *api.Call, permission, id string, also bool) (Place, error) {
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return Place{}, err
	}
	p, err := ByID(c.Context(), c.DB, id)
	foreign := c.Caller.Tenant != authz.DefaultTenant && c.Caller.Tenant != p.Tenant
	if err == nil && (foreign || !also && (p.Gone || p.Off && c.Caller.Tenant != authz.DefaultTenant)) {
		err = errNoVDC
	}
	if err == nil {
		err = c.Can(permission, authz.Resource{Kind: authz.KindConnection, ID: p.Connection, Pool: p.Pool})
	}
	if err != nil {
		return Place{}, err
	}
	return p, nil
}
