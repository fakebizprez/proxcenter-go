package vdc

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Place is what a permission check needs to know about a vDC.
type Place struct {
	ID, Name, Tenant, Connection, Pool string
	Nodes                              []string
	Gone                               bool // deleted, known from its usage samples
}

const (
	livePlace = `SELECT id, name, tenant_id, connection_id, pve_pool_name, ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id), false FROM vdcs v WHERE id = $1`
	gonePlace = `SELECT vdc_id, vdc_name, tenant_id, connection_id, pve_pool_name, '{}'::text[], true FROM vdc_usage_history WHERE vdc_id = $1 ORDER BY sampled_at DESC LIMIT 1`
)

// Own returns the vDC of the request, when it belongs to the caller's tenant
// and one of the caller's grants reaches it. Node takes a grant on any object
// for some routes, and every grant when it cannot look them up.
func Own(c *api.Call) (Place, error) { return own(c, livePlace) }

func own(c *api.Call, queries ...string) (Place, error) {
	if _, err := c.Scope("vm.view"); err != nil {
		return Place{}, err
	}
	var found []Place
	for _, q := range queries {
		rows, err := c.DB.Query(c.Context(), q, c.Param("id"))
		if err != nil {
			return Place{}, err
		}
		if found, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Place]); err != nil {
			return Place{}, err
		}
		if len(found) > 0 {
			break
		}
	}
	if len(found) == 0 {
		return Place{}, api.Refuse(http.StatusNotFound, "vDC not found")
	}
	p := found[0]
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
