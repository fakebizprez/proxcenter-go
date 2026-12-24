package signin

import (
	"context"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// matching returns the rows of the mapping that count for someone in these
// groups, from the top down. By default the first row wins in each tenant or
// datacenter.
func (o *connection) matching(groups []string) []grant {
	var rows []grant
	for _, g := range o.Mapping {
		if slices.Contains(groups, g.Group) {
			g.Role = roleID(g.Role)
			rows = append(rows, g)
		}
	}
	return o.distinct(rows)
}

func (o *connection) distinct(rows []grant) []grant {
	var out []grant
	for _, g := range rows {
		same := func(other grant) bool {
			return other.Tenant == g.Tenant && other.vdc() == g.vdc() && (!o.Cumulative || other.Role == g.Role)
		}
		if !slices.ContainsFunc(out, same) {
			out = append(out, g)
		}
	}
	return out
}

// spread replaces a row for every tenant with one row for each.
func (o *connection) spread(ctx context.Context, c *api.Call, rows []grant) ([]grant, error) {
	if !slices.ContainsFunc(rows, func(g grant) bool { return g.Tenant == everyTenant }) {
		return rows, nil
	}
	roles, err := readRoles(ctx, c, rolesOf(rows))
	if err != nil {
		return nil, err
	}
	var out []grant
	for _, g := range rows {
		if g.Tenant != everyTenant {
			out = append(out, g)
			continue
		}
		r := roles[g.Role]
		if r.Audience == nil || *r.Audience != "service_desk" && *r.Audience != "tenant" {
			continue
		}
		tenants := r.Published
		if r.PublishAll {
			all, err := c.DB.Query(ctx, `SELECT id FROM tenants WHERE enabled AND id <> 'default'`)
			if err != nil {
				return nil, err
			}
			if tenants, err = pgx.CollectRows(all, pgx.RowTo[string]); err != nil {
				return nil, err
			}
		}
		slices.Sort(tenants)
		for _, t := range tenants {
			out = append(out, grant{Group: g.Group, Tenant: t, Role: g.Role})
		}
	}
	return o.distinct(out), nil
}

// confined keeps the rows the identity provider of a tenant may use.
func (o *connection) confined(roles map[string]role, vdcs map[string]vdc) []grant {
	var out []grant
	for _, g := range o.Mapping {
		if g.Tenant == o.ID && (g.VDC == nil || vdcs[*g.VDC].Tenant == o.ID) && roles[roleID(g.Role)].grantableBy(o.ID) {
			out = append(out, g)
		}
	}
	return out
}

// held is a role a sign-in gives, in one tenant.
type held struct{ tenant, role, scope, target string }

// place finds where each row applies. A row whose datacenter is unknown, or
// belongs to another tenant, gives nothing.
func place(c *api.Call, rows []grant, vdcs map[string]vdc) []held {
	out := []held{}
	for _, g := range rows {
		if g.VDC == nil {
			out = append(out, held{g.Tenant, g.Role, "inherit", ""})
			continue
		}
		v, ok := vdcs[*g.VDC]
		if !ok || v.Tenant != g.Tenant {
			c.Log.Warn("a group mapping names a datacenter the tenant does not have", "vdc", *g.VDC, "tenant", g.Tenant)
			continue
		}
		out = append(out, held{g.Tenant, g.Role, "pool", v.Pool})
	}
	return out
}

// roleSync is what a sign-in through an identity provider does to the roles.
type roleSync struct {
	user   string
	prefix string // of the ids of the rows it owns
	// mapped says that the mapping decides. Otherwise the user keeps every role,
	// and gets the default one when there is none.
	mapped   bool
	grants   []held
	start    string // the default role
	fallback string // when start does not exist
	tenant   string // where the default role is held
}

const (
	inForce    = ` AND (expires_at IS NULL OR expires_at > $2)`
	byHand     = ` AND id NOT LIKE 'oidc\_%' AND id NOT LIKE 'ldap\_%'`
	insertRole = `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ($1, $2, $3, $4, nullif($5, ''), $6, $7)`
)

func (s roleSync) id() string { return s.prefix + newID(12) }

// apply brings the roles of a user in line with the groups the identity
// provider sent. It only touches roles it gave itself. In a tenant where an
// administrator has given a role by hand, and there is none of its own, it
// does nothing.
//
// Each tenant is one transaction. What fails is done again at the next sign-in.
func (s roleSync) apply(ctx context.Context, c *api.Call) error {
	at := now()
	if !s.mapped {
		var any bool
		if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1`+inForce+`)`, s.user, at).Scan(&any); err != nil || any {
			return err
		}
		roles, err := readRoles(ctx, c, []string{s.start})
		if err != nil {
			return err
		}
		if _, ok := roles[s.start]; !ok {
			s.start = s.fallback
		}
		_, err = c.DB.Exec(ctx, insertRole, s.id(), s.user, s.start, "inherit", "", s.tenant, at)
		return err
	}

	var ids []string
	for _, g := range s.grants {
		ids = append(ids, g.role)
	}
	roles, err := readRoles(ctx, c, ids)
	if err != nil {
		return err
	}
	var tenants []string // in the order of the mapping
	byTenant := map[string][]held{}
	for _, g := range s.grants {
		r, ok := roles[g.role]
		switch {
		case !ok && g.tenant == home:
			g.role = "role_viewer"
		case !ok:
			g.role = "role_tenant_viewer"
		case g.tenant != home && slices.Contains(providerRoles, g.role) || !r.availableIn(g.tenant):
			continue
		}
		if byTenant[g.tenant] == nil {
			tenants = append(tenants, g.tenant)
		}
		byTenant[g.tenant] = append(byTenant[g.tenant], g)
	}
	rows, err := c.DB.Query(ctx, `SELECT DISTINCT tenant_id FROM rbac_user_roles WHERE user_id = $1 AND starts_with(id, $2)`, s.user, s.prefix)
	if err != nil {
		return err
	}
	before, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	const drop = `DELETE FROM rbac_user_roles WHERE user_id = $1 AND tenant_id = $2 AND starts_with(id, $3)`

	for _, t := range tenants {
		if !slices.Contains(before, t) {
			var manual bool
			err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1`+inForce+` AND tenant_id = $3`+byHand+`)`, s.user, at, t).Scan(&manual)
			if err != nil {
				return err
			}
			if manual {
				continue
			}
		}
		if err := c.Tenants.AddMember(ctx, s.user, t, false); err != nil {
			c.Log.Warn("cannot add a user to a tenant", "user", s.user, "tenant", t, "error", err)
		}
		err := c.Tx(func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, drop, s.user, t, s.prefix); err != nil {
				return err
			}
			for _, g := range byTenant[t] {
				if _, err := tx.Exec(ctx, insertRole, s.id(), s.user, g.role, g.scope, g.target, t, at); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	for _, t := range before {
		if byTenant[t] != nil {
			continue
		}
		if _, err := c.DB.Exec(ctx, drop, s.user, t, s.prefix); err != nil {
			return err
		}
		leave(ctx, c, s.user, t)
	}
	return nil
}

// groupsOf reads the groups of a token. list says that there was a list, even
// an empty one: only then does the mapping decide.
func groupsOf(claim any) (groups []string, list bool) {
	items, list := claim.([]any)
	for _, item := range items {
		if s := strings.TrimSpace(words(item)); s != "" {
			groups = append(groups, s)
		}
	}
	return groups, list
}

// leave takes a user out of a tenant. A last membership and a super admin's
// stay, which is not an error.
func leave(ctx context.Context, c *api.Call, user, tenant string) {
	if err := c.Tenants.RemoveMember(ctx, user, tenant); err != nil {
		c.Log.Warn("a membership stays", "user", user, "tenant", tenant, "error", err)
	}
}
