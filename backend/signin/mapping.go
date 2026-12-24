package signin

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
)

// grant is a row of a group mapping: who is in Group holds Role in a tenant, or
// in one virtual datacenter of it.
type grant struct {
	Group  string  `json:"group"`
	Tenant string  `json:"tenantId"`
	VDC    *string `json:"vdcId"`
	Role   string  `json:"role"`
}

// everyTenant is the tenant of a row that counts in each tenant its role is
// published to.
const everyTenant = "*"

func (g grant) vdc() string {
	if g.VDC == nil {
		return ""
	}
	return *g.VDC
}

const (
	firstMatch = "first_match"
	cumulative = "cumulative"
)

func strategyOf(v any) string {
	if trimmed(v) == cumulative {
		return cumulative
	}
	return firstMatch
}

type field struct {
	name  string
	value any
}

// fieldsOf reads a JSON object in the order JavaScript gives its fields: whole
// numbers first, by size, and the others as they come. The first matching row
// of a mapping wins, so the order means something.
func fieldsOf(raw []byte) []field {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	var fields []field
	for d.More() {
		name, err := d.Token()
		var f field
		if err != nil || d.Decode(&f.value) != nil {
			return nil
		}
		f.name, _ = name.(string)
		if i := slices.IndexFunc(fields, func(o field) bool { return o.name == f.name }); i >= 0 {
			fields[i] = f
		} else {
			fields = append(fields, f)
		}
	}
	number := func(s string) (uint64, bool) {
		n, err := strconv.ParseUint(s, 10, 32)
		return n, err == nil && n < 1<<32-1 && strconv.FormatUint(n, 10) == s
	}
	sort.SliceStable(fields, func(i, j int) bool {
		a, isA := number(fields[i].name)
		b, isB := number(fields[j].name)
		return isA && (!isB || a < b)
	})
	return fields
}

// readMapping reads a group mapping from the database or a request: a list of
// rows, an object of roles by group, or either of them as text. Rows that say
// too little are left out.
func readMapping(raw []byte) []grant {
	var text string
	if json.Unmarshal(raw, &text) == nil && text != "" {
		raw = []byte(text)
	}
	out := []grant{}
	add := func(group, tenant, vdc, role any) {
		g := grant{Group: strings.TrimSpace(words(group)), Tenant: strings.TrimSpace(words(tenant)), Role: strings.TrimSpace(words(role))}
		if g.Group == "" || g.Role == "" || slices.Contains([]string{"__proto__", "constructor", "prototype"}, g.Group) {
			return
		}
		g.Tenant = orElse(g.Tenant, home)
		if id := strings.TrimSpace(words(vdc)); id != "" {
			g.VDC = &id
		}
		out = append(out, g)
	}
	switch v := decoded(raw).(type) {
	case []any:
		for _, item := range v {
			if row, ok := item.(map[string]any); ok {
				add(row["group"], either(row["tenant"], row["tenantId"]), either(row["vdc"], row["vdcId"]), row["role"])
			}
		}
	case map[string]any:
		for _, f := range fieldsOf(raw) {
			add(f.name, nil, nil, f.value)
		}
	}
	return out
}

func either(a, b any) any {
	if a == nil {
		return b
	}
	return a
}

// roleID completes a role written without its prefix.
func roleID(role string) string {
	role = strings.TrimSpace(role)
	if role == "" || strings.HasPrefix(role, "role_") {
		return role
	}
	return "role_" + role
}

var protectedRoles = []string{"role_super_admin", "role_provider_admin"}

// providerRoles are system roles that only mean something at the provider.
var providerRoles = append([]string{"role_operator", "role_vm_admin", "role_viewer", "role_vm_user"}, protectedRoles...)

// protectedIn lists the roles only a super admin may hand out.
func protectedIn(roles ...string) []string {
	var found []string
	for _, r := range roles {
		if id := roleID(r); slices.Contains(protectedRoles, id) && !slices.Contains(found, id) {
			found = append(found, id)
		}
	}
	return found
}

// mustHold refuses rows with a role that gives more than the caller holds.
// Whoever runs the identity provider chooses who is in its groups, so saving a
// row is as good as giving its role.
func mustHold(c *api.Call, rows []grant, vdcs map[string]vdc) error {
	for _, g := range rows {
		scope := authz.Scope{Type: authz.ScopeInherit}
		if g.VDC != nil {
			scope = authz.Scope{Type: authz.ScopePool, Target: vdcs[*g.VDC].Pool}
		}
		if err := rbac.Holds(c, c.DB, roleID(g.Role), scope); err != nil {
			return err
		}
	}
	return nil
}

func rolesOf(mapping []grant) []string {
	var roles []string
	for _, g := range mapping {
		roles = append(roles, g.Role)
	}
	return roles
}

// role is what decides where a role may be held.
type role struct {
	ID, Name   string
	System     bool
	Tenant     *string // its owner, nil for a global role
	Audience   *string
	PublishAll bool
	Published  []string // tenants
	Network    bool     // may change the MAC address or VLAN of a guest
}

func readRoles(ctx context.Context, c *api.Call, ids []string) (map[string]role, error) {
	rows, err := c.DB.Query(ctx, roleSQL+`WHERE r.id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[role])
	found := map[string]role{}
	for _, r := range list {
		found[r.ID] = r
	}
	return found, err
}

const roleSQL = `SELECT r.id, r.name, r.is_system, r.tenant_id, r.audience, r.publish_all,
	ARRAY(SELECT p.tenant_id FROM rbac_role_publications p WHERE p.role_id = r.id),
	EXISTS (SELECT 1 FROM rbac_role_permissions p WHERE p.role_id = r.id AND p.permission_id IN ('vm.config.nic.mac', 'vm.config.nic.vlan'))
	FROM rbac_roles r `

func (r role) global() bool { return r.System || r.Tenant == nil }

// availableIn reports whether a role counts in a tenant.
func (r role) availableIn(tenant string) bool {
	switch {
	case r.global():
		return true
	case r.Audience == nil:
		return *r.Tenant == tenant || *r.Tenant == home && tenant != home && slices.Contains(r.Published, tenant)
	case *r.Audience == "provider":
		return tenant == home
	}
	return tenant != home && (r.PublishAll || slices.Contains(r.Published, tenant))
}

// grantableBy reports whether the identity provider of a tenant may give a
// role: one that the tenant's administrator could give by hand.
func (r role) grantableBy(tenant string) bool {
	if r.ID == "" || slices.Contains(providerRoles, r.ID) || r.Network {
		return false
	}
	switch {
	case r.global():
		return true
	case r.Audience == nil:
		return *r.Tenant == tenant
	case *r.Audience == "service_desk":
		return false
	}
	return r.availableIn(tenant)
}

// vdc is a virtual datacenter a mapping names.
type vdc struct{ Tenant, Pool string }

func readVDCs(ctx context.Context, c *api.Call, mapping []grant) (map[string]vdc, error) {
	var ids []string
	for _, g := range mapping {
		if g.VDC != nil {
			ids = append(ids, *g.VDC)
		}
	}
	found := map[string]vdc{}
	if ids == nil {
		return found, nil
	}
	rows, err := c.DB.Query(ctx, `SELECT id, tenant_id, pve_pool_name FROM vdcs WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	var id string
	var v vdc
	_, err = pgx.ForEachRow(rows, []any{&id, &v.Tenant, &v.Pool}, func() error { found[id] = v; return nil })
	return found, err
}

var label63 = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// domainsOf reads mail domains, from a list or from text.
func domainsOf(v any) []string {
	var items []any
	switch v := v.(type) {
	case []any:
		items = v
	case string:
		for _, s := range regexp.MustCompile(`[\s,;]+`).Split(v, -1) {
			items = append(items, s)
		}
	}
	out := []string{}
	for _, item := range items {
		s, _ := item.(string)
		s = strings.TrimLeft(strings.ToLower(strings.TrimSpace(s)), "@")
		labels := strings.Split(s, ".")
		if len(s) > 253 || len(labels) < 2 || slices.ContainsFunc(labels, func(l string) bool { return !label63.MatchString(l) }) || slices.Contains(out, s) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// allowsDomain reports whether an address may sign in. A name below an allowed
// domain is another domain.
func (c *connection) allowsDomain(email string) bool {
	if len(c.Domains) == 0 {
		return true
	}
	user, domain, _ := strings.Cut(email, "@")
	return user != "" && slices.Contains(c.Domains, domain)
}
