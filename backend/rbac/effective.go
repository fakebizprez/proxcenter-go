package rbac

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// children are the permissions that holding another one includes.
var children = map[string][]string{
	"vm.config":     {"vm.config.media", "vm.config.nic.link", "vm.config.nic", "vm.config.hardware", "vm.config.boot"},
	"vm.config.nic": {"vm.config.nic.link"},
}

type heldRole struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Color    *string         `json:"color"`
	Scope    string          `json:"scope_type"`
	Target   *string         `json:"scope_target"`
	Resolved []resolvedScope `json:"resolved_scopes,omitempty"`
}

type resolvedScope struct {
	Type   string  `json:"scopeType"`
	Target *string `json:"scopeTarget"`
}

type heldPermission struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Category   string  `json:"category"`
	Source     string  `json:"source"`
	SourceName *string `json:"source_name,omitempty"`
	Scope      string  `json:"scope_type"`
	Target     *string `json:"scope_target"`
}

type rights struct {
	User        string           `json:"user_id"`
	SuperAdmin  bool             `json:"is_super_admin"`
	Roles       []heldRole       `json:"roles"`
	Permissions []string         `json:"permissions"`
	Details     []heldPermission `json:"permission_details"`
	Scopes      []string         `json:"scope_types"`
	Hidden      []string         `json:"hidden_widgets"`
}

// effective answers with what a user holds in the tenant, for the interface to
// know what to show. Everyone reads their own, and an administrator of roles
// also those of the users they may act on.
func effective(c *api.Call) error {
	q := c.R.URL.Query()
	user := q.Get("user_id")
	if user == "" {
		user = c.Caller.UserID
	}
	if user != c.Caller.UserID {
		g, err := c.Grants()
		if err != nil {
			return err
		}
		if !g.CanGlobally("admin.rbac") {
			return api.Refuse(http.StatusForbidden, "Not allowed to view other users' permissions")
		}
		if _, err := Reachable(c, c.DB, user); err != nil {
			return err
		}
	}
	out := rights{User: user, Roles: []heldRole{}, Permissions: []string{}, Details: []heldPermission{}, Scopes: []string{}, Hidden: []string{}}
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND role_id = $2 AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC'))`,
		user, authz.SuperAdminRole).Scan(&out.SuperAdmin); err != nil {
		return fmt.Errorf("look for the super admin role: %w", err)
	}
	var err error
	if out.SuperAdmin {
		err = out.everything(c)
	} else {
		err = out.load(c, q.Get("resource_type"), q.Get("resource_id"))
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

// everything fills in the rights of a super admin.
func (r *rights) everything(c *api.Call) error {
	var role heldRole
	if err := c.DB.QueryRow(c.Context(), `SELECT id, name, color FROM rbac_roles WHERE id = $1`, authz.SuperAdminRole).Scan(&role.ID, &role.Name, &role.Color); err != nil {
		return fmt.Errorf("read the super admin role: %w", err)
	}
	role.Scope, r.Scopes = authz.ScopeGlobal, []string{authz.ScopeGlobal}
	r.Roles = append(r.Roles, role)
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, category FROM rbac_permissions ORDER BY ctid`)
	if err != nil {
		return fmt.Errorf("list the permissions: %w", err)
	}
	source := "Super Admin"
	p := heldPermission{Source: "role", SourceName: &source, Scope: authz.ScopeGlobal}
	_, err = pgx.ForEachRow(rows, []any{&p.ID, &p.Name, &p.Category}, func() error {
		r.Details, r.Permissions = append(r.Details, p), append(r.Permissions, p.Name)
		return nil
	})
	if err != nil {
		return fmt.Errorf("list the permissions: %w", err)
	}
	return nil
}

type storedPermission struct{ ID, Name, Category string }

func (r *rights) load(c *api.Call, kind, resource string) error {
	addTo := func(list *[]string, s string) {
		if s != "" && !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	seen := map[string]bool{}
	add := func(p storedPermission, s authz.Scope, source string, name *string) {
		if !covers(s, kind, resource) || !authz.MayCarry(s.Type, p.Name) {
			return
		}
		addTo(&r.Permissions, p.Name)
		if key := p.Name + "|" + s.Type + "|" + s.Target; !seen[key] {
			seen[key] = true
			r.Details = append(r.Details, heldPermission{p.ID, p.Name, p.Category, source, name, s.Type, optional(s.Target)})
		}
	}

	rows, err := c.DB.Query(c.Context(), `SELECT a.scope_type, coalesce(a.scope_target, ''), r.id, r.name, r.color, r.widget_overrides, r.default_scopes,
			r.is_system, r.tenant_id, r.audience, r.publish_all, EXISTS (SELECT 1 FROM rbac_role_publications p WHERE p.role_id = r.id AND p.tenant_id = $2),
			(SELECT coalesce(jsonb_agg(jsonb_build_object('ID', p.id, 'Name', p.name, 'Category', p.category) ORDER BY rp.ctid), '[]')
			 FROM rbac_role_permissions rp JOIN rbac_permissions p ON p.id = rp.permission_id WHERE rp.role_id = r.id)
		FROM rbac_user_roles a JOIN rbac_roles r ON r.id = a.role_id
		WHERE a.user_id = $1 AND a.tenant_id = $2 AND (a.expires_at IS NULL OR a.expires_at > now() AT TIME ZONE 'UTC') ORDER BY a.ctid`, r.User, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("list the roles of a user: %w", err)
	}
	var (
		assigned                      authz.Scope
		widgets, defaults             []byte
		system, publishAll, published bool
		owner, audience               *string
		permissions                   []storedPermission
	)
	for rows.Next() {
		var role heldRole
		if err := rows.Scan(&assigned.Type, &assigned.Target, &role.ID, &role.Name, &role.Color, &widgets, &defaults, &system, &owner, &audience, &publishAll, &published, &permissions); err != nil {
			rows.Close()
			return fmt.Errorf("list the roles of a user: %w", err)
		}
		if !authz.RoleCounts(system, owner, audience, publishAll, published, c.Caller.Tenant) {
			continue
		}
		role.Scope, role.Target = assigned.Type, optional(assigned.Target)
		for _, s := range authz.RoleScopes(assigned, defaults) {
			role.Resolved = append(role.Resolved, resolvedScope{s.Type, optional(s.Target)})
			addTo(&r.Scopes, s.Type)
			for _, p := range permissions {
				add(p, s, "role", &role.Name)
			}
		}
		r.Roles = append(r.Roles, role)
		var overrides struct{ Hidden []any }
		_ = json.Unmarshal(widgets, &overrides) // a damaged value hides nothing
		for _, w := range overrides.Hidden {
			name, _ := w.(string)
			addTo(&r.Hidden, name)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list the roles of a user: %w", err)
	}

	rows, err = c.DB.Query(c.Context(), `SELECT a.scope_type, coalesce(a.scope_target, ''), p.id, p.name, p.category FROM rbac_user_permissions a JOIN rbac_permissions p ON p.id = a.permission_id
		WHERE a.user_id = $1 AND a.tenant_id = $2 AND (a.expires_at IS NULL OR a.expires_at > now() AT TIME ZONE 'UTC') ORDER BY a.ctid`, r.User, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("list the permissions of a user: %w", err)
	}
	var p storedPermission
	if _, err := pgx.ForEachRow(rows, []any{&assigned.Type, &assigned.Target, &p.ID, &p.Name, &p.Category}, func() error {
		add(p, assigned, "direct", nil)
		addTo(&r.Scopes, assigned.Type)
		return nil
	}); err != nil {
		return fmt.Errorf("list the permissions of a user: %w", err)
	}
	for _, parent := range []string{"vm.config", "vm.config.nic"} {
		if slices.Contains(r.Permissions, parent) {
			for _, child := range children[parent] {
				addTo(&r.Permissions, child)
			}
		}
	}
	return nil
}

// covers reports whether a scope may concern a resource. It is only for
// showing: a tag or a pool always may. Checks are in authz.
func covers(s authz.Scope, kind, resource string) bool {
	if s.Type == authz.ScopeGlobal || kind == "" || resource == "" {
		return true
	}
	switch s.Type {
	case authz.ScopeConnection, authz.ScopeNode:
		return s.Target != "" && (resource == s.Target || strings.HasPrefix(resource, s.Target+":"))
	case authz.ScopeVM:
		return resource == s.Target
	case authz.ScopeTag, authz.ScopePool:
		return true
	case authz.ScopeStorage:
		return kind == "storage" && s.Target != "" && resource == s.Target
	}
	return false
}
