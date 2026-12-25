package rbac

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type permission struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Category    string  `json:"category"`
	Description *string `json:"description"`
	Dangerous   bool    `json:"is_dangerous"`
}

func listPermissions(c *api.Call) error {
	if err := c.CanGlobally("admin.rbac.view"); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, category, description, is_dangerous FROM rbac_permissions ORDER BY category, name`)
	if err != nil {
		return fmt.Errorf("list the permissions: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[permission])
	if err != nil {
		return fmt.Errorf("list the permissions: %w", err)
	}
	type category struct {
		ID          string       `json:"id"`
		Label       string       `json:"label"`
		Permissions []permission `json:"permissions"`
	}
	categories := []category{}
	for _, p := range found {
		if n := len(categories); n == 0 || categories[n-1].ID != p.Category {
			categories = append(categories, category{ID: p.Category, Label: p.Category})
		}
		last := &categories[len(categories)-1]
		last.Permissions = append(last.Permissions, p)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": found, "categories": categories, "meta": map[string]int{"total": len(found)}})
}

// shown is a role in the form the API shows.
type shown struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description *string         `json:"description"`
	System      bool            `json:"is_system"`
	Color       *string         `json:"color"`
	Widgets     json.RawMessage `json:"widget_overrides"`
	Scopes      json.RawMessage `json:"default_scopes"`
	Tenant      *string         `json:"tenant_id"`
	Audience    *string         `json:"audience"`
	PublishAll  *bool           `json:"publish_all"`
	Published   []string        `json:"published_tenants"`
	Created     web.Time        `json:"created_at"`
	Updated     web.Time        `json:"updated_at"`
	Permissions []permission    `json:"permissions"`
	Users       *int            `json:"user_count,omitempty"`
}

// shownRoles reads roles. Only the provider learns where a role is published.
// The order of the permissions is the one they were stored in, as in Node.
func shownRoles(ctx context.Context, db DB, provider bool, permissionOrder, where string, args ...any) ([]shown, error) {
	rows, err := db.Query(ctx, `SELECT r.id, r.name, r.description, r.is_system, r.color, r.widget_overrides, r.default_scopes, r.tenant_id, r.audience, r.publish_all,
			ARRAY(SELECT tenant_id FROM rbac_role_publications WHERE role_id = r.id), r.created_at, r.updated_at,
			(SELECT coalesce(jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'category', p.category, 'description', p.description, 'is_dangerous', p.is_dangerous) ORDER BY `+permissionOrder+`), '[]')
			 FROM rbac_role_permissions rp JOIN rbac_permissions p ON p.id = rp.permission_id WHERE rp.role_id = r.id), NULL::int
		FROM rbac_roles r `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list the roles: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[shown])
	if err != nil {
		return nil, fmt.Errorf("list the roles: %w", err)
	}
	for i := range found {
		slices.SortFunc(found[i].Published, byName)
		if !provider {
			found[i].PublishAll, found[i].Published = nil, nil
		}
	}
	return found, nil
}

const (
	asStored = "rp.ctid"
	// visible are the roles that the tenant $1 may know: the built-in ones, its
	// own, and those the provider offers to it.
	visible = `(r.tenant_id IS NULL OR r.tenant_id = $1 OR $1 <> 'default' AND r.audience = 'tenant'
		AND (r.publish_all OR EXISTS (SELECT 1 FROM rbac_role_publications p WHERE p.role_id = r.id AND p.tenant_id = $1)))`
)

func listRoles(c *api.Call) error {
	if err := c.CanGlobally("admin.rbac.view"); err != nil {
		return err
	}
	super, err := Super(c)
	if err != nil {
		return err
	}
	tenant := c.Caller.Tenant
	found, err := shownRoles(c.Context(), c.DB, tenant == authz.DefaultTenant, asStored,
		`WHERE `+visible+` AND ($2 OR r.id <> ALL($3)) ORDER BY r.is_system DESC, r.name`, tenant, super, authz.ProtectedRoles)
	if err != nil {
		return err
	}
	// The provider counts the holders of a published role in every tenant.
	rows, err := c.DB.Query(c.Context(), `SELECT r.id, count(a.id) FROM rbac_roles r JOIN rbac_user_roles a ON a.role_id = r.id
		WHERE a.tenant_id = $1 OR $1 = 'default' AND r.audience <> 'provider' GROUP BY r.id`, tenant)
	if err != nil {
		return fmt.Errorf("count the holders of roles: %w", err)
	}
	counts := map[string]int{}
	var id string
	var n int
	if _, err = pgx.ForEachRow(rows, []any{&id, &n}, func() error { counts[id] = n; return nil }); err != nil {
		return fmt.Errorf("count the holders of roles: %w", err)
	}
	for i := range found {
		n := counts[found[i].ID]
		found[i].Users = &n
	}
	return c.JSON(http.StatusOK, map[string]any{"data": found, "meta": map[string]int{"total": len(found)}})
}

func readRole(c *api.Call) error {
	if err := c.CanGlobally("admin.rbac.view"); err != nil {
		return err
	}
	super, err := Super(c)
	if err != nil {
		return err
	}
	id, tenant := c.Param("id"), c.Caller.Tenant
	if !super && slices.Contains(authz.ProtectedRoles, id) {
		return errNoRole
	}
	found, err := shownRoles(c.Context(), c.DB, tenant == authz.DefaultTenant, "p.category, p.name", `WHERE `+visible+` AND r.id = $2`, tenant, id)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return errNoRole
	}
	// As in the list of assignments, a protected user is not among the holders.
	held, err := assignments(c.Context(), c.DB, `WHERE a.role_id = $1 AND a.tenant_id = $2 AND ($3 OR NOT `+protectedHolder+`) ORDER BY a.granted_at DESC`,
		id, tenant, super, authz.ProtectedRoles)
	if err != nil {
		return err
	}
	type holder struct {
		ID      string    `json:"assignment_id"`
		Scope   string    `json:"scope_type"`
		Target  *string   `json:"scope_target"`
		Granted web.Time  `json:"granted_at"`
		Expires *web.Time `json:"expires_at"`
		User    string    `json:"user_id"`
		Email   string    `json:"email"`
		Name    *string   `json:"name"`
		ByEmail *string   `json:"granted_by_email"`
	}
	holders := make([]holder, len(held))
	for i, a := range held {
		holders[i] = holder{a.ID, a.Scope, a.Target, a.Granted, a.Expires, a.User, a.Email, a.Name, a.ByEmail}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		shown
		Users []holder `json:"users"`
	}{found[0], holders}})
}

// mayDefine refuses everyone but a super admin: whoever defines a role can put
// any permission in it.
func mayDefine(c *api.Call) error {
	super, err := Super(c)
	if err != nil {
		return err
	}
	if !super {
		return api.Refuse(http.StatusForbidden, "Admin rights required")
	}
	return nil
}

func badRequest(format string, args ...any) error {
	return api.Refuse(http.StatusBadRequest, fmt.Sprintf(format, args...))
}

// parseWidgets reads which widgets a role hides. sent is false when the
// request leaves them alone, and nil hides none.
func parseWidgets(body map[string]any) (widgets []byte, sent bool) {
	v, sent := body["widget_overrides"]
	o, _ := v.(map[string]any)
	list, _ := o["hidden"].([]any)
	hidden := []string{}
	for _, w := range list {
		if s, ok := w.(string); ok {
			if s = strings.TrimSpace(s); s != "" && !slices.Contains(hidden, s) {
				hidden = append(hidden, s)
			}
		}
	}
	if len(hidden) == 0 {
		return nil, sent
	}
	widgets, _ = json.Marshal(map[string]any{"hidden": hidden})
	return widgets, sent
}

// parseDefaults reads the default scopes of a role. nil means everywhere.
func parseDefaults(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, badRequest("default_scopes must be an array")
	}
	type scope struct {
		Type   string `json:"scopeType"`
		Target string `json:"scopeTarget"`
	}
	scopes := []scope{}
	for _, v := range list {
		entry, ok := v.(map[string]any)
		if !ok {
			return nil, badRequest("Invalid default_scopes entry")
		}
		field := func(a, b string) any {
			if entry[a] != nil {
				return entry[a]
			}
			return entry[b]
		}
		kind, _ := field("scopeType", "scope_type").(string)
		if !slices.Contains([]string{authz.ScopeConnection, authz.ScopeNode, authz.ScopeVM, authz.ScopeTag, authz.ScopePool, authz.ScopeStorage}, kind) {
			shown := kind
			if v := field("scopeType", "scope_type"); v == nil {
				shown = "undefined"
			} else if kind == "" {
				shown = fmt.Sprint(v)
			}
			return nil, badRequest("Invalid default_scope scopeType: %s", shown)
		}
		target, _ := field("scopeTarget", "scope_target").(string)
		if target == "" {
			return nil, badRequest("scopeTarget is required for each default_scope")
		}
		if !(authz.Scope{Type: kind, Target: target}).Formed() {
			return nil, badRequest("scopeTarget does not name a %s", kind)
		}
		scopes = append(scopes, scope{kind, target})
	}
	if len(scopes) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(scopes)
	return raw, err
}

// publication is who a role of the provider is for. Without an audience it is
// an ordinary role of one tenant.
type publication struct {
	Audience *string
	All      bool
	Tenants  []string
}

// offered reports whether customer tenants get the role.
func (p publication) offered() bool { return p.is("service_desk") || p.is("tenant") }

func (p publication) is(audience string) bool { return p.Audience != nil && *p.Audience == audience }

func parsePublication(audience, all, tenants any) (publication, error) {
	p := publication{Tenants: []string{}}
	if audience != nil {
		name, _ := audience.(string)
		if !slices.Contains([]string{"provider", "service_desk", "tenant"}, name) {
			return p, badRequest("Unknown role audience: %v", audience)
		}
		p.Audience = &name
	}
	list, isList := tenants.([]any)
	if !p.offered() {
		if all == true || len(list) > 0 {
			return p, badRequest("Only service desk and tenant roles can be published to tenants")
		}
		return p, nil
	}
	if !isList && tenants != nil {
		return p, badRequest("published_tenants must be a list of tenant ids")
	}
	for _, v := range list {
		if s, ok := v.(string); ok {
			if s = strings.TrimSpace(s); s != "" && !slices.Contains(p.Tenants, s) {
				p.Tenants = append(p.Tenants, s)
			}
		}
	}
	if slices.Contains(p.Tenants, authz.DefaultTenant) {
		return p, badRequest("A published role cannot be published to the provider tenant")
	}
	if p.All = all == true; p.All {
		p.Tenants = []string{}
	}
	return p, nil
}

func (p publication) checkTenants(ctx context.Context, db DB) error {
	rows, err := db.Query(ctx, `SELECT id FROM tenants WHERE id = ANY($1) AND id <> 'default'`, p.Tenants)
	if err != nil {
		return fmt.Errorf("look up the tenants: %w", err)
	}
	known, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("look up the tenants: %w", err)
	}
	for _, t := range p.Tenants {
		if !slices.Contains(known, t) {
			return badRequest("Unknown tenant: %s", t)
		}
	}
	return nil
}

// checkCeiling refuses a role for customer tenants with a permission that
// their administrator could not have. The refusal has its own audit record,
// which is written outside the transaction that it ends.
func checkCeiling(c *api.Call, db DB, p publication, permissions []string, name string) error {
	if !p.offered() {
		return nil
	}
	rows, err := db.Query(c.Context(), `SELECT p.name FROM rbac_role_permissions rp JOIN rbac_permissions p ON p.id = rp.permission_id WHERE rp.role_id = 'role_tenant_admin'`)
	if err != nil {
		return fmt.Errorf("read the permissions of tenant administrators: %w", err)
	}
	allowed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read the permissions of tenant administrators: %w", err)
	}
	var ceiling authz.Grants
	everywhere := authz.Scope{Type: authz.ScopeGlobal}
	ceiling.Add(everywhere, append(allowed, networkIdentity...)...)
	over := ceiling.Missing(permissions, []authz.Scope{everywhere})
	if len(over) == 0 {
		return nil
	}
	slices.SortFunc(over, byName)
	over = slices.Compact(over)
	if _, err := c.Audit.Record(c.Context(), audit.Entry{
		Action: "rbac_role_ceiling_refused", Category: "security", ResourceType: "rbac_role", ResourceName: name,
		Status: audit.Failure, Details: map[string]any{"audience": p.Audience, "permissions": over},
	}); err != nil {
		return err
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
		Error       string   `json:"error"`
		Code        string   `json:"code"`
		Permissions []string `json:"permissions"`
	}{"These permissions cannot be given to a role published to tenants: " + strings.Join(over, ", "), "PERMISSION_CEILING", over}}
}

func texts(v any) ([]string, bool) {
	list, ok := v.([]any)
	out := []string{}
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out, ok
}

func nameTaken(ctx context.Context, db DB, name string, tenant *string, except string) error {
	var taken bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_roles WHERE name = $1 AND tenant_id = $2 AND id <> $3)`, name, tenant, except).Scan(&taken); err != nil {
		return fmt.Errorf("look for the name of a role: %w", err)
	}
	if taken {
		return badRequest("A role with this name already exists")
	}
	return nil
}

func setPermissions(ctx context.Context, tx pgx.Tx, role string, permissions []string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT $1, p FROM unnest($2::text[]) WITH ORDINALITY AS u (p, n) ORDER BY n ON CONFLICT DO NOTHING`, role, permissions); err != nil {
		return fmt.Errorf("set the permissions of a role: %w", err)
	}
	return nil
}

func publish(ctx context.Context, tx pgx.Tx, role string, tenants []string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO rbac_role_publications (role_id, tenant_id) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, role, tenants); err != nil {
		return fmt.Errorf("publish a role: %w", err)
	}
	return nil
}

func addRole(c *api.Call) error {
	if err := mayDefine(c); err != nil {
		return err
	}
	body, err := readBody(c)
	if err != nil {
		return err
	}
	name, _ := body["name"].(string)
	if name = strings.TrimSpace(name); name == "" {
		return badRequest("Role name is required")
	}
	defaults, err := parseDefaults(body["default_scopes"])
	if err != nil {
		return err
	}
	p, err := parsePublication(body["audience"], body["publish_all"], body["published_tenants"])
	if err != nil {
		return err
	}
	var description *string
	if truthy(body["description"]) {
		s, ok := body["description"].(string)
		if !ok {
			return api.Refuse(http.StatusInternalServerError, "The description must be text")
		}
		description = &s
	}
	color := "#6366f1"
	if truthy(body["color"]) {
		var ok bool
		if color, ok = body["color"].(string); !ok {
			return api.Refuse(http.StatusInternalServerError, "The color must be text")
		}
	}
	widgets, _ := parseWidgets(body)
	permissions, _ := texts(body["permissions"])
	id, tenant, at := "role_"+ids.Nano(12), c.Caller.Tenant, time.Now().UTC().Truncate(time.Millisecond)

	var added shown
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		if err := nameTaken(ctx, tx, name, &tenant, ""); err != nil {
			return err
		}
		if p.Audience != nil {
			if tenant != authz.DefaultTenant {
				return badRequest("Catalogue roles are created from the provider tenant")
			}
			if err := checkCeiling(c, tx, p, permissions, name); err != nil {
				return err
			}
			if err := p.checkTenants(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rbac_roles (id, name, description, is_system, color, widget_overrides, default_scopes, tenant_id, audience, publish_all, created_at, updated_at)
			VALUES ($1, $2, $3, false, $4, $5, $6, $7, $8, $9, $10, $10)`, id, name, description, color, widgets, defaults, tenant, p.Audience, p.All, at); err != nil {
			return fmt.Errorf("add a role: %w", err)
		}
		if err := publish(ctx, tx, id, p.Tenants); err != nil {
			return err
		}
		if err := setPermissions(ctx, tx, id, permissions); err != nil {
			return err
		}
		details := map[string]any{"permissions": len(permissions)}
		if p.Audience != nil {
			details["audience"], details["publish_all"], details["published_tenants"] = p.Audience, p.All, p.Tenants
		}
		if _, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "rbac_role_created", Category: "security", ResourceType: "rbac_role", ResourceID: id, ResourceName: name, Details: details}); err != nil {
			return err
		}
		var err error
		added, err = shownRole(ctx, tx, id)
		return err
	})
	if err != nil {
		return err
	}
	none := 0
	added.Users = &none
	return c.JSON(http.StatusCreated, map[string]any{"data": added})
}

func shownRole(ctx context.Context, db DB, id string) (shown, error) {
	found, err := shownRoles(ctx, db, true, asStored, `WHERE r.id = $1`, id)
	if err != nil {
		return shown{}, err
	}
	if len(found) == 0 {
		return shown{}, errNoRole
	}
	return found[0], nil
}

// ownRole returns a built-in role or one of the caller's tenant, locked.
func ownRole(c *api.Call, tx pgx.Tx) (*role, error) {
	if _, err := tx.Exec(c.Context(), `SELECT 1 FROM rbac_roles WHERE id = $1 FOR UPDATE`, c.Param("id")); err != nil {
		return nil, fmt.Errorf("lock a role: %w", err)
	}
	r, err := loadRole(c.Context(), tx, c.Param("id"))
	if err != nil {
		return nil, err
	}
	if r == nil || r.tenant != nil && *r.tenant != c.Caller.Tenant {
		return nil, errNoRole
	}
	return r, nil
}

// lost is how many assignments a tenant loses.
type lost struct {
	Tenant string `json:"tenant_id"`
	Name   string `json:"tenant_name"`
	Count  int    `json:"count"`
}

// revokedBy lists the assignments that end when a role is only published to p.
func revokedBy(ctx context.Context, db DB, role string, p publication) ([]lost, error) {
	if p.offered() && p.All {
		return nil, nil
	}
	rows, err := db.Query(ctx, `SELECT a.tenant_id, coalesce(t.name, a.tenant_id), count(*) FROM rbac_user_roles a LEFT JOIN tenants t ON t.id = a.tenant_id
		WHERE a.role_id = $1 AND a.tenant_id <> 'default' AND a.tenant_id <> ALL($2) GROUP BY 1, 2`, role, p.Tenants)
	if err != nil {
		return nil, fmt.Errorf("count the assignments of a role: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[lost])
	if err != nil {
		return nil, fmt.Errorf("count the assignments of a role: %w", err)
	}
	slices.SortFunc(found, func(a, b lost) int { return byName(a.Name, b.Name) })
	return found, nil
}

func changeRole(c *api.Call) error {
	if err := mayDefine(c); err != nil {
		return err
	}
	var changed shown
	err := c.Tx(func(tx pgx.Tx) error {
		r, err := ownRole(c, tx)
		if err != nil {
			return err
		}
		var raw json.RawMessage
		if err := c.Decode(&raw); err != nil {
			return err
		}
		if err := applyRole(c, tx, r, raw); err != nil {
			return err
		}
		changed, err = shownRole(c.Context(), tx, r.id)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": changed})
}

func applyRole(c *api.Call, tx pgx.Tx, r *role, raw []byte) error {
	ctx := c.Context()
	var body map[string]any
	fields := fieldsOf(raw)
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	has := func(field string) bool { _, ok := body[field]; return ok }

	// Who the role is for. What the request leaves out stays as it is.
	publishing := has("audience") || has("publish_all") || has("published_tenants")
	var p publication
	var revoked []lost
	if publishing {
		if r.system || r.tenant == nil || *r.tenant != authz.DefaultTenant {
			return badRequest("Only a custom role of the provider tenant can be published")
		}
		audience, all, tenants := body["audience"], body["publish_all"], body["published_tenants"]
		if has("audience") && audience == nil && r.audience != nil {
			return badRequest("A catalogue role cannot go back to a single-tenant role")
		}
		if !has("audience") && r.audience != nil {
			audience = *r.audience
		}
		if audience == "service_desk" || audience == "tenant" {
			if all == nil {
				all = r.publishAll
			}
			if tenants == nil {
				list := make([]any, len(r.published))
				for i, t := range r.published {
					list[i] = t
				}
				tenants = list
			}
		}
		var err error
		if p, err = parsePublication(audience, all, tenants); err != nil {
			return err
		}
		if r.is("service_desk") && !p.is("service_desk") {
			var held int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM rbac_service_desk_assignments WHERE role_id = $1`, r.id).Scan(&held); err != nil {
				return fmt.Errorf("count the service desk assignments of a role: %w", err)
			}
			if held > 0 {
				return badRequest("This role has %d service desk assignment(s). Remove them first.", held)
			}
		}
		if err := p.checkTenants(ctx, tx); err != nil {
			return err
		}
	} else {
		p = publication{Audience: r.audience, All: r.publishAll, Tenants: r.published}
	}

	name := r.name
	if truthy(body["name"]) {
		var ok bool
		if name, ok = body["name"].(string); !ok {
			return api.Refuse(http.StatusInternalServerError, "The name must be text")
		}
	}
	permissions, replace := texts(body["permissions"])
	if !replace {
		permissions = r.permissions
	}
	if !r.system && (publishing || replace) {
		if err := checkCeiling(c, tx, p, permissions, name); err != nil {
			return err
		}
	}
	if publishing && p.Audience != nil {
		var err error
		if revoked, err = revokedBy(ctx, tx, r.id, p); err != nil {
			return err
		}
		if len(revoked) > 0 && body["confirm_revoke"] != true {
			return &api.Refusal{Status: http.StatusConflict, Body: struct {
				Error   string `json:"error"`
				Code    string `json:"code"`
				Revoked []lost `json:"revoked"`
			}{"Changing the publication revokes assignments in these tenants", "REVOKE_CONFIRMATION_REQUIRED", revoked}}
		}
	}
	if r.system && (has("name") || has("description") || has("color") || has("default_scopes") || replace) {
		// Hiding widgets gives no right, so that much is allowed.
		return badRequest("Cannot modify a system role")
	}
	defaults, err := parseDefaults(body["default_scopes"])
	if err != nil {
		return err
	}
	if name != r.name {
		if err := nameTaken(ctx, tx, name, r.tenant, r.id); err != nil {
			return err
		}
	}

	set, args := "updated_at = $2", []any{r.id, time.Now().UTC().Truncate(time.Millisecond)}
	add := func(column string, v any) {
		args = append(args, v)
		set += fmt.Sprintf(", %s = $%d", column, len(args))
	}
	for _, field := range []string{"name", "description", "color"} {
		if !has(field) {
			continue
		}
		s, ok := body[field].(string)
		switch {
		case ok:
			add(field, s)
		case body[field] == nil && field != "name":
			add(field, nil)
		default:
			return api.Refuse(http.StatusInternalServerError, "The "+field+" must be text")
		}
	}
	if widgets, sent := parseWidgets(body); sent {
		add("widget_overrides", widgets)
	}
	if has("default_scopes") {
		add("default_scopes", defaults)
	}
	if publishing {
		add("audience", p.Audience)
		add("publish_all", p.All)
	}
	if _, err := tx.Exec(ctx, `UPDATE rbac_roles SET `+set+` WHERE id = $1`, args...); err != nil {
		return fmt.Errorf("change a role: %w", err)
	}
	if replace {
		if _, err := tx.Exec(ctx, `DELETE FROM rbac_role_permissions WHERE role_id = $1`, r.id); err != nil {
			return fmt.Errorf("clear the permissions of a role: %w", err)
		}
		if err := setPermissions(ctx, tx, r.id, permissions); err != nil {
			return err
		}
	}
	if publishing {
		if err := republish(c, tx, r, p, name, revoked); err != nil {
			return err
		}
	}
	_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "rbac_role_updated", Category: "security", ResourceType: "rbac_role", ResourceID: r.id, ResourceName: name, Details: map[string]any{"changes": fields}})
	return err
}

// republish moves the publication of a role, and ends the assignments in the
// tenants that no longer have it.
func republish(c *api.Call, tx pgx.Tx, r *role, p publication, name string, revoked []lost) error {
	ctx := c.Context()
	if _, err := tx.Exec(ctx, `DELETE FROM rbac_role_publications WHERE role_id = $1`, r.id); err != nil {
		return fmt.Errorf("take back the publication of a role: %w", err)
	}
	if err := publish(ctx, tx, r.id, p.Tenants); err != nil {
		return err
	}
	type count struct {
		Tenant string `json:"tenant_id"`
		Count  int    `json:"count"`
	}
	counts, from := make([]count, len(revoked)), make([]string, len(revoked))
	for i, l := range revoked {
		counts[i], from[i] = count{l.Tenant, l.Count}, l.Tenant
	}
	if _, err := tx.Exec(ctx, `DELETE FROM rbac_user_roles WHERE role_id = $1 AND tenant_id = ANY($2) AND NOT starts_with(id, $3)`, r.id, from, deskPrefix); err != nil {
		return fmt.Errorf("revoke the assignments of a role: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT id FROM rbac_service_desk_assignments WHERE role_id = $1 ORDER BY ctid`, r.id)
	if err != nil {
		return fmt.Errorf("list the service desk assignments of a role: %w", err)
	}
	desks, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the service desk assignments of a role: %w", err)
	}
	added, removed := []string{}, []string{}
	for _, id := range desks {
		a, r, err := syncDesk(ctx, tx, id)
		if err != nil {
			return err
		}
		added, removed = append(added, a...), append(removed, r...)
	}
	without := func(a, b []string) []string {
		out := []string{}
		for _, t := range a {
			if !slices.Contains(b, t) {
				out = append(out, t)
			}
		}
		return out
	}
	_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{
		Action: "rbac_role_publication_changed", Category: "security", ResourceType: "rbac_role", ResourceID: r.id, ResourceName: name,
		Details: map[string]any{
			"audience": p.Audience, "publish_all": p.All, "tenants_added": without(p.Tenants, r.published), "tenants_removed": without(r.published, p.Tenants),
			"revoked": counts, "service_desk_added": added, "service_desk_removed": removed,
		},
	})
	return err
}

// fieldsOf lists the fields of a JSON object in the order they were sent.
func fieldsOf(raw []byte) []string {
	fields := []string{}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return fields
	}
	for d.More() {
		t, err := d.Token()
		name, ok := t.(string)
		var skip json.RawMessage
		if err != nil || !ok || d.Decode(&skip) != nil {
			break
		}
		if !slices.Contains(fields, name) {
			fields = append(fields, name)
		}
	}
	return fields
}

func removeRole(c *api.Call) error {
	if err := mayDefine(c); err != nil {
		return err
	}
	err := c.Tx(func(tx pgx.Tx) error {
		r, err := ownRole(c, tx)
		if err != nil {
			return err
		}
		if r.system {
			return badRequest("Cannot delete a system role")
		}
		var held int
		if err := tx.QueryRow(c.Context(), `SELECT (SELECT count(*) FROM rbac_user_roles WHERE role_id = $1) + (SELECT count(*) FROM rbac_service_desk_assignments WHERE role_id = $1)`, r.id).Scan(&held); err != nil {
			return fmt.Errorf("count the holders of a role: %w", err)
		}
		if held > 0 {
			return badRequest("This role is assigned to %d user(s). Remove the assignments first.", held)
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM rbac_roles WHERE id = $1`, r.id); err != nil {
			return fmt.Errorf("delete a role: %w", err)
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "rbac_role_deleted", Category: "security", ResourceType: "rbac_role", ResourceID: r.id, ResourceName: r.name})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}
