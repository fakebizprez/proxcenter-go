package rbac

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// assignment is a stored assignment with the names around it.
type assignment struct {
	ID        string
	User      string
	Email     string
	Name      *string
	Role      string
	RoleName  string
	Color     *string
	System    bool
	Audience  *string
	Tenant    string
	TenantIs  *string // its name
	Scope     string
	Target    *string
	By        *string
	ByEmail   *string
	Granted   web.Time
	Expires   *web.Time
	Sensitive bool // has a network identity permission
}

const assignmentSQL = `SELECT a.id, u.id, u.email, u.name, r.id, r.name, r.color, r.is_system, r.audience, a.tenant_id, t.name, a.scope_type, a.scope_target,
		a.granted_by, g.email, a.granted_at, a.expires_at,
		EXISTS (SELECT 1 FROM rbac_role_permissions p WHERE p.role_id = r.id AND p.permission_id IN ('vm.config.nic.mac', 'vm.config.nic.vlan'))
	FROM rbac_user_roles a JOIN users u ON u.id = a.user_id JOIN rbac_roles r ON r.id = a.role_id
	LEFT JOIN tenants t ON t.id = a.tenant_id LEFT JOIN users g ON g.id = a.granted_by `

// protectedHolder tells whether the user of an assignment has one of the
// protected roles, which are the argument $4.
const protectedHolder = `EXISTS (SELECT 1 FROM rbac_user_roles p WHERE p.user_id = a.user_id AND p.role_id = ANY($4)
	AND (p.expires_at IS NULL OR p.expires_at > now() AT TIME ZONE 'UTC'))`

func assignments(ctx context.Context, db DB, where string, args ...any) ([]assignment, error) {
	rows, err := db.Query(ctx, assignmentSQL+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list assignments: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[assignment])
	if err != nil {
		return nil, fmt.Errorf("list assignments: %w", err)
	}
	return found, nil
}

// desk reports whether the assignment belongs to the provider's service desk,
// so that the ordinary routes must not change it.
func (a assignment) desk(tenant string) bool {
	return strings.HasPrefix(a.ID, deskPrefix) || tenant != authz.DefaultTenant && a.Audience != nil && *a.Audience == "service_desk"
}

// readsAll reports whether the caller sees the assignments of other users.
// Everyone sees their own.
func readsAll(c *api.Call) (bool, error) {
	if c.Caller.Kind == principal.Token {
		return true, c.CanGlobally("admin.rbac.view")
	}
	g, err := c.Grants()
	return g.CanGlobally("admin.users.view") || g.CanGlobally("admin.rbac.view"), err
}

func listAssignments(c *api.Call) error {
	all, err := readsAll(c)
	if err != nil {
		return err
	}
	super, err := Super(c)
	if err != nil {
		return err
	}
	user, role, tenant := c.R.URL.Query().Get("user_id"), c.R.URL.Query().Get("role_id"), c.Caller.Tenant
	found := []assignment{}
	if all || user == "" || user == c.Caller.UserID {
		if !all {
			user = c.Caller.UserID
		}
		// The provider sees every tenant. Nobody but a super admin sees protected
		// roles, or anything about who holds one.
		if found, err = assignments(c.Context(), c.DB, `WHERE ($1 = 'default' OR a.tenant_id = $1) AND ($2 = '' OR a.user_id = $2) AND ($3 = '' OR a.role_id = $3)
			AND ($5 OR a.role_id <> ALL($4) AND NOT `+protectedHolder+`)
			ORDER BY a.granted_at DESC`, tenant, user, role, authz.ProtectedRoles, super); err != nil {
			return err
		}
	}
	if super && tenant != authz.DefaultTenant {
		// Their role is in the provider's tenant, so members of this one would
		// seem to have none.
		admins, err := assignments(c.Context(), c.DB, `WHERE a.role_id = $1 AND a.tenant_id <> $2 AND (a.expires_at IS NULL OR a.expires_at > now() AT TIME ZONE 'UTC')
			AND EXISTS (SELECT 1 FROM user_tenants m WHERE m.user_id = a.user_id AND m.tenant_id = $2) AND ($3 = '' OR a.user_id = $3) ORDER BY a.ctid DESC`, authz.SuperAdminRole, tenant, user)
		if err != nil {
			return err
		}
		found = append(admins, found...)
	}

	type person struct {
		ID    string  `json:"id"`
		Email string  `json:"email"`
		Name  *string `json:"name"`
	}
	type named struct {
		ID     string  `json:"id"`
		Name   string  `json:"name"`
		Color  *string `json:"color"`
		System bool    `json:"is_system"`
	}
	type row struct {
		ID         string    `json:"id"`
		User       person    `json:"user"`
		Role       named     `json:"role"`
		Tenant     string    `json:"tenant_id"`
		TenantName *string   `json:"tenant_name"`
		ManagedBy  *string   `json:"managed_by"`
		Scope      string    `json:"scope_type"`
		Target     *string   `json:"scope_target"`
		Granted    web.Time  `json:"granted_at"`
		ByEmail    *string   `json:"granted_by_email"`
		Expires    *web.Time `json:"expires_at"`
	}
	data := make([]row, len(found))
	for i, a := range found {
		data[i] = row{a.ID, person{a.User, a.Email, a.Name}, named{a.Role, a.RoleName, a.Color, a.System}, a.Tenant, a.TenantIs, nil, a.Scope, a.Target, a.Granted, a.ByEmail, a.Expires}
		if a.desk(tenant) {
			desk := "service_desk"
			data[i].ManagedBy = &desk
		}
	}
	return c.JSON(http.StatusOK, map[string]any{"data": data, "meta": map[string]int{"total": len(data)}})
}

var errNoAssignment = api.Refuse(http.StatusNotFound, "Assignment not found")

// find returns an assignment of the caller's tenant, or of any tenant for the
// provider. In a transaction it is locked.
func find(c *api.Call, db DB) (assignment, error) {
	lock := ""
	if _, ok := db.(pgx.Tx); ok {
		lock = " FOR UPDATE OF a"
	}
	found, err := assignments(c.Context(), db, `WHERE a.id = $1 AND ($2 = 'default' OR a.tenant_id = $2)`+lock, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return assignment{}, err
	}
	if len(found) == 0 {
		return assignment{}, errNoAssignment
	}
	return found[0], nil
}

// hideProtected refuses an assignment that only a super admin may know of.
func hideProtected(c *api.Call, db DB, a assignment) error {
	super, err := Super(c)
	if err != nil || super {
		return err
	}
	if slices.Contains(authz.ProtectedRoles, a.Role) {
		return errNoAssignment
	}
	if err := Untouchable(c, db, a.User); err == errNoUser {
		return errNoAssignment
	} else if err != nil {
		return err
	}
	return nil
}

func readAssignment(c *api.Call) error {
	all, err := readsAll(c)
	if err != nil {
		return err
	}
	a, err := find(c, c.DB)
	if err != nil {
		return err
	}
	if !all && a.User != c.Caller.UserID {
		return errNoAssignment
	}
	if err := hideProtected(c, c.DB, a); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		ID       string    `json:"id"`
		User     string    `json:"user_id"`
		Role     string    `json:"role_id"`
		Scope    string    `json:"scope_type"`
		Target   *string   `json:"scope_target"`
		Tenant   string    `json:"tenant_id"`
		By       *string   `json:"granted_by"`
		Granted  web.Time  `json:"granted_at"`
		Expires  *web.Time `json:"expires_at"`
		Email    string    `json:"user_email"`
		Name     *string   `json:"user_name"`
		RoleName string    `json:"role_name"`
		Color    *string   `json:"role_color"`
		ByEmail  *string   `json:"granted_by_email"`
	}{a.ID, a.User, a.Role, a.Scope, a.Target, a.Tenant, a.By, a.Granted, a.Expires, a.Email, a.Name, a.RoleName, a.Color, a.ByEmail}})
}

// mayAssign refuses a caller who may not grant roles at all.
func mayAssign(c *api.Call) error {
	if c.Caller.Kind == principal.Token {
		return c.CanGlobally("admin.rbac")
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !g.CanGlobally("admin.rbac") {
		return api.Refuse(http.StatusForbidden, "Admin rights required")
	}
	return nil
}

// notOneself refuses a change to the roles of the caller, or of whoever made
// the token.
func notOneself(c *api.Call, user, verb string) error {
	switch {
	case c.Caller.Kind == principal.Token && user == c.Caller.CreatorID:
		return api.Refuse(http.StatusBadRequest, "An API token cannot "+verb+" the roles of its creator")
	case c.Caller.Kind == principal.Session && user == c.Caller.UserID:
		return api.Refuse(http.StatusBadRequest, "You cannot "+verb+" your own roles")
	}
	return nil
}

var scopeTypes = []string{authz.ScopeGlobal, authz.ScopeConnection, authz.ScopeNode, authz.ScopeVM, authz.ScopeTag, authz.ScopePool, authz.ScopeStorage, authz.ScopeK8sCluster, authz.ScopeK8sProject, authz.ScopeInherit}

// scopeParts is of how many parts a target is: connection, node, kind and number.
var scopeParts = map[string]int{authz.ScopeConnection: 1, authz.ScopeNode: 2, authz.ScopeStorage: 2, authz.ScopeVM: 4}

// names reports whether a target has the form of its kind of scope. Lists read
// its parts by their place, so another form would show more there than the check
// of the giver allows.
func names(kind, target string) bool {
	parts, fixed := scopeParts[kind]
	all := strings.Split(target, ":")
	return !fixed || len(all) == parts && !slices.Contains(all, "")
}

// parseScope checks a scope. Global and inherited ones have no target.
func parseScope(kind, target any) (authz.Scope, error) {
	s := authz.Scope{}
	s.Type, _ = kind.(string)
	if !slices.Contains(scopeTypes, s.Type) {
		return s, api.Refuse(http.StatusBadRequest, "Invalid scope_type")
	}
	if s.Type == authz.ScopeGlobal || s.Type == authz.ScopeInherit {
		return s, nil
	}
	if !truthy(target) {
		return s, api.Refuse(http.StatusBadRequest, "scope_target is required for this scope type")
	}
	var ok bool
	if s.Target, ok = target.(string); !ok {
		return s, api.Refuse(http.StatusInternalServerError, "scope_target must be text")
	}
	if !names(s.Type, s.Target) {
		return s, api.Refuse(http.StatusBadRequest, "scope_target does not name a "+s.Type)
	}
	return s, nil
}

// checkKubernetes refuses a cluster or project of another tenant.
func checkKubernetes(ctx context.Context, db DB, s authz.Scope, tenant string) error {
	table, what := "", ""
	switch s.Type {
	case authz.ScopeK8sCluster:
		table, what = "kubernetes_clusters", "cluster"
	case authz.ScopeK8sProject:
		table, what = "k8s_projects", "project"
	default:
		return nil
	}
	var found bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` WHERE id = $1 AND tenant_id = $2)`, s.Target, tenant).Scan(&found); err != nil {
		return fmt.Errorf("look up a Kubernetes %s: %w", what, err)
	}
	if !found {
		return api.Refuse(http.StatusBadRequest, "Kubernetes "+what+" not found in this tenant")
	}
	return nil
}

// optional is the target of a scope as the database has it.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// truthy tells whether JavaScript treats a decoded value as true.
func truthy(v any) bool {
	if n, ok := v.(json.Number); ok {
		f, _ := n.Float64()
		return f != 0
	}
	return v != nil && v != "" && v != false
}

// parseExpiry reads a date. Nothing means that a grant never ends.
func parseExpiry(v any) (*web.Time, bool) {
	if !truthy(v) {
		return nil, true
	}
	s, _ := v.(string)
	at, err := audit.ParseDate(s)
	if err != nil {
		return nil, false
	}
	return &web.Time{Time: at}, true
}

func at(t *web.Time) *time.Time {
	if t == nil {
		return nil
	}
	return &t.Time
}

// laterEnd reports whether a grant lasts longer than before.
func laterEnd(before, after *web.Time) bool {
	return before != nil && (after == nil || after.After(before.Time))
}

var errBadDate = api.Refuse(http.StatusInternalServerError, "expires_at is not a date")

func readBody(c *api.Call) (map[string]any, error) {
	var body map[string]any
	if err := c.Decode(&body); err != nil {
		return nil, err
	}
	if body == nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	return body, nil
}

func assign(c *api.Call) error {
	if err := mayAssign(c); err != nil {
		return err
	}
	body, err := readBody(c)
	if err != nil {
		return err
	}
	if !truthy(body["user_id"]) || !truthy(body["role_id"]) {
		return api.Refuse(http.StatusBadRequest, "user_id and role_id are required")
	}
	g := Grant{Tenant: c.Caller.Tenant}
	var ok1, ok2 bool
	g.User, ok1 = body["user_id"].(string)
	g.Role, ok2 = body["role_id"].(string)
	if !ok1 || !ok2 {
		return api.Refuse(http.StatusInternalServerError, "user_id and role_id must be text")
	}
	// Only the provider grants in other tenants. For anyone else the field does
	// nothing.
	if to, _ := body["tenant_id"].(string); to != "" && g.Tenant == authz.DefaultTenant {
		g.Tenant = to
	}

	var a assignment
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		if g.Tenant != c.Caller.Tenant {
			var known bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1 AND enabled)`, g.Tenant).Scan(&known); err != nil {
				return fmt.Errorf("look up a tenant: %w", err)
			}
			if !known {
				return api.Refuse(http.StatusNotFound, "Tenant not found")
			}
		}
		if err := notOneself(c, g.User, "change"); err != nil {
			return err
		}
		r, err := checkRole(c, tx, g)
		if err != nil {
			return err
		}
		kind := body["scope_type"]
		if !truthy(kind) {
			kind = authz.ScopeInherit
		}
		if g.Scope, err = parseScope(kind, body["scope_target"]); err != nil {
			return err
		}
		if err := checkKubernetes(ctx, tx, g.Scope, g.Tenant); err != nil {
			return err
		}
		if err := holdsAll(c, tx, r.permissions, authz.RoleScopes(g.Scope, r.defaults)); err != nil {
			return err
		}
		// Locked by a statement of its own: the next one then sees what a request
		// that came first has added.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, g.User); err != nil {
			return fmt.Errorf("lock a user: %w", err)
		}
		var email string
		var member, exists bool
		err = tx.QueryRow(ctx, `SELECT email,
				EXISTS (SELECT 1 FROM user_tenants WHERE user_id = u.id AND tenant_id = $2)
				OR EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = u.id AND role_id = $3 AND (expires_at IS NULL OR expires_at > now() AT TIME ZONE 'UTC')),
				EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = u.id AND role_id = $4 AND scope_type = $5 AND scope_target IS NOT DISTINCT FROM $6 AND tenant_id = $2)
			FROM users u WHERE id = $1`, g.User, g.Tenant, authz.SuperAdminRole, g.Role, g.Scope.Type, optional(g.Scope.Target)).Scan(&email, &member, &exists)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errNoUser
		case err != nil:
			return fmt.Errorf("look up a user: %w", err)
		case !member:
			return api.Refuse(http.StatusBadRequest, "The user is not a member of this tenant")
		case exists:
			return api.Refuse(http.StatusBadRequest, "This assignment already exists")
		}
		a = assignment{ID: "assign_" + ids.Nano(12), Granted: web.Time{Time: time.Now().UTC().Truncate(time.Millisecond)}}
		var ok bool
		if a.Expires, ok = parseExpiry(body["expires_at"]); !ok {
			return errBadDate
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_by, granted_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, nullif($7, ''), $8, $9)`,
			a.ID, g.User, g.Role, g.Scope.Type, optional(g.Scope.Target), g.Tenant, c.Caller.UserID, a.Granted.Time, at(a.Expires)); err != nil {
			return fmt.Errorf("add an assignment: %w", err)
		}
		_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{
			Action: "rbac_role_assigned", Category: "security", ResourceType: "user", ResourceID: g.User, ResourceName: email,
			Details: map[string]any{"role_name": r.name, "role_id": g.Role, "scope_type": g.Scope.Type, "scope_target": optional(g.Scope.Target), "tenant_id": g.Tenant},
		})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": struct {
		ID      string    `json:"id"`
		User    string    `json:"user_id"`
		Role    string    `json:"role_id"`
		Tenant  string    `json:"tenant_id"`
		Scope   string    `json:"scope_type"`
		Target  *string   `json:"scope_target"`
		Granted web.Time  `json:"granted_at"`
		Expires *web.Time `json:"expires_at"`
	}{a.ID, g.User, g.Role, g.Tenant, g.Scope.Type, optional(g.Scope.Target), a.Granted, a.Expires}})
}

// findToChange returns an assignment the caller may change or revoke.
func findToChange(c *api.Call, tx pgx.Tx, verb string) (assignment, error) {
	a, err := find(c, tx)
	if err != nil {
		return a, err
	}
	if a.desk(c.Caller.Tenant) {
		return a, &api.Refusal{Status: http.StatusConflict, Body: struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}{"This assignment is managed by the provider service desk", "SERVICE_DESK_MANAGED"}}
	}
	if err := hideProtected(c, tx, a); err != nil {
		return a, err
	}
	return a, notOneself(c, a.User, verb)
}

func revokeAssignment(c *api.Call) error {
	if err := mayAssign(c); err != nil {
		return err
	}
	err := c.Tx(func(tx pgx.Tx) error {
		a, err := findToChange(c, tx, "revoke")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM rbac_user_roles WHERE id = $1`, a.ID); err != nil {
			return fmt.Errorf("revoke an assignment: %w", err)
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{
			Action: "rbac_role_revoked", Category: "security", ResourceType: "user", ResourceID: a.User, ResourceName: a.Email,
			Details: map[string]any{"role_name": a.RoleName, "role_id": a.Role, "scope_type": a.Scope, "scope_target": a.Target},
		})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}

// includes reports whether everything in the inner scope is in the outer one,
// as far as the ids tell.
func includes(outer, inner authz.Scope) bool {
	if outer.Type == authz.ScopeGlobal || outer == inner {
		return true
	}
	if outer.Target == "" || !strings.HasPrefix(inner.Target, outer.Target+":") {
		return false
	}
	switch outer.Type {
	case authz.ScopeConnection:
		return slices.Contains([]string{authz.ScopeNode, authz.ScopeVM, authz.ScopeStorage}, inner.Type)
	case authz.ScopeNode:
		return inner.Type == authz.ScopeVM
	}
	return false
}

func changeAssignment(c *api.Call) error {
	if err := mayAssign(c); err != nil {
		return err
	}
	body, err := readBody(c)
	if err != nil {
		return err
	}
	var a assignment
	err = c.Tx(func(tx pgx.Tx) error {
		if a, err = findToChange(c, tx, "change"); err != nil {
			return err
		}
		return applyChange(c, tx, &a, body)
	})
	if err != nil {
		return err
	}
	type user struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	type named struct {
		ID    string  `json:"id"`
		Name  string  `json:"name"`
		Color *string `json:"color"`
	}
	return c.JSON(http.StatusOK, map[string]any{"data": struct {
		ID      string    `json:"id"`
		User    user      `json:"user"`
		Role    named     `json:"role"`
		Scope   string    `json:"scope_type"`
		Target  *string   `json:"scope_target"`
		Expires *web.Time `json:"expires_at"`
	}{a.ID, user{a.User, a.Email}, named{a.Role, a.RoleName, a.Color}, a.Scope, a.Target, a.Expires}})
}

// applyChange writes the fields of a request into an assignment. Whatever gives
// the user more than before needs a caller who holds it: another role, a scope
// outside the old one, or a later end.
func applyChange(c *api.Call, tx pgx.Tx, a *assignment, body map[string]any) error {
	ctx, old := c.Context(), *a
	newRole, setRole := body["role_id"]
	newType, setType := body["scope_type"]
	newTarget, setTarget := body["scope_target"]
	newExpiry, setExpiry := body["expires_at"]

	role := a.Role
	if setRole {
		var ok bool
		if role, ok = newRole.(string); !ok {
			return api.Refuse(http.StatusInternalServerError, "role_id must be text")
		}
		if _, err := checkRole(c, tx, Grant{Role: role, Tenant: a.Tenant, User: a.User}); err != nil {
			return err
		}
	}
	from := authz.Scope{Type: a.Scope}
	if a.Target != nil {
		from.Target = *a.Target
	}
	to := from
	if setType || setTarget {
		if newType == nil {
			newType = a.Scope
		}
		if !setTarget {
			newTarget = from.Target
		}
		var err error
		if to, err = parseScope(newType, newTarget); err != nil {
			return err
		}
		if err := checkKubernetes(ctx, tx, to, a.Tenant); err != nil {
			return err
		}
	}
	super, err := Super(c)
	if err != nil {
		return err
	}
	if setExpiry {
		var ok bool
		if a.Expires, ok = parseExpiry(newExpiry); !ok {
			return errBadDate
		}
	}
	if a.Sensitive && !super && (!includes(from, to) || laterEnd(old.Expires, a.Expires)) {
		return api.Refuse(http.StatusForbidden, "Only a super admin may widen or move a NIC identity grant")
	}
	if !setRole && !setType && !setTarget && !setExpiry {
		return api.Refuse(http.StatusBadRequest, "No fields to update")
	}
	if role != a.Role || !includes(from, to) || laterEnd(old.Expires, a.Expires) {
		r, err := loadRole(ctx, tx, role)
		if err != nil {
			return err
		}
		if err := holdsAll(c, tx, r.permissions, authz.RoleScopes(to, r.defaults)); err != nil {
			return err
		}
	}

	a.Role, a.Scope, a.Target = role, to.Type, optional(to.Target)
	if err := tx.QueryRow(ctx, `UPDATE rbac_user_roles a SET role_id = $2, scope_type = $3, scope_target = $4, expires_at = $5 FROM rbac_roles r
		WHERE a.id = $1 AND r.id = $2 RETURNING r.name, r.color`, a.ID, a.Role, a.Scope, a.Target, at(a.Expires)).Scan(&a.RoleName, &a.Color); err != nil {
		return fmt.Errorf("change an assignment: %w", err)
	}
	_, err = c.Audit.RecordTx(ctx, tx, audit.Entry{
		Action: "rbac_assignment_updated", Category: "security", ResourceType: "user", ResourceID: a.User, ResourceName: a.Email,
		Details: map[string]any{
			"old_role": old.RoleName, "new_role": a.RoleName, "old_scope_type": old.Scope, "new_scope_type": a.Scope,
			"old_scope_target": old.Target, "new_scope_target": a.Target,
		},
	})
	return err
}

// byName orders names as people read them.
func byName(a, b string) int {
	return cmp.Or(cmp.Compare(strings.ToLower(a), strings.ToLower(b)), cmp.Compare(a, b))
}
