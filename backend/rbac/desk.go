package rbac

import (
	"context"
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
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// A service desk assignment gives a user of the provider one role in many
// customer tenants. For the rest of the application it becomes, in each
// tenant, a membership and an ordinary assignment whose id starts with "sd_".

type deskAssignment struct {
	ID          string
	User        string
	Email       string
	Name        *string
	Role        string
	RoleName    string
	Color       *string
	AllTenants  bool
	Tenants     []string
	Granted     web.Time
	ByEmail     *string
	Expires     *web.Time
	Reached     []named // where it holds now
	Audience    *string
	PublishAll  bool
	Published   []string
	Permissions []string
}

type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func desks(ctx context.Context, db DB, where string, args ...any) ([]deskAssignment, error) {
	rows, err := db.Query(ctx, `SELECT d.id, u.id, u.email, u.name, r.id, r.name, r.color, d.all_tenants, d.tenant_ids, d.granted_at, g.email, d.expires_at,
			(SELECT coalesce(jsonb_agg(jsonb_build_object('id', a.tenant_id, 'name', coalesce(t.name, a.tenant_id))), '[]')
			 FROM rbac_user_roles a LEFT JOIN tenants t ON t.id = a.tenant_id WHERE starts_with(a.id, 'sd_' || d.id || '_')),
			r.audience, r.publish_all, ARRAY(SELECT tenant_id FROM rbac_role_publications WHERE role_id = r.id),
			ARRAY(SELECT permission_id FROM rbac_role_permissions WHERE role_id = r.id ORDER BY 1)
		FROM rbac_service_desk_assignments d JOIN users u ON u.id = d.user_id JOIN rbac_roles r ON r.id = d.role_id LEFT JOIN users g ON g.id = d.granted_by `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list the service desk assignments: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[deskAssignment])
	if err != nil {
		return nil, fmt.Errorf("list the service desk assignments: %w", err)
	}
	for _, d := range found {
		slices.SortFunc(d.Reached, func(a, b named) int { return byName(a.Name, b.Name) })
	}
	return found, nil
}

func (d deskAssignment) show() any {
	type user struct {
		ID    string  `json:"id"`
		Email string  `json:"email"`
		Name  *string `json:"name"`
	}
	type role struct {
		ID    string  `json:"id"`
		Name  string  `json:"name"`
		Color *string `json:"color"`
	}
	return struct {
		ID         string    `json:"id"`
		User       user      `json:"user"`
		Role       role      `json:"role"`
		AllTenants bool      `json:"all_tenants"`
		Tenants    []string  `json:"tenant_ids"`
		Reached    []named   `json:"tenants"`
		Granted    web.Time  `json:"granted_at"`
		ByEmail    *string   `json:"granted_by_email"`
		Expires    *web.Time `json:"expires_at"`
	}{d.ID, user{d.User, d.Email, d.Name}, role{d.Role, d.RoleName, d.Color}, d.AllTenants, append([]string{}, d.Tenants...), d.Reached, d.Granted, d.ByEmail, d.Expires}
}

func (d deskAssignment) networkIdentity() bool {
	return role{permissions: d.Permissions}.networkIdentity()
}

func listDesk(c *api.Call) error {
	if err := c.ProviderAdmin("admin.rbac"); err != nil {
		return err
	}
	found, err := desks(c.Context(), c.DB, `ORDER BY d.granted_at DESC`)
	if err != nil {
		return err
	}
	data := make([]any, len(found))
	for i, d := range found {
		data[i] = d.show()
	}
	return c.JSON(http.StatusOK, map[string]any{"data": data})
}

func customers(ctx context.Context, db DB) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT id FROM tenants WHERE enabled AND id <> 'default' ORDER BY ctid`)
	if err != nil {
		return nil, fmt.Errorf("list the customer tenants: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list the customer tenants: %w", err)
	}
	return found, nil
}

// reach returns the tenants an assignment is to hold in: those the role is
// published to, or the wanted ones among them. One that has ended holds
// nowhere.
func (d deskAssignment) reach(customers []string, now time.Time) []string {
	out := []string{}
	if d.Audience == nil || *d.Audience != "service_desk" || d.Expires != nil && !d.Expires.After(now) {
		return out
	}
	for _, t := range customers {
		if (d.PublishAll || slices.Contains(d.Published, t)) && (d.AllTenants || slices.Contains(d.Tenants, t)) {
			out = append(out, t)
		}
	}
	return out
}

// setTarget reads for which tenants an assignment is. A list can only narrow
// where the role is published.
func (d *deskAssignment) setTarget(all, tenants any, customers []string) error {
	if d.AllTenants = all != false; d.AllTenants {
		d.Tenants = []string{}
		return nil
	}
	list, ok := texts(tenants)
	if !ok {
		return badRequest("tenant_ids must be a list of tenant ids")
	}
	d.Tenants = []string{}
	outside := []string{}
	for _, t := range list {
		if t == "" || slices.Contains(d.Tenants, t) {
			continue
		}
		d.Tenants = append(d.Tenants, t)
		if !slices.Contains(customers, t) || !d.PublishAll && !slices.Contains(d.Published, t) {
			outside = append(outside, t)
		}
	}
	if len(d.Tenants) == 0 {
		return badRequest("Select at least one tenant")
	}
	if len(outside) > 0 {
		return badRequest("The role is not published to: %s", strings.Join(outside, ", "))
	}
	slices.SortFunc(d.Tenants, byName)
	return nil
}

func addDesk(c *api.Call) error {
	if err := c.ProviderAdmin("admin.rbac"); err != nil {
		return err
	}
	body, err := readBody(c)
	if err != nil {
		return err
	}
	user, _ := body["user_id"].(string)
	roleID, _ := body["role_id"].(string)
	if user == "" || roleID == "" {
		return badRequest("user_id and role_id are required")
	}
	if user == c.Caller.UserID {
		return badRequest("You cannot change your own roles")
	}
	id := "sda_" + ids.Nano(12)
	var added deskAssignment
	err = c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		if err := Untouchable(c, tx, user); err != nil {
			return err
		}
		var email string
		var exists bool
		err := tx.QueryRow(ctx, `SELECT email, EXISTS (SELECT 1 FROM rbac_service_desk_assignments WHERE user_id = u.id AND role_id = $2)
			FROM users u WHERE id = $1 FOR UPDATE`, user, roleID).Scan(&email, &exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoUser
		}
		if err != nil {
			return fmt.Errorf("look up a user: %w", err)
		}
		r, err := loadRole(ctx, tx, roleID)
		if err != nil {
			return err
		}
		if r == nil || !r.is("service_desk") {
			return errNoRole
		}
		if super, err := Super(c); err != nil {
			return err
		} else if !super && r.networkIdentity() {
			return api.Refuse(http.StatusForbidden, "Only a super admin may grant NIC identity permissions")
		}
		tenants, err := customers(ctx, tx)
		if err != nil {
			return err
		}
		d := deskAssignment{PublishAll: r.publishAll, Published: r.published}
		if err := d.setTarget(body["all_tenants"], body["tenant_ids"], tenants); err != nil {
			return err
		}
		expires, ok := parseExpiry(body["expires_at"])
		if !ok {
			return badRequest("Invalid expires_at")
		}
		if exists {
			return api.Refuse(http.StatusConflict, "This user already holds this service desk role")
		}
		if err := holdsAll(c, tx, r.permissions, authz.RoleScopes(authz.Scope{Type: authz.ScopeInherit}, r.defaults)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rbac_service_desk_assignments (id, user_id, role_id, all_tenants, tenant_ids, granted_by, granted_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, id, user, roleID, d.AllTenants, d.Tenants, c.Caller.UserID, time.Now().UTC().Truncate(time.Millisecond), at(expires)); err != nil {
			return fmt.Errorf("add a service desk assignment: %w", err)
		}
		reached, _, err := syncDesk(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := c.Audit.RecordTx(ctx, tx, deskEntry("rbac_service_desk_assigned", id, email, r.name, map[string]any{
			"role_id": roleID, "user_id": user, "all_tenants": d.AllTenants, "tenant_ids": d.Tenants, "tenants": reached,
		})); err != nil {
			return err
		}
		added, err = desk(ctx, tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, map[string]any{"data": added.show()})
}

func deskEntry(action, id, email, role string, details map[string]any) audit.Entry {
	return audit.Entry{Action: action, Category: "security", ResourceType: "rbac_service_desk_assignment", ResourceID: id, ResourceName: email + " → " + role, Details: details}
}

func desk(ctx context.Context, db DB, id string) (deskAssignment, error) {
	found, err := desks(ctx, db, `WHERE d.id = $1`, id)
	if err != nil {
		return deskAssignment{}, err
	}
	if len(found) == 0 {
		return deskAssignment{}, errNoAssignment
	}
	return found[0], nil
}

// deskToChange returns an assignment the caller may change: not their own, and
// not one of a protected user.
func deskToChange(c *api.Call, tx pgx.Tx) (deskAssignment, error) {
	if _, err := tx.Exec(c.Context(), `SELECT 1 FROM rbac_service_desk_assignments WHERE id = $1 FOR UPDATE`, c.Param("id")); err != nil {
		return deskAssignment{}, fmt.Errorf("lock a service desk assignment: %w", err)
	}
	d, err := desk(c.Context(), tx, c.Param("id"))
	if err != nil {
		return d, err
	}
	if d.User == c.Caller.UserID {
		return d, errNoAssignment
	}
	if err := Untouchable(c, tx, d.User); err == errNoUser {
		return d, errNoAssignment
	} else if err != nil {
		return d, err
	}
	return d, nil
}

func changeDesk(c *api.Call) error {
	if err := c.ProviderAdmin("admin.rbac"); err != nil {
		return err
	}
	var changed deskAssignment
	err := c.Tx(func(tx pgx.Tx) error {
		ctx := c.Context()
		d, err := deskToChange(c, tx)
		if err != nil {
			return err
		}
		body, err := readBody(c)
		if err != nil {
			return err
		}
		tenants, err := customers(ctx, tx)
		if err != nil {
			return err
		}
		old := d
		all, setAll := body["all_tenants"]
		list, setTenants := body["tenant_ids"]
		if setAll || setTenants {
			if !setAll {
				all = d.AllTenants
			}
			if !setTenants {
				own := make([]any, len(d.Tenants))
				for i, t := range d.Tenants {
					own[i] = t
				}
				list = own
			}
			if err := d.setTarget(all, list, tenants); err != nil {
				return err
			}
		}
		if v, sent := body["expires_at"]; sent {
			var ok bool
			if d.Expires, ok = parseExpiry(v); !ok {
				return badRequest("Invalid expires_at")
			}
		}
		if setAll || setTenants || laterEnd(old.Expires, d.Expires) {
			if err := mayWiden(c, tx, old, d, tenants); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE rbac_service_desk_assignments SET all_tenants = $2, tenant_ids = $3, expires_at = $4 WHERE id = $1`, d.ID, d.AllTenants, d.Tenants, at(d.Expires)); err != nil {
			return fmt.Errorf("change a service desk assignment: %w", err)
		}
		added, removed, err := syncDesk(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		if _, err := c.Audit.RecordTx(ctx, tx, deskEntry("rbac_service_desk_updated", d.ID, d.Email, d.RoleName, map[string]any{
			"all_tenants": d.AllTenants, "tenant_ids": append([]string{}, d.Tenants...), "expires_at": d.Expires, "tenants_added": added, "tenants_removed": removed,
		})); err != nil {
			return err
		}
		changed, err = desk(ctx, tx, d.ID)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": changed.show()})
}

// mayWiden refuses more tenants or a later end than before to a caller who
// could not give the role: narrowing and ending an assignment are always
// allowed. The tenants are compared without the end, or an assignment that has
// ended could be widened first and prolonged afterwards.
func mayWiden(c *api.Call, tx pgx.Tx, old, d deskAssignment, tenants []string) error {
	later := laterEnd(old.Expires, d.Expires)
	d.Expires = nil
	wider := slices.ContainsFunc(d.reach(tenants, time.Now().UTC()), func(t string) bool {
		return !slices.ContainsFunc(old.Reached, func(n named) bool { return n.ID == t })
	})
	if !wider && !later {
		return nil
	}
	super, err := Super(c)
	if err != nil {
		return err
	}
	if wider && !super && d.networkIdentity() {
		return api.Refuse(http.StatusForbidden, "Only a super admin may widen a NIC identity grant")
	}
	r, err := loadRole(c.Context(), tx, d.Role)
	if err != nil {
		return err
	}
	return holdsAll(c, tx, r.permissions, authz.RoleScopes(authz.Scope{Type: authz.ScopeInherit}, r.defaults))
}

func removeDesk(c *api.Call) error {
	if err := c.ProviderAdmin("admin.rbac"); err != nil {
		return err
	}
	err := c.Tx(func(tx pgx.Tx) error {
		d, err := deskToChange(c, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM rbac_service_desk_assignments WHERE id = $1`, d.ID); err != nil {
			return fmt.Errorf("remove a service desk assignment: %w", err)
		}
		_, removed, err := syncDesk(c.Context(), tx, d.ID)
		if err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, deskEntry("rbac_service_desk_revoked", d.ID, d.Email, d.RoleName, map[string]any{"tenants_removed": removed}))
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true})
}

// syncDesk makes the memberships and assignments in the tenants follow one
// service desk assignment, also when it was just deleted. It returns the
// tenants that were added and removed.
func syncDesk(ctx context.Context, tx pgx.Tx, id string) (added, removed []string, err error) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	added, removed = []string{}, []string{}
	prefix := deskPrefix + id + "_"
	rows, err := tx.Query(ctx, `SELECT tenant_id, user_id FROM rbac_user_roles WHERE starts_with(id, $1) ORDER BY tenant_id`, prefix)
	if err != nil {
		return nil, nil, fmt.Errorf("list the assignments of the service desk: %w", err)
	}
	var user, tenant string
	var existing []string
	if _, err := pgx.ForEachRow(rows, []any{&tenant, &user}, func() error { existing = append(existing, tenant); return nil }); err != nil {
		return nil, nil, fmt.Errorf("list the assignments of the service desk: %w", err)
	}
	tenants, err := customers(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	targets := []string{}
	d, err := desk(ctx, tx, id)
	if err == nil {
		user, targets = d.User, d.reach(tenants, now)
	} else if err != errNoAssignment {
		return nil, nil, err
	}

	for _, t := range targets {
		if err := join(ctx, tx, user, t, now); err != nil {
			return nil, nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_by, granted_at, expires_at)
				SELECT $1, user_id, role_id, 'inherit', $2, granted_by, granted_at, expires_at FROM rbac_service_desk_assignments WHERE id = $3
			ON CONFLICT (id) DO UPDATE SET role_id = excluded.role_id, expires_at = excluded.expires_at`, prefix+t, t, id); err != nil {
			return nil, nil, fmt.Errorf("add an assignment of the service desk: %w", err)
		}
		if !slices.Contains(existing, t) {
			added = append(added, t)
		}
	}
	if len(targets) > 0 {
		// The account works in the tenants now. A membership of the provider's
		// that gives it nothing would only be where it lands.
		if err := leave(ctx, tx, user, authz.DefaultTenant, now); err != nil {
			return nil, nil, err
		}
	}
	for _, t := range existing {
		if slices.Contains(targets, t) {
			continue
		}
		if _, err := tx.Exec(ctx, `DELETE FROM rbac_user_roles WHERE id = $1`, prefix+t); err != nil {
			return nil, nil, fmt.Errorf("remove an assignment of the service desk: %w", err)
		}
		if err := leave(ctx, tx, user, t, now); err != nil {
			return nil, nil, err
		}
		removed = append(removed, t)
	}
	if len(removed) > 0 {
		if err := goHome(ctx, tx, user, now); err != nil {
			return nil, nil, err
		}
	}
	return added, removed, nil
}

// join makes a user a member of a tenant. It is where they land only when they
// land nowhere else.
func join(ctx context.Context, tx pgx.Tx, user, tenant string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at)
		VALUES ($1, $2, NOT EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND is_default), $3) ON CONFLICT DO NOTHING`, user, tenant, now)
	if err != nil {
		return fmt.Errorf("add a member: %w", err)
	}
	return nil
}

// leave ends a membership that gives a user nothing any more. A super admin
// stays, and so does the last membership.
func leave(ctx context.Context, tx pgx.Tx, user, tenant string, now time.Time) error {
	var isDefault bool
	var next string
	err := tx.QueryRow(ctx, `SELECT m.is_default, (SELECT tenant_id FROM user_tenants WHERE user_id = $1 AND tenant_id <> $2 ORDER BY joined_at LIMIT 1)
		FROM user_tenants m WHERE m.user_id = $1 AND m.tenant_id = $2
			AND EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id <> $2)
			AND NOT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND (tenant_id = $2 OR role_id = $4) AND (expires_at IS NULL OR expires_at > $3))
			AND NOT EXISTS (SELECT 1 FROM rbac_user_permissions WHERE user_id = $1 AND tenant_id = $2 AND (expires_at IS NULL OR expires_at > $3))`,
		user, tenant, now, authz.SuperAdminRole).Scan(&isDefault, &next)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look at a membership: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_tenants WHERE user_id = $1 AND tenant_id = $2`, user, tenant); err != nil {
		return fmt.Errorf("end a membership: %w", err)
	}
	if isDefault {
		if _, err := tx.Exec(ctx, `UPDATE user_tenants SET is_default = true WHERE user_id = $1 AND tenant_id = $2`, user, next); err != nil {
			return fmt.Errorf("move the default membership: %w", err)
		}
	}
	return nil
}

// goHome brings an account back to the provider's tenant when no customer
// tenant gives it anything any more.
func goHome(ctx context.Context, tx pgx.Tx, user string, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT tenant_id FROM user_tenants WHERE user_id = $1 AND tenant_id <> 'default' ORDER BY ctid`, user)
	if err != nil {
		return fmt.Errorf("list the tenants of a user: %w", err)
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the tenants of a user: %w", err)
	}
	var busy bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $1 AND tenant_id = ANY($2) AND (expires_at IS NULL OR expires_at > $3))
		OR EXISTS (SELECT 1 FROM rbac_user_permissions WHERE user_id = $1 AND tenant_id = ANY($2) AND (expires_at IS NULL OR expires_at > $3))`, user, tenants, now).Scan(&busy); err != nil {
		return fmt.Errorf("look for other grants: %w", err)
	}
	if len(tenants) == 0 || busy {
		return nil
	}
	if err := join(ctx, tx, user, authz.DefaultTenant, now); err != nil {
		return err
	}
	for _, t := range tenants {
		if err := leave(ctx, tx, user, t, now); err != nil {
			return err
		}
	}
	return nil
}
