package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Member is a user of a tenant, in the form the API shows.
type Member struct {
	ID           string       `json:"id"`
	Email        string       `json:"email"`
	Name         *string      `json:"name"`
	Role         string       `json:"role"` // the old column, not what the user may do
	Enabled      bool         `json:"enabled"`
	IsDefault    bool         `json:"is_default"`
	IsSuperAdmin bool         `json:"is_super_admin"`
	Roles        []MemberRole `json:"rbac_roles"`
	JoinedAt     web.Time     `json:"joined_at"`
}

// MemberRole is a role a member holds in the tenant.
type MemberRole struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	IsSystem bool   `json:"is_system"`
}

// Members lists the users of a tenant by name, without service accounts.
func (s *Store) Members(ctx context.Context, tenantID string) ([]Member, error) {
	rows, err := s.db.Query(ctx, `
		SELECT u.id, u.email, u.name, u.role, u.enabled, m.is_default,
			EXISTS (SELECT 1 FROM rbac_user_roles a WHERE a.user_id = u.id AND a.role_id = $3 AND (a.expires_at IS NULL OR a.expires_at > $2)),
			(SELECT coalesce(jsonb_agg(jsonb_build_object('id', r.id, 'name', r.name, 'is_system', r.is_system) ORDER BY r.name, r.id), '[]')
			 FROM rbac_roles r WHERE EXISTS (SELECT 1 FROM rbac_user_roles a
				WHERE a.role_id = r.id AND a.user_id = u.id AND a.tenant_id = $1 AND (a.expires_at IS NULL OR a.expires_at > $2))),
			m.joined_at
		FROM user_tenants m JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 AND NOT u.service_account ORDER BY u.name, u.id`, tenantID, now(), authz.SuperAdminRole)
	if err != nil {
		return nil, fmt.Errorf("list the members of a tenant: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var m Member
		err := row.Scan(&m.ID, &m.Email, &m.Name, &m.Role, &m.Enabled, &m.IsDefault, &m.IsSuperAdmin, &m.Roles, &m.JoinedAt)
		return m, err
	})
	if err != nil {
		return nil, fmt.Errorf("list the members of a tenant: %w", err)
	}
	return found, nil
}

// AddMember adds a user to a tenant, and keeps the membership when there is
// one. The tenant becomes the user's default when asked, and also when the user
// has no default or only the provider's, unless they are a super admin.
func (s *Store) AddMember(ctx context.Context, userID, tenantID string, makeDefault bool) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error { return AddMemberTx(ctx, tx, userID, tenantID, makeDefault) })
}

// AddMemberTx is AddMember as part of a larger change.
func AddMemberTx(ctx context.Context, tx pgx.Tx, userID, tenantID string, makeDefault bool) error {
	err := func() error {
		at := now()
		if !makeDefault {
			err := tx.QueryRow(ctx, `SELECT NOT `+superAdmin+` AND NOT EXISTS (
				SELECT 1 FROM user_tenants WHERE user_id = $1 AND is_default AND (tenant_id <> 'default' OR $3 = 'default'))`,
				userID, at, tenantID).Scan(&makeDefault)
			if err != nil {
				return err
			}
		}
		if makeDefault {
			if _, err := tx.Exec(ctx, `UPDATE user_tenants SET is_default = false WHERE user_id = $1`, userID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (user_id, tenant_id) DO UPDATE SET is_default = user_tenants.is_default OR excluded.is_default`, userID, tenantID, makeDefault, at)
		return err
	}()
	if err != nil {
		return fmt.Errorf("add a user to a tenant: %w", err)
	}
	return nil
}

// RemoveMember takes a user out of a tenant, with the roles and permissions
// held there. It refuses to remove a super admin, or a user's last membership.
// When the tenant was the default, the oldest other membership takes over.
func (s *Store) RemoveMember(ctx context.Context, userID, tenantID string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error { return RemoveMemberTx(ctx, tx, userID, tenantID) })
}

// RemoveMemberTx is RemoveMember as part of a larger change.
func RemoveMemberTx(ctx context.Context, tx pgx.Tx, userID, tenantID string) error {
	err := func() error {
		// Locking all of them keeps two removals from taking the last one.
		rows, err := tx.Query(ctx, `SELECT tenant_id, is_default FROM user_tenants WHERE user_id = $1 ORDER BY joined_at, tenant_id FOR UPDATE`, userID)
		if err != nil {
			return err
		}
		var (
			id, next                    string
			isDefault, member, wasFirst bool
		)
		_, err = pgx.ForEachRow(rows, []any{&id, &isDefault}, func() error {
			if id == tenantID {
				member, wasFirst = true, isDefault
			} else if next == "" {
				next = id
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !member {
			return &Refusal{Status: http.StatusNotFound, Message: "User is not a member of this tenant", Code: "NOT_A_MEMBER"}
		}
		var super bool
		if err := tx.QueryRow(ctx, `SELECT `+superAdmin, userID, now()).Scan(&super); err != nil {
			return err
		}
		if super {
			return &Refusal{Status: http.StatusForbidden, Message: "Super admins are members of every tenant by design and cannot be removed", Code: "SUPER_ADMIN_PROTECTED"}
		}
		if next == "" {
			return &Refusal{Status: http.StatusConflict, Message: "Cannot remove the user's last tenant membership", Code: "LAST_TENANT"}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM user_tenants WHERE user_id = $1 AND tenant_id = $2`, userID, tenantID); err != nil {
			return err
		}
		if wasFirst {
			if _, err := tx.Exec(ctx, `UPDATE user_tenants SET is_default = true WHERE user_id = $1 AND tenant_id = $2`, userID, next); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM rbac_user_roles WHERE user_id = $1 AND tenant_id = $2`, userID, tenantID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM rbac_user_permissions WHERE user_id = $1 AND tenant_id = $2`, userID, tenantID)
		return err
	}()
	var refused *Refusal
	if err != nil && !errors.As(err, &refused) {
		return fmt.Errorf("remove a user from a tenant: %w", err)
	}
	return err
}
