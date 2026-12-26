// Package seed writes the rows every installation starts with: the provider's
// tenant, its security policy, the permissions and the system roles. It makes
// no user.
package seed

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed catalogue.json
var catalogueJSON []byte

type catalogue struct {
	Permissions []permission
	Roles       []role
}

type permission struct {
	ID, Name, Category, Description string
	IsDangerous                     bool
}

type role struct {
	ID, Name, Description, Color string
	Permissions                  []string // "*" is every one
}

// lock makes servers that start together take turns.
const lock = "proxcenter-seed"

func read() (all catalogue, err error) {
	if err := json.Unmarshal(catalogueJSON, &all); err != nil {
		return all, fmt.Errorf("read the catalogue of roles: %w", err)
	}
	return all, nil
}

// Run writes the rows. Running it again puts the permissions and system roles
// back to what the catalogue says, and leaves everything else as it is.
func Run(ctx context.Context, db *pgxpool.Pool) error {
	all, err := read()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		b.Queue(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lock)
		b.Queue(`INSERT INTO tenants (id, slug, name, description, enabled, created_at, updated_at)
			VALUES ('default', 'default', 'Default', 'Default tenant for all existing data', true, $1, $1) ON CONFLICT (id) DO NOTHING`, now)
		b.Queue(`INSERT INTO security_policies (id, tenant_id, updated_at) VALUES ('default', 'default', $1) ON CONFLICT (id) DO NOTHING`, now)
		for _, p := range all.Permissions {
			b.Queue(`INSERT INTO rbac_permissions (id, name, category, description, is_dangerous, created_at) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (id) DO UPDATE SET name = excluded.name, category = excluded.category, description = excluded.description, is_dangerous = excluded.is_dangerous`,
				p.ID, p.Name, p.Category, p.Description, p.IsDangerous, now)
		}
		all.roles(b, now)
		return tx.SendBatch(ctx, b).Close()
	})
	if err != nil {
		return fmt.Errorf("write the first rows: %w", err)
	}
	return nil
}

var says = sync.OnceValue(func() map[string]string {
	all, _ := read() // Run says so at the start when it cannot be read
	out := map[string]string{}
	for _, p := range all.Permissions {
		out[p.Name] = p.Description
	}
	return out
})

// Says returns what a permission allows, in the words of the catalogue. It is
// empty for one that is not there.
func Says(permission string) string { return says()[permission] }

// Roles only puts the system roles back to what the catalogue says, with the
// permissions that are in the database. A restored configuration needs that: its
// file can be older than this version.
func Roles(ctx context.Context, tx pgx.Tx) error {
	all, err := read()
	if err != nil {
		return err
	}
	b := &pgx.Batch{}
	all.roles(b, time.Now().UTC())
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return fmt.Errorf("write the system roles: %w", err)
	}
	return nil
}

func (all catalogue) roles(b *pgx.Batch, now time.Time) {
	for _, r := range all.Roles {
		b.Queue(`INSERT INTO rbac_roles AS r (id, name, description, color, is_system, created_at, updated_at) VALUES ($1, $2, $3, $4, true, $5, $5)
			ON CONFLICT (id) DO UPDATE SET name = excluded.name, description = excluded.description, color = excluded.color, is_system = true, updated_at = excluded.updated_at
			WHERE (r.name, r.description, r.color, r.is_system) IS DISTINCT FROM (excluded.name, excluded.description, excluded.color, true)`,
			r.ID, r.Name, r.Description, r.Color, now)
		// A new permission goes to the roles that have all, and one that was
		// taken off a role goes away. Lists show the rows in the order they were
		// written, which is that of the catalogue.
		every := slices.Contains(r.Permissions, "*")
		b.Queue(`DELETE FROM rbac_role_permissions WHERE role_id = $1 AND NOT ($2 OR permission_id = ANY($3))`, r.ID, every, r.Permissions)
		b.Queue(`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT $1, id FROM rbac_permissions WHERE $2 OR id = ANY($3)
			ORDER BY array_position($3, id), ctid ON CONFLICT DO NOTHING`, r.ID, every, r.Permissions)
	}
}
