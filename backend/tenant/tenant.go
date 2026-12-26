// Package tenant knows the tenants, who belongs to them, and what each may see
// of the infrastructure. Ported from legacy/frontend/src/lib/tenant, the scope
// parts of lib/vdc and lib/rbac, and lib/connections/iaasView.ts.
//
// There are three kinds of tenant. The provider sees everything. An MSP tenant
// owns whole connections. An IaaS tenant has slices of the provider's clusters,
// called virtual datacenters (vDCs).
//
// Intended differences from Node:
//
//   - A lookup that fails is always an error or a refusal. Node shows the whole
//     tenant when it cannot check the chosen vDC.
//   - Node answers for the provider when nobody is signed in. Here an empty
//     caller is refused, and background work names its tenant.
//   - Nothing is cached, so a changed vDC counts at once. Node keeps a scope for
//     five seconds.
package tenant

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/kubectl"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// ErrNotFound means there is no such tenant.
var ErrNotFound = errors.New("tenant not found")

// Refusal is an answer that ends the request. Any other error of this package
// is a failure of the server.
type Refusal struct {
	Status  int    `json:"-"`
	Message string `json:"error"`
	Code    string `json:"code,omitempty"`
	cause   error
}

func (r *Refusal) Error() string {
	if r.cause != nil {
		return fmt.Sprintf("%s: %v", r.Message, r.cause)
	}
	return r.Message
}

// Unwrap returns what went wrong, for the log. The answer does not show it.
func (r *Refusal) Unwrap() error { return r.cause }

// Write sends the refusal.
func (r *Refusal) Write(w http.ResponseWriter) { web.JSON(w, r.Status, r) }

func refuse(status int, message string) *Refusal { return &Refusal{Status: status, Message: message} }

// Store reads and writes tenants.
type Store struct {
	db database

	mu        sync.Mutex
	suggested map[string]map[int]time.Time // tenant, VM id, until when
}

// database is a pool, or a transaction, which then holds others inside it.
type database interface {
	querier
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// New returns a store.
func New(db *pgxpool.Pool) *Store {
	return &Store{db: db, suggested: map[string]map[int]time.Time{}}
}

// In returns the store for use inside a transaction, so that its changes and
// those of the caller happen together. It forgets which VM ids were suggested.
func (s *Store) In(tx pgx.Tx) *Store {
	return &Store{db: tx, suggested: map[string]map[int]time.Time{}}
}

// Tenant is one tenant, in the form the API shows.
type Tenant struct {
	ID             string          `json:"id"`
	Slug           string          `json:"slug"`
	Name           string          `json:"name"`
	Description    *string         `json:"description"`
	Enabled        bool            `json:"enabled"`
	OperatingModel *string         `json:"operatingModel"` // "iaas", "msp", or nil for the provider
	VMIDRangeStart *int            `json:"vmidRangeStart"`
	VMIDRangeEnd   *int            `json:"vmidRangeEnd"`
	APISelfService bool            `json:"apiSelfService"`
	BuiltInCatalog bool            `json:"builtInCatalog"`
	Settings       json.RawMessage `json:"settings"` // an object or nil
	CreatedBy      *string         `json:"createdBy"`
	CreatedAt      web.Time        `json:"createdAt"`
	UpdatedAt      web.Time        `json:"updatedAt"`
	// CostsShown says that this tenant sees now what its virtual datacenters cost, see
	// docs/tenant-costs.md. So the portal knows it without working a month out.
	CostsShown bool `json:"costsShown,omitempty"`
}

const columns = `t.id, t.slug, t.name, t.description, t.enabled, t.operating_model, t.vmid_range_start, t.vmid_range_end,
	t.api_self_service, t.built_in_catalog, CASE WHEN jsonb_typeof(t.settings) = 'object' THEN t.settings END, t.created_by, t.created_at, t.updated_at,
	EXISTS (SELECT 1 FROM tenant_cost_settings c WHERE c.tenant_id = t.id AND c.shown AND c.since <= to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM'))`

func scan(row pgx.CollectableRow) (Tenant, error) {
	var t Tenant
	err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Description, &t.Enabled, &t.OperatingModel, &t.VMIDRangeStart, &t.VMIDRangeEnd,
		&t.APISelfService, &t.BuiltInCatalog, &t.Settings, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &t.CostsShown)
	return t, err
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func many(ctx context.Context, db querier, what, sql string, args ...any) ([]Tenant, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	found, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return found, nil
}

func one(ctx context.Context, db querier, what, sql string, args ...any) (Tenant, error) {
	found, err := many(ctx, db, what, sql, args...)
	if err != nil {
		return Tenant{}, err
	}
	if len(found) == 0 {
		return Tenant{}, ErrNotFound
	}
	return found[0], nil
}

// Get returns one tenant, or ErrNotFound.
func (s *Store) Get(ctx context.Context, id string) (Tenant, error) {
	return one(ctx, s.db, "read a tenant", `SELECT `+columns+` FROM tenants t WHERE t.id = $1`, id)
}

// List returns every tenant by name.
func (s *Store) List(ctx context.Context) ([]Tenant, error) {
	return many(ctx, s.db, "list the tenants", `SELECT `+columns+` FROM tenants t ORDER BY t.name, t.id`)
}

// superAdmin is true when user $1 is a super admin at time $2.
const superAdmin = `EXISTS (SELECT 1 FROM rbac_user_roles a
	WHERE a.user_id = $1 AND a.role_id = '` + authz.SuperAdminRole + `' AND (a.expires_at IS NULL OR a.expires_at > $2))`

// now is the current time in the form the database keeps.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// ForUser returns the enabled tenants a user can work in: their own, default
// first, or all of them for a super admin, the provider first. Names sort as in
// JavaScript's localeCompare.
func (s *Store) ForUser(ctx context.Context, userID string) ([]Tenant, error) {
	return many(ctx, s.db, "list the tenants of a user", `
		WITH admin AS (SELECT `+superAdmin+` AS yes)
		SELECT `+columns+` FROM tenants t CROSS JOIN admin
		LEFT JOIN user_tenants m ON m.tenant_id = t.id AND m.user_id = $1
		WHERE t.enabled AND (admin.yes OR m.user_id IS NOT NULL)
		ORDER BY CASE WHEN admin.yes THEN t.id = 'default' ELSE m.is_default END DESC, t.name COLLATE "und-x-icu", t.id`, userID, now())
}

// DefaultFor returns the tenant a user starts in, which is the provider when
// no membership is marked.
func (s *Store) DefaultFor(ctx context.Context, userID string) (string, error) {
	var id string
	err := s.db.QueryRow(ctx, `SELECT tenant_id FROM user_tenants WHERE user_id = $1 AND is_default ORDER BY joined_at LIMIT 1`, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return authz.DefaultTenant, nil
	}
	if err != nil {
		return "", fmt.Errorf("read the default tenant of a user: %w", err)
	}
	return id, nil
}

// HasAccess reports whether a user belongs to a tenant. A super admin belongs
// to all of them.
func (s *Store) HasAccess(ctx context.Context, userID, tenantID string) (bool, error) {
	if userID == "" || tenantID == "" {
		return false, nil
	}
	var yes bool
	err := s.db.QueryRow(ctx, `SELECT `+superAdmin+` OR EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id = $3)`,
		userID, now(), tenantID).Scan(&yes)
	if err != nil {
		return false, fmt.Errorf("check a tenant membership: %w", err)
	}
	return yes, nil
}

// VMIDRange is the VM ids a tenant may give to new guests, both ends included.
type VMIDRange struct{ Start, End int }

func (r *VMIDRange) bounds() (start, end *int) {
	if r == nil {
		return nil, nil
	}
	return &r.Start, &r.End
}

// Draft describes a tenant to create.
type Draft struct {
	Slug, Name, Description, CreatedBy string
	OperatingModel                     string // "iaas" when empty
	VMIDs                              *VMIDRange
	APISelfService                     bool
	HideBuiltInCatalog                 bool
}

// slugTaken turns a duplicate slug into the answer for it.
func slugTaken(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" { // unique violation
		return &Refusal{Status: http.StatusConflict, Message: "A tenant with this slug already exists", cause: err}
	}
	return err
}

// Create adds a tenant and makes every super admin a member. Node does the two
// separately; here both happen or neither does.
func (s *Store) Create(ctx context.Context, d Draft) (Tenant, error) {
	if d.OperatingModel == "" {
		d.OperatingModel = "iaas"
	}
	var made Tenant
	start, end := d.VMIDs.bounds()
	at := now()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) (err error) {
		made, err = one(ctx, tx, "create a tenant", `
			INSERT INTO tenants AS t (id, slug, name, description, enabled, operating_model, vmid_range_start, vmid_range_end,
				api_self_service, built_in_catalog, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, nullif($4, ''), true, $5, $6, $7, $8, $9, nullif($10, ''), $11, $11) RETURNING `+columns,
			newUUID(), d.Slug, d.Name, d.Description, d.OperatingModel, start, end, d.APISelfService, !d.HideBuiltInCatalog, d.CreatedBy, at)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at)
			SELECT DISTINCT user_id, $1::text, false, $2::timestamp FROM rbac_user_roles
			WHERE role_id = $3 AND (expires_at IS NULL OR expires_at > $2) ON CONFLICT DO NOTHING`, made.ID, at, authz.SuperAdminRole)
		if err != nil {
			return fmt.Errorf("add the super admins to a tenant: %w", err)
		}
		return nil
	})
	if err != nil {
		return Tenant{}, slugTaken(err)
	}
	return made, nil
}

// Change says what to change in a tenant. Nil fields stay as they are.
type Change struct {
	Name, Slug, Description                 *string
	Enabled, APISelfService, BuiltInCatalog *bool
	SetVMIDs                                bool // use VMIDs, where nil removes the range
	VMIDs                                   *VMIDRange
}

// Update changes a tenant, or returns ErrNotFound. Disabling one signs out the
// users who work in it.
func (s *Store) Update(ctx context.Context, id string, c Change) (Tenant, error) {
	var changed Tenant
	start, end := c.VMIDs.bounds()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		before, err := one(ctx, tx, "read a tenant", `SELECT `+columns+` FROM tenants t WHERE t.id = $1 FOR UPDATE`, id)
		if err != nil {
			return err
		}
		changed, err = one(ctx, tx, "update a tenant", `
			UPDATE tenants t SET name = coalesce($2, name), slug = coalesce($3, slug), description = coalesce($4, description),
				enabled = coalesce($5, enabled), api_self_service = coalesce($6, api_self_service), built_in_catalog = coalesce($7, built_in_catalog),
				vmid_range_start = CASE WHEN $8 THEN $9 ELSE vmid_range_start END,
				vmid_range_end = CASE WHEN $8 THEN $10 ELSE vmid_range_end END, updated_at = $11
			WHERE t.id = $1 RETURNING `+columns,
			id, c.Name, c.Slug, c.Description, c.Enabled, c.APISelfService, c.BuiltInCatalog, c.SetVMIDs, start, end, now())
		if err != nil {
			return err
		}
		if before.Enabled && !changed.Enabled {
			return signOut(ctx, tx, id)
		}
		return nil
	})
	if err != nil {
		return Tenant{}, slugTaken(err)
	}
	return changed, nil
}

// signOut ends the sessions of the users whose default tenant this is, which
// is where their sessions run, and takes away their personal kubectl access,
// which Node leaves. Enabling the tenant again does not revive them.
func signOut(ctx context.Context, tx pgx.Tx, tenantID string) error {
	rows, err := tx.Query(ctx, `SELECT user_id FROM user_tenants WHERE tenant_id = $1 AND is_default ORDER BY 1`, tenantID)
	if err != nil {
		return fmt.Errorf("sign out the users of a tenant: %w", err)
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("sign out the users of a tenant: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE revoked_at IS NULL AND user_id = ANY($1)`, users, now()); err != nil {
		return fmt.Errorf("sign out the users of a tenant: %w", err)
	}
	for _, user := range users {
		if err := kubectl.Lock(ctx, tx, user, "tenant disabled"); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes a tenant with its role assignments, and reports whether there
// was one. The provider's tenant is never removed. Node signs the users out
// even when the removal then fails; here that is undone.
func (s *Store) Delete(ctx context.Context, id string) (bool, error) {
	if id == authz.DefaultTenant {
		return false, nil
	}
	var gone bool
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := signOut(ctx, tx, id); err != nil {
			return err
		}
		// No foreign key removes these.
		if _, err := tx.Exec(ctx, `DELETE FROM rbac_user_roles WHERE tenant_id = $1`, id); err != nil {
			return fmt.Errorf("delete the role assignments of a tenant: %w", err)
		}
		tag, err := tx.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, id)
		if err != nil {
			return fmt.Errorf("delete a tenant: %w", err)
		}
		gone = tag.RowsAffected() > 0
		return nil
	})
	return gone && err == nil, err
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
