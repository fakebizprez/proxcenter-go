// Package settings has the routes that read and change the settings of a
// tenant or of the provider, and the store behind them that branding, syslog
// and others share.
//
// Intended differences from Node: the licenses of the assistant are not
// checked, and nothing is sent to an orchestrator.
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Querier is a pool or a transaction.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Get reads a setting of a tenant, or the provider's when the tenant has none.
// owner is the tenant it belongs to, and empty when neither has one.
func Get(ctx context.Context, db Querier, key, tenant string) (value any, owner string, err error) {
	var raw []byte
	err = db.QueryRow(ctx, `SELECT tenant_id, value FROM settings WHERE key = $1 AND tenant_id IN ($2, 'default') ORDER BY tenant_id = $2 DESC LIMIT 1`, key, tenant).Scan(&owner, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &value)
	}
	if err != nil {
		return nil, "", fmt.Errorf("read the setting %s: %w", key, err)
	}
	return value, owner, nil
}

// Lock makes other changes of a setting wait until the transaction ends. A
// change that builds on the stored value needs it: a row lock is not enough
// while there is no row.
func Lock(ctx context.Context, tx pgx.Tx, key, tenant string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "setting:"+tenant+":"+key); err != nil {
		return fmt.Errorf("lock the setting %s: %w", key, err)
	}
	return nil
}

// Set stores a setting of a tenant.
func Set(ctx context.Context, db Querier, key, tenant string, value any) error {
	raw, err := json.Marshal(value)
	if err == nil {
		_, err = db.Exec(ctx, `INSERT INTO settings (key, tenant_id, value, updated_at) VALUES ($1, $2, $3::text::jsonb, $4)
			ON CONFLICT (key, tenant_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			key, tenant, string(raw), time.Now().UTC().Truncate(time.Millisecond))
	}
	if err != nil {
		return fmt.Errorf("store the setting %s: %w", key, err)
	}
	return nil
}

// Permission is what changing settings takes.
const Permission = "admin.settings"

// SuperAdmin refuses everyone but a super admin, in whatever tenant they work.
func SuperAdmin(c *api.Call) error {
	if err := c.CanGlobally(Permission); err != nil {
		return err
	}
	g, err := c.Grants()
	if err != nil {
		return err
	}
	if !g.IsSuperAdmin() {
		return api.Refuse(http.StatusForbidden, "Forbidden")
	}
	return nil
}

// ProviderSuperAdmin refuses everyone but a super admin who works in the
// provider's tenant.
func ProviderSuperAdmin(c *api.Call) error {
	if c.Caller.Tenant != authz.DefaultTenant {
		return api.Refuse(http.StatusForbidden, "Forbidden")
	}
	return SuperAdmin(c)
}

// Body reads a JSON body of any kind.
func Body(c *api.Call) (any, error) {
	var v any
	d := json.NewDecoder(c.R.Body)
	if err := d.Decode(&v); err != nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	return v, nil
}

// Spread copies the fields of v into dst, as {...v} does in JavaScript: a list
// or a text has its positions as names, and nothing else has any.
func Spread(dst map[string]any, v any) map[string]any {
	switch v := v.(type) {
	case map[string]any:
		for k, item := range v {
			dst[k] = item
		}
	case []any:
		for i, item := range v {
			dst[strconv.Itoa(i)] = item
		}
	case string:
		for i, r := range []rune(v) {
			dst[strconv.Itoa(i)] = string(r)
		}
	}
	return dst
}

// data is the form of most answers.
type data struct {
	Data any `json:"data"`
}

type success struct {
	Success bool `json:"success"`
}
