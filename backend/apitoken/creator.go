package apitoken

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// Ungrantable returns the scopes a user may not put on a token, in order. The
// user must hold every permission of a scope that writes or reads
// administration data, over all the token's connections. The other scopes are
// free to grant.
func (t *Tokens) Ungrantable(ctx context.Context, user, tenant string, scopes []string, connections principal.Connections) ([]string, error) {
	checked := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return !is(s, write|adminData) })
	if len(checked) == 0 || user == "" {
		return checked, nil
	}
	return t.NotHeld(ctx, user, tenant, checked, connections)
}

// NotHeld returns the scopes with a permission that the user or service
// account does not hold over all the connections, in order.
func (t *Tokens) NotHeld(ctx context.Context, user, tenant string, scopes []string, connections principal.Connections) ([]string, error) {
	g, err := authz.Load(ctx, t.DB, user, tenant, t.now())
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return holdsScope(g, s, connections) }), nil
}

func holdsScope(g authz.Grants, id string, connections principal.Connections) bool {
	s, known := scopesByID[id]
	return known && !slices.ContainsFunc(strings.Fields(s.permissions), func(p string) bool { return !holdsBroadly(g, p, connections) })
}

// holdsBroadly reports whether a permission is held over all the connections.
// A grant on a node, a guest, a tag, a pool or a storage is never enough.
func holdsBroadly(g authz.Grants, permission string, connections principal.Connections) bool {
	if g.CanGlobally(permission) {
		return true
	}
	if connections.All || len(connections.IDs) == 0 || tenantWide(permission) {
		return false
	}
	held := g.ScopesFor(permission)
	return !slices.ContainsFunc(connections.IDs, func(id string) bool {
		return id == "" || !slices.Contains(held, authz.Scope{Type: authz.ScopeConnection, Target: id})
	})
}

// tenantWide reports whether a permission is about the whole tenant, so that
// only a global grant gives it. It covers the children too: "admin.users.view".
func tenantWide(permission string) bool {
	parts := strings.Split(permission, ".")
	if len(parts) < 2 || parts[0] != "admin" {
		return false
	}
	switch parts[1] {
	case "users", "rbac", "settings", "audit", "compliance", "tenants", "apitokens", "identity":
		return true
	}
	return false
}

// verdicts remembers for a minute what a token's creator still holds, so a
// right taken away stops working within that time.
type verdicts struct {
	mu    sync.Mutex
	swept time.Time
	known map[string]verdict
}

type verdict struct {
	ok    bool
	until time.Time
}

func (v *verdicts) get(key string, now time.Time, find func() (bool, error)) (bool, error) {
	v.mu.Lock()
	if now.Sub(v.swept) >= time.Minute {
		v.swept = now
		for k, old := range v.known {
			if !old.until.After(now) {
				delete(v.known, k)
			}
		}
	}
	hit, found := v.known[key]
	v.mu.Unlock()
	if found && hit.until.After(now) {
		return hit.ok, nil
	}
	ok, err := find()
	if err != nil {
		return false, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.known == nil {
		v.known = map[string]verdict{}
	}
	v.known[key] = verdict{ok, now.Add(time.Minute)}
	return ok, nil
}

// creatorHoldsScope reports whether the token's creator still holds a scope.
func (t *Tokens) creatorHoldsScope(ctx context.Context, p principal.Principal, id string) (bool, error) {
	if p.ServiceAccountID == "" && !is(id, write|adminData) {
		return false, nil
	}
	return t.creatorHolds(ctx, p, id, func(g authz.Grants) bool { return holdsScope(g, id, p.Connections) })
}

// creatorHoldsPermission is the same for one permission.
func (t *Tokens) creatorHoldsPermission(ctx context.Context, p principal.Principal, permission string) (bool, error) {
	return t.creatorHolds(ctx, p, "permission:"+permission, func(g authz.Grants) bool { return holdsBroadly(g, permission, p.Connections) })
}

func (t *Tokens) creatorHolds(ctx context.Context, p principal.Principal, what string, holds func(authz.Grants) bool) (bool, error) {
	now := t.now()
	return t.creator.get(p.TokenID+":"+what, now, func() (bool, error) {
		if p.TokenID == "" || p.CreatorID == "" {
			return false, nil
		}
		var enabled, member bool
		err := t.DB.QueryRow(ctx, `SELECT enabled, EXISTS (SELECT 1 FROM user_tenants WHERE user_id = $1 AND tenant_id = $2)
			FROM users WHERE id = $1`, p.CreatorID, p.Tenant).Scan(&enabled, &member)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("look up the creator of an API token: %w", err)
		}
		if !enabled {
			return false, nil
		}
		g, err := authz.Load(ctx, t.DB, p.CreatorID, p.Tenant, now)
		if err != nil {
			return false, err
		}
		return g.IsSuperAdmin() || member && holds(g), nil
	})
}
