package rbac

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

// What follows is for a role that is promised now and given later, as an
// invitation does. See docs/invites.md.

// Likeness is a role as it is at one moment.
type Likeness struct {
	Name     string
	Print    string // changes with what the role gives, and where it does by default
	OfTenant bool   // a customer tenant wrote its name
}

// Look returns a role as it is now, or the refusal for one that is not there.
func Look(ctx context.Context, db DB, id string) (Likeness, error) {
	r, err := loadRole(ctx, db, id)
	if err != nil {
		return Likeness{}, err
	}
	if r == nil {
		return Likeness{}, errNoRole
	}
	slices.Sort(r.permissions) // the database sorts by its own rules
	text, err := json.Marshal([]any{r.permissions, authz.RoleScopes(authz.Scope{Type: authz.ScopeInherit}, r.defaults)})
	if err != nil {
		return Likeness{}, err
	}
	sum := sha256.Sum256(text)
	return Likeness{r.name, hex.EncodeToString(sum[:]), !r.system && r.tenant != nil && *r.tenant != authz.DefaultTenant}, nil
}

// projectRoles are for members of one Kubernetes project. Anywhere else they
// would hold in a whole cluster, or in all of them.
var projectRoles = []string{"role_k8s_project_owner", "role_k8s_project_member", "role_k8s_project_viewer"}

// ReadScope reads where a role is to hold in a tenant, and checks it as
// CheckScope does. Without a kind it is where the role holds by default. vdc
// names a virtual datacenter in place of a kind and a target. It becomes the
// pool behind it. A target that would not count is refused: somebody meant a part
// of the tenant, and the role would hold in all of it.
func ReadScope(c *api.Call, in, role, kind, target, vdc string) (authz.Scope, error) {
	s := authz.Scope{Type: authz.ScopeInherit}
	switch {
	case vdc != "" && kind != "":
		return s, api.Refuse(http.StatusBadRequest, "Name either a scope or a virtual datacenter")
	case target != "" && (vdc != "" || kind == "" || kind == authz.ScopeGlobal || kind == authz.ScopeInherit):
		return s, api.Refuse(http.StatusBadRequest, "The target of the scope needs a type that has one, such as pool or connection")
	case vdc != "":
		s.Type = authz.ScopePool
		err := c.DB.QueryRow(c.Context(), `SELECT pve_pool_name FROM vdcs WHERE id = $1 AND tenant_id = $2 AND enabled`, vdc, in).Scan(&s.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return s, api.Refuse(http.StatusBadRequest, "Virtual datacenter not found in this tenant")
		}
		if err != nil {
			return s, fmt.Errorf("look up a virtual datacenter: %w", err)
		}
	case kind != "":
		var err error
		if s, err = parseScope(kind, target); err != nil {
			return s, err
		}
	}
	return s, CheckScope(c, in, role, s)
}

// CheckScope refuses a scope that is not in the tenant. A tag is not checked,
// and neither is a pool in a tenant with clusters of its own.
func CheckScope(c *api.Call, in, role string, s authz.Scope) error {
	if slices.Contains(projectRoles, role) && s.Type != authz.ScopeK8sProject {
		return api.Refuse(http.StatusBadRequest, "This role is for one Kubernetes project: name it as the scope")
	}
	switch s.Type {
	case authz.ScopeConnection, authz.ScopeNode, authz.ScopeVM, authz.ScopeStorage:
		connection, _, _ := strings.Cut(s.Target, ":")
		known, err := c.Tenants.ConnectionIDs(c.Context(), in)
		if err != nil {
			return err
		}
		if !known.Has(connection) {
			return api.Refuse(http.StatusBadRequest, "Connection not found in this tenant")
		}
	case authz.ScopePool:
		infra, err := c.Tenants.Infra(c.Context(), in, "")
		if err != nil {
			return err
		}
		scope, masked := infra.Mask()
		if !masked {
			return nil
		}
		for _, cluster := range scope.Clusters {
			if cluster.Pools.Has(s.Target) {
				return nil
			}
		}
		return api.Refuse(http.StatusBadRequest, "Pool not found in this tenant")
	}
	return checkKubernetes(c.Context(), c.DB, s, in)
}

// Give gives a role that was checked, unless the user holds the very same for
// good already. What has an end, or follows the groups of an identity provider
// or the service desk, may go away without anybody taking it back, and does not
// count. The caller must have locked the user, so that two of them take turns.
func Give(ctx context.Context, tx pgx.Tx, g Grant, by string) error {
	_, err := tx.Exec(ctx, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_by, granted_at)
		SELECT $1, $2, $3, $4, $5, $6, (SELECT id FROM users WHERE id = $7), $8::timestamp WHERE NOT EXISTS (SELECT 1 FROM rbac_user_roles
			WHERE user_id = $2 AND role_id = $3 AND scope_type = $4 AND scope_target IS NOT DISTINCT FROM $5 AND tenant_id = $6 AND expires_at IS NULL AND id !~ '^(oidc|ldap|sd)_')`,
		"assign_"+ids.Nano(12), g.User, g.Role, g.Scope.Type, optional(g.Scope.Target), g.Tenant, by, time.Now().UTC().Truncate(time.Millisecond))
	if err != nil {
		return fmt.Errorf("give a role: %w", err)
	}
	return nil
}
