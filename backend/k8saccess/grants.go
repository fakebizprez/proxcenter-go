// Package k8saccess lets people use kubectl on a cluster with the rights they
// have in ProxCenter, in two ways. A personal access is a ServiceAccount of
// their own in the cluster. The relay is an API server in ProxCenter that acts
// as them in the cluster.
//
// The relay is where Go differs most. Node only checks the token and hands the
// call to its closed orchestrator. Go calls the cluster itself, with Kubernetes'
// own impersonation and the names and groups that Node's bindings are made for.
package k8saccess

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Grants is which of Kubernetes' built-in roles someone gets.
type Grants struct {
	// Cluster is the role in the whole cluster: cluster-admin, view or nothing.
	Cluster *string `json:"cluster"`
	// Namespaces has the role in each namespace: admin, edit or view.
	Namespaces map[string]string `json:"namespaces"`
}

// The roles.
const (
	clusterAdmin = "cluster-admin"
	admin        = "admin"
	edit         = "edit"
	view         = "view"
)

func none() Grants { return Grants{Namespaces: map[string]string{}} }

// Empty reports whether the grants give nothing.
func (g Grants) Empty() bool { return g.Cluster == nil && len(g.Namespaces) == 0 }

// Writable returns the namespaces the grants write in, sorted. It says nothing
// about grants on the whole cluster.
func (g Grants) Writable() []string {
	var out []string
	for _, ns := range slices.Sorted(maps.Keys(g.Namespaces)) {
		if g.Namespaces[ns] != view {
			out = append(out, ns)
		}
	}
	return out
}

func (g Grants) equal(o Grants) bool {
	return g.role() == o.role() && maps.Equal(g.Namespaces, o.Namespaces)
}

func (g Grants) role() string {
	if g.Cluster == nil {
		return ""
	}
	return *g.Cluster
}

// clean drops what is no role, from grants read out of the database.
func (g Grants) clean() Grants {
	out := none()
	if r := g.role(); r == clusterAdmin || r == view {
		out.Cluster = &r
	}
	for ns, r := range g.Namespaces {
		if r == admin || r == edit || r == view {
			out.Namespaces[ns] = r
		}
	}
	return out
}

type scopes struct {
	view, manage, exec, owner k8s.Scope
	pods                      bool // the platform allows terminals
}

// plan turns rights into roles. Whoever writes with kubectl can also open a
// shell in a pod, so writing takes both rights and the platform's permission.
// Anything less only reads.
func plan(s scopes) Grants {
	g := none()
	if s.view.All {
		role := view
		if s.pods && s.manage.All && s.exec.All {
			role = clusterAdmin
		}
		g.Cluster = &role
	}
	if g.role() == clusterAdmin {
		return g
	}
	for _, scope := range []k8s.Scope{s.view, s.manage, s.exec, s.owner} {
		for _, ns := range scope.Namespaces() {
			if !s.view.Has(ns) {
				continue
			}
			role := view
			if s.pods && s.manage.Has(ns) && s.exec.Has(ns) {
				role = edit
				if s.owner.Has(ns) {
					role = admin
				}
			}
			if role != view || !s.view.All { // the whole cluster is read already
				g.Namespaces[ns] = role
			}
		}
	}
	return g
}

// A limit is what an administrator leaves someone of their grants for kubectl.
const (
	limitRead = "read"
	limitNone = "none"
)

func (g Grants) limited(limit string) Grants {
	switch limit {
	case "":
		return g
	case limitRead:
	default:
		return none()
	}
	out, role := none(), view
	if g.Cluster != nil {
		out.Cluster = &role
		return out
	}
	for ns := range g.Namespaces {
		out.Namespaces[ns] = view
	}
	return out
}

// Rights returns what the rights of a user in ProxCenter give in a cluster now,
// without the limit on kubectl.
func Rights(ctx context.Context, k *api.Kit, user, tenant, cluster string) (Grants, error) {
	held, err := authz.Load(ctx, k.DB, user, tenant, time.Now())
	if err != nil {
		return Grants{}, err
	}
	var s scopes
	for permission, scope := range map[string]*k8s.Scope{k8s.View: &s.view, k8s.Manage: &s.manage, k8s.Exec: &s.exec, k8s.Namespaces: &s.owner} {
		if *scope, err = k8s.UserScope(ctx, k.DB, held, tenant, permission, cluster); err != nil {
			return Grants{}, err
		}
	}
	if s.pods, err = k8s.PodAccess(ctx, k.DB); err != nil {
		return Grants{}, err
	}
	return plan(s), nil
}

// limitOf returns the limit of a user in a cluster, or "".
func limitOf(ctx context.Context, k *api.Kit, cluster, user string) (string, error) {
	var limit string
	err := k.DB.QueryRow(ctx, `SELECT "limit" FROM k8s_user_access_limits WHERE cluster_id = $1 AND user_id = $2`, cluster, user).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return known(limit), err
}

// known takes a limit nobody knows for the strictest one.
func known(limit string) string {
	if limit == limitRead {
		return limit
	}
	return limitNone
}

// forKubectl returns the grants a user gets for kubectl now, and the limit.
func forKubectl(ctx context.Context, k *api.Kit, user, tenant, cluster string) (Grants, string, error) {
	limit, err := limitOf(ctx, k, cluster, user)
	if err != nil {
		return Grants{}, "", err
	}
	g, err := Rights(ctx, k, user, tenant, cluster)
	return g.limited(limit), limit, err
}

// How the relay names people and their grants in a cluster. The bindings in
// relay.go give these groups their roles.
const (
	prefix    = "proxcenter:"
	maxGroups = 256
)

var clusterGroups = map[string]string{clusterAdmin: prefix + "cluster-admin", view: prefix + "cluster-view"}

func namespaceGroup(ns, role string) string { return prefix + "ns:" + ns + ":" + role }

func (g Grants) groups() []string {
	var out []string
	if g.Cluster != nil {
		out = append(out, clusterGroups[*g.Cluster])
	}
	for _, ns := range slices.Sorted(maps.Keys(g.Namespaces)) {
		out = append(out, namespaceGroup(ns, g.Namespaces[ns]))
	}
	return out
}

// validName reports whether a name goes into a header of a call: plain
// characters and no comma, which would make two names of one.
func validName(s string) bool {
	return strings.HasPrefix(s, prefix) && len(s) > len(prefix) && len(s) <= 256 &&
		!strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == ',' })
}

// userName is who a user is in the audit log of the cluster.
func userName(id, email string) string {
	if name := prefix + "user:" + strings.ToLower(email); validName(name) {
		return name
	}
	return prefix + "user-id:" + id
}

// accountName is the ServiceAccount of a user. It does not show the user's id.
func accountName(user string) string {
	sum := sha256.Sum256([]byte(user))
	return "pxc-" + hex.EncodeToString(sum[:])[:20]
}

// Reasons why nobody can act as a user.
var (
	ErrRelayOff = errors.New("impersonation_off")
	ErrNoRights = errors.New("no_rights")
	ErrTooMany  = errors.New("too_many_namespaces")
	ErrBindings = errors.New("bindings_failed")
	errBadName  = errors.New("a namespace cannot be named in a call")
)

// identity is who a user with these grants acts as.
func (g Grants) identity(id, email string) (k8s.Identity, error) {
	groups := g.groups()
	switch {
	case len(groups) == 0:
		return k8s.Identity{}, ErrNoRights
	case len(groups) > maxGroups:
		return k8s.Identity{}, ErrTooMany
	case slices.ContainsFunc(groups, func(s string) bool { return !validName(s) }):
		return k8s.Identity{}, errBadName
	}
	return k8s.Identity{User: userName(id, email), Groups: groups}, nil
}

// ActAs returns who a user acts as in a cluster and with what, for a change
// that Kubernetes itself must keep within the user's namespaces. The relay of
// the cluster must be on, because that is when ProxCenter may impersonate. The
// error is one of ErrRelayOff, ErrNoRights, ErrTooMany and ErrBindings, whose
// text is the code Node answers, or another one when the lookup failed.
func ActAs(ctx context.Context, k *api.Kit, cl *k8s.Cluster, user, email string) (k8s.Identity, Grants, error) {
	if !cl.Relay {
		return k8s.Identity{}, Grants{}, ErrRelayOff
	}
	g, err := Rights(ctx, k, user, cl.Tenant, cl.ID)
	if err != nil {
		return k8s.Identity{}, Grants{}, err
	}
	who, err := g.identity(user, email)
	if errors.Is(err, errBadName) {
		err = ErrTooMany // Node has one code for both
	}
	if err != nil {
		return k8s.Identity{}, Grants{}, err
	}
	if err := bind(ctx, k, cl, g); err != nil {
		return k8s.Identity{}, Grants{}, fmt.Errorf("%w: %w", ErrBindings, err)
	}
	return who, g, nil
}
