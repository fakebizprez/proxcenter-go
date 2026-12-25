// Package authz decides what a user may do. Ported from
// legacy/frontend/src/lib/rbac/index.ts, with two intended differences from
// docs/security-fixes.md:
//
//   - Node lets a check that names no resource pass for a grant on any single
//     object. Here Can needs a resource, CanGlobally needs a global grant, and
//     a list that filters its results asks ScopesFor and must use the answer.
//   - Node turns a role whose default scopes are all malformed into a global
//     grant. Here such a role grants nothing.
package authz

import (
	"slices"
	"strings"
)

// Scope types of a grant.
const (
	ScopeGlobal     = "global"
	ScopeInherit    = "inherit"
	ScopeConnection = "connection"
	ScopeNode       = "node"
	ScopeVM         = "vm"
	ScopeTag        = "tag"
	ScopePool       = "pool"
	ScopeStorage    = "storage"
	ScopeK8sCluster = "k8s_cluster"
	ScopeK8sProject = "k8s_project"
)

// DefaultTenant is the provider's own tenant.
const DefaultTenant = "default"

// SuperAdminRole grants everything in every tenant.
const SuperAdminRole = "role_super_admin"

// ProtectedRoles are the roles that only a super admin may give, take away or
// see, and whose holders only a super admin may change.
var ProtectedRoles = []string{SuperAdminRole, "role_provider_admin"}

// Kind is what a permission check is about.
type Kind string

// Kinds of resource.
const (
	KindConnection Kind = "connection"
	KindNode       Kind = "node"
	KindVM         Kind = "vm"
	KindPBS        Kind = "pbs"
	KindStorage    Kind = "storage"
	KindK8sCluster Kind = "k8sCluster"
	KindK8sTenant  Kind = "k8sTenant"
)

// Resource is one object. Its id is a path from its connection:
// "conn", "conn:node", "conn:node:type:vmid", or "conn:storage" for a storage.
// Tags and Pool matter only for a VM.
type Resource struct {
	Kind Kind
	ID   string
	Tags []string
	Pool string
}

// Connection names a whole connection.
func Connection(id string) Resource { return Resource{Kind: KindConnection, ID: id} }

// Node names one node.
func Node(conn, node string) Resource { return Resource{Kind: KindNode, ID: join(conn, node)} }

// Storage names one storage of a connection.
func Storage(conn, storage string) Resource {
	return Resource{Kind: KindStorage, ID: join(conn, storage)}
}

// VM names one guest. guestType is "qemu" or "lxc".
func VM(conn, node, guestType, vmid string) Resource {
	return Resource{Kind: KindVM, ID: join(conn, node, guestType, vmid)}
}

// join returns "" when a part is missing, so an incomplete name matches no
// scope but a global one.
func join(parts ...string) string {
	for _, p := range parts {
		if p == "" {
			return ""
		}
	}
	return strings.Join(parts, ":")
}

// Scope is where a grant applies.
type Scope struct {
	Type   string `json:"scopeType"`
	Target string `json:"scopeTarget"`
}

// parts is of how many parts a target is: connection, node, kind and number.
var parts = map[string]int{ScopeConnection: 1, ScopeNode: 2, ScopeStorage: 2, ScopeVM: 4}

// Formed reports whether the target has the form of its kind of scope. Lists read
// its parts by their place, so another form would show more there than the check
// of the giver allows.
func (s Scope) Formed() bool {
	want, fixed := parts[s.Type]
	all := strings.Split(s.Target, ":")
	return !fixed || len(all) == want && !slices.Contains(all, "")
}

type grant struct {
	scope       Scope
	permissions map[string]bool
}

// Grants is everything a user holds in one tenant. The zero value holds nothing.
type Grants struct {
	superAdmin bool
	grants     []grant
}

// SuperAdmin returns the grants of a super admin.
func SuperAdmin() Grants { return Grants{superAdmin: true} }

// IsSuperAdmin reports whether the user is a super admin.
func (g Grants) IsSuperAdmin() bool { return g.superAdmin }

// Add gives permissions on a scope. Kubernetes permissions live only on global
// and Kubernetes scopes, and those scopes carry nothing else. A stored scope that
// names nothing gives nothing.
func (g *Grants) Add(scope Scope, permissions ...string) {
	if !scope.Formed() {
		return
	}
	i := 0
	for i < len(g.grants) && g.grants[i].scope != scope {
		i++
	}
	if i == len(g.grants) {
		g.grants = append(g.grants, grant{scope: scope, permissions: map[string]bool{}})
	}
	for _, p := range permissions {
		if scopeMayCarry(scope.Type, p) {
			g.grants[i].permissions[p] = true
		}
	}
}

// Can reports whether the user holds permission on this resource. A resource
// without a kind or id is covered only by a global grant.
func (g Grants) Can(permission string, r Resource) bool {
	return g.any(permission, func(s Scope) bool { return s.covers(r) })
}

// CanGlobally reports whether the user holds permission over the whole tenant.
// Use it for anything not tied to one resource, such as creating a connection.
func (g Grants) CanGlobally(permission string) bool {
	return g.any(permission, func(s Scope) bool { return s.Type == ScopeGlobal })
}

// ScopesFor returns where the user holds permission, for a list that shows
// only what those scopes cover. No scopes means no access. A super admin gets
// the global scope.
func (g Grants) ScopesFor(permission string) []Scope {
	if g.superAdmin {
		return []Scope{{Type: ScopeGlobal}}
	}
	var out []Scope
	for _, gr := range g.grants {
		if implies(gr.permissions, permission) {
			out = append(out, gr.scope)
		}
	}
	return out
}

// NeedsGuestDetails reports whether tag or pool grants exist, so a VM check
// must be given the tags and pool of the VM.
func (g Grants) NeedsGuestDetails() bool {
	for _, gr := range g.grants {
		if gr.scope.Type == ScopeTag || gr.scope.Type == ScopePool {
			return true
		}
	}
	return false
}

func (g Grants) any(permission string, match func(Scope) bool) bool {
	if permission == "" {
		return false
	}
	if g.superAdmin {
		return true
	}
	for _, gr := range g.grants {
		if implies(gr.permissions, permission) && match(gr.scope) {
			return true
		}
	}
	return false
}

func (s Scope) covers(r Resource) bool {
	if s.Type == ScopeGlobal {
		return true
	}
	if r.Kind == "" || r.ID == "" || s.Target == "" {
		return false
	}
	switch r.Kind {
	case KindK8sTenant:
		return false
	case KindK8sCluster:
		return s.Type == ScopeK8sCluster && within(r.ID, s.Target)
	}
	switch s.Type {
	case ScopeConnection:
		return within(r.ID, s.Target)
	case ScopeNode:
		// A storage id looks like a node id, so the kind decides.
		return r.Kind != KindStorage && within(r.ID, s.Target)
	case ScopeVM:
		return r.Kind != KindStorage && r.ID == s.Target
	case ScopeStorage:
		return r.Kind == KindStorage && r.ID == s.Target
	case ScopeTag:
		for _, tag := range r.Tags {
			if tag == s.Target {
				return true
			}
		}
		return false
	case ScopePool:
		return r.Pool == s.Target
	}
	return false
}

func within(id, parent string) bool { return id == parent || strings.HasPrefix(id, parent+":") }

// MayCarry reports whether a grant on this type of scope gives a permission at
// all.
func MayCarry(scopeType, permission string) bool { return scopeMayCarry(scopeType, permission) }

func scopeMayCarry(scopeType, permission string) bool {
	k8sScope := scopeType == ScopeK8sCluster || scopeType == ScopeK8sProject
	return scopeType == ScopeGlobal || strings.HasPrefix(permission, "k8s.") == k8sScope
}

// implies follows the permission hierarchy: "vm.config" includes
// "vm.config.media". Changing a MAC address or VLAN must be granted by name.
func implies(held map[string]bool, permission string) bool {
	if held[permission] {
		return true
	}
	if permission == "vm.config.nic.mac" || permission == "vm.config.nic.vlan" {
		return false
	}
	parts := strings.Split(permission, ".")
	for i := len(parts) - 1; i >= 2; i-- {
		if held[strings.Join(parts[:i], ".")] {
			return true
		}
	}
	return false
}

// role is what decides whether a role counts in a tenant.
type role struct {
	system     bool
	tenant     *string
	audience   *string
	publishAll bool
	published  bool // to the tenant being resolved
}

// RoleCounts reports whether an assignment of a role counts in a tenant. owner
// is the tenant of the role, and published says whether the role is published
// to this tenant.
func RoleCounts(system bool, owner, audience *string, publishAll, published bool, tenant string) bool {
	return role{system, owner, audience, publishAll, published}.availableIn(tenant)
}

func (r role) availableIn(tenant string) bool {
	if r.system || r.tenant == nil {
		return true
	}
	if r.audience == nil {
		return *r.tenant == tenant || (*r.tenant == DefaultTenant && tenant != DefaultTenant && r.published)
	}
	if *r.audience == "provider" {
		return tenant == DefaultTenant
	}
	return tenant != DefaultTenant && (r.publishAll || r.published)
}

// effectiveScopes expands an "inherit" assignment into its role's defaults, or
// global when the role has none.
func effectiveScopes(assigned Scope, defaults []Scope) []Scope {
	if assigned.Type != ScopeInherit {
		return []Scope{assigned}
	}
	if len(defaults) == 0 {
		return []Scope{{Type: ScopeGlobal}}
	}
	var out []Scope
	for _, s := range defaults {
		if s.Type != "" && s.Type != ScopeInherit {
			out = append(out, s)
		}
	}
	return out
}
