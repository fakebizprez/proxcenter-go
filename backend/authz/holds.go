package authz

import (
	"slices"
	"strings"
)

// RoleScopes returns where an assignment of a role applies, given the default
// scopes stored with the role.
func RoleScopes(assigned Scope, roleDefaults []byte) []Scope {
	return effectiveScopes(assigned, parseDefaultScopes(roleDefaults))
}

// Missing returns the permissions that the user does not hold everywhere in
// the scopes, in order. Someone may only give others what they hold, so
// anything it returns is a reason to refuse. A permission that a scope cannot
// carry gives nothing there, and is not missing.
func (g Grants) Missing(permissions []string, scopes []Scope) []string {
	return slices.DeleteFunc(slices.Clone(permissions), func(p string) bool {
		return !slices.ContainsFunc(scopes, func(s Scope) bool { return scopeMayCarry(s.Type, p) && !g.holds(p, s) })
	})
}

// Covers reports whether these grants hold everything that others do, each on
// the same scope. Whoever takes over an account may gain nothing by it.
func (g Grants) Covers(other Grants) bool {
	if g.superAdmin || other.superAdmin {
		return g.superAdmin
	}
	for _, theirs := range other.grants {
		for p := range theirs.permissions {
			if !g.holds(p, theirs.scope) {
				return false
			}
		}
	}
	return true
}

// holds reports whether the user holds a permission over a whole scope. A tag,
// a pool or a Kubernetes scope is only inside itself and a global grant,
// because what it covers changes.
func (g Grants) holds(permission string, s Scope) bool {
	kinds := map[string]Kind{ScopeConnection: KindConnection, ScopeNode: KindNode, ScopeVM: KindVM, ScopeStorage: KindStorage}
	if kind, ok := kinds[s.Type]; ok && s.Target != "" {
		return g.Can(permission, Resource{Kind: kind, ID: s.Target})
	}
	return g.any(permission, func(held Scope) bool { return held.Type == ScopeGlobal || held == s && s.Target != "" })
}

// onlyLooks reports whether a permission lets somebody see things and change
// none. Every other one counts as one that changes something, so a new one does
// until somebody decides otherwise.
func onlyLooks(permission string) bool {
	return strings.HasSuffix(permission, ".view") || permission == "storage.content" || permission == "admin.audit"
}

// Changes reports whether the user holds anything, anywhere, that changes
// something.
func (g Grants) Changes() bool {
	if g.superAdmin {
		return true
	}
	for _, one := range g.grants {
		for p := range one.permissions {
			if !onlyLooks(p) {
				return true
			}
		}
	}
	return false
}
