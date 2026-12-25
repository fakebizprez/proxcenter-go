package tenant

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// RoleScope is the infrastructure a user's roles name. It narrows what the
// tenant may see. The zero value shows nothing.
type RoleScope struct {
	all     bool
	byGuest bool
	whole   Set            // connections granted whole
	tree    map[string]Set // nodes to show in a tree: granted, or the host of a granted VM
	nodes   map[string]Set // nodes granted
	guests  map[string]Set // VM ids granted
	stores  map[string]Set // storages granted
}

// AllScope shows everything. It is for a super admin, or an API token without a
// list of connections.
func AllScope() RoleScope { return RoleScope{all: true} }

// ConnectionScope shows only these connections. It is for an API token with a
// list of connections.
func ConnectionScope(ids ...string) RoleScope { return RoleScope{whole: NewSet(ids...)} }

// ScopeOf returns where a user holds any of the permissions. Node can also
// count every grant, whatever it allows; here the permissions must be named, so
// a grant for something else shows nothing.
func ScopeOf(g authz.Grants, permissions ...string) RoleScope {
	s := RoleScope{whole: Set{}, tree: map[string]Set{}, nodes: map[string]Set{}, guests: map[string]Set{}, stores: map[string]Set{}}
	for _, permission := range permissions {
		for _, scope := range g.ScopesFor(permission) {
			if scope.Type == authz.ScopeGlobal {
				return AllScope()
			}
			s.add(scope)
		}
	}
	return s
}

func (s *RoleScope) add(scope authz.Scope) {
	parts := strings.Split(scope.Target, ":")
	connection := parts[0]
	put := func(to map[string]Set, name string) {
		if to[connection] == nil {
			to[connection] = Set{}
		}
		to[connection].add(name)
	}
	switch scope.Type {
	case authz.ScopeTag, authz.ScopePool:
		s.byGuest = s.byGuest || scope.Target != ""
	case authz.ScopeConnection:
		if connection != "" && len(parts) == 1 { // more parts name less than a connection
			s.whole.add(connection)
		}
	case authz.ScopeStorage:
		if _, name, _ := strings.Cut(scope.Target, ":"); connection != "" && name != "" {
			put(s.stores, name)
		}
	case authz.ScopeNode, authz.ScopeVM:
		if connection == "" || len(parts) < 2 || parts[1] == "" {
			return
		}
		put(s.tree, parts[1])
		if scope.Type == authz.ScopeNode {
			put(s.nodes, parts[1])
		} else if len(parts) > 3 && parts[3] != "" {
			put(s.guests, parts[3])
		}
	}
}

// All reports whether nothing is hidden.
func (s RoleScope) All() bool { return s.all }

// ByGuest reports whether tag or pool grants exist. What they show is known
// only after the guests are filtered.
func (s RoleScope) ByGuest() bool { return s.byGuest && !s.all }

// ShowsConnection reports whether a grant names the connection, or a node or VM
// of it.
func (s RoleScope) ShowsConnection(id string) bool {
	return s.all || s.whole.Has(id) || len(s.tree[id]) > 0
}

// MayShowGuests reports whether a connection may hold a guest the user can see.
// Use it to decide what to fetch, never as the final answer.
func (s RoleScope) MayShowGuests(id string) bool { return s.byGuest || s.ShowsConnection(id) }

// HasInfraGrant reports whether the whole connection or one of its nodes is
// granted. A VM, tag or pool grant gives no facts about the cluster.
func (s RoleScope) HasInfraGrant(id string) bool {
	return s.all || s.whole.Has(id) || len(s.nodes[id]) > 0
}

// HasStorageGrant reports whether a storage of the connection is granted.
func (s RoleScope) HasStorageGrant(id string) bool { return s.all || len(s.stores[id]) > 0 }

// ShowsNode reports whether the user may list a node.
func (s RoleScope) ShowsNode(connection, node string) bool {
	return s.all || s.whole.Has(connection) || s.tree[connection].Has(node)
}

// Nodes returns the nodes of a connection the user may list, or all. hosting is
// the nodes known to host a guest the user can see; it counts only for tag and
// pool grants.
func (s RoleScope) Nodes(connection string, hosting Set) (nodes Set, all bool) {
	if s.all || s.whole.Has(connection) {
		return nil, true
	}
	nodes = Set{}
	maps.Copy(nodes, s.tree[connection])
	if s.byGuest {
		maps.Copy(nodes, hosting)
	}
	return nodes, false
}

// Storage is one storage of a cluster.
type Storage struct {
	Name   string
	Shared bool
	Node   string   // where a storage that is not shared is
	Mounts []string // where a shared one is; none means everywhere
}

// ShowsStorage reports whether the user may see a storage: it is granted, or it
// is on a granted node. A VM, tag or pool grant shows no storage.
func (s RoleScope) ShowsStorage(connection string, st Storage) bool {
	if s.all || s.whole.Has(connection) || s.stores[connection].Has(st.Name) {
		return true
	}
	nodes := s.nodes[connection]
	if !st.Shared {
		return nodes.Has(st.Node)
	}
	return len(nodes) > 0 && (len(st.Mounts) == 0 || slices.ContainsFunc(st.Mounts, nodes.Has))
}

// FilterStorages applies ShowsStorage to the storage tree of a connection:
// connId, nodes with storages, and sharedStorages. ok is false when nothing is
// left.
func (s RoleScope) FilterStorages(tree Row) (out Row, ok bool) {
	if s.all {
		return tree, true
	}
	connection, nodes := text(tree, "connId"), []Row{}
	for _, node := range rows(tree["nodes"]) {
		left := keep(rows(node["storages"]), func(st Row) bool {
			return s.ShowsStorage(connection, Storage{Name: text(st, "storage"), Node: text(node, "node")})
		})
		if len(left) > 0 {
			node = omit(node)
			node["storages"] = left
			nodes = append(nodes, node)
		}
	}
	shared := keep(rows(tree["sharedStorages"]), func(st Row) bool {
		return s.ShowsStorage(connection, Storage{Name: text(st, "storage"), Shared: true})
	})
	if len(nodes) == 0 && len(shared) == 0 {
		return nil, false
	}
	out = omit(tree)
	out["nodes"], out["sharedStorages"] = nodes, shared
	return out, true
}

// Record is a line of a flat list, such as a task, an event or an alert.
type Record struct {
	Connection, Node, VMID string
	// ClusterWide marks a record that is about the cluster and rightly names no
	// node. Without it, a record that names none is hidden.
	ClusterWide bool
}

// ShowsRecord reports whether the user may see a record. With a tag or pool
// grant only a check of the guest can tell, so every record of a connection
// passes here and the caller must filter by guest.
func (s RoleScope) ShowsRecord(r Record) bool {
	switch {
	case s.all:
		return true
	case r.Connection == "":
		return false
	case s.whole.Has(r.Connection), s.byGuest,
		r.Node != "" && s.nodes[r.Connection].Has(r.Node),
		r.VMID != "" && s.guests[r.Connection].Has(r.VMID):
		return true
	case r.Node != "", r.VMID != "":
		return false
	}
	return r.ClusterWide && len(s.nodes[r.Connection]) > 0
}

// FilterCluster removes the nodes of an inventory cluster the user may not see,
// and with tag or pool grants the pools none of their guests are in. Filter the
// guests first, with FilterGuests. The cluster is not changed.
func (s RoleScope) FilterCluster(cluster Row) Row {
	id := text(cluster, "id")
	if s.all || s.whole.Has(id) {
		return cluster
	}
	reached := Set{}
	nodes := keep(rows(cluster["nodes"]), func(node Row) bool {
		guests := rows(node["guests"])
		if !s.tree[id].Has(text(node, "node")) && !(s.byGuest && len(guests) > 0) {
			return false
		}
		for _, g := range guests {
			if pool := text(g, "pool"); pool != "" {
				reached.add(pool)
			}
		}
		return true
	})
	out := omit(cluster)
	out["nodes"] = nodes
	if cluster["pools"] != nil && (s.byGuest || len(s.tree[id]) == 0) {
		if !s.byGuest {
			reached = nil
		}
		out["pools"] = keep(rows(cluster["pools"]), func(p Row) bool { return reached.Has(text(p, "poolid")) })
	}
	return out
}

// KeepsCluster reports whether a filtered cluster stays in the list: it has a
// node left, or a grant names it.
func (s RoleScope) KeepsCluster(cluster Row) bool {
	return len(rows(cluster["nodes"])) > 0 || s.ShowsConnection(text(cluster, "id"))
}

// CanGuest reports whether a user holds a permission on a guest from the
// inventory, which has a type, vmid, tags and pool.
func CanGuest(g authz.Grants, permission, connection, node string, guest Row) bool {
	vm := authz.VM(connection, node, text(guest, "type"), vmidText(guest["vmid"]))
	vm.Tags, vm.Pool = Tags(guest["tags"]), text(guest, "pool")
	return g.Can(permission, vm)
}

// FilterGuests removes the guests of an inventory cluster on which the user
// does not hold the permission. The cluster is not changed.
func FilterGuests(g authz.Grants, permission string, cluster Row) Row {
	nodes := []Row{}
	for _, node := range rows(cluster["nodes"]) {
		left := keep(rows(node["guests"]), func(guest Row) bool {
			return CanGuest(g, permission, text(cluster, "id"), text(node, "node"), guest)
		})
		node = omit(node)
		node["guests"] = left
		nodes = append(nodes, node)
	}
	out := omit(cluster)
	out["nodes"] = nodes
	return out
}

// Tags reads the tags of a guest: a list, or text split by ";" or ",".
func Tags(v any) []string {
	var out []string
	switch v := v.(type) {
	case []string:
		return v
	case []any:
		for _, tag := range v {
			if s, ok := tag.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		for _, tag := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' }) {
			if tag = strings.TrimSpace(tag); tag != "" {
				out = append(out, tag)
			}
		}
	}
	return out
}

func vmidText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	}
	return ""
}

// ShowsVDC reports whether a user who holds a permission in these scopes should
// see a vDC listed. A tag says nothing about where its guests are, so it shows
// every vDC of the tenant. A scope type this does not know is ignored, while in
// Node it shows every vDC (docs/security-fixes.md).
func ShowsVDC(scopes []authz.Scope, connection, pool string, nodes []string) bool {
	return slices.ContainsFunc(scopes, func(s authz.Scope) bool {
		on, rest, _ := strings.Cut(s.Target, ":")
		switch s.Type {
		case authz.ScopeGlobal, authz.ScopeTag:
			return true
		case authz.ScopeConnection:
			return s.Target != "" && s.Target == connection
		case authz.ScopePool:
			return s.Target != "" && s.Target == pool
		case authz.ScopeNode:
			node, _, _ := strings.Cut(rest, ":")
			return on != "" && on == connection && slices.Contains(nodes, node)
		case authz.ScopeVM:
			return on != "" && on == connection
		}
		return false
	})
}

// GraphAccess returns what a caller needs to read the graph at a Proxmox path,
// "/nodes/<node>" with a guest or storage after it. It says nothing about the
// rest of the path, so build the address from checked parts.
func GraphAccess(connection, path string) (permission string, on authz.Resource, ok bool) {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	if len(parts) < 2 || parts[0] != "nodes" {
		return "", authz.Resource{}, false
	}
	if len(parts) > 3 && isGuestType(parts[2]) {
		return "vm.view", authz.VM(connection, parts[1], parts[2], parts[3]), true
	}
	return "node.view", authz.Node(connection, parts[1]), true
}
