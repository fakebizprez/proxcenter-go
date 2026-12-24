package resources

import (
	"fmt"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const permission = "connection.view"

// view is what one caller may see: the connections of the tenant, narrowed to
// where the caller holds the permission.
type view struct {
	*api.Call
	scope  tenant.RoleScope
	grants authz.Grants
	filter string // one connection, or "" for all
	locale string
}

func newView(c *api.Call) (v view, err error) {
	v = view{Call: c, filter: c.R.URL.Query().Get("connectionId"), locale: localeOf(c.R)}
	if v.scope, err = c.Scope(permission); err != nil {
		return v, err
	}
	v.grants, err = c.Grants()
	return v, err
}

// part is what a caller sees of one cluster.
type part struct {
	fleet.Connection
	*reading // the histories of all nodes: look up only those in nodes

	nodes, guests, storages []Row
	whole                   bool // nothing was left out
}

// named is a connection in the list to choose from.
type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// parts reads the clusters the caller may see. found is false when the one
// that was asked for is not among them.
func (v view) parts(r *readings) (parts []part, choices []named, found bool, err error) {
	all, err := fleet.Owned(v.Call)
	if err != nil {
		return nil, nil, false, err
	}
	slices.Reverse(all) // the oldest first
	all = slices.DeleteFunc(all, func(c fleet.Connection) bool { return !v.scope.MayShowGuests(c.ID) && !v.scope.HasStorageGrant(c.ID) })
	read, failed := make([]*reading, len(all)), make([]error, len(all))
	fleet.Each(all, func(i int, c fleet.Connection) {
		if v.filter == "" || v.filter == c.ID {
			read[i], failed[i] = r.of(v.Context(), c.ID)
		}
	})
	choices, found = []named{}, v.filter == ""
	for i, c := range all {
		if failed[i] != nil {
			return nil, nil, false, failed[i]
		}
		shown := v.scope.ShowsConnection(c.ID) || v.scope.HasStorageGrant(c.ID)
		if read[i] != nil {
			p := v.narrow(c, read[i])
			if shown = shown || len(p.guests) > 0; shown {
				parts = append(parts, p)
			}
		}
		if shown {
			choices = append(choices, named{c.ID, c.Name})
			found = found || v.filter == c.ID
		}
	}
	return parts, choices, found, nil
}

func (v view) narrow(c fleet.Connection, r *reading) part {
	p := part{Connection: c, reading: r, nodes: r.nodes, guests: r.guests, storages: r.storages}
	names, all := v.scope.Nodes(c.ID, fleet.Hosting(v.grants, permission, c.ID, r.guests))
	if p.whole = all; all {
		return p
	}
	p.nodes = slices.DeleteFunc(slices.Clone(r.nodes), func(n Row) bool { return !names.Has(fleet.Text(n["node"])) })
	p.guests = slices.DeleteFunc(slices.Clone(r.guests), func(g Row) bool {
		return !tenant.CanGuest(v.grants, permission, c.ID, fleet.Text(g["node"]), g)
	})
	p.storages = fleet.OwnStorages(v.scope, c.ID, r.storages, r.storages)
	return p
}

// whole reports whether the caller sees all of what the filter covers. Only
// then are the figures those of the tenant or cluster.
func (v view) whole(parts []part) bool {
	if v.filter == "" {
		return v.scope.All()
	}
	return !slices.ContainsFunc(parts, func(p part) bool { return !p.whole }) && (v.scope.All() || len(parts) > 0)
}

// key names what the caller sees, for a copy that others with the same view
// may get as well.
func (v view) key() string {
	parts := []string{v.Caller.Tenant, v.filter, v.locale}
	if !v.scope.All() {
		for _, s := range v.grants.ScopesFor(permission) {
			parts = append(parts, fmt.Sprint(s))
		}
		slices.Sort(parts[3:])
	}
	return fmt.Sprintf("%q", parts)
}

func online(nodes []Row) []Row {
	return slices.DeleteFunc(slices.Clone(nodes), func(n Row) bool { return n["status"] != "online" })
}

func available(storages []Row) []Row {
	return slices.DeleteFunc(slices.Clone(storages), func(s Row) bool { return s["status"] != "available" || fleet.Number(s["maxdisk"]) <= 0 })
}

// history returns how full a storage was on each day. That of a shared one was
// read from the first node that has it.
func (r *reading) history(storage Row) map[string][]float64 {
	name, node := fleet.Text(storage["storage"]), fleet.Text(storage["node"])
	if loose.Truthy(storage["shared"]) {
		for _, s := range available(r.storages) {
			if loose.Truthy(s["shared"]) && fleet.Text(s["storage"]) == name {
				node = fleet.Text(s["node"])
				break
			}
		}
	}
	return r.stores[node+"/"+name]
}

// distinct leaves out the other nodes of a shared storage.
func distinct(storages []Row) []Row {
	seen := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(storages), func(s Row) bool {
		name := fleet.Text(s["storage"])
		if !loose.Truthy(s["shared"]) {
			return false
		}
		again := seen[name]
		seen[name] = true
		return again
	})
}
