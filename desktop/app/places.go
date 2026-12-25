package app

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// placeKinds are the kinds of places a role can hold in.
var placeKinds = []client.Named{{ID: client.OneCluster, Name: "In a cluster"}, {ID: client.OneNode, Name: "On a node"}, {ID: client.OneGuest, Name: "For a guest"}, {ID: client.OneTag, Name: "For guests with a tag"}, {ID: client.OnePool, Name: "In a pool"}, {ID: client.OneStorage, Name: "On a storage"}}

// placed reports whether a place is whole.
func placed(h client.Hold) bool {
	return h.Target != "" || !slices.ContainsFunc(placeKinds, func(k client.Named) bool { return k.ID == h.Kind })
}

// place is a pair of fields that choose where something holds. more are kinds
// that need no target.
func (a *App) place(label string, at *ui.Signal[client.Hold], more ...client.Named) {
	kind, target := ui.NewSignal(at.Peek().Kind), ui.NewSignal(at.Peek().Target)
	ui.Watch(kind.Get, func(_, _ string) { target.Set("") })
	ui.Watch(func() client.Hold { return client.Hold{Kind: kind.Get(), Target: target.Get()} }, func(now, _ client.Hold) { at.Set(now) })
	beside(choice(label, kind, func() []client.Named { return append(slices.Clone(more), placeKinds...) }), func() {
		ui.Dynamic(func() {
			k := kind.Get()
			switch {
			case k == client.OneStorage:
				l := load(a, 0, func(ctx context.Context, c *client.Client) ([]client.Storage, error) {
					all, _, err := c.Storages(ctx)
					return all, err
				})
				choice("Which", target, func() (out []client.Named) {
					for _, v := range l.list.Get() {
						if n := (client.Named{ID: v.Cluster + ":" + v.Name, Name: v.Name + " of " + v.ClusterName}); !slices.Contains(out, n) {
							out = append(out, n)
						}
					}
					return out
				})()
			case !placed(client.Hold{Kind: k}):
				choice("Which", target, func() []client.Named { return a.targets(k) })()
			}
		})
	})
}

// targets are the places of a kind in the inventory.
func (a *App) targets(kind string) (out []client.Named) {
	inv := a.inventory.Get()
	if inv == nil {
		return nil
	}
	add := func(id, name string) {
		if id != "" && !slices.ContainsFunc(out, func(n client.Named) bool { return n.ID == id }) {
			out = append(out, client.Named{ID: id, Name: name})
		}
	}
	for _, c := range inv.Clusters {
		switch kind {
		case client.OneCluster:
			add(c.ID, c.Name)
		case client.OnePool:
			for _, p := range c.Pools {
				add(p.ID, p.ID)
			}
		}
		for _, n := range c.Nodes {
			if kind == client.OneNode {
				add(c.ID+":"+n.Name, n.Name+" of "+c.Name)
			}
			for _, g := range n.Guests {
				switch id := strconv.Itoa(g.VMID); kind {
				case client.OneGuest:
					add(c.ID+":"+n.Name+":"+g.Kind+":"+id, g.Name+" ("+id+") of "+c.Name)
				case client.OneTag:
					for _, tag := range tags(g) {
						add(tag, tag)
					}
				case client.OnePool:
					add(g.Pool, g.Pool)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b client.Named) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

// tags are the tags of a guest.
func tags(g client.Guest) []string {
	return strings.FieldsFunc(g.Tags, func(r rune) bool { return r == ';' || r == ',' || r == ' ' })
}

// where says in words where a role holds.
func (a *App) where(h client.Hold) string {
	switch h.Kind {
	case client.Everywhere:
		return "Everywhere"
	case client.AsRole:
		return "Where the role says"
	}
	name := h.Target
	if cluster, storage, ok := strings.Cut(name, ":"); ok && h.Kind == client.OneStorage {
		name = storage + " of " + a.clusterName(cluster)
	} else if v := pick(a.targets(h.Kind), func(n client.Named) string { return n.ID }, h.Target); v != nil {
		name = v.Name
	}
	return cmp.Or(map[string]string{
		client.OneCluster: "In the cluster ", client.OneNode: "On the node ", client.OneGuest: "For the guest ", client.OneTag: "For guests tagged ", client.OnePool: "In the pool ", client.OneStorage: "On the storage ",
		"k8s_cluster": "In the Kubernetes cluster ", client.OneProject: "In the Kubernetes project ",
	}[h.Kind], h.Kind+" ") + name
}
