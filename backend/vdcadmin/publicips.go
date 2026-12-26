package vdcadmin

import (
	"context"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// checkPublic refuses bridges and VLANs from which a tenant could reach a network of
// public addresses. Call it in vdcnet.Alone, as whoever makes such a network asks the
// other way round. See docs/public-addresses.md.
func (w wishes) checkPublic(ctx context.Context, k *api.Kit, connection string) error {
	if len(w.bridges) == 0 && len(w.vlans) == 0 {
		return nil
	}
	all, err := held.Networks(ctx, k.DB, connection)
	if err != nil {
		return err
	}
	for _, n := range all {
		if i := slices.IndexFunc(w.bridges, func(b bridge) bool { return n.Under(b.Name) }); i >= 0 {
			return conflict(`"%s" cannot be shared, because the public addresses of the pool "%s" are on it`, w.bridges[i].Name, n.Pool)
		}
		if i := slices.IndexFunc(w.vlans, func(p vlans) bool { return n.Meets(p.bridge, p.first, p.last) }); i >= 0 {
			p := w.vlans[i]
			return conflict(`The VLAN pool %d-%d on bridge "%s" meets the network of the public addresses of the pool "%s"`, p.first, p.last, p.bridge, n.Pool)
		}
	}
	return nil
}
