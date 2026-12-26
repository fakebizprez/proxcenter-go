package publicips

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// finding is an address of a pool that somebody has without having it from here.
type finding struct {
	Address netip.Addr `json:"address"`
	Kind    string     `json:"type"`
	Node    string     `json:"node"`
}

// place finds out what is behind the network of a pool.
func (p *pool) place(ctx context.Context, k *api.Kit) error {
	conn, err := connection(ctx, k, p.Connection)
	if err != nil {
		return err
	}
	w, err := wired(ctx, k, conn)
	if err == nil {
		p.Behind, p.MissingOn, err = w.network(p.Network, p.vlan())
	}
	if text, ok := vdcnet.Words(err); ok {
		return unknown(strings.TrimSuffix(text, "."))
	}
	return err
}

// said returns what the provider may read of an error, and ok false for one that
// belongs into the log.
func said(err error) (text string, ok bool) {
	var no *api.Refusal
	if errors.As(err, &no) {
		body, _ := no.Body.(object)
		text, ok = body["error"].(string)
		return text, ok
	}
	return vdcnet.Words(err)
}

// lookAt looks at the cluster of a pool: whether its network still belongs to it alone,
// and which of its addresses somebody uses without having them from here. A look that
// could not see everything counts for nothing, and the pool says why.
func lookAt(ctx context.Context, k *api.Kit, id string) error {
	p, err := poolByID(ctx, k.DB, id, "")
	if err != nil {
		return err
	}
	at := now()
	err = p.look(ctx, k)
	if text, ok := said(err); ok {
		_, err := k.DB.Exec(ctx, `UPDATE public_ip_pools SET problem = $3 WHERE id = $1 AND updated_at = $2`, p.ID, p.Updated, text)
		return err
	}
	if err != nil {
		return err
	}
	// Not when somebody changed the pool meanwhile: that change looks for itself.
	_, err = k.DB.Exec(ctx, `UPDATE public_ip_pools SET bridge = $3, tag = $4, vnets = $5, missing_on = $6, found = $7, looked_at = $8, problem = '' WHERE id = $1 AND updated_at = $2`,
		p.ID, p.Updated, p.Behind.Bridge, p.Behind.VLAN, p.Behind.VNets, p.MissingOn, p.Found, at)
	return err
}

func (p *pool) look(ctx context.Context, k *api.Kit) error {
	conn, err := connection(ctx, k, p.Connection)
	if err != nil {
		return err
	}
	w, err := wired(ctx, k, conn)
	if err != nil {
		return err
	}
	if p.Behind, p.MissingOn, err = w.network(p.Network, p.vlan()); err != nil {
		return err
	}
	if err := apart(ctx, k.DB, p.Connection, p.Behind); err != nil {
		return err
	}
	p.Found = []finding{}
	for _, n := range w.nodes {
		for _, all := range n.own {
			for _, a := range all {
				if p.has(a) {
					p.Found = append(p.Found, finding{Address: a, Kind: "node", Node: n.name})
				}
			}
		}
	}
	slices.SortFunc(p.Found, func(a, b finding) int {
		return cmp.Or(a.Address.Compare(b.Address), cmp.Compare(a.Node, b.Node))
	})
	p.Found = slices.CompactFunc(p.Found, func(a, b finding) bool { return a == b })
	return nil
}

// has reports whether an address is in the range of the pool.
func (p *pool) has(a netip.Addr) bool { return a.Is4() && !a.Less(p.First) && !p.Last.Less(a) }

// closed returns the addresses of the network that nobody gets, whoever has the others.
func (p *pool) closed() map[netip.Addr]bool {
	out := map[netip.Addr]bool{p.Gateway: true}
	for _, a := range p.Reserved {
		out[a] = true
	}
	for _, f := range p.Found {
		out[f.Address] = true
	}
	return out
}
