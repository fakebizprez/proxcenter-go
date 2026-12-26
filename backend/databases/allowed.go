package databases

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// allowed is who may connect to a database, as its tenant chose it: public addresses
// and networks of the virtual datacenter, by their ids, and everybody behind the shared
// addresses of the platform.
type allowed struct {
	Addresses []string `json:"addresses"`
	Networks  []string `json:"networks"`
	Shared    bool     `json:"shared"`
}

// nobody is a range that no machine can have. Kubernetes takes an empty list as
// everybody, so a filter that lets nobody in has this one.
var nobody = netip.MustParsePrefix("255.255.255.255/32")

// filter is a list for the two filters in front of a database. It is never empty.
func filter(from []netip.Prefix) []string {
	if len(from) == 0 {
		from = []netip.Prefix{nobody}
	}
	out := make([]string, len(from))
	for i, p := range from {
		out[i] = p.String()
	}
	return out
}

// subnet is the range of a network. One that is stretched over clusters, and that no
// virtual datacenter carries yet, has no Network and no VDC.
type subnet struct {
	Network, VDC, Tenant string
	CIDR                 netip.Prefix
}

// subnets returns the ranges of all networks of all tenants.
func subnets(ctx context.Context, db k8s.Querier) ([]subnet, error) {
	rows, err := db.Query(ctx, `SELECT n.id, v.id, v.tenant_id, s.cidr FROM vdc_subnets s JOIN vdc_vnets n ON n.id = s.vnet_id JOIN vdcs v ON v.id = n.vdc_id
		UNION ALL SELECT '', '', t.tenant_id, s.cidr FROM vdc_subnets s JOIN tenant_networks t ON t.id = s.tenant_network_id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (s subnet, err error) {
		var text string
		if err := row.Scan(&s.Network, &s.VDC, &s.Tenant, &text); err != nil {
			return s, err
		}
		if s.CIDR, err = netip.ParsePrefix(text); err != nil {
			return s, fmt.Errorf("the range of the network %q of the tenant %s: %w", s.Network, s.Tenant, err)
		}
		s.CIDR = s.CIDR.Masked()
		return s, nil
	})
}

var (
	errNoAddress = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such public address", nil)
	errNoNetwork = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such network", nil)
	// errRange names nobody: a tenant must not learn what others have.
	errRange = refuse(http.StatusConflict, "RANGE", "This range cannot be used here", nil)
)

func notOffered(what string) error {
	return refuse(http.StatusConflict, "NOT_OFFERED", "Databases here cannot let in "+what, nil)
}

// ranges turns a choice into the addresses that come through the filters. Call it in
// vdcnet.Alone, with the transaction that stores the choice, so that no other tenant
// gets an overlapping network in between.
//
// A filter sees only addresses, and tenants choose their ranges themselves. So a
// network can be let in only while its range is its tenant's alone, and holds none of
// the addresses that many machines are translated to.
func (a allowed) ranges(ctx context.Context, db k8s.Querier, p *platform, vdc, tenant string) ([]netip.Prefix, error) {
	if len(a.Addresses) > 0 {
		if !p.Lets.Addresses {
			return nil, notOffered("public addresses")
		}
		return nil, errNoAddress // no virtual datacenter has one before docs/public-addresses.md is built
	}
	var out []netip.Prefix
	if len(a.Networks) > 0 {
		if !p.Lets.Networks {
			return nil, notOffered("networks")
		}
		all, err := subnets(ctx, db)
		if err != nil {
			return nil, err
		}
		for _, id := range a.Networks {
			i := slices.IndexFunc(all, func(s subnet) bool { return id != "" && s.Network == id && s.VDC == vdc })
			if i < 0 {
				return nil, errNoNetwork
			}
			mine := all[i].CIDR
			if slices.ContainsFunc(all, func(s subnet) bool { return s.Tenant != tenant && s.CIDR.Overlaps(mine) }) {
				return nil, errRange
			}
			for _, text := range p.Lets.Shared {
				if s, err := netip.ParseAddr(text); err != nil || mine.Contains(s) {
					return nil, errRange
				}
			}
			out = append(out, mine)
		}
	}
	if a.Shared {
		if len(p.Lets.Shared) == 0 {
			return nil, notOffered("machines behind a shared address")
		}
		for _, text := range p.Lets.Shared {
			s, err := netip.ParseAddr(text)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(s, s.BitLen()))
		}
	}
	slices.SortFunc(out, netip.Prefix.Compare)
	return slices.Compact(out), nil
}
