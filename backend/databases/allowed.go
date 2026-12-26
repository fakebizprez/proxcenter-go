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

// addresses returns the public addresses of a virtual datacenter among those with these
// ids. One that was given back belongs to nobody. lock is "" or " FOR SHARE", which makes
// whoever gives one back wait.
func addresses(ctx context.Context, db k8s.Querier, vdc string, ids []string, lock string) (map[string]netip.Addr, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := db.Query(ctx, `SELECT id, address FROM public_ips WHERE vdc_id = $1 AND id = ANY($2) AND given_back_at IS NULL ORDER BY id`+lock, vdc, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]netip.Addr{}
	var id, text string
	_, err = pgx.ForEachRow(rows, []any{&id, &text}, func() (err error) {
		out[id], err = netip.ParseAddr(text)
		return err
	})
	return out, err
}

func alone(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

func inOrder(all []netip.Prefix) []netip.Prefix {
	slices.SortFunc(all, netip.Prefix.Compare)
	return slices.Compact(all)
}

// ranges turns a choice into the addresses that come through the filters, or refuses it.
// Call it with the transaction that stores the choice. When the choice has networks, that
// transaction begins in vdcnet.Alone, so that no other tenant gets an overlapping network
// in between.
//
// A filter sees only addresses, and tenants choose their ranges themselves. So a
// network can be let in only while its range is its tenant's alone, and holds none of
// the addresses that many machines are translated to.
func (a allowed) ranges(ctx context.Context, tx k8s.Querier, p *platform, vdc, tenant string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	if len(a.Addresses) > 0 {
		if !p.Lets.Addresses {
			return nil, notOffered("public addresses")
		}
		mine, err := addresses(ctx, tx, vdc, a.Addresses, " FOR SHARE")
		if err != nil {
			return nil, err
		}
		for _, id := range a.Addresses {
			if !mine[id].IsValid() {
				return nil, errNoAddress
			}
			out = append(out, alone(mine[id]))
		}
	}
	if len(a.Networks) > 0 {
		if !p.Lets.Networks {
			return nil, notOffered("networks")
		}
		if _, err := tx.Exec(ctx, `SELECT FROM vdc_vnets WHERE id = ANY($1) ORDER BY id FOR KEY SHARE`, a.Networks); err != nil {
			return nil, err
		}
		all, err := subnets(ctx, tx)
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
	if a.Shared && len(p.Lets.Shared) == 0 {
		return nil, notOffered("machines behind a shared address")
	}
	return a.withShared(p, out)
}

func (a allowed) withShared(p *platform, out []netip.Prefix) ([]netip.Prefix, error) {
	if a.Shared {
		for _, text := range p.Lets.Shared {
			s, err := netip.ParseAddr(text)
			if err != nil {
				return nil, err
			}
			out = append(out, alone(s))
		}
	}
	return inOrder(out), nil
}

// still returns what a stored choice lets in now. It was checked when it was made, and
// what it names stays until it is off the list. Something that is gone all the same,
// such as after an import, lets nobody in.
func (a allowed) still(ctx context.Context, db k8s.Querier, p *platform, vdc string) ([]netip.Prefix, error) {
	mine, err := addresses(ctx, db, vdc, a.Addresses, "")
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, one := range mine {
		out = append(out, alone(one))
	}
	if len(a.Networks) > 0 {
		all, err := subnets(ctx, db)
		if err != nil {
			return nil, err
		}
		for _, s := range all {
			if s.VDC == vdc && slices.Contains(a.Networks, s.Network) {
				out = append(out, s.CIDR)
			}
		}
	}
	return a.withShared(p, out)
}
