package databases

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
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
	return texts(from)
}

// subnet is the range of a network. One that is stretched over clusters, and that no
// virtual datacenter carries yet, has no Network and no VDC.
type subnet struct {
	Network, VDC, Tenant string
	CIDR                 netip.Prefix
}

// subnets returns the ranges of the networks of all tenants, or of one virtual datacenter.
// A text that is no range, such as one from a file that somebody edited, is left out: no
// machine has an address of it, and it must not stop the work on the databases of others.
func subnets(ctx context.Context, db k8s.Querier, vdc string) ([]subnet, error) {
	rows, err := db.Query(ctx, `SELECT n.id, v.id, v.tenant_id, s.cidr FROM vdc_subnets s JOIN vdc_vnets n ON n.id = s.vnet_id JOIN vdcs v ON v.id = n.vdc_id WHERE $1 IN ('', v.id)
		UNION ALL SELECT '', '', t.tenant_id, s.cidr FROM vdc_subnets s JOIN tenant_networks t ON t.id = s.tenant_network_id WHERE $1 = ''`, vdc)
	if err != nil {
		return nil, err
	}
	var out []subnet
	var s subnet
	var text string
	_, err = pgx.ForEachRow(rows, []any{&s.Network, &s.VDC, &s.Tenant, &text}, func() error {
		if cidr, ok := vdcnet.Range(text); ok {
			s.CIDR = cidr
			out = append(out, s)
		}
		return nil
	})
	return out, err
}

var (
	errNoAddress = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such public address", nil)
	errNoNetwork = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such network", nil)
	// errRange names nobody: a tenant must not learn what others have.
	errRange   = refuse(http.StatusConflict, "RANGE", "This range cannot be used here", nil)
	errNotOwn  = refuse(http.StatusConflict, "RANGE", "A database lets in networks with private addresses only, such as 10.1.0.0/24", nil)
	errWide    = refuse(http.StatusConflict, "RANGE", fmt.Sprintf("A database lets in networks of up to %d addresses, which is a /%d", 1<<(32-widest), widest), nil)
	errTooMuch = refuse(http.StatusConflict, "RANGE", fmt.Sprintf("All networks that the databases here let in may have %d addresses together. One that was taken off a list counts until that has reached the database", mostHeld), nil)
)

// No other tenant gets a range that a database lets in. So nobody may hold many of them:
// a network with all addresses would leave none, and would open the database to everybody.
const (
	widest   = 20      // the shortest prefix of a network
	mostHeld = 1 << 14 // addresses, for all databases of a virtual datacenter
)

// inWords says who a choice lets in, for a person who is asked before a change. An id says
// nothing to them. Whether the platform takes the choice is for the order itself.
func (a allowed) inWords(ctx context.Context, k *api.Kit, vdc string) ([]string, error) {
	n, err := namesFor(ctx, k, vdc, []*database{{Allowed: a}})
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, id := range a.Addresses {
		if !n.addresses[id].IsValid() {
			return nil, errNoAddress
		}
		out = append(out, "the public address "+n.addresses[id].String())
	}
	for _, id := range a.Networks {
		one := n.networks[id]
		if one.CIDR == "" {
			return nil, errNoNetwork
		}
		out = append(out, "the network "+one.Name+" ("+one.CIDR+")")
	}
	if a.Shared {
		out = append(out, "every machine behind a shared address of the provider, also those of other tenants")
	}
	if len(out) == 0 {
		out = append(out, "nobody")
	}
	return out, nil
}

// asked says in words who the choice in the query of a GET lets in, or nothing when there
// is none. It needs the right to make that choice.
func asked(c *api.Call, v vdc.Place) ([]string, error) {
	q := c.R.URL.Query()
	if !q.Has("allowed") {
		return nil, nil
	}
	if _, err := vdc.May(c, manages, v.ID); err != nil {
		return nil, err
	}
	var a allowed
	if err := decode(strings.NewReader(q.Get("allowed")), &a); err != nil {
		return nil, err
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	return a.inWords(c.Context(), c.Kit, v.ID)
}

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

// ranges turns the choice of a database into the addresses that come through its filters,
// or refuses it. The shared addresses of the platform are not among them. Call it with the
// transaction that stores the choice and what this returns. That transaction begins in
// allowed.alone, so that no other tenant gets an overlapping range in between.
//
// A filter sees only addresses, and tenants choose their ranges themselves. So a
// network can be let in only while its range is its tenant's alone, and holds none of
// the addresses that many machines are translated to.
func (a allowed) ranges(ctx context.Context, tx k8s.Querier, p *platform, d *database) ([]netip.Prefix, error) {
	switch {
	case len(a.Addresses) > 0 && !p.Lets.Addresses:
		return nil, notOffered("public addresses")
	case len(a.Networks) > 0 && !p.Lets.Networks:
		return nil, notOffered("networks")
	case a.Shared && len(p.Lets.Shared) == 0:
		return nil, notOffered("machines behind a shared address")
	case len(a.Addresses)+len(a.Networks) == 0:
		return nil, nil
	}
	mine, err := addresses(ctx, tx, d.VDC, a.Addresses, " FOR SHARE")
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, id := range a.Addresses {
		if !mine[id].IsValid() {
			return nil, errNoAddress
		}
		out = append(out, alone(mine[id]))
	}
	if _, err := tx.Exec(ctx, `SELECT FROM vdc_vnets WHERE id = ANY($1) ORDER BY id FOR KEY SHARE`, a.Networks); err != nil {
		return nil, err
	}
	all, err := subnets(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	for _, id := range a.Networks {
		i := slices.IndexFunc(all, func(s subnet) bool { return id != "" && s.Network == id && s.VDC == d.VDC })
		if i < 0 {
			return nil, errNoNetwork
		}
		switch cidr := all[i].CIDR; {
		case !cidr.Addr().IsPrivate():
			return nil, errNotOwn
		case cidr.Bits() < widest:
			return nil, errWide
		case slices.ContainsFunc(p.Lets.Shared, func(text string) bool { nat, err := netip.ParseAddr(text); return err != nil || cidr.Contains(nat) }):
			return nil, errRange
		default:
			out = append(out, cidr)
		}
	}
	out = inOrder(out)
	if slices.ContainsFunc(all, func(s subnet) bool { return s.Tenant != d.Tenant && slices.ContainsFunc(out, s.CIDR.Overlaps) }) {
		return nil, errRange
	}
	return out, d.apart(ctx, tx, out)
}

// apart refuses ranges that a database of another tenant lets in, also when its network is
// not in our tables any more, and more of them than one virtual datacenter may hold.
func (d *database) apart(ctx context.Context, tx k8s.Querier, wanted []netip.Prefix) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id, vdc_id, unnest(ranges) FROM databases WHERE kept_until IS NULL AND id <> $1`, d.ID)
	if err != nil {
		return err
	}
	held := append(readRanges(d.Ranges), wanted...)
	var tenant, vdc, text string
	if _, err := pgx.ForEachRow(rows, []any{&tenant, &vdc, &text}, func() error {
		one, err := netip.ParsePrefix(text)
		switch {
		case err != nil:
			return err
		case vdc == d.VDC:
			held = append(held, one)
		case tenant != d.Tenant && slices.ContainsFunc(wanted, one.Overlaps):
			return errRange
		}
		return nil
	}); err != nil {
		return err
	}
	addresses := 0
	for _, one := range inOrder(held) {
		addresses += 1 << (one.Addr().BitLen() - one.Bits())
	}
	if addresses > mostHeld {
		return errTooMuch
	}
	return nil
}

func readRanges(texts []string) (out []netip.Prefix) {
	for _, text := range texts {
		if p, err := netip.ParsePrefix(text); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func texts(all []netip.Prefix) []string {
	out := make([]string, len(all))
	for i, p := range all {
		out[i] = p.String()
	}
	return out
}

// withShared adds the shared addresses of the platform when the choice has them.
func (a allowed) withShared(p *platform, own []netip.Prefix) ([]netip.Prefix, error) {
	out := slices.Clone(own)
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

// still returns what a stored choice lets in now, but for the shared addresses. It was
// checked when it was made, and what it names stays until it is off the list. Something
// that is gone all the same, such as after an import, lets nobody in.
func (a allowed) still(ctx context.Context, db k8s.Querier, vdc string) ([]netip.Prefix, error) {
	mine, err := addresses(ctx, db, vdc, a.Addresses, "")
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, one := range mine {
		out = append(out, alone(one))
	}
	if len(a.Networks) > 0 {
		all, err := subnets(ctx, db, vdc)
		if err != nil {
			return nil, err
		}
		for _, s := range all {
			if slices.Contains(a.Networks, s.Network) {
				out = append(out, s.CIDR)
			}
		}
	}
	return inOrder(out), nil
}
