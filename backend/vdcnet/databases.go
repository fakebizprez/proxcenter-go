package vdcnet

import (
	"net/http"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// errLetIn names nobody: a tenant must not learn what others have.
var errLetIn = api.Refuse(http.StatusConflict, "This range cannot be used here")

// apart refuses a range that a database lets in for another tenant, as a network or as a
// public address, and the one of a pool of public addresses. The filters in front of a
// database see only addresses, and would take the machines of one tenant for those of the
// other. Call it in alone, as whoever chooses what a database lets in does. The range was
// read before.
func (w networks) apart(tenant, cidr string) error {
	wanted, ok := Range(cidr)
	if !ok {
		return errLetIn
	}
	rows, err := w.DB.Query(w.ctx, `SELECT unnest(ranges) FROM databases WHERE tenant_id <> $1 AND kept_until IS NULL UNION SELECT cidr FROM public_ip_pools`, tenant)
	if err != nil {
		return err
	}
	held, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, text := range held {
		// One that cannot be read may be the same.
		if p, err := netip.ParsePrefix(text); err != nil || p.Overlaps(wanted) {
			return errLetIn
		}
	}
	return nil
}
