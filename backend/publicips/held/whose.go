package held

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// Find returns an address that a virtual datacenter has, with what it is called, or nil
// when it does not have it, such as after it was given back. In a transaction nobody gives
// it back until that ends.
func Find(ctx context.Context, db authz.Querier, vdc, id string) (*netip.Addr, string, error) {
	var text string
	err := db.QueryRow(ctx, `SELECT address FROM public_ips WHERE vdc_id = $1 AND id = $2 AND given_back_at IS NULL FOR SHARE`, vdc, id).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("read who has a public address: %w", err)
	}
	a, err := netip.ParseAddr(text)
	return &a, text, err
}

// IDOf returns the id by which Find knows an address, or "" when the virtual datacenter does
// not have it.
func IDOf(ctx context.Context, db authz.Querier, vdc string, a netip.Addr) (id string, err error) {
	err = db.QueryRow(ctx, `SELECT id FROM public_ips WHERE vdc_id = $1 AND address = $2 AND given_back_at IS NULL`, vdc, a.String()).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read who has a public address: %w", err)
	}
	return id, nil
}

// Gone returns those of some ids of public addresses that nobody has any more.
func Gone(ctx context.Context, db authz.Querier, all []string) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT a FROM unnest($1::text[]) a WHERE NOT EXISTS (SELECT FROM public_ips i WHERE i.id = a AND i.given_back_at IS NULL)`, all)
	if err != nil {
		return nil, fmt.Errorf("look for public addresses that are gone: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Strange returns those of some addresses that somebody else can have or get: they are in a
// pool, and the virtual datacenter does not have them.
func Strange(ctx context.Context, db authz.Querier, vdc string, all []string) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT a FROM unnest($2::text[]) a WHERE EXISTS (SELECT FROM public_ip_pools p WHERE a::inet BETWEEN p.first::inet AND p.last::inet)
		AND NOT EXISTS (SELECT FROM public_ips i WHERE i.vdc_id = $1 AND i.address = a AND i.given_back_at IS NULL)`, vdc, all)
	if err != nil {
		return nil, fmt.Errorf("look for addresses of the pools: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
