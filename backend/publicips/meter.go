package publicips

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// Meter is the name of the meter, for whoever says what a public address costs.
const Meter = "public-ip"

// measure counts the addresses of virtual datacenters for their costs, see
// docs/tenant-costs.md.
func measure(k *api.Kit) {
	showback.Measure(k, showback.Meter{Name: Meter, Title: "Public addresses", Unit: "Address-Hours", Category: "Networking", Permission: view, Count: readings(k)})
}

// readings returns every address that is taken, on a guest or not, and also those of
// balancers. One that rests costs nothing.
func readings(k *api.Kit) func(context.Context) ([]showback.Reading, error) {
	return func(ctx context.Context) ([]showback.Reading, error) {
		rows, err := k.DB.Query(ctx, `SELECT vdc_id, id, address, 1::float8, taken_at FROM public_ips WHERE given_back_at IS NULL ORDER BY address::inet`)
		if err != nil {
			return nil, fmt.Errorf("count the public addresses: %w", err)
		}
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[showback.Reading])
		if err != nil {
			return nil, fmt.Errorf("count the public addresses: %w", err)
		}
		return all, nil
	}
}
