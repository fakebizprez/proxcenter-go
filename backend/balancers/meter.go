package balancers

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

const meterName = "balancer"

// measure counts the balancers of virtual datacenters for their costs, see
// docs/tenant-costs.md. The public address has a meter of its own.
func measure(k *api.Kit) {
	showback.Measure(k, showback.Meter{Name: meterName, Title: "Load balancers", Unit: "Unit-Hours", Category: "Networking", Permission: view, Count: readings(k)})
}

// readings returns every balancer from the moment it served for the first time until its
// deletion begins. It counts by its machines and their size, as its tenant ordered them.
func readings(k *api.Kit) func(context.Context) ([]showback.Reading, error) {
	return func(ctx context.Context) (out []showback.Reading, err error) {
		rows, err := k.DB.Query(ctx, `SELECT vdc_id, id, name, size, machines, served_at FROM balancers WHERE served_at IS NOT NULL AND deleting_at IS NULL ORDER BY name, id`)
		if err != nil {
			return nil, fmt.Errorf("count the balancers: %w", err)
		}
		var vdc, id, name, size string
		var machines int
		var since time.Time
		if _, err := pgx.ForEachRow(rows, []any{&vdc, &id, &name, &size, &machines, &since}, func() error {
			s, known := sizeOf(size)
			if !known {
				return fmt.Errorf("there is no size %q", size)
			}
			out = append(out, showback.Reading{VDC: vdc, Item: id, Name: name, Quantity: float64(machines * s.Units), Since: since})
			return nil
		}); err != nil {
			return nil, fmt.Errorf("count the balancers: %w", err)
		}
		return out, nil
	}
}
