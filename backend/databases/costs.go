package databases

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

// The meters. A name is stored with the prices, so it never changes.
const (
	processors = "database-vcpu"
	memory     = "database-ram"
	storage    = "database-storage"
)

// meters are what the costs learn of databases: the three things that a size and its
// storage are made of, times the instances. They stand on machines of the provider, so
// nothing else counts them. A change that found no room is not paid for.
func meters(k *api.Kit) []showback.Meter {
	count := func(of func(*database, Size, int) float64) func(context.Context) ([]showback.Reading, error) {
		return func(ctx context.Context) ([]showback.Reading, error) {
			all, err := serve(ctx, k)
			out := make([]showback.Reading, len(all))
			for i, d := range all {
				size, instances := d.has()
				out[i] = showback.Reading{VDC: d.VDC, Item: d.ID, Name: d.Name, Quantity: of(d, size, instances), Since: *d.Ready}
			}
			return out, err
		}
	}
	return []showback.Meter{
		{Name: processors, Title: "Processors of databases", Unit: "Core-Hours", Category: "Databases", Permission: mayView, Count: count(func(_ *database, s Size, n int) float64 { return float64(s.VCPUs * n) })},
		{Name: memory, Title: "Memory of databases", Unit: "GiB-Hours", Category: "Databases", Permission: mayView, Count: count(func(_ *database, s Size, n int) float64 { return float64(s.MemoryMB*n) / 1024 })},
		{Name: storage, Title: "Storage of databases", Unit: "GiB-Hours", Monthly: true, Category: "Databases", Permission: mayView, Count: count(func(d *database, _ Size, n int) float64 { return float64(d.StorageGB * n) })},
	}
}

// serve returns the databases that were ready once and that nobody deletes. Our table
// says so, whatever a cluster does.
func serve(ctx context.Context, k *api.Kit) ([]*database, error) {
	rows, err := k.DB.Query(ctx, `SELECT `+databaseColumns+` FROM databases d WHERE d.ready_at IS NOT NULL AND d.deleted_at IS NULL AND d.kept_until IS NULL ORDER BY d.cluster_id, d.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDatabase)
}

// priced puts prices on what a tenant can order: for an hour of one instance with a size,
// and for an hour of one GiB of its storage. A tenant that sees no costs gets none, and a
// size of which one part has no price shows none: half a price misleads.
func (o *offer) priced(ctx context.Context, k *api.Kit, vdc string) error {
	prices, currency, err := showback.Prices(ctx, k.DB, vdc, processors, memory, storage)
	if err != nil {
		return err
	}
	cpu, withCPU := prices[processors]
	ram, withRAM := prices[memory]
	for i, s := range o.Sizes {
		if withCPU && withRAM {
			price := float64(s.VCPUs)*cpu + float64(s.MemoryMB)/1024*ram
			o.Sizes[i].Price, o.Currency = &price, currency
		}
	}
	if gib, ok := prices[storage]; ok {
		o.StoragePrice, o.Currency = &gib, currency
	}
	return nil
}
