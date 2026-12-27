package databases

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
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

// prices are what a virtual datacenter pays for the parts of databases in an hour. There are
// none when its tenant sees no costs.
type prices struct {
	of       map[string]float64
	currency string
}

func pricesFor(ctx context.Context, k *api.Kit, vdc string) (p prices, err error) {
	p.of, p.currency, err = showback.Prices(ctx, k.DB, vdc, processors, memory, storage)
	return p, err
}

// size returns the price of one instance with a size. One of which a part has no price has
// none: half a price misleads.
func (p prices) size(s Size) (float64, bool) {
	cpu, withCPU := p.of[processors]
	ram, withRAM := p.of[memory]
	return float64(s.VCPUs)*cpu + float64(s.MemoryMB)/1024*ram, withCPU && withRAM
}

// priced puts prices on what a tenant can order: for an hour of one instance with a size,
// and for an hour of one GiB of its storage.
func (o *offer) priced(p prices) {
	for i, s := range o.Sizes {
		if price, ok := p.size(s.Size); ok {
			o.Sizes[i].Price, o.Currency = &price, p.currency
		}
	}
	if gib, ok := p.of[storage]; ok {
		o.StoragePrice, o.Currency = &gib, p.currency
	}
}

const hoursOfMonth = 730 // as the costs count

// sum says what a database costs in a month, or nothing when a part has no price.
func (p prices) sum(s Size, storageGB, instances int) string {
	size, ok := p.size(s)
	gib, withStorage := p.of[storage]
	if !ok || !withStorage {
		return ""
	}
	sum := float64(instances) * (size + float64(storageGB)*gib) * hoursOfMonth
	if sum > 0 && sum < 0.01 {
		return "less than 0.01 " + p.currency
	}
	return fmt.Sprintf("%.2f %s", sum, p.currency)
}

func (p prices) month(s Size, storageGB, instances int) string {
	if sum := p.sum(s, storageGB, instances); sum != "" {
		return fmt.Sprintf("%s for a month of %d hours", sum, hoursOfMonth)
	}
	return ""
}

// seesPrices reports whether a caller reads what something costs: whoever sees the costs of
// the virtual datacenter, and whoever orders databases there.
func seesPrices(c *api.Call, v vdc.Place) (bool, error) {
	for _, permission := range []string{manages, "costs.view"} {
		_, err := vdc.May(c, permission, v.ID)
		if err == nil {
			return true, nil
		}
		var token *apitoken.Refusal
		if !api.IsRefusal(err) && (!errors.As(err, &token) || token.Status != http.StatusForbidden) {
			return false, err
		}
	}
	return false, nil
}
