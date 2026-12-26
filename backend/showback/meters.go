package showback

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	store "github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Meter is something of virtual datacenters that has a price of its own, and that
// their usage history does not see. The package that has the thing says what is
// held, and this one counts and prices it.
type Meter struct {
	Name       string // "public-ip". It is stored, so it never changes.
	Title      string // "Public addresses"
	Unit       string // of one for an hour: "Address-Hours"
	Monthly    bool   // the price is for 730 hours, not for one
	Category   string // the ServiceCategory of FOCUS, such as "Networking"
	Permission string // who may see each single thing, such as "publicip.view"
	// Count returns everything that is held now, in every vDC. It asks no cluster.
	// An error leaves a gap.
	Count func(context.Context) ([]Reading, error)
}

// Reading is one thing that a vDC holds.
type Reading struct {
	VDC, Item, Name string    // Item is an identifier that stays, Name is for people
	Quantity        float64   // in the unit, such as 1 address or 4 processors
	Since           time.Time // it is not counted before this
}

const (
	meterTime   = 5 * time.Minute
	jobTick     = time.Minute
	lastPassKey = "costs.meters"      // when each meter was last read
	pricesKey   = "costs.meterPrices" // only a lock
	cardKind    = "card"
)

type registry struct{ meters []Meter }

func metersOf(k *api.Kit) *registry { return api.Shared(k, func() *registry { return &registry{} }) }

var meterForm = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// Measure adds a meter. Call it while the routes are registered. A name that is
// taken or not allowed panics at the start.
func Measure(k *api.Kit, m Meter) {
	r := metersOf(k)
	taken := kinds[m.Name].unit != "" || m.Name == cardKind || slices.ContainsFunc(r.meters, func(other Meter) bool { return other.Name == m.Name })
	if taken || !meterForm.MatchString(m.Name) || m.Title == "" || !strings.HasSuffix(m.Unit, hourly) || m.Category == "" || m.Permission == "" || m.Count == nil {
		panic(fmt.Sprintf("showback: bad meter %q", m.Name))
	}
	r.meters = append(r.meters, m)
}

const hourly, monthly = "-Hours", "-Months"

// kind is how the bill names a meter. With a price for a month, the quantity is in
// months too, as that of storage is.
func (m Meter) kind() kind {
	unit := m.Unit
	if m.Monthly {
		unit = strings.TrimSuffix(unit, hourly) + monthly
	}
	return kind{unit: unit, title: m.Title, about: m.Title + " of the vDC", area: m.Category, service: m.Title}
}

// lastPasses says when each meter was last read.
func lastPasses(ctx context.Context, db store.Querier) (map[string]time.Time, error) {
	v, _, err := store.Get(ctx, db, lastPassKey, authz.DefaultTenant)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	stored, _ := v.(map[string]any)
	for name, text := range stored {
		if at, err := time.Parse(time.RFC3339, loose.Text(text)); err == nil {
			out[name] = at
		}
	}
	return out, nil
}

// due reports whether it is time to read a meter again. A pass that is a few
// seconds early still counts.
func due(last, now time.Time) bool {
	return last.IsZero() || last.After(now) || now.Sub(last) >= meterTime-jobTick/2
}

// count asks every meter what is held. One that fails holds up no other.
func count(ctx context.Context, k *api.Kit, now time.Time) error {
	last, err := lastPasses(ctx, k.DB)
	if err != nil {
		return err
	}
	for _, m := range metersOf(k).meters {
		if !due(last[m.Name], now) {
			continue
		}
		held, err := m.Count(ctx)
		if err == nil {
			err = add(ctx, k, m, held, now)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			k.Log.Warn("a meter was not read", "meter", m.Name, "error", err)
		}
	}
	return nil
}

// add adds the time since the last pass to the hour of each thing that is held. It
// counts at most two intervals, so a time when nothing was read is free. The time of
// the last pass is stored in the same transaction, so nothing counts twice.
func add(ctx context.Context, k *api.Kit, m Meter, held []Reading, now time.Time) error {
	return pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		if err := store.Lock(ctx, tx, lastPassKey, authz.DefaultTenant); err != nil {
			return err
		}
		passes, err := lastPasses(ctx, tx)
		if err != nil {
			return err
		}
		last := passes[m.Name]
		if last.IsZero() && len(held) == 0 {
			return nil // it was never used
		}
		from := now.Add(-meterTime)
		if last.After(now) {
			from = now // the clock was set back, and each hour knows until when it is counted
		} else if !last.IsZero() {
			from = last
			if most := now.Add(-2 * meterTime); from.Before(most) {
				from = most
			}
		}
		batch, err := hours(ctx, tx, m, held, from.UTC(), now.UTC())
		if err != nil {
			return err
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return fmt.Errorf("store the hours of a meter: %w", err)
		}
		passes[m.Name] = now
		stored := map[string]web.Time{}
		for name, at := range passes {
			stored[name] = web.Time{Time: at}
		}
		return store.Set(ctx, tx, lastPassKey, authz.DefaultTenant, stored)
	})
}

// hours writes what was held from one time to another. What an hour has already of a
// thing is not counted again. A vDC that is gone pays for nothing more.
func hours(ctx context.Context, tx pgx.Tx, m Meter, held []Reading, from, to time.Time) (*pgx.Batch, error) {
	var ids []string
	for _, r := range held {
		ids = append(ids, r.VDC)
	}
	rows, err := tx.Query(ctx, `SELECT v.id, v.name, v.tenant_id, t.name, v.connection_id, v.pve_pool_name FROM vdcs v JOIN tenants t ON t.id = v.tenant_id WHERE v.id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("look up the vDCs of a meter: %w", err)
	}
	type owner struct{ ID, Name, Tenant, TenantName, Connection, Pool string }
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[owner])
	if err != nil {
		return nil, fmt.Errorf("look up the vDCs of a meter: %w", err)
	}
	owners := map[string]owner{}
	for _, o := range found {
		owners[o.ID] = o
	}
	batch := &pgx.Batch{}
	for _, r := range held {
		o, there := owners[r.VDC]
		if !there || r.Item == "" || !(r.Quantity > 0) || math.IsInf(r.Quantity, 0) {
			continue
		}
		at := from
		if r.Since.After(at) {
			at = r.Since.UTC()
		}
		for at.Before(to) {
			hour := at.Truncate(time.Hour)
			end := hour.Add(time.Hour)
			if end.After(to) {
				end = to
			}
			batch.Queue(`INSERT INTO meter_hours (hour, meter, vdc_id, item, amount, counted_until, item_name, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name)
				VALUES ($1, $2, $3, $4, $5::float8 * $6::float8, $7, $8, $9, $10, $11, $12, $13)
				ON CONFLICT (hour, meter, vdc_id, item) DO UPDATE SET counted_until = greatest(meter_hours.counted_until, excluded.counted_until),
					amount = meter_hours.amount + $5::float8 * greatest(0, least($6::float8, extract(epoch FROM excluded.counted_until - meter_hours.counted_until)::float8 / 3600)),
					item_name = excluded.item_name, vdc_name = excluded.vdc_name, tenant_id = excluded.tenant_id, tenant_name = excluded.tenant_name,
					connection_id = excluded.connection_id, pve_pool_name = excluded.pve_pool_name`,
				hour, m.Name, r.VDC, r.Item, r.Quantity, end.Sub(at).Hours(), end, cmp.Or(r.Name, r.Item), o.Name, o.Tenant, o.TenantName, o.Connection, o.Pool)
			at = end
		}
	}
	return batch, nil
}

// meterPrice is what one unit costs, for one vDC or for all.
type meterPrice struct {
	Meter, VDC string
	Price      float64
	Monthly    bool // the price is for 730 hours
}

func loadMeterPrices(ctx context.Context, db authz.Querier) ([]meterPrice, error) {
	rows, err := db.Query(ctx, `SELECT meter, vdc_id, price, monthly FROM meter_prices ORDER BY meter, vdc_id`)
	if err != nil {
		return nil, fmt.Errorf("read the prices of the meters: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[meterPrice])
	if err != nil {
		return nil, fmt.Errorf("read the prices of the meters: %w", err)
	}
	return all, nil
}

// as returns the price for the unit of a bill, should the meter count in months now
// and have counted in hours when the price was set, or the other way round.
func (p meterPrice) as(monthly bool) float64 {
	switch {
	case p.Monthly == monthly:
		return p.Price
	case p.Monthly:
		return p.Price / hoursPerMonth
	}
	return p.Price * hoursPerMonth
}

// Prices returns what this vDC pays for one unit in an hour, by the name of the
// meter. It is empty when its tenant does not see costs. A meter without a price is
// left out.
func Prices(ctx context.Context, db authz.Querier, vdc string, meters ...string) (prices map[string]float64, currency string, err error) {
	var tenant string
	err = db.QueryRow(ctx, `SELECT tenant_id FROM vdcs WHERE id = $1`, vdc).Scan(&tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("look up a vDC: %w", err)
	}
	shown, err := loadChoice(ctx, db, tenant)
	if err != nil || !shown.covers(clock().UTC().Format(monthOf)) {
		return nil, "", err
	}
	s, err := loadSettings(ctx, db)
	if err != nil {
		return nil, "", err
	}
	all, err := loadMeterPrices(ctx, db)
	if err != nil {
		return nil, "", err
	}
	prices = map[string]float64{}
	for _, name := range meters {
		if _, own, ok := priceOf(all, name, vdc, false); ok {
			prices[name] = own
		}
	}
	return prices, s.Currency, nil
}

// priceOf returns the general price of a meter and the one that a vDC pays, for a
// unit in an hour or in a month.
func priceOf(all []meterPrice, meter, vdc string, monthly bool) (list, own float64, ok bool) {
	var general, agreed *float64
	for _, p := range all {
		if n := p.as(monthly); p.Meter == meter && p.VDC == "" {
			general = &n
		} else if p.Meter == meter && p.VDC == vdc {
			agreed = &n
		}
	}
	return both(general, agreed)
}

// readMeters answers with the meters and their prices.
func readMeters(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	return answerMeters(c)
}

func answerMeters(c *api.Call) error {
	s, err := loadSettings(c.Context(), c.DB)
	if err != nil {
		return err
	}
	all, err := loadMeterPrices(c.Context(), c.DB)
	if err != nil {
		return err
	}
	type (
		agreed struct {
			VDC   string  `json:"vdcId"`
			Price float64 `json:"price"`
		}
		row struct {
			Name    string   `json:"name"`
			Title   string   `json:"title"`
			Unit    string   `json:"unit"` // that the price is for
			Monthly bool     `json:"monthly"`
			Price   *float64 `json:"price"` // null while there is none
			VDCs    []agreed `json:"vdcPrices"`
		}
	)
	rows := []row{}
	for _, m := range metersOf(c.Kit).meters {
		r := row{Name: m.Name, Title: m.Title, Unit: m.kind().unit, Monthly: m.Monthly, VDCs: []agreed{}}
		for _, p := range all {
			if n := p.as(m.Monthly); p.Meter == m.Name && p.VDC == "" {
				r.Price = &n
			} else if p.Meter == m.Name {
				r.VDCs = append(r.VDCs, agreed{p.VDC, n})
			}
		}
		rows = append(rows, r)
	}
	return c.JSON(http.StatusOK, data{map[string]any{"currency": s.Currency, "meters": rows}})
}

// saveMeters sets the prices of the meters that it names, and leaves those of the
// others alone: an older app does not know every meter.
func saveMeters(c *api.Call) error {
	if err := mayChange(c); err != nil {
		return err
	}
	var in struct {
		Meters []struct {
			Name  string   `json:"name"`
			Price *float64 `json:"price"`
			VDCs  []struct {
				VDC   string   `json:"vdcId"`
				Price *float64 `json:"price"`
			} `json:"vdcPrices"`
		} `json:"meters"`
	}
	if err := decode(c, &in); err != nil {
		return err
	}
	if len(in.Meters) == 0 {
		return bad("meters must name at least one meter")
	}
	known := metersOf(c.Kit).meters
	var (
		names  []string
		prices []meterPrice
	)
	for _, m := range in.Meters {
		i := slices.IndexFunc(known, func(k Meter) bool { return k.Name == m.Name })
		if i < 0 || slices.Contains(names, m.Name) {
			return bad("meters must name each meter once, and only those that there are")
		}
		names = append(names, m.Name)
		if m.Price != nil {
			prices = append(prices, meterPrice{m.Name, "", *m.Price, known[i].Monthly})
		}
		var seen []string
		for _, v := range m.VDCs {
			if v.VDC == "" || len(v.VDC) > 64 || v.Price == nil || slices.Contains(seen, v.VDC) {
				return bad("vdcPrices must have each vDC once, with a price")
			}
			seen = append(seen, v.VDC)
			prices = append(prices, meterPrice{m.Name, v.VDC, *v.Price, known[i].Monthly})
		}
	}
	if slices.ContainsFunc(prices, func(p meterPrice) bool { return p.Price < 0 || p.Price > 1e6 }) {
		return bad("A price must be between 0 and 1000000")
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := store.Lock(c.Context(), tx, pricesKey, authz.DefaultTenant); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		batch.Queue(`DELETE FROM meter_prices WHERE meter = ANY($1)`, names)
		for _, p := range prices {
			batch.Queue(`INSERT INTO meter_prices (meter, vdc_id, price, monthly, updated_at) VALUES ($1, $2, $3, $4, $5)`, p.Meter, p.VDC, p.Price, p.Monthly, clock().UTC())
		}
		return tx.SendBatch(c.Context(), batch).Close()
	}); err != nil {
		return fmt.Errorf("store the prices of the meters: %w", err)
	}
	return answerMeters(c)
}
