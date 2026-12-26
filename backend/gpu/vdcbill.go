package gpu

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// VDCBill is what the cards of one virtual datacenter cost in a time. Its amounts
// are those of the provider's bill. It names no node and no cluster.
type VDCBill struct {
	Currency string
	Cost     float64 // of everything that has a price
	Guests   []CardUse
}

// CardUse is what one guest used of one model.
type CardUse struct {
	Model, Name string // of the card
	VMID        int
	Guest       string
	Prices      struct{ Running, Stopped float64 } // of an hour
	Cost        *float64                           // nil while the model has no price
	Days        []CardDay
}

// CardDay has the hours of a day in UTC.
type CardDay struct {
	Day              string // 2026-12-01
	Running, Stopped float64
}

// BillOfVDC adds up the hours of cards from one time to another. The caller checks
// who may see that.
func BillOfVDC(ctx context.Context, k *api.Kit, vdc string, from, to time.Time) (VDCBill, error) {
	s, err := loadSettings(ctx, k)
	if err != nil {
		return VDCBill{}, err
	}
	hours, err := readHours(ctx, k, from, to, vdc)
	if err != nil {
		return VDCBill{}, err
	}
	out := VDCBill{Currency: s.Currency}
	for _, h := range hours {
		i := slices.IndexFunc(out.Guests, func(u CardUse) bool { return u.VMID == h.VMID && u.Model == h.Model })
		if i < 0 {
			i, out.Guests = len(out.Guests), append(out.Guests, CardUse{Model: h.Model, VMID: h.VMID})
			for _, p := range s.Prices {
				if p.Model == h.Model {
					out.Guests[i].Prices.Running, out.Guests[i].Prices.Stopped = p.Running, p.Reserved
				}
			}
		}
		u, day := &out.Guests[i], h.Hour.Format(time.DateOnly)
		u.Name, u.Guest = h.ModelName, h.Name
		if n := len(u.Days); n == 0 || u.Days[n-1].Day != day {
			u.Days = append(u.Days, CardDay{Day: day})
		}
		d := &u.Days[len(u.Days)-1]
		d.Running += float64(h.Running) / 3600
		d.Stopped += float64(h.Reserved) / 3600
	}
	for _, o := range makeBill(hours, s).Owners {
		for _, g := range o.Guests {
			for i := range out.Guests {
				if u := &out.Guests[i]; u.VMID == g.VMID && u.Model == g.Model {
					u.Cost = g.Cost
				}
			}
		}
		for _, l := range o.Lines {
			out.Cost += amount(l.Cost)
		}
	}
	out.Cost = round(out.Cost)
	for _, u := range out.Guests {
		for i := range u.Days {
			u.Days[i].Running, u.Days[i].Stopped = loose.Round(u.Days[i].Running, 6), loose.Round(u.Days[i].Stopped, 6)
		}
	}
	return out, nil
}

// readHours reads the hours of cards in the order of time, of every owner or of one
// virtual datacenter.
func readHours(ctx context.Context, k *api.Kit, from, to time.Time, vdc string) ([]hour, error) {
	rows, err := k.DB.Query(ctx, `SELECT hour, connection_id, connection_name, node, vmid, vm_name, model_key, model_name, vdc_id, vdc_name, tenant_id, tenant_name, running_seconds, reserved_seconds
		FROM gpu_usage_hours WHERE hour >= $1 AND hour < $2 AND ($3 = '' OR vdc_id = $3) ORDER BY hour, id`, from, to, vdc)
	if err != nil {
		return nil, fmt.Errorf("read the hours of cards: %w", err)
	}
	hours, err := pgx.CollectRows(rows, pgx.RowToStructByPos[hour])
	if err != nil {
		return nil, fmt.Errorf("read the hours of cards: %w", err)
	}
	return hours, nil
}

// State says how the hours of cards are counted.
type State struct {
	Counting bool // it is on, and the counter ran lately
	Days     int  // for how long the hours are kept
	Priced   bool // any model has a price
	Currency string
}

// StateOf returns it at a moment.
func StateOf(ctx context.Context, k *api.Kit, now time.Time) (State, error) {
	s, err := loadSettings(ctx, k)
	if err != nil {
		return State{}, err
	}
	v, _, err := settings.Get(ctx, k.DB, lastPassKey, authz.DefaultTenant)
	if err != nil {
		return State{}, err
	}
	last, err := time.Parse(time.RFC3339, loose.Text(v))
	late := max(time.Hour, 2*time.Duration(s.Interval)*time.Minute)
	return State{s.Enabled && err == nil && now.Sub(last) <= late, s.Retention, len(s.Prices) > 0, s.Currency}, nil
}
