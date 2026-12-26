package showback

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// What a tenant sees. Every field is filled here by itself, and nothing is taken out
// of the answer to the provider, so a new field there never shows here. A price or a
// cost that is nil is unknown, which is not the same as 0.

// entry is what one resource of a vDC cost on one day.
type entry struct {
	Day      string   `json:"day"`  // 2026-12-01
	Kind     string   `json:"kind"` // vcpu, ram, storage, vm, card, or the name of a meter
	Name     string   `json:"name,omitempty"`
	State    string   `json:"state,omitempty"` // of the guest that has the card
	Storage  string   `json:"storage,omitempty"`
	Policies []string `json:"policies,omitempty"` // on that storage
	Unit     string   `json:"unit"`
	Quantity float64  `json:"quantity"`
	Price    *float64 `json:"price,omitempty"`
	Cost     *float64 `json:"cost,omitempty"`
	Items    []item   `json:"items,omitempty"`
}

// item is a part of an entry: a guest with its card, or what a meter counted.
type item struct {
	ID       string   `json:"id"` // tells two with one name apart, and is not shown
	Name     string   `json:"name"`
	VMID     int      `json:"vmid,omitempty"`
	Quantity float64  `json:"quantity"`
	Cost     *float64 `json:"cost,omitempty"`
}

// statement is what one vDC cost in one month.
type statement struct {
	currency   string
	total      *float64
	entries    []entry
	until      time.Time // of the last sample
	closed     bool
	incomplete bool // the history is not whole any more
}

// workOut puts today's prices on a month. The total is that of the provider's report,
// by the same code. The entries are split further, for show.
func workOut(ctx context.Context, k *api.Kit, id, month string) (statement, error) {
	from, err := time.Parse(monthOf, month)
	if err != nil {
		return statement{}, err
	}
	span := timespan{from, from.AddDate(0, 1, 0), month}
	v, err := value(ctx, k, question{span: span, vdc: id})
	if err != nil {
		return statement{}, err
	}
	policies, err := policiesOf(ctx, k.DB, id)
	if err != nil {
		return statement{}, err
	}
	things, err := thingsOf(ctx, k.DB, id, span)
	if err != nil {
		return statement{}, err
	}
	out := statement{currency: v.settings.Currency, until: v.until, entries: []entry{}}
	for _, c := range v.charges() {
		e := entry{Day: c.start.Format(time.DateOnly), Kind: c.sku, Name: c.kind.title, Storage: c.storage, Unit: c.kind.unit, Quantity: c.quantity}
		if c.priced {
			e.Price, e.Cost = &c.own, &c.cost
		}
		switch {
		case c.sku == "storage" && c.storage == "":
			out.entries = append(out.entries, byStorage(e, v.parts, c.start.UnixMilli())...)
		case c.kind.title != "":
			e.Items = share(e, things[thing{e.Day, e.Kind}])
			out.entries = append(out.entries, e)
		default:
			out.entries = append(out.entries, e)
		}
	}
	for i := range out.entries {
		if e := &out.entries[i]; e.Kind == "storage" {
			e.Policies = policies[e.Storage]
		}
	}
	charges, _ := v.result()
	_, total := report(charges)
	bill, err := gpu.BillOfVDC(ctx, k, id, span.from, span.to)
	if err != nil {
		return statement{}, err
	}
	// Two currencies cannot be added up.
	priced := bill.Currency == out.currency
	if out.entries = append(out.entries, ofCards(bill, priced)...); priced {
		total = cents(total + bill.Cost)
	}
	known := slices.ContainsFunc(out.entries, func(e entry) bool { return e.Cost != nil })
	if known || len(out.entries) == 0 && !out.until.IsZero() {
		out.total = &total
	}
	return out, nil
}

// ofCards has the bill of the cards by day, by model, and by whether the guest ran.
func ofCards(bill gpu.VDCBill, priced bool) (out []entry) {
	for _, u := range bill.Guests {
		var (
			uses  []entry
			costs []float64
		)
		add := func(day, state string, hours, price float64) {
			if hours > 0 {
				uses = append(uses, entry{Day: day, Kind: cardKind, Name: u.Name, State: state, Unit: "Card-Hours", Quantity: hours, Price: &price})
				costs = append(costs, hours*price)
			}
		}
		for _, d := range u.Days {
			add(d.Day, "running", d.Running, u.Prices.Running)
			add(d.Day, "stopped", d.Stopped, u.Prices.Stopped)
		}
		if priced && u.Cost != nil {
			costs = apportion(*u.Cost, costs)
		}
		for i, e := range uses {
			if e.Cost = &costs[i]; !priced || u.Cost == nil {
				e.Price, e.Cost = nil, nil
			}
			one := item{ID: strconv.Itoa(u.VMID), Name: u.Guest, VMID: u.VMID, Quantity: e.Quantity, Cost: e.Cost}
			at := slices.IndexFunc(out, func(o entry) bool { return o.Day == e.Day && o.row() == e.row() })
			if at < 0 {
				at, out = len(out), append(out, entry{Day: e.Day, Kind: e.Kind, Name: e.Name, State: e.State, Unit: e.Unit, Price: e.Price})
			}
			out[at].Quantity = round6(out[at].Quantity + e.Quantity)
			out[at].Cost = plus(out[at].Cost, e.Cost)
			out[at].Items = append(out[at].Items, one)
		}
	}
	return out
}

// row is what a day has in common with the others of its line.
type row struct {
	kind, name, state, storage string
	priced                     bool
	price                      float64
}

func (e entry) row() row {
	l := row{kind: e.Kind, name: e.Name, state: e.State, storage: e.Storage, priced: e.Price != nil}
	if l.priced {
		l.price = *e.Price
	}
	return l
}

// apportion splits a sum by weights, so that the parts add up to it again.
func apportion(sum float64, weights []float64) []float64 {
	total, so, was := 0.0, 0.0, 0.0
	for _, w := range weights {
		total += w
	}
	out := make([]float64, len(weights))
	for i, w := range weights {
		if so += w; total > 0 {
			upTo := round6(sum * so / total)
			out[i], was = round6(upTo-was), upTo
		}
	}
	return out
}

// split divides an entry by weights.
func split(e entry, weights []float64) []entry {
	out := make([]entry, len(weights))
	quantities := apportion(e.Quantity, weights)
	var costs []float64
	if e.Cost != nil {
		costs = apportion(*e.Cost, weights)
	}
	for i := range out {
		out[i] = e
		if out[i].Quantity = quantities[i]; costs != nil {
			out[i].Cost = &costs[i]
		}
	}
	return out
}

// byStorage divides the storage without a price of its own by where it was.
func byStorage(e entry, parts map[part]float64, day int64) []entry {
	var (
		names   []string
		weights []float64
	)
	for p := range parts {
		if p.start == day {
			names = append(names, p.storage)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		weights = append(weights, parts[part{day, name}])
	}
	out := split(e, weights)
	for i := range out {
		out[i].Storage = names[i]
	}
	return slices.DeleteFunc(out, func(e entry) bool { return e.Quantity == 0 })
}

// thing says on which day a meter counted something.
type thing struct{ day, meter string }

// share divides an entry of a meter among what it counted.
func share(e entry, held []item) []item {
	var weights []float64
	for _, i := range held {
		weights = append(weights, i.Quantity)
	}
	out := slices.Clone(held)
	for i, part := range split(e, weights) {
		out[i].Quantity, out[i].Cost = part.Quantity, part.Cost
	}
	return out
}

// thingsOf reads what the meters counted on each day.
func thingsOf(ctx context.Context, db authz.Querier, id string, span timespan) (map[thing][]item, error) {
	rows, err := db.Query(ctx, `SELECT to_char(hour, 'YYYY-MM-DD'), meter, item, (array_agg(item_name ORDER BY hour DESC))[1], sum(amount)
		FROM meter_hours WHERE vdc_id = $1 AND hour >= $2 AND hour < $3 GROUP BY 1, 2, 3 ORDER BY 1, 2, 4, 3`, id, span.from, span.to)
	if err != nil {
		return nil, fmt.Errorf("read what the meters counted: %w", err)
	}
	var (
		on  thing
		one item
		out = map[thing][]item{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&on.day, &on.meter, &one.ID, &one.Name, &one.Quantity}, func() error {
		out[on] = append(out[on], one)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read what the meters counted: %w", err)
	}
	return out, nil
}

// policiesOf returns the names of a vDC's storage policies, by storage.
func policiesOf(ctx context.Context, db authz.Querier, id string) (map[string][]string, error) {
	rows, err := db.Query(ctx, `SELECT p.storage_id, array_agg(p.name ORDER BY p.name) FROM vdc_storage_policies v JOIN storage_policies p ON p.id = v.policy_id WHERE v.vdc_id = $1 GROUP BY 1`, id)
	if err != nil {
		return nil, fmt.Errorf("read the storage policies of a vDC: %w", err)
	}
	var (
		storage string
		names   []string
		out     = map[string][]string{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&storage, &names}, func() error {
		out[storage] = slices.Clone(names)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read the storage policies of a vDC: %w", err)
	}
	return out, nil
}

type (
	costItem struct {
		Name     string   `json:"name"`
		VMID     int      `json:"vmid,omitempty"`
		Quantity float64  `json:"quantity"`
		Cost     *float64 `json:"cost,omitempty"`
	}
	costLine struct {
		Kind     string     `json:"kind"`
		Name     string     `json:"name,omitempty"`
		State    string     `json:"state,omitempty"`
		Storage  string     `json:"storageId,omitempty"`
		Policies []string   `json:"policies,omitempty"`
		Unit     string     `json:"unit"`
		Quantity float64    `json:"quantity"`
		Price    *float64   `json:"price,omitempty"`
		Cost     *float64   `json:"cost,omitempty"`
		Items    []costItem `json:"items,omitempty"`
	}
	costDay struct {
		Day   string             `json:"day"`
		Costs map[string]float64 `json:"costs"`
	}
	costMonth struct {
		Month      string   `json:"month"`
		Total      *float64 `json:"total,omitempty"`
		Currency   string   `json:"currency"`
		Closed     bool     `json:"closed"`
		Incomplete bool     `json:"incomplete,omitempty"`
	}
	costs struct {
		VDC        string      `json:"vdcId"`
		Name       string      `json:"vdcName"`
		Month      string      `json:"month"`
		Closed     bool        `json:"closed"`
		Incomplete bool        `json:"incomplete,omitempty"`
		Until      *web.Time   `json:"measuredUntil,omitempty"`
		Currency   string      `json:"currency"`
		Note       string      `json:"note"`
		Total      *float64    `json:"total,omitempty"`
		NoPrice    []string    `json:"noPrice"`
		Lines      []costLine  `json:"lines"`
		Days       []costDay   `json:"days"`
		Forecast   *forecast   `json:"forecast,omitempty"`
		Months     []costMonth `json:"months"`
	}
)

func cents(n float64) float64 { return loose.Round(n, 2) }

// plus adds costs, of which nil is unknown.
func plus(a, b *float64) *float64 {
	if a == nil || b == nil {
		return cmp.Or(a, b)
	}
	n := *a + *b
	return &n
}

func inCents(n *float64) *float64 {
	if n == nil {
		return nil
	}
	c := cents(*n)
	return &c
}

// order is that of the lines. The meters come after these.
var order = []string{"vcpu", "ram", "storage", cardKind, "vm"}

func place(kind string) int {
	if i := slices.Index(order, kind); i >= 0 {
		return i
	}
	return len(order)
}

// noPrice names the kinds that were used and have no price.
func (s statement) noPrice() []string {
	out := []string{}
	for _, e := range s.entries {
		if e.Cost == nil && !slices.Contains(out, e.Kind) {
			out = append(out, e.Kind)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(place(a)-place(b), cmp.Compare(a, b)) })
	return out
}

// lines adds the days up. items says whether the caller sees those of a kind.
func (s statement) lines(items func(kind string) bool) []costLine {
	var (
		keys []row
		of   = map[row]*costLine{}
		ids  = map[row][]string{} // of the items, in their order
	)
	for _, e := range s.entries {
		k := e.row()
		l := of[k]
		if l == nil {
			l = &costLine{Kind: e.Kind, Name: e.Name, State: e.State, Storage: e.Storage, Policies: e.Policies, Unit: e.Unit, Price: e.Price}
			of[k], keys = l, append(keys, k)
		}
		l.Quantity += e.Quantity
		l.Cost = plus(l.Cost, e.Cost)
		if !items(e.Kind) {
			continue
		}
		for _, one := range e.Items {
			i := slices.Index(ids[k], one.ID)
			if i < 0 {
				i = len(l.Items)
				ids[k], l.Items = append(ids[k], one.ID), append(l.Items, costItem{VMID: one.VMID})
			}
			l.Items[i].Name = one.Name
			l.Items[i].Quantity += one.Quantity
			l.Items[i].Cost = plus(l.Items[i].Cost, one.Cost)
		}
	}
	slices.SortFunc(keys, func(a, b row) int {
		unnamed := func(k row) int { // the storage without a name comes last
			if k.kind == "storage" && k.storage == "" {
				return 1
			}
			return 0
		}
		return cmp.Or(place(a.kind)-place(b.kind), unnamed(a)-unnamed(b), loose.Compare(a.storage, b.storage), loose.Compare(a.name, b.name), cmp.Compare(a.kind, b.kind), cmp.Compare(a.state, b.state), cmp.Compare(a.price, b.price))
	})
	out := []costLine{}
	for _, k := range keys {
		l := of[k]
		l.Quantity, l.Cost = cents(l.Quantity), inCents(l.Cost)
		for i := range l.Items {
			l.Items[i].Quantity, l.Items[i].Cost = cents(l.Items[i].Quantity), inCents(l.Items[i].Cost)
		}
		slices.SortStableFunc(l.Items, func(a, b costItem) int {
			return cmp.Or(cmp.Compare(b.Quantity, a.Quantity), loose.Compare(a.Name, b.Name))
		})
		out = append(out, *l)
	}
	return out
}

// days returns what each day cost, by kind.
func (s statement) days() []costDay {
	out := []costDay{}
	for _, e := range s.entries {
		i := slices.IndexFunc(out, func(d costDay) bool { return d.Day == e.Day })
		if i < 0 {
			i, out = len(out), append(out, costDay{e.Day, map[string]float64{}})
		}
		if e.Cost != nil {
			out[i].Costs[e.Kind] += *e.Cost
		}
	}
	for _, d := range out {
		for kind, n := range d.Costs {
			d.Costs[kind] = cents(n)
		}
	}
	slices.SortFunc(out, func(a, b costDay) int { return cmp.Compare(a.Day, b.Day) })
	return out
}

// errNotShown hides the page: the provider shows this tenant no costs, or none of
// this month.
var errNotShown = &api.Refusal{Status: http.StatusNotFound, Body: map[string]any{"error": "The costs of this virtual datacenter are not shown", "code": "COSTS_NOT_SHOWN"}}

// open returns the vDC of a request, when the caller may see what it costs. The
// provider needs the rights for its own report, and sees every vDC.
func open(c *api.Call) (p vdc.Place, shown choice, err error) {
	if c.Caller.Tenant != authz.DefaultTenant {
		p, err = vdc.MayAlsoGone(c, "costs.view", c.Param("id"))
	} else if err = mayRead(c); err == nil {
		p, err = vdc.MayAlsoGone(c, "reports.view", c.Param("id")) // a token can be for some connections only
	}
	if err != nil {
		return p, shown, err
	}
	shown, err = loadChoice(c.Context(), c.DB, p.Tenant)
	return p, shown, err
}

// monthAsked returns the month of a request, which is the running one if it names none.
func monthAsked(c *api.Call, shown choice) (month, running string, err error) {
	running = clock().UTC().Format(monthOf)
	month = running
	if q := c.R.URL.Query(); q.Has("month") {
		if month = q.Get("month"); !isMonth(month) {
			return "", "", bad("month must be YYYY-MM")
		}
	}
	if c.Caller.Tenant != authz.DefaultTenant && !shown.covers(month) {
		return "", "", errNotShown
	}
	if month > running {
		return "", "", bad("This month has not begun yet")
	}
	return month, running, nil
}

// holds reports whether the caller has a permission on the whole vDC.
func holds(c *api.Call, permission string, p vdc.Place) (bool, error) {
	err := c.Can(permission, authz.Resource{Kind: authz.KindConnection, ID: p.Connection, Pool: p.Pool})
	var token *apitoken.Refusal
	if api.IsRefusal(err) || errors.As(err, &token) && token.Status == http.StatusForbidden {
		return false, nil
	}
	return err == nil, err
}

// sight says of which kinds the caller sees each single thing.
func sight(c *api.Call, p vdc.Place) (func(kind string) bool, error) {
	need := map[string]string{cardKind: "vm.view"}
	for _, m := range metersOf(c.Kit).meters {
		need[m.Name] = m.Permission
	}
	sees := map[string]bool{}
	for kind, permission := range need {
		may, err := holds(c, permission, p)
		if err != nil {
			return nil, err
		}
		sees[kind] = may
	}
	return func(kind string) bool { return sees[kind] }, nil
}

// readCosts answers with what a vDC cost in a month.
func readCosts(c *api.Call) error {
	p, shown, err := open(c)
	if err != nil {
		return err
	}
	month, running, err := monthAsked(c, shown)
	if err != nil {
		return err
	}
	s, err := statementOf(c.Context(), c.Kit, p, month)
	if err != nil {
		return err
	}
	items, err := sight(c, p)
	if err != nil {
		return err
	}
	months, err := monthsBefore(c.Context(), c.Kit, p, shown, running)
	if err != nil {
		return err
	}
	out := costs{VDC: p.ID, Name: p.Name, Month: month, Closed: s.closed, Incomplete: s.incomplete, Currency: s.currency, Note: shown.Note, Total: s.total,
		NoPrice: s.noPrice(), Lines: s.lines(items), Days: s.days(), Months: months}
	if !s.until.IsZero() {
		out.Until = &web.Time{Time: s.until}
	}
	if month == running {
		if out.Forecast, err = forecastOf(c.Context(), c.Kit, p, s, clock()); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, data{out})
}
