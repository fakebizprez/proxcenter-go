package showback

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const (
	hoursPerMonth = 730
	mbPerGB       = 1024
	// margin is how far around a period samples are read. The one before it may
	// still count at its start.
	margin = 73 * time.Hour
)

// sample is what a vDC held at one time.
type sample struct {
	VDC, VDCName, Tenant, TenantName, Connection, Pool string
	At                                                 time.Time
	VCPUs, RAM, Storage, VMs                           float64 // RAM and storage in MB
	ByStorage                                          json.RawMessage
	Interval                                           *int // minutes to the next sample; nil on old rows
}

const sampleColumns = `vdc_id, vdc_name, tenant_id, tenant_name, connection_id, pve_pool_name, sampled_at, used_vcpus, used_ram_mb, used_storage_mb, used_vms, used_storage_by_storage, interval_minutes`

// lasts is how long a sample counts when the next one is missing.
func (s sample) lasts(usual time.Duration) time.Duration {
	if s.Interval != nil && *s.Interval != 0 {
		return time.Duration(*s.Interval) * time.Minute
	}
	return usual
}

// charge is what one resource of a vDC costs in an hour or a day.
type charge struct {
	sample
	start, end time.Time
	sku        string // vcpu, ram, storage, vm, or the name of a meter
	kind       kind
	storage    string // that has its own price, or ""
	quantity   float64
	priced     bool
	list, own  float64 // the general price, and the one this vDC pays
	listCost   float64
	cost       float64
}

// kind is how the files name a resource. unit is what its price is for, and title is
// only there for a meter.
type kind struct{ unit, title, about, area, service string }

var kinds = map[string]kind{
	"vcpu":    {unit: "Core-Hours", about: "vCPU allocated to the guests of the vDC", area: "Compute", service: "Virtual Datacenter Compute"},
	"ram":     {unit: "GiB-Hours", about: "RAM allocated to the guests of the vDC", area: "Compute", service: "Virtual Datacenter Compute"},
	"vm":      {unit: "VM-Hours", about: "Guests of the vDC", area: "Compute", service: "Virtual Datacenter Compute"},
	"storage": {unit: "GiB-Months", about: "Disk allocated to the guests of the vDC", area: "Storage", service: "Virtual Datacenter Storage"},
}

func round6(n float64) float64 { return loose.Round(n, 6) }

// valuator turns samples into charges. A sample counts until the next one of
// its vDC when that is close, even if one between them is missing. Otherwise it
// counts for one interval, so time without samples is free. What counts is what
// the guests hold, whether they run or not.
type valuator struct {
	settings    settings
	meters      []Meter
	meterPrices []meterPrice
	from, to    time.Time
	usual       time.Duration // the interval of samples that do not say
	hourly      bool

	lines []*line
	byKey map[lineKey]*line
	parts map[part]float64 // only for one vDC, see split
	until time.Time        // the last sample of the time
}

// part is what a vDC held on one storage in the period that begins at start.
type part struct {
	start   int64
	storage string
}

type lineKey struct {
	vdc          string
	start        int64
	sku, storage string
}

type line struct {
	lineKey
	last     sample // of the vDC, which has its latest names
	quantity float64
}

func (v *valuator) period(at time.Time) (start, end time.Time) {
	if v.hourly {
		start = at.UTC().Truncate(time.Hour)
		return start, start.Add(time.Hour)
	}
	start = at.UTC().Truncate(24 * time.Hour)
	return start, start.Add(24 * time.Hour)
}

// add takes every sample of one vDC, in the order of time.
func (v *valuator) add(samples []sample) {
	for i, s := range samples {
		step := s.lasts(v.usual)
		end := s.At.Add(step)
		if i+1 < len(samples) && samples[i+1].At.Sub(s.At) <= max(3*step, time.Hour) {
			end = samples[i+1].At
		}
		at := s.At
		if at.Before(v.from) {
			at = v.from
		} else if at.Before(v.to) && at.After(v.until) {
			v.until = at
		}
		if end.After(v.to) {
			end = v.to
		}
		for at.Before(end) {
			start, next := v.period(at)
			stop := next
			if stop.After(end) {
				stop = end
			}
			v.hold(s, samples[len(samples)-1], start, stop.Sub(at).Hours())
			at = stop
		}
	}
}

// use counts a quantity of a resource in the period that begins at start.
func (v *valuator) use(last sample, start time.Time, sku, storage string, quantity float64) {
	if quantity <= 0 {
		return
	}
	k := lineKey{last.VDC, start.UnixMilli(), sku, storage}
	if v.byKey == nil {
		v.byKey = map[lineKey]*line{}
	}
	l := v.byKey[k]
	if l == nil {
		l = &line{lineKey: k, last: last}
		v.byKey[k], v.lines = l, append(v.lines, l)
	}
	l.quantity += quantity
}

// hold counts a sample for some hours of the period that begins at start.
func (v *valuator) hold(s, last sample, start time.Time, hours float64) {
	add := func(sku, storage string, quantity float64) { v.use(last, start, sku, storage, quantity) }
	add("vcpu", "", s.VCPUs*hours)
	add("ram", "", s.RAM/mbPerGB*hours)
	add("vm", "", s.VMs*hours)
	apart, from := 0.0, start.UnixMilli()
	var shared []holding // on storages without a price of their own
	byStorage := vdc.StorageMB(s.ByStorage)
	for _, id := range slices.Sorted(maps.Keys(byStorage)) {
		if mb := byStorage[id]; mb > 0 && v.storagePrice(id) != nil {
			apart += mb
			add("storage", id, mb/mbPerGB*hours/hoursPerMonth)
		} else if mb > 0 {
			shared = append(shared, holding{part{from, id}, mb})
		}
	}
	rest := max(0, s.Storage-apart)
	add("storage", "", rest/mbPerGB*hours/hoursPerMonth)
	if v.parts != nil {
		v.split(from, rest, hours, shared)
	}
}

// holding is how many MB a sample has on one storage.
type holding struct {
	part
	mb float64
}

// split keeps on which storages the line without a storage was held, for the tenant
// to see. What is on none of them stays without a name. The storages can hold more
// than the guests do. Then each counts for less, because the split must not change
// the sum.
func (v *valuator) split(start int64, rest, hours float64, shared []holding) {
	total, share := 0.0, 1.0
	for _, h := range shared {
		total += h.mb
	}
	if total > rest {
		share = rest / total
	}
	for _, h := range shared {
		v.parts[h.part] += h.mb * share * hours
	}
	v.parts[part{start, ""}] += max(0, rest-total*share) * hours
}

// measured counts an hour of a meter, for the vDC in who.
func (v *valuator) measured(who sample, hour time.Time, meter string, amount float64) {
	m := v.meter(meter)
	if m == nil {
		return
	}
	if m.Monthly {
		amount /= hoursPerMonth
	}
	start, _ := v.period(hour)
	v.use(who, start, meter, "", amount)
}

// meter returns the one with this name, or nil.
func (v *valuator) meter(name string) *Meter {
	i := slices.IndexFunc(v.meters, func(m Meter) bool { return m.Name == name })
	if i < 0 {
		return nil
	}
	return &v.meters[i]
}

func (v *valuator) kind(sku string) kind {
	if m := v.meter(sku); m != nil {
		return m.kind()
	}
	return kinds[sku]
}

func (v *valuator) storagePrice(id string) *float64 {
	for i := len(v.settings.Storages) - 1; i >= 0; i-- {
		if r := v.settings.Storages[i]; r.ID == id {
			return &r.Price
		}
	}
	return nil
}

// prices returns the general price of a line and the one the vDC pays. The
// price of a storage goes before that of the vDC.
func (v *valuator) prices(l *line) (list, own float64, ok bool) {
	if l.storage != "" {
		p := v.storagePrice(l.storage)
		return *p, *p, true
	}
	if m := v.meter(l.sku); m != nil {
		return priceOf(v.meterPrices, m.Name, l.vdc, m.Monthly)
	}
	var agreed *float64
	for _, r := range v.settings.VDCs {
		if p := r.of(l.sku); r.ID == l.vdc && p != nil {
			agreed = p
		}
	}
	return both(v.settings.Rates.of(l.sku), agreed)
}

// both completes a pair of prices: the general one and the agreed one.
func both(general, agreed *float64) (list, own float64, ok bool) {
	if agreed == nil {
		agreed = general
	}
	if agreed == nil {
		return 0, 0, false
	}
	if general == nil {
		general = agreed
	}
	return *general, *agreed, true
}

// charges returns what was used in the order of the exports, also what has no price.
func (v *valuator) charges() (all []charge) {
	for _, l := range v.lines {
		quantity := round6(l.quantity)
		if quantity <= 0 {
			continue
		}
		start, end := v.period(time.UnixMilli(l.start))
		list, own, ok := v.prices(l)
		all = append(all, charge{l.last, start, end, l.sku, v.kind(l.sku), l.storage, quantity, ok, list, own, round6(quantity * list), round6(quantity * own)})
	}
	slices.SortStableFunc(all, func(a, b charge) int {
		return first(a.start.Compare(b.start), func() int { return loose.Compare(a.TenantName, b.TenantName) }, func() int { return loose.Compare(a.VDCName, b.VDCName) },
			func() int { return loose.Compare(a.sku, b.sku) }, func() int { return loose.Compare(a.storage, b.storage) })
	})
	return all
}

// result returns the charges that have a price, and the resources that were used and
// have none.
func (v *valuator) result() (charges []charge, unpriced []string) { return priced(v.charges()) }

func priced(all []charge) (charges []charge, unpriced []string) {
	unpriced = []string{}
	for _, c := range all {
		if c.priced {
			charges = append(charges, c)
		} else if !slices.Contains(unpriced, c.sku) {
			unpriced = append(unpriced, c.sku)
		}
	}
	slices.SortFunc(unpriced, strings.Compare)
	return charges, unpriced
}

// first returns the first comparison that finds a difference.
func first(n int, others ...func() int) int {
	for _, f := range others {
		if n != 0 {
			break
		}
		n = f()
	}
	return n
}

type reportLine struct {
	SKU      string  `json:"sku"`
	Title    string  `json:"title,omitempty"` // of a meter, with its unit
	Unit     string  `json:"unit,omitempty"`
	Storage  *string `json:"storageId"`
	Quantity float64 `json:"quantity"`
	Cost     float64 `json:"cost"`
}

type vdcReport struct {
	ID    string       `json:"vdcId"`
	Name  string       `json:"vdcName"`
	Lines []reportLine `json:"lines"`
	Cost  float64      `json:"cost"`
}

type tenantReport struct {
	ID   string       `json:"tenantId"`
	Name string       `json:"tenantName"`
	VDCs []*vdcReport `json:"vdcs"`
	Cost float64      `json:"cost"`
}

// report adds the charges up by tenant, vDC and resource. A total is rounded
// once, at the end, so it is that of the exported lines.
func report(charges []charge) (tenants []*tenantReport, total float64) {
	tenants = []*tenantReport{}
	for _, c := range charges {
		i := slices.IndexFunc(tenants, func(t *tenantReport) bool { return t.ID == c.Tenant })
		if i < 0 {
			i, tenants = len(tenants), append(tenants, &tenantReport{ID: c.Tenant, Name: c.TenantName})
		}
		t := tenants[i]
		j := slices.IndexFunc(t.VDCs, func(v *vdcReport) bool { return v.ID == c.VDC })
		if j < 0 {
			j, t.VDCs = len(t.VDCs), append(t.VDCs, &vdcReport{ID: c.VDC, Name: c.VDCName})
		}
		v := t.VDCs[j]
		k := slices.IndexFunc(v.Lines, func(l reportLine) bool { return l.SKU == c.sku && text(l.Storage) == c.storage })
		if k < 0 {
			l := reportLine{SKU: c.sku}
			if c.kind.title != "" {
				l.Title, l.Unit = c.kind.title, c.kind.unit
			}
			if c.storage != "" {
				l.Storage = &c.storage
			}
			k, v.Lines = len(v.Lines), append(v.Lines, l)
		}
		v.Lines[k].Quantity += c.quantity
		v.Lines[k].Cost += c.cost
	}
	for _, t := range tenants {
		for _, v := range t.VDCs {
			for i := range v.Lines {
				l := &v.Lines[i]
				v.Cost += l.Cost
				l.Quantity, l.Cost = round6(l.Quantity), loose.Round(l.Cost, 2)
			}
			t.Cost += v.Cost
			v.Cost = loose.Round(v.Cost, 2)
			slices.SortStableFunc(v.Lines, func(a, b reportLine) int {
				return first(loose.Compare(a.SKU, b.SKU), func() int { return loose.Compare(text(a.Storage), text(b.Storage)) })
			})
		}
		slices.SortStableFunc(t.VDCs, func(a, b *vdcReport) int {
			return first(cmp.Compare(b.Cost, a.Cost), func() int { return loose.Compare(a.Name, b.Name) })
		})
		total += t.Cost
		t.Cost = loose.Round(t.Cost, 2)
	}
	slices.SortStableFunc(tenants, func(a, b *tenantReport) int {
		return first(cmp.Compare(b.Cost, a.Cost), func() int { return loose.Compare(a.Name, b.Name) })
	})
	return tenants, loose.Round(total, 2)
}

func text(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
