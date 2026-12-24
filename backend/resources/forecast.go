package resources

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Node shows the same forecast in the page, so the figures must agree. Products
// are written float64(a*b) where they are added up: without it Go may join both
// steps on some processors, and the last digits differ from JavaScript.

// Trend is the average use on one day, in percent.
type Trend struct {
	Label   string   `json:"t"`
	Day     string   `json:"d"`
	CPU     float64  `json:"cpu"`
	RAM     float64  `json:"ram"`
	Storage *float64 `json:"storage,omitempty"`
}

// Limits are the percentages from which a resource is short.
type Limits struct {
	Warning  float64 `json:"warning"`
	Critical float64 `json:"critical"`
}

// Thresholds are the limits of each resource.
type Thresholds struct {
	CPU     Limits `json:"cpu"`
	RAM     Limits `json:"ram"`
	Storage Limits `json:"storage"`
}

func (t Thresholds) of(resource string) Limits {
	switch resource {
	case "cpu":
		return t.CPU
	case "ram":
		return t.RAM
	}
	return t.Storage
}

// resourceNames are in the order of every list.
var resourceNames = []string{"cpu", "ram", "storage"}

const (
	windowDays  = 180 // of history a forecast looks at
	horizonDays = 365 // as far as a forecast tells
)

func sum(values []float64) (s float64) {
	for _, v := range values {
		s += v
	}
	return s
}

func mean(values []float64) float64 { return sum(values) / float64(len(values)) }

func last[T any](items []T, n int) []T { return items[max(0, len(items)-n):] }

// slopeOf returns how much a series grows from one value to the next.
func slopeOf(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	var x, y, xy, xx float64
	for i, v := range values {
		at := float64(i)
		x += at
		y += v
		xy += float64(at * v)
		xx += float64(at * at)
	}
	n := float64(len(values))
	x, y = x/n, y/n
	by := xx - float64(n*x*x)
	if by == 0 {
		by = 1
	}
	return (xy - float64(n*x*y)) / by
}

// daysUntil returns when a growing series reaches the limit, or nil when that
// is not within a year.
func daysUntil(value, slope, limit float64) *int {
	if slope <= 0 {
		return nil
	}
	days := 0
	if value < limit {
		left := (limit - value) / slope
		if !(left > 0 && left <= horizonDays) {
			return nil
		}
		days = int(math.Ceil(left))
	}
	return &days
}

// outlook is the forecast of one series.
type outlook struct {
	level, slope float64
	season       []float64 // by weekday, nil without a pattern
	from         time.Time // the last day of the series
}

func (o outlook) after(days int) float64 {
	value := o.level + float64(o.slope*float64(days))
	if o.season != nil {
		value += float64(o.season[o.from.AddDate(0, 0, days).Weekday()] * 0.5)
	}
	return max(0, min(100, value))
}

func (o outlook) kind() string {
	if math.Abs(o.slope) < 0.05 {
		return "stable"
	}
	return "linear"
}

func dayOf(s string) time.Time {
	t, _ := time.Parse(time.DateOnly, s)
	return t
}

// foresee looks at a smoothed series. The last 30 days count three times as
// much as the older ones.
func foresee(history []float64, days []string, fallback float64) outlook {
	if len(history) < 2 {
		if len(history) == 1 {
			fallback = history[0]
		}
		return outlook{level: fallback}
	}
	smooth, weights := make([]float64, len(history)), make([]float64, len(history))
	for i, v := range history {
		if smooth[i] = v; i > 0 {
			smooth[i] = float64(0.3*v) + float64(0.7*smooth[i-1])
		}
		if weights[i] = 1; i >= len(history)-30 {
			weights[i] = 3
		}
	}
	var w, x, y, xy, xx float64
	for i, v := range smooth {
		w += weights[i]
		x += float64(weights[i] * float64(i))
		y += float64(weights[i] * v)
	}
	x, y = x/w, y/w
	for i, v := range smooth {
		at := float64(i) - x
		xy += float64(weights[i] * at * (v - y))
		xx += float64(weights[i] * at * at)
	}
	o := outlook{from: dayOf(days[len(days)-1])}
	if xx > 0 {
		o.slope = xy / xx
	}
	start := y - float64(o.slope*x)

	// The middle of the last three days ignores a spike of one day. It is one
	// day old when the series grows, so a day is added.
	three := slices.Sorted(slices.Values(last(history, 3)))
	o.level = max(0, min(100, three[len(three)/2]+o.slope))

	left := make([]float64, len(history))
	for i, v := range history {
		left[i] = v - (start + float64(o.slope*float64(i)))
	}
	o.season = weekly(left, days)
	return o
}

// weekly returns by how much each weekday differs, or nil when it is less than
// a point or two weeks are not there.
func weekly(left []float64, days []string) []float64 {
	if len(left) < 14 {
		return nil
	}
	var byDay [7][]float64
	for i, v := range left {
		on := dayOf(days[i]).Weekday()
		byDay[on] = append(byDay[on], v)
	}
	out, most := make([]float64, 7), 0.0
	for on, values := range byDay {
		if len(values) > 0 {
			out[on] = mean(values)
		}
		most = max(most, math.Abs(out[on]))
	}
	if most < 1 {
		return nil
	}
	return out
}

// pastError is how far the forecast was off, on average, when it is made from
// 28, 21 and 14 days ago. It is nil for a short history.
func pastError(history []float64, days []string) *float64 {
	var errors []float64
	for _, back := range []int{28, 21, 14} {
		cut := len(history) - back
		if cut < 14 {
			continue
		}
		o, off := foresee(history[:cut], days[:cut], 0), 0.0
		then := history[cut : cut+14]
		for i, v := range then {
			off += math.Abs(v - o.after(i+1))
		}
		errors = append(errors, off/float64(len(then)))
	}
	if errors == nil {
		return nil
	}
	e := mean(errors)
	return &e
}

// warning is the forecast of one resource.
type warning struct {
	resource string
	level    float64
	limit    float64
	days     *int // until the limit, nil when that is not in sight
	kind     string
	off      *float64
}

func (w warning) severity() string {
	switch {
	case w.days == nil || *w.days > 30:
		return "ok"
	case *w.days <= 14:
		return "critical"
	}
	return "warning"
}

// figures are what a forecast and the health score of a cluster, or of all of
// them, begin with.
type figures struct {
	cpu, ram                  float64 // percent
	storageUsed, storageTotal float64
	efficiency                float64
}

func share(part, whole float64) float64 {
	if whole > 0 {
		return part / whole * 100
	}
	return 0
}

func forecast(f figures, trends []Trend, limits Thresholds) []warning {
	trends = last(trends, windowDays)
	one := func(resource string, now float64, pick func(Trend) *float64) warning {
		var (
			values []float64
			days   []string
		)
		for _, t := range trends {
			if v := pick(t); v != nil {
				values, days = append(values, *v), append(days, t.Day)
			}
		}
		o, limit := foresee(values, days, now), limits.of(resource).Critical
		w := warning{resource: resource, level: o.level, limit: limit, kind: o.kind(), off: pastError(values, days), days: daysUntil(o.level, o.slope, limit)}
		if len(values) > 0 && values[len(values)-1] >= limit {
			w.days = new(int) // the last day counts before the smoothed level does
		}
		return w
	}
	return []warning{
		one("cpu", f.cpu, func(t Trend) *float64 { return &t.CPU }),
		one("ram", f.ram, func(t Trend) *float64 { return &t.RAM }),
		one("storage", share(f.storageUsed, f.storageTotal), func(t Trend) *float64 { return t.Storage }),
	}
}

// soonest returns the warning whose limit is reached first, or nil.
func soonest(warnings []warning) *warning {
	var first *warning
	for i, w := range warnings {
		if w.days != nil && (first == nil || cmp.Less(*w.days, *first.days)) {
			first = &warnings[i]
		}
	}
	return first
}

// health is a score from 0 to 100.
func health(f figures, warnings []warning, limits Thresholds) int {
	score, storage := 100.0, share(f.storageUsed, f.storageTotal)
	switch {
	case f.cpu > limits.CPU.Critical:
		score -= 20
	case f.cpu > limits.CPU.Warning:
		score -= 15
	case f.cpu > 70:
		score -= 8
	case f.cpu > 60:
		score -= 4
	case f.cpu < 5:
		score -= 5
	case f.cpu < 10:
		score -= 2
	}
	switch {
	case f.ram > limits.RAM.Critical:
		score -= 25
	case f.ram > limits.RAM.Warning:
		score -= 18
	case f.ram > 80:
		score -= 12
	case f.ram > 75:
		score -= 6
	case f.ram < 20:
		score -= 8
	case f.ram < 30:
		score -= 4
	}
	switch {
	case storage > limits.Storage.Critical+5:
		score -= 25
	case storage > limits.Storage.Critical:
		score -= 20
	case storage > limits.Storage.Warning+5:
		score -= 15
	case storage > limits.Storage.Warning:
		score -= 10
	case storage > 75:
		score -= 5
	}
	penalty := 0.0
	for _, w := range warnings {
		penalty += map[string]float64{"critical": 12, "warning": 5}[w.severity()]
	}
	score -= min(30, penalty)
	switch e := f.efficiency; {
	case e >= 80:
		score += 5
	case e >= 70:
		score += 2
	case e < 30:
		score -= 15
	case e < 40:
		score -= 10
	case e < 50:
		score -= 5
	}
	return int(loose.Round(max(0, min(100, score)), 0))
}
