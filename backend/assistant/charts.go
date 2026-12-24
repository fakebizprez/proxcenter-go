package assistant

import (
	"cmp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	mostBars   = 12
	mostPoints = 60
	mostCharts = 3
)

// chart is what the window draws under an answer. Its figures come from a tool,
// never from the model.
type chart struct {
	Kind      string     `json:"kind"`
	Metric    string     `json:"metric,omitempty"`
	Unit      string     `json:"unit"`
	Series    []string   `json:"series"`
	Rows      []chartRow `json:"rows"`
	Target    string     `json:"target,omitempty"`
	Timeframe string     `json:"timeframe,omitempty"`
}

type chartRow struct {
	Label  string    `json:"label"`
	Detail string    `json:"detail,omitempty"`
	Values []float64 `json:"values"`
	Time   *float64  `json:"time,omitempty"` // a point of a curve, in seconds
}

func bar(label, detail string, values ...float64) chartRow {
	for i, v := range values {
		values[i] = loose.Round(v, 1)
	}
	return chartRow{Label: strings.TrimSpace(label), Detail: detail, Values: values}
}

// where joins the places a row lives in.
func where(places ...string) string {
	return strings.Join(keep(list(places, strings.TrimSpace), func(s string) bool { return s != "" }), " · ")
}

// bars makes a chart, or none for less than two bars: a sentence says as much.
func bars(kind, metric, unit string, series []string, rows []chartRow) *chart {
	rows = cut(keep(rows, func(r chartRow) bool { return r.Label != "" }), mostBars)
	if len(rows) < 2 {
		return nil
	}
	return &chart{Kind: kind, Metric: metric, Unit: unit, Series: series, Rows: rows}
}

// point is a moment of a curve.
type point struct {
	at     float64
	values []float64
}

func curve(target, metric, timeframe, unit string, series []string, points []point) *chart {
	points = points[max(0, len(points)-mostPoints):]
	if len(points) < 2 {
		return nil
	}
	return &chart{Kind: "history", Metric: metric, Unit: unit, Series: series, Target: target, Timeframe: timeframe,
		Rows: list(points, func(p point) chartRow { return chartRow{Values: p.values, Time: &p.at} })}
}

// chartsOf returns the charts of an answer: the last of each view, because a
// model that asks twice asks better the second time.
func chartsOf(trace []step) []*chart {
	out := []*chart{}
	for _, s := range trace {
		if s.chart == nil {
			continue
		}
		at := slices.IndexFunc(out, func(c *chart) bool {
			return cmp.Or(cmp.Compare(c.Kind, s.chart.Kind), cmp.Compare(c.Metric, s.chart.Metric), cmp.Compare(c.Target, s.chart.Target), cmp.Compare(c.Timeframe, s.chart.Timeframe)) == 0
		})
		if at < 0 {
			out = append(out, s.chart)
		} else {
			out[at] = s.chart
		}
	}
	return cut(out, mostCharts)
}
