package app

import (
	"context"
	"fmt"
	"math"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// busiest is the page with the guests that used most.
func (a *App) busiest() {
	by, back := ui.NewSignal(0), ui.NewSignal(0)
	what, spans := []string{"cpu", "memory", "network", "disk"}, []int{24, 7 * 24, 30 * 24}
	ui.Row().Style(bar).Children(func() {
		ui.Text("Busiest guests").Style(title)
		ui.Box().Style(push)
		ui.Segmented(by, "Processor", "Memory", "Network traffic", "Disk traffic")
		ui.Segmented(back, "Last day", "Last week", "Last month")
	})
	ui.DynamicOn(func() [2]int { return [2]int{by.Get(), back.Get()} }, func(v [2]int) {
		l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.Busy, error) {
			return c.Busiest(ctx, what[v[0]], spans[v[1]])
		})
		key := func(g client.Busy) string { return g.Cluster + " " + g.VMID }
		chosen := ui.NewSignal("")
		l.shows("Nothing is recorded yet. The server reads the load every five minutes.")
		ui.Table(l.list, key, []ui.TableColumn{{Title: "Guest", MinWidth: 140}, {Title: "Cluster", MinWidth: 90}, {Title: "Node", Width: 85}, {Title: "Cores used", Width: 95, Align: s.End}, {Title: "Highest", Width: 80, Align: s.End},
			{Title: "Memory", Width: 150, Align: s.End}, {Title: "Network", Width: 85, Align: s.End}, {Title: "Disk", Width: 85, Align: s.End}}, func(g client.Busy, col int) {
			ui.Text([...]string{g.Name + " (" + g.VMID + ")", g.Named, g.Node, fmt.Sprintf("%.1f of %.0f", g.Used, g.Cores), fmt.Sprintf("%.0f %%", g.Peak*100), size(g.Memory) + " of " + size(g.Size), size(g.Network), size(g.Disk)}[col]).Style(single)
		}).Select(chosen).OnActivate(func(g client.Busy) {
			a.opened.Set([2]string{g.Cluster, g.Kind + "/" + g.VMID})
			a.page.Set("guests")
		}).RowLabel(func(g client.Busy) string { return g.Name }).Label("Busiest guests").Style(s.Grow(1))
	})
}

// curves shows how busy a node or guest was. at says where it is now.
func (a *App) curves(at func() client.Ref) {
	back := ui.NewSignal(1)
	spans := []int{1, 24, 7 * 24, 30 * 24, 365 * 24}
	ui.Row().Style(bar).Children(func() {
		ui.Segmented(back, "Last hour", "Last day", "Last week", "Last month", "Last year")
	})
	ui.DynamicOn(back.Get, func(i int) {
		hours := spans[i]
		l := load(a, time.Minute, func(ctx context.Context, c *client.Client) ([]client.Sample, error) {
			g := at()
			return c.Curve(ctx, g.Cluster, g.Node, g.Kind, g.VMID, hours)
		})
		l.shows("Nothing is recorded for this time.")
		times := ui.NewMemoFunc(func() []time.Time {
			var out []time.Time
			for _, v := range l.list.Get() {
				out = append(out, v.At)
			}
			return out
		}, nil)
		draw := func(name, second string, share bool, one, two func(client.Sample) float64) {
			ui.DynamicOn(func() int64 { // drawn again when newer samples came
				if all := times.Get(); len(all) > 0 {
					return all[len(all)-1].Unix() + int64(len(all))
				}
				return 0
			}, func(n int64) {
				if n == 0 {
					return
				}
				all := l.list.Peek()
				first, last := make([]float64, len(all)), make([]float64, len(all))
				for i, v := range all {
					first[i], last[i] = one(v), math.NaN()
					if two != nil {
						last[i] = two(v)
					}
				}
				curve(name, second, times.Peek(), first, last, hours, share)
			})
		}
		ui.ScrollView().Style(s.Grow(1)).Children(func() {
			ui.Column().Style(s.Padding(4, 16, 16, 12), s.Gap(14)).Children(func() {
				draw("Processor", "", true, func(v client.Sample) float64 { return v.CPU }, nil)
				draw("Memory", "", true, func(v client.Sample) float64 { return v.Memory }, nil)
				draw("Network in", "out", false, func(v client.Sample) float64 { return v.In }, func(v client.Sample) float64 { return v.Out })
				draw("Disk reads", "writes", false, func(v client.Sample) float64 { return v.Read }, func(v client.Sample) float64 { return v.Written })
			})
		})
	})
}

// unit is what a curve measures.
type unit int

const (
	inBytes unit = iota // per second
	inShare             // from 0 to 100 percent
	inCount             // per second
)

func curve(name, second string, times []time.Time, one, two []float64, hours int, share bool) {
	in := inBytes
	if share {
		in = inShare
	}
	curveIn(in, name, second, times, one, two, hours)
}

// curveIn draws one or two lines over time. The second line is all NaN without
// one.
func curveIn(in unit, name, second string, times []time.Time, one, two []float64, hours int) {
	from, to := time.Now().Add(-time.Duration(hours)*time.Hour), time.Now()
	x := chart.NewTime(from, to)
	top := 1.0
	if in != inShare {
		top = 0
		for i := range one {
			top = max(top, one[i])
			if !math.IsNaN(two[i]) {
				top = max(top, two[i])
			}
		}
		top = max(top, map[unit]float64{inBytes: 1024, inCount: 10}[in])
	}
	scale := 1.0 // so that the ticks are round
	for in == inBytes && top/scale >= 1024 {
		scale *= 1024
	}
	y := chart.NewLinear(0, top/scale)
	y.Format = func(v float64) string {
		switch in {
		case inShare:
			return fmt.Sprintf("%.0f %%", v*100)
		case inCount:
			return fmt.Sprintf("%.0f/s", v)
		}
		return size(v*scale) + "/s"
	}
	// A gap of more than three steps is time without numbers.
	gap := 3 * time.Hour
	if hours <= 24 {
		gap = 90 * time.Minute
	}
	var xs, ys, zs []float32
	for i, t := range times {
		if t.Before(from) {
			continue
		}
		if i > 0 && t.Sub(times[i-1]) > gap && len(xs) > 0 {
			nan := float32(math.NaN())
			xs, ys, zs = append(xs, x.At(t)), append(ys, nan), append(zs, nan)
		}
		xs, ys, zs = append(xs, x.At(t)), append(ys, y.At(one[i]/scale)), append(zs, y.At(two[i]/scale))
	}
	highest := 0.0
	for _, v := range one {
		highest = max(highest, v)
	}
	text := name
	if second != "" {
		text += ", and " + second + " in grey"
	}
	ui.Column().Style(s.Gap(4)).Children(func() {
		ui.Text(text + ". Highest: " + y.Format(highest/scale)).Style(muted)
		ticks := y.Ticks(4)
		label := func(_ chart.Side, tick chart.Tick) {
			ui.Text(tick.Label).Style(s.NoWrap(true), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		}
		chart.Plot(chart.Axes{Left: ticks, Bottom: x.Ticks(6), Label: label, Gap: 6}, func(area ui.Element) {
			area.Draw(func(p *ui.Painter, r ui.Rect) {
				t := p.Theme()
				for _, tick := range ticks {
					at := chart.Y(r, tick.At)
					p.Line(r.X, at, r.X+r.W, at, 1, t.Border)
				}
				width := int(math.Ceil(float64(r.W * p.Scale())))
				if second != "" {
					bx, by := chart.MinMax(nil, nil, xs, zs, width)
					p.StrokePath(chart.Line(r, bx, by, chart.CurveLinear), 1.5, t.TextMuted)
				}
				bx, by := chart.MinMax(nil, nil, xs, ys, width)
				p.FillPath(chart.Area(r, bx, nil, by, chart.CurveLinear), t.Accent.Alpha(0.12))
				p.StrokePath(chart.Line(r, bx, by, chart.CurveLinear), 1.5, t.Accent)
			})
		}).Label(name).Style(s.Height(120), s.Width(s.Fill))
	})
}
