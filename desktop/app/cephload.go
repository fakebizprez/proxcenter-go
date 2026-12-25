package app

import (
	"context"
	"fmt"
	"math"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

// cephLoad shows how busy and how full the Ceph of a cluster was.
func (a *App) cephLoad(cluster string) {
	back, spans := ui.NewSignal(0), []int{24, 7 * 24, 30 * 24, 365 * 24}
	ui.Row().Style(bar).Children(func() { ui.Segmented(back, "Last day", "Last week", "Last month", "Last year") })
	ui.DynamicOn(back.Get, func(i int) {
		hours := spans[i]
		l := load(a, 5*time.Minute, func(ctx context.Context, c *client.Client) ([]client.CephSample, error) {
			return c.CephCurve(ctx, cluster, hours)
		})
		l.shows("Nothing is recorded for this time. The server reads the load every five minutes.")
		ui.DynamicOn(func() int64 { // drawn again when newer samples came
			if all := l.list.Get(); len(all) > 0 {
				return all[len(all)-1].At.Unix() + int64(len(all))
			}
			return 0
		}, func(n int64) {
			if n == 0 {
				return
			}
			all := l.list.Peek()
			times, unwell := make([]time.Time, len(all)), 0.0
			for i, v := range all {
				times[i] = v.At
				unwell += v.Unwell
			}
			draw := func(name, second string, in unit, one, two func(client.CephSample) float64) {
				first, last := make([]float64, len(all)), make([]float64, len(all))
				for i, v := range all {
					first[i], last[i] = one(v), math.NaN()
					if two != nil {
						last[i] = two(v)
					}
				}
				curveIn(in, name, second, times, first, last, hours)
			}
			ui.ScrollView().Style(s.Grow(1)).Children(func() {
				ui.Column().Style(s.Padding(4, 16, 16, 12), s.Gap(14)).Children(func() {
					if unwell > 0 {
						ui.Text(fmt.Sprintf("Ceph complained in %.1f hours of this time.", unwell)).Style(warning)
					}
					draw("Full", "", inShare, func(v client.CephSample) float64 { return v.Used / max(v.Size, 1) }, nil)
					draw("Reads", "writes", inBytes, func(v client.CephSample) float64 { return v.Read }, func(v client.CephSample) float64 { return v.Written })
					draw("Read operations", "write operations", inCount, func(v client.CephSample) float64 { return v.ReadOps }, func(v client.CephSample) float64 { return v.WriteOps })
				})
			})
		})
	})
}
