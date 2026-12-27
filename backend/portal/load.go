package portal

import (
	"fmt"
	"math"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

const loadRoute = "GET /api/v1/connections/{id}/rrd"

// load is what a machine did in the last 24 hours, with a bar for each.
type load struct {
	Processors, Memory []ui.Day
	Most               float64 // of the memory, in bytes
}

// sample is a point of the graphs that Proxmox keeps.
type sample struct {
	Time        float64
	CPU         *float64 // a share of all its processors
	Mem, MaxMem *float64 // bytes
}

func (v *visit) load(m machine) (load, *problem) {
	answer, no := ask[data[[]sample]](v, get("/api/v1/connections/", m.Connection, "/rrd").where("path", "/nodes/"+m.Node+"/"+m.Kind+"/"+m.ID, "timeframe", "day"))
	if no != nil {
		return load{}, no
	}
	return loadOf(answer.Data, time.Now()), nil
}

const hours = 24

// loadOf works out an average for each hour. One without any sample has no bar, so
// that nobody takes it for a quiet one.
func loadOf(samples []sample, now time.Time) load {
	type sum struct{ total, n float64 }
	var cpu, mem [hours]sum
	out := load{Processors: make([]ui.Day, hours), Memory: make([]ui.Day, hours)}
	first := now.Truncate(time.Hour).Add(-(hours - 1) * time.Hour)
	for _, s := range samples {
		at := int(math.Floor(time.Unix(int64(s.Time), 0).Sub(first).Hours()))
		if at < 0 || at >= hours {
			continue
		}
		if s.CPU != nil {
			cpu[at] = sum{cpu[at].total + *s.CPU, cpu[at].n + 1}
		}
		if s.Mem != nil {
			mem[at] = sum{mem[at].total + *s.Mem, mem[at].n + 1}
		}
		if s.MaxMem != nil {
			out.Most = *s.MaxMem
		}
	}
	for i := range hours {
		from := first.Add(time.Duration(i) * time.Hour).UTC().Format("15:04 UTC")
		out.Processors[i], out.Memory[i] = ui.Day{Unknown: cpu[i].n == 0}, ui.Day{Unknown: mem[i].n == 0}
		if cpu[i].n > 0 {
			share := cpu[i].total / cpu[i].n
			out.Processors[i].Value, out.Processors[i].Says = share, fmt.Sprintf("From %s: %s", from, percentage(share))
		}
		if mem[i].n > 0 {
			used := mem[i].total / mem[i].n
			out.Memory[i].Value, out.Memory[i].Says = used, fmt.Sprintf("From %s: %s", from, sizeWord(used/(1<<20)))
		}
	}
	return out
}

func percentage(share float64) string { return figure(math.Round(share*100)) + " %" }

// known reports whether there is anything to show.
func known(days []ui.Day) bool {
	for _, d := range days {
		if !d.Unknown {
			return true
		}
	}
	return false
}

// highest is the largest bar.
func highest(days []ui.Day) (most float64) {
	for _, d := range days {
		most = max(most, d.Value)
	}
	return most
}
