package platform

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

const (
	sampleEvery = 30 * time.Second
	keepFor     = 24 * time.Hour
	maxPoints   = 360 // more than a chart can show
)

// sample is the load at one time, in Unix milliseconds.
type sample struct {
	At     int64   `json:"t"`
	Load1  float64 `json:"load1"`
	Load5  float64 `json:"load5"`
	Load15 float64 `json:"load15"`
	Memory float64 `json:"memUsedBytes"`
}

// history keeps the load of the last day in memory. It starts empty with the
// server.
type history struct {
	mu      sync.Mutex
	samples []sample
}

func (h *history) run(ctx context.Context, read func() *host) {
	tick := time.NewTicker(sampleEvery)
	defer tick.Stop()
	for {
		if now := read(); now != nil {
			h.add(now, time.Now())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (h *history) add(now *host, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	used := float64(now.Memory) - float64(now.MemoryAvailable)
	h.samples = append(h.samples, sample{at.UnixMilli(), now.Load1, now.Load5, now.Load15, max(0, used)})
	if extra := len(h.samples) - int(keepFor/sampleEvery); extra > 0 {
		h.samples = append([]sample(nil), h.samples[extra:]...)
	}
}

// since returns the averages of the samples from a time on, one for each step.
func (h *history) since(from int64, step time.Duration) []sample {
	h.mu.Lock()
	defer h.mu.Unlock()
	out, counts := []sample{}, []float64{}
	for _, s := range h.samples {
		if s.At < from {
			continue
		}
		at := s.At - s.At%step.Milliseconds()
		if len(out) == 0 || out[len(out)-1].At != at {
			out, counts = append(out, sample{At: at}), append(counts, 0)
		}
		sum := &out[len(out)-1]
		sum.Load1 += s.Load1
		sum.Load5 += s.Load5
		sum.Load15 += s.Load15
		sum.Memory += s.Memory
		counts[len(counts)-1]++
	}
	for i, n := range counts {
		out[i].Load1 /= n
		out[i].Load5 /= n
		out[i].Load15 /= n
		out[i].Memory /= n
	}
	return out
}

func (s *status) getHistory(c *api.Call) error {
	if err := c.ProviderAdmin(settings.Permission); err != nil {
		return err
	}
	asked := "1h"
	if q := c.R.URL.Query(); q.Has("range") {
		asked = q.Get("range")
	}
	span, ok := map[string]time.Duration{"1h": time.Hour, "6h": 6 * time.Hour, "24h": keepFor}[asked]
	if !ok {
		return api.Refuse(http.StatusBadRequest, "range must be 1h, 6h or 24h")
	}
	step := max(sampleEvery, (span/maxPoints + sampleEvery - 1).Truncate(sampleEvery))
	now := time.Now().UnixMilli()
	from := now - span.Milliseconds()
	var machine host
	if h := readHost("/proc"); h != nil {
		machine = *h
	}
	return c.JSON(http.StatusOK, struct {
		Range   string   `json:"range"`
		From    int64    `json:"from"`
		To      int64    `json:"to"`
		Step    int      `json:"intervalSeconds"`
		CPUs    int      `json:"cpus"`
		Memory  uint64   `json:"memTotalBytes"`
		Samples []sample `json:"samples"`
	}{asked, from, now, int(step.Seconds()), machine.CPUs, machine.Memory, s.history.since(from, step)})
}
