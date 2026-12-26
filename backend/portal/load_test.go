package portal

import (
	"testing"
	"time"
)

func TestLoadOfADay(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 40, 0, 0, time.UTC)
	n := func(v float64) *float64 { return &v }
	at := func(ago time.Duration) float64 { return float64(now.Add(-ago).Unix()) }
	l := loadOf([]sample{
		{Time: at(0), CPU: n(.2), Mem: n(1 << 30), MaxMem: n(2 << 30)},
		{Time: at(20 * time.Minute), CPU: n(.4), Mem: n(1 << 30)},
		{Time: at(time.Hour), CPU: n(0), Mem: n(1 << 29)},
		{Time: at(3 * time.Hour)}, // it was off, or nobody measured it
		{Time: at(30 * time.Hour), CPU: n(1)},
	}, now)
	if got := l.Processors[23]; got.Says != "From 10:00 UTC: 30 %" || got.Value < .29 || got.Value > .31 {
		t.Errorf("this hour: %+v", got)
	}
	if got := l.Processors[22]; got.Unknown || got.Says != "From 09:00 UTC: 0 %" {
		t.Errorf("an hour with nothing to do: %+v", got)
	}
	if got := l.Memory[22]; got.Says != "From 09:00 UTC: 512 MiB" {
		t.Errorf("the memory: %+v", got)
	}
	for i, d := range l.Processors[:22] {
		if !d.Unknown {
			t.Errorf("hour %d is known: %+v", i, d)
		}
	}
	if l.Most != 2<<30 || !known(l.Processors) || known(loadOf(nil, now).Processors) {
		t.Errorf("%+v", l)
	}
}
