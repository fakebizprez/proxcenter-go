package migrations

import (
	"testing"
	"time"
)

func TestLimitByTheClock(t *testing.T) {
	at := func(clock string) time.Time {
		v, err := time.Parse(time.RFC3339, "2026-07-01T"+clock+":00Z") // Paris is two hours ahead
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	day, night := &Limit{50, &Schedule{"08:00", "18:00", "Europe/Paris", 0}}, &Limit{50, &Schedule{"22:00", "06:00", "+05:30", 7}}
	for _, c := range []struct {
		limit *Limit
		clock string
		want  int
	}{
		{nil, "10:00", 0}, {&Limit{Rate: 5}, "10:00", 5}, {&Limit{5, &Schedule{"08:00", "08:00", "UTC", 1}}, "12:00", 5},
		{day, "05:59", 0}, {day, "06:00", 50}, {day, "15:59", 50}, {day, "16:00", 0},
		{night, "16:29", 7}, {night, "16:30", 50}, {night, "00:29", 50}, {night, "00:30", 7},
	} {
		if got := c.limit.at(at(c.clock)); got != c.want {
			t.Errorf("%+v at %s: %d, want %d", c.limit, c.clock, got, c.want)
		}
	}
}

func TestZones(t *testing.T) {
	for name, want := range map[string]bool{"UTC": true, "America/New_York": true, "+02:00": true, "-0330": true, "+09": true, "": false, "Local": false, "+24:00": false, "../etc/passwd": false, "Mars/Base": false} {
		if _, ok := zone(name); ok != want {
			t.Errorf("%q: %t", name, ok)
		}
	}
}

func TestShares(t *testing.T) {
	for _, c := range [][3]int{{0, 3, 0}, {10, 3, 3}, {2, 3, 1}, {5, 0, 5}} {
		if got := share(c[0], c[1]); got != c[2] {
			t.Errorf("%d for %d: %d, want %d", c[0], c[1], got, c[2])
		}
	}
}

func TestLinesAfter(t *testing.T) {
	log := []any{"a", "b"}
	for n, want := range map[int]lines{0: {log, 0, 2}, 1: {log[1:], 1, 2}, 2: {log[2:], 2, 2}, 3: {log, 0, 2}} {
		if got := linesAfter(log, n); len(got.Logs) != len(want.Logs) || got.Offset != want.Offset || got.Count != want.Count {
			t.Errorf("after %d: %+v", n, got)
		}
	}
}
