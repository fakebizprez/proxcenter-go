package when

import (
	"testing"
	"time"
)

func TestNext(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for name, tc := range map[string]struct {
		s           Schedule
		after, want string
	}{
		"every hour":               {Schedule{Every: 60}, "2026-12-24 10:07", "2026-12-24 11:07"},
		"later today":              {Schedule{At: "22:00"}, "2026-12-24 10:07", "2026-12-24 22:00"},
		"tomorrow":                 {Schedule{At: "02:30"}, "2026-12-24 10:07", "2026-12-25 02:30"},
		"not twice":                {Schedule{At: "02:30"}, "2026-12-24 02:30", "2026-12-25 02:30"},
		"on Sundays":               {Schedule{At: "02:30", Days: []int{0}}, "2026-12-24 10:07", "2026-12-27 02:30"},
		"a week later":             {Schedule{At: "02:30", Days: []int{4}}, "2026-12-24 10:07", "2026-12-31 02:30"},
		"in a zone":                {Schedule{At: "02:30", Zone: "Europe/Vienna"}, "2026-12-24 10:07", "2026-12-25 01:30"},
		"the day is of the zone":   {Schedule{At: "00:30", Days: []int{5}, Zone: "Europe/Vienna"}, "2026-12-24 10:07", "2026-12-24 23:30"},
		"summer time":              {Schedule{At: "02:30", Zone: "Europe/Vienna"}, "2026-07-01 10:07", "2026-07-02 00:30"},
		"an hour that is left out": {Schedule{At: "02:30", Zone: "Europe/Vienna"}, "2026-03-28 10:07", "2026-03-29 01:30"},
	} {
		if err := tc.s.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := tc.s.Next(at(tc.after)); !got.Equal(at(tc.want)) {
			t.Errorf("%s: %s, not %s", name, got, tc.want)
		}
	}
	for name, s := range map[string]Schedule{
		"nothing": {}, "both": {Every: 60, At: "02:30"}, "too often": {Every: 1}, "never": {Every: -5}, "a wrong time": {At: "25:00"}, "a short time": {At: "2:30"},
		"a wrong day": {At: "02:30", Days: []int{7}}, "a wrong zone": {At: "02:30", Zone: "Mars/Base"},
	} {
		if s.Check() == nil || !s.Next(at("2026-12-24 10:07")).IsZero() {
			t.Errorf("%s is a schedule", name)
		}
	}
}
