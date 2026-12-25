// Package when says when something happens by itself: every so many minutes, or
// at a time of day on some days of the week.
package when

import (
	"errors"
	"slices"
	"time"
	_ "time/tzdata" // a server may have no list of zones
)

// Schedule has either Every or At.
type Schedule struct {
	Every int    `json:"every,omitempty"` // minutes
	At    string `json:"at,omitempty"`    // such as "02:30"
	Days  []int  `json:"days,omitempty"`  // 0 is Sunday. None means every day.
	Zone  string `json:"zone,omitempty"`  // such as "Europe/Vienna". UTC without one.
}

const (
	shortest = 5
	longest  = 31 * 24 * 60
)

// Check returns what is wrong, in words for a person.
func (s Schedule) Check() error {
	switch {
	case s.At == "" && s.Every == 0:
		return errors.New("Say how often it runs, or at what time")
	case s.At != "" && s.Every != 0:
		return errors.New("Choose either how often it runs or at what time")
	case s.At == "" && (s.Every < shortest || s.Every > longest):
		return errors.New("It can run every 5 minutes at most, and every 31 days at least")
	case s.At == "":
		return nil
	}
	if at, err := time.Parse("15:04", s.At); err != nil || at.Format("15:04") != s.At {
		return errors.New("Write the time like 02:30")
	}
	if slices.ContainsFunc(s.Days, func(d int) bool { return d < 0 || d > 6 }) {
		return errors.New("A day of the week is a number from 0 to 6")
	}
	if _, err := time.LoadLocation(s.Zone); err != nil {
		return errors.New("This time zone is not known")
	}
	return nil
}

// Next returns the first time after another one, in UTC. It is zero for a
// schedule that is not valid.
func (s Schedule) Next(after time.Time) time.Time {
	if s.Check() != nil {
		return time.Time{}
	}
	if s.At == "" {
		return after.Add(time.Duration(s.Every) * time.Minute).UTC()
	}
	zone, _ := time.LoadLocation(s.Zone)
	clock, _ := time.Parse("15:04", s.At)
	day := after.In(zone)
	for i := range 9 { // a week, and one more when a day has passed already
		at := time.Date(day.Year(), day.Month(), day.Day()+i, clock.Hour(), clock.Minute(), 0, 0, zone)
		if at.After(after) && (len(s.Days) == 0 || slices.Contains(s.Days, int(at.Weekday()))) {
			return at.UTC()
		}
	}
	return time.Time{}
}
