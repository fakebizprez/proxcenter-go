package loose

import (
	"regexp"
	"time"
)

var isoDate = regexp.MustCompile(`^\d{4}(-\d\d(-\d\d)?)?(T\d\d:\d\d(:\d\d([.,]\d+)?)?(Z|[+-]\d\d:\d\d)?)?$`)

// Date reads a date as JavaScript's new Date does with the ISO form. A time
// without a zone is a local one, and a date alone starts at midnight UTC. The
// other forms JavaScript guesses at are not dates here.
func Date(s string) (time.Time, bool) {
	m := isoDate.FindStringSubmatch(s)
	if m == nil {
		return time.Time{}, false
	}
	layout := "2006"
	if m[1] != "" {
		layout += "-01"
	}
	if m[2] != "" {
		layout += "-02"
	}
	zone := time.UTC
	if m[3] != "" {
		layout += "T15:04"
		if m[4] != "" {
			layout += ":05" // a fraction may follow
		}
		if m[6] != "" {
			layout += "Z07:00"
		} else {
			zone = time.Local
		}
	}
	t, err := time.ParseInLocation(layout, s, zone)
	return t.UTC().Truncate(time.Millisecond), err == nil
}
